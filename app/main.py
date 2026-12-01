"""secure-notes-api: HTTP API заметок.

Правило для всего SQL в проекте: значения передаются ТОЛЬКО параметрами (%s),
никогда через f-строки или конкатенацию. Тогда psycopg отправляет текст запроса
и данные в Postgres раздельно, и данные никогда не исполняются как SQL (защита от SQL-инъекций).

Правило доступа к заметкам: в КАЖДОМ запросе к app.notes есть условие owner_id = <текущий user>.
Это защита от BOLA (Broken Object Level Authorization, OWASP API1:2023): пользователь,
подставивший в URL чужой id, получит 404, как будто заметки не существует.
"""

import psycopg
from fastapi import FastAPI, HTTPException, Request, Response
from pydantic import BaseModel, Field

from app.auth import (
    COOKIE_NAME,
    DUMMY_HASH,
    AdminUser,
    CurrentUser,
    create_token,
    hash_password,
    token_ttl_minutes,
    verify_password,
)
from app.db import get_connection
from app.logging_setup import setup_logging

logger = setup_logging()
app = FastAPI(title="secure-notes-api")


# --- Валидация входных данных ---
# Pydantic проверяет тип и длину ДО того, как данные дойдут до БД.
# Ошибка -> ответ 422, до SQL дело не доходит.
class NoteIn(BaseModel):
    title: str = Field(min_length=1, max_length=200)
    body: str = Field(default="", max_length=10_000)


class Credentials(BaseModel):
    # Логин: только латиница, цифры и _.- — без пробелов, юникод-двойников и управляющих символов.
    username: str = Field(min_length=3, max_length=50, pattern=r"^[A-Za-z0-9_.-]+$")
    # Пароль: минимум 12 символов (длина важнее «спецсимволов», NIST SP 800-63B).
    # Максимум 72: столько байт учитывает bcrypt.
    password: str = Field(min_length=12, max_length=72)


def client_ip(request: Request) -> str | None:
    return request.client.host if request.client else None


# --- Журнал запросов ---
# Для каждого запроса одна JSON-строка: кто (ip, user), что (method, path), результат (status).
# В лог НЕ пишем: тело запроса (там пароли), заголовки (там Authorization с токеном),
# query string (токены иногда передают в ?token=...). Только путь.
@app.middleware("http")
async def log_requests(request: Request, call_next):
    response = await call_next(request)
    logger.info(
        "http_request",
        extra={
            # Логин заполняет get_current_user после проверки токена; для анонимов — None.
            "user": getattr(request.state, "user", None),
            "ip": client_ip(request),
            "method": request.method,
            "path": request.url.path,
            "status": response.status_code,
        },
    )
    return response


# --- Проверка здоровья ---
# Отвечает 200, только если БД реально доступна. Нужна для healthcheck в Docker и Kubernetes.
@app.get("/health")
def health():
    with get_connection() as conn:
        conn.execute("SELECT 1")
    return {"status": "ok"}


# --- Регистрация и вход ---


@app.post("/register", status_code=201)
def register(creds: Credentials):
    # max_length считает символы, а bcrypt — байты (кириллица = 2 байта на символ).
    if len(creds.password.encode()) > 72:
        raise HTTPException(status_code=422, detail="password is too long")
    try:
        with get_connection() as conn:
            # Колонку role не передаём: в БД стоит DEFAULT 'user', а права записать role
            # у роли приложения нет вообще (см. миграцию 002).
            user = conn.execute(
                "INSERT INTO app.users (username, password_hash) VALUES (%s, %s) "
                "RETURNING id, username",
                (creds.username, hash_password(creds.password)),
            ).fetchone()
    except psycopg.errors.UniqueViolation:
        raise HTTPException(status_code=409, detail="username is taken") from None
    logger.info("user_registered", extra={"user": creds.username})
    return user


@app.post("/login")
def login(creds: Credentials, request: Request, response: Response):
    with get_connection() as conn:
        user = conn.execute(
            "SELECT id, password_hash FROM app.users WHERE username = %s", (creds.username,)
        ).fetchone()

    # Если пользователя нет, всё равно проверяем пароль, но против заглушки:
    # время ответа одинаковое, и перебрать существующие логины по времени нельзя.
    password_hash = user["password_hash"] if user else DUMMY_HASH
    password_ok = verify_password(creds.password, password_hash)
    if user is None or not password_ok:
        # Одинаковое сообщение для «нет логина» и «неверный пароль» (защита от перебора логинов).
        # В лог пишем попытку с логином и IP — по этим записям ловят брутфорс (шаг 12).
        logger.warning("login_failed", extra={"user": creds.username, "ip": client_ip(request)})
        raise HTTPException(status_code=401, detail="invalid username or password")

    token = create_token(user["id"])
    # Cookie для браузера. Каждый флаг закрывает свою атаку:
    #   httponly=True  — JavaScript на странице не может прочитать cookie (document.cookie),
    #                    поэтому XSS не украдёт токен;
    #   secure=True    — браузер отправляет cookie только по HTTPS, в открытом HTTP её
    #                    не перехватить (исключение: http://localhost браузеры считают безопасным);
    #   samesite="strict" — браузер не прикрепит cookie к запросу, начатому с ЧУЖОГО сайта,
    #                    поэтому злая страница не отправит запрос от имени пользователя (CSRF);
    #   max_age        — cookie живёт столько же, сколько токен.
    response.set_cookie(
        COOKIE_NAME,
        token,
        max_age=token_ttl_minutes() * 60,
        httponly=True,
        secure=True,
        samesite="strict",
        path="/",
    )
    request.state.user = creds.username
    logger.info("login_success", extra={"user": creds.username, "ip": client_ip(request)})
    # Токен также в теле ответа — для API-клиентов (curl, мобильное приложение).
    return {"access_token": token, "token_type": "bearer"}


@app.post("/logout", status_code=204)
def logout(response: Response):
    # Удаляем cookie в браузере. Сам JWT до exp остаётся валидным (stateless):
    # поэтому срок жизни короткий. Мгновенный отзыв требует denylist в Redis/БД.
    response.delete_cookie(COOKIE_NAME, path="/", httponly=True, secure=True, samesite="strict")


# --- CRUD заметок: только свои ---
# Имена таблиц всегда со схемой (app.notes): не зависим от search_path,
# поэтому никто не подсунет свою таблицу notes в другую схему.


@app.post("/notes", status_code=201)
def create_note(note: NoteIn, user: CurrentUser):
    # owner_id берём из проверенного токена, а НЕ из тела запроса:
    # клиент не может создать заметку от имени другого пользователя.
    with get_connection() as conn:
        row = conn.execute(
            "INSERT INTO app.notes (title, body, owner_id) VALUES (%s, %s, %s) "
            "RETURNING id, title, body, created_at",
            (note.title, note.body, user["id"]),
        ).fetchone()
    return row


@app.get("/notes")
def list_notes(user: CurrentUser):
    # LIMIT: даже при миллионе заметок один запрос не выгрузит все (защита от исчерпания ресурсов).
    with get_connection() as conn:
        rows = conn.execute(
            "SELECT id, title, body, created_at FROM app.notes "
            "WHERE owner_id = %s ORDER BY id LIMIT 100",
            (user["id"],),
        ).fetchall()
    return rows


# note_id: int — FastAPI сам отклонит /notes/abc с ответом 422, до SQL дело не дойдёт.
# Чужая заметка -> 404, а не 403: ответ 403 подтвердил бы, что заметка с таким id существует.
@app.get("/notes/{note_id}")
def get_note(note_id: int, user: CurrentUser):
    with get_connection() as conn:
        row = conn.execute(
            "SELECT id, title, body, created_at FROM app.notes "
            "WHERE id = %s AND owner_id = %s",
            (note_id, user["id"]),
        ).fetchone()
    if row is None:
        raise HTTPException(status_code=404, detail="note not found")
    return row


@app.put("/notes/{note_id}")
def update_note(note_id: int, note: NoteIn, user: CurrentUser):
    with get_connection() as conn:
        row = conn.execute(
            "UPDATE app.notes SET title = %s, body = %s "
            "WHERE id = %s AND owner_id = %s "
            "RETURNING id, title, body, created_at",
            (note.title, note.body, note_id, user["id"]),
        ).fetchone()
    if row is None:
        raise HTTPException(status_code=404, detail="note not found")
    return row


@app.delete("/notes/{note_id}", status_code=204)
def delete_note(note_id: int, user: CurrentUser):
    with get_connection() as conn:
        deleted = conn.execute(
            "DELETE FROM app.notes WHERE id = %s AND owner_id = %s RETURNING id",
            (note_id, user["id"]),
        ).fetchone()
    if deleted is None:
        raise HTTPException(status_code=404, detail="note not found")


# --- Админка ---
# Доступ только для role = 'admin' (проверка в require_admin). Обычный пользователь получит 403.
# Это защита от BFLA (Broken Function Level Authorization, OWASP API5:2023).
@app.get("/admin")
def admin_stats(admin: AdminUser):
    with get_connection() as conn:
        row = conn.execute(
            "SELECT (SELECT count(*) FROM app.users) AS users, "
            "(SELECT count(*) FROM app.notes) AS notes"
        ).fetchone()
    return row
