"""secure-notes-api: HTTP API заметок.

Шаг 1: каркас без аутентификации. Пользователи, JWT и защита «только свои заметки»
появятся в шаге 2, поэтому сейчас любой клиент видит все заметки.

Правило для всего SQL в проекте: значения передаются ТОЛЬКО параметрами (%s),
никогда через f-строки или конкатенацию. Тогда psycopg отправляет текст запроса
и данные в Postgres раздельно, и данные никогда не исполняются как SQL (защита от SQL-инъекций).
"""

from fastapi import FastAPI, HTTPException, Request
from pydantic import BaseModel, Field

from app.db import get_connection
from app.logging_setup import setup_logging

logger = setup_logging()
app = FastAPI(title="secure-notes-api")


# --- Валидация входных данных ---
# Pydantic проверяет тип и длину ДО того, как данные дойдут до БД.
# Слишком длинный или пустой заголовок получит ответ 422 и не создаст нагрузку на базу.
class NoteIn(BaseModel):
    title: str = Field(min_length=1, max_length=200)
    body: str = Field(default="", max_length=10_000)


# --- Журнал запросов ---
# Для каждого запроса одна JSON-строка: кто (ip, user), что (method, path), результат (status).
# В лог НЕ пишем: тело запроса (там будут пароли), заголовки (там Authorization с токеном),
# query string (токены иногда передают в ?token=...). Только путь.
@app.middleware("http")
async def log_requests(request: Request, call_next):
    response = await call_next(request)
    logger.info(
        "http_request",
        extra={
            "user": None,  # пользователь появится в шаге 2, после аутентификации
            "ip": request.client.host if request.client else None,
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


# --- CRUD заметок ---
# Имена таблиц всегда со схемой (app.notes): не зависим от search_path,
# поэтому никто не подсунет свою таблицу notes в другую схему.


@app.post("/notes", status_code=201)
def create_note(note: NoteIn):
    with get_connection() as conn:
        row = conn.execute(
            "INSERT INTO app.notes (title, body) VALUES (%s, %s) "
            "RETURNING id, title, body, created_at",
            (note.title, note.body),
        ).fetchone()
    return row


@app.get("/notes")
def list_notes():
    # LIMIT: даже при миллионе заметок один запрос не выгрузит все (защита от исчерпания ресурсов).
    with get_connection() as conn:
        rows = conn.execute(
            "SELECT id, title, body, created_at FROM app.notes ORDER BY id LIMIT 100"
        ).fetchall()
    return rows


# note_id: int — FastAPI сам отклонит /notes/abc с ответом 422, до SQL дело не дойдёт.
@app.get("/notes/{note_id}")
def get_note(note_id: int):
    with get_connection() as conn:
        row = conn.execute(
            "SELECT id, title, body, created_at FROM app.notes WHERE id = %s",
            (note_id,),
        ).fetchone()
    if row is None:
        raise HTTPException(status_code=404, detail="note not found")
    return row


@app.put("/notes/{note_id}")
def update_note(note_id: int, note: NoteIn):
    with get_connection() as conn:
        row = conn.execute(
            "UPDATE app.notes SET title = %s, body = %s WHERE id = %s "
            "RETURNING id, title, body, created_at",
            (note.title, note.body, note_id),
        ).fetchone()
    if row is None:
        raise HTTPException(status_code=404, detail="note not found")
    return row


@app.delete("/notes/{note_id}", status_code=204)
def delete_note(note_id: int):
    with get_connection() as conn:
        deleted = conn.execute(
            "DELETE FROM app.notes WHERE id = %s RETURNING id", (note_id,)
        ).fetchone()
    if deleted is None:
        raise HTTPException(status_code=404, detail="note not found")
