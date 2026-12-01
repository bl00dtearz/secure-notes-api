"""Аутентификация: хеширование паролей (bcrypt) и JWT-токены (HS256).

Как это работает:
1. /login проверяет пароль по bcrypt-хешу из БД и выдаёт JWT.
2. Клиент присылает JWT в заголовке "Authorization: Bearer <токен>" (API-клиенты)
   или в cookie access_token (браузер; cookie ставит /login).
3. get_current_user проверяет подпись, алгоритм, iss, aud, exp и загружает пользователя из БД.
"""

import os
from datetime import UTC, datetime, timedelta
from typing import Annotated

import bcrypt
import jwt
from fastapi import Depends, HTTPException, Request

from app.db import get_connection

# Единственный разрешённый алгоритм. Его же передаём в jwt.decode(algorithms=[...]):
# без этого атакующий может прислать токен с "alg": "none" (без подписи)
# или подсунуть другой алгоритм (атака algorithm confusion).
ALGORITHM = "HS256"
COOKIE_NAME = "access_token"


# --- Настройки из переменных окружения ---
# Читаем при каждом вызове, а не при импорте: так тесты могут подставить свои значения.


def jwt_secret() -> str:
    # Секрет подписи. Значения по умолчанию нет: без JWT_SECRET приложение не выдаст токен.
    secret = os.environ["JWT_SECRET"]
    # Короткий секрет HS256 подбирается офлайн по одному перехваченному токену (hashcat -m 16500).
    if len(secret) < 32:
        raise RuntimeError("JWT_SECRET слишком короткий: нужно минимум 32 символа")
    return secret


def jwt_issuer() -> str:
    # iss — кто выпустил токен. Не примем токен, выпущенный другим сервисом с тем же секретом.
    return os.environ.get("JWT_ISSUER", "secure-notes-api")


def jwt_audience() -> str:
    # aud — для кого токен. Не примем токен, выпущенный для другого API.
    return os.environ.get("JWT_AUDIENCE", "secure-notes-clients")


def token_ttl_minutes() -> int:
    # Короткая жизнь токена: украденный токен быстро станет бесполезным.
    return int(os.environ.get("JWT_TTL_MINUTES", "15"))


# --- Пароли ---


def hash_password(password: str) -> str:
    # bcrypt сам добавляет случайную соль (одинаковые пароли дают разные хеши)
    # и работает медленно (~0.2 с), что делает перебор утёкшей базы очень дорогим.
    return bcrypt.hashpw(password.encode(), bcrypt.gensalt()).decode()


def verify_password(password: str, password_hash: str) -> bool:
    password_bytes = password.encode()
    # bcrypt учитывает только первые 72 байта. bcrypt 5 на длинный пароль бросает ошибку,
    # поэтому заранее считаем такой пароль неверным (при регистрации длинный не пропустим).
    if len(password_bytes) > 72:
        return False
    # checkpw сравнивает за постоянное время: по времени ответа нельзя угадать хеш.
    return bcrypt.checkpw(password_bytes, password_hash.encode())


# Хеш-заглушка для входа несуществующего пользователя. Если такого логина нет, мы всё равно
# выполняем bcrypt: иначе ответ «нет такого пользователя» пришёл бы в 100 раз быстрее,
# чем «неверный пароль», и по времени можно было бы перебрать существующие логины.
DUMMY_HASH = hash_password("dummy-password-for-timing-only")


# --- JWT ---


def create_token(user_id: int) -> str:
    now = datetime.now(UTC)
    claims = {
        "sub": str(user_id),  # кто: id пользователя (не логин и не роль, см. get_current_user)
        "iss": jwt_issuer(),
        "aud": jwt_audience(),
        "iat": now,  # когда выпущен
        "exp": now + timedelta(minutes=token_ttl_minutes()),  # когда протухнет
    }
    return jwt.encode(claims, jwt_secret(), algorithm=ALGORITHM)


def decode_token(token: str) -> dict:
    # Все проверки явно:
    #   algorithms — только HS256 (защита от alg=none и подмены алгоритма);
    #   audience / issuer — токен выпущен нами и для нас;
    #   require — без этих полей токен не принимается (иначе токен без exp жил бы вечно).
    # exp PyJWT проверяет сам; при ошибке бросает исключение-наследник jwt.InvalidTokenError.
    return jwt.decode(
        token,
        jwt_secret(),
        algorithms=[ALGORITHM],
        audience=jwt_audience(),
        issuer=jwt_issuer(),
        options={"require": ["exp", "iat", "iss", "aud", "sub"]},
    )


def token_from_request(request: Request) -> str | None:
    # Сначала заголовок Authorization (API-клиенты), потом cookie (браузер).
    header = request.headers.get("authorization", "")
    if header.lower().startswith("bearer "):
        return header[len("bearer ") :].strip()
    return request.cookies.get(COOKIE_NAME)


def unauthorized(detail: str) -> HTTPException:
    # 401 + заголовок WWW-Authenticate: так по стандарту HTTP сообщают «нужна аутентификация».
    return HTTPException(status_code=401, detail=detail, headers={"WWW-Authenticate": "Bearer"})


# --- Зависимости FastAPI: «кто делает запрос» и «есть ли у него права» ---


def get_current_user(request: Request) -> dict:
    token = token_from_request(request)
    if not token:
        raise unauthorized("not authenticated")
    try:
        claims = decode_token(token)
        user_id = int(claims["sub"])
    except (jwt.InvalidTokenError, ValueError):
        # Причину (истёк, чужой aud, плохая подпись) клиенту не сообщаем: это подсказка атакующему.
        raise unauthorized("invalid token") from None

    # Роль берём из БД, а не из токена: если админа разжаловали или пользователя удалили,
    # это сработает сразу, а не через 15 минут, когда протухнет токен.
    with get_connection() as conn:
        user = conn.execute(
            "SELECT id, username, role FROM app.users WHERE id = %s", (user_id,)
        ).fetchone()
    if user is None:
        raise unauthorized("invalid token")

    # Запоминаем логин для журнала запросов (middleware в main.py пишет его в поле user).
    request.state.user = user["username"]
    return user


# Короткие псевдонимы для эндпоинтов: user: CurrentUser — «нужен залогиненный пользователь».
CurrentUser = Annotated[dict, Depends(get_current_user)]


def require_admin(user: CurrentUser) -> dict:
    # Аутентификация (кто ты) уже пройдена; здесь авторизация (что тебе можно).
    if user["role"] != "admin":
        raise HTTPException(status_code=403, detail="admin only")
    return user


AdminUser = Annotated[dict, Depends(require_admin)]
