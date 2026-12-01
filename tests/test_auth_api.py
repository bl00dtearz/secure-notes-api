"""Тесты аутентификации и авторизации через HTTP. Нужен Postgres (в CI)."""

import os
import time

import jwt
import pytest

from app.auth import jwt_audience, jwt_issuer, jwt_secret
from tests.conftest import TEST_PASSWORD

pytestmark = pytest.mark.skipif(
    not os.environ.get("DB_HOST"), reason="нет БД: тест выполняется в CI с Postgres"
)


def bearer(token: str) -> dict:
    return {"Authorization": f"Bearer {token}"}


def forged_token(user_id: int, **override) -> str:
    """Токен, подписанный НАШИМ секретом, но с испорченным полем (exp, aud...)."""
    now = int(time.time())
    data = {
        "sub": str(user_id),
        "iss": jwt_issuer(),
        "aud": jwt_audience(),
        "iat": now,
        "exp": now + 60,
    }
    data.update(override)
    return jwt.encode(data, jwt_secret(), algorithm="HS256")


# --- Регистрация и логин ---


def test_login_sets_hardened_cookie(client, make_user):
    user = make_user()
    response = client.post("/login", json={"username": user["username"], "password": TEST_PASSWORD})
    cookie = response.headers["set-cookie"].lower()
    assert "access_token=" in cookie
    assert "httponly" in cookie
    assert "secure" in cookie
    assert "samesite=strict" in cookie


def test_duplicate_username_conflict(client, make_user):
    user = make_user()
    again = client.post("/register", json={"username": user["username"], "password": TEST_PASSWORD})
    assert again.status_code == 409


def test_short_password_rejected(client):
    assert (
        client.post("/register", json={"username": "shorty", "password": "123"}).status_code == 422
    )


def test_cannot_register_as_admin(client, make_user):
    # Лишнее поле "role" в теле игнорируется: роль задаёт только БД (DEFAULT 'user').
    response = client.post(
        "/register",
        json={"username": "sneaky_admin_try", "password": TEST_PASSWORD, "role": "admin"},
    )
    assert response.status_code in (201, 409)  # 409 — если тест уже запускали на этой БД
    login = client.post("/login", json={"username": "sneaky_admin_try", "password": TEST_PASSWORD})
    client.cookies.clear()
    assert client.get("/admin", headers=bearer(login.json()["access_token"])).status_code == 403


def test_wrong_password_and_unknown_user_look_the_same(client, make_user):
    # Одинаковый ответ: по нему нельзя понять, существует ли логин.
    user = make_user()
    wrong_pw = client.post("/login", json={"username": user["username"], "password": "x" * 12})
    no_user = client.post("/login", json={"username": "nobody_here_123", "password": "x" * 12})
    assert wrong_pw.status_code == no_user.status_code == 401
    assert wrong_pw.json() == no_user.json()


# --- Плохие токены -> 401 ---


def test_no_token_401(client):
    assert client.get("/notes").status_code == 401


def test_expired_token_401(client, make_user):
    user = make_user()
    token = forged_token(user["id"], exp=int(time.time()) - 10)
    assert client.get("/notes", headers=bearer(token)).status_code == 401


def test_alg_none_token_401(client, make_user):
    user = make_user()
    # Токен без подписи. PyJWT умеет создать такой только с algorithm="none".
    token = jwt.encode(
        {
            "sub": str(user["id"]),
            "iss": jwt_issuer(),
            "aud": jwt_audience(),
            "iat": int(time.time()),
            "exp": int(time.time()) + 60,
        },
        key=None,
        algorithm="none",
    )
    assert client.get("/notes", headers=bearer(token)).status_code == 401


def test_wrong_audience_401(client, make_user):
    user = make_user()
    token = forged_token(user["id"], aud="some-other-api")
    assert client.get("/notes", headers=bearer(token)).status_code == 401


def test_token_for_missing_user_401(client):
    # Подпись верная, но такого пользователя нет (удалён) — доступа нет.
    assert client.get("/notes", headers=bearer(forged_token(999_999_999))).status_code == 401


def test_cookie_auth_works(client, make_user):
    # Браузерный вариант: токен в cookie вместо заголовка.
    user = make_user()
    token = user["headers"]["Authorization"].removeprefix("Bearer ")
    client.cookies.set("access_token", token)
    try:
        assert client.get("/notes").status_code == 200
    finally:
        client.cookies.clear()


# --- BOLA: чужие заметки ---


def test_cannot_touch_someone_elses_note(client, make_user):
    alice, bob = make_user(), make_user()
    note = client.post("/notes", json={"title": "alice secret"}, headers=alice["headers"]).json()
    url = f"/notes/{note['id']}"

    # Боб подставляет id заметки Алисы — для него заметки «не существует».
    assert client.get(url, headers=bob["headers"]).status_code == 404
    assert client.put(url, json={"title": "pwned"}, headers=bob["headers"]).status_code == 404
    assert client.delete(url, headers=bob["headers"]).status_code == 404
    assert note["id"] not in [n["id"] for n in client.get("/notes", headers=bob["headers"]).json()]

    # У Алисы заметка цела и не изменена.
    assert client.get(url, headers=alice["headers"]).json()["title"] == "alice secret"


# --- /admin: только для роли admin ---


def test_admin_requires_admin_role(client, make_user):
    assert client.get("/admin").status_code == 401
    assert client.get("/admin", headers=make_user()["headers"]).status_code == 403
    response = client.get("/admin", headers=make_user(role="admin")["headers"])
    assert response.status_code == 200
    assert response.json()["users"] >= 1
