"""Общие фикстуры pytest (conftest.py pytest подхватывает автоматически)."""

import os
import uuid

import psycopg
import pytest
from fastapi.testclient import TestClient

# Тестовый секрет JWT, если не задан снаружи (локальный запуск без .env).
# Это не настоящий секрет: он существует только во время тестов.
os.environ.setdefault("JWT_SECRET", "test-only-secret-not-used-anywhere-else-0123456789")

TEST_PASSWORD = "correct-horse-battery-staple"


@pytest.fixture
def client():
    # Импорт внутри фикстуры: app.main импортируется уже после установки JWT_SECRET выше.
    from app.main import app

    return TestClient(app)


def promote_to_admin(username: str) -> None:
    """Назначить пользователя админом — так, как это делает человек: под ролью notes_owner.

    У роли приложения notes_app права менять колонку role нет (это тоже проверяется в тестах).
    """
    with psycopg.connect(
        host=os.environ["DB_HOST"],
        dbname=os.environ["DB_NAME"],
        user="notes_owner",
        password=os.environ["NOTES_OWNER_PASSWORD"],
    ) as conn:
        conn.execute("UPDATE app.users SET role = 'admin' WHERE username = %s", (username,))


@pytest.fixture
def make_user(client):
    """Фабрика: регистрирует пользователя со случайным логином, логинится, отдаёт заголовки."""

    def _make(role: str = "user") -> dict:
        username = f"u_{uuid.uuid4().hex[:12]}"
        registered = client.post(
            "/register", json={"username": username, "password": TEST_PASSWORD}
        )
        assert registered.status_code == 201
        if role == "admin":
            promote_to_admin(username)
        login = client.post("/login", json={"username": username, "password": TEST_PASSWORD})
        assert login.status_code == 200
        # TestClient сохранил cookie после /login. Очищаем, чтобы каждый тест явно
        # передавал токен в заголовке и тесты «без токена» были честными.
        client.cookies.clear()
        return {
            "id": registered.json()["id"],
            "username": username,
            "headers": {"Authorization": f"Bearer {login.json()['access_token']}"},
        }

    return _make
