"""Тесты прав роли notes_app: приложение может работать с данными, но не может менять структуру БД.

Нужен настоящий Postgres, поэтому без переменной DB_HOST тесты пропускаются (локально без Docker),
а в CI выполняются против Postgres, поднятого в GitHub Actions.
"""

import os

import psycopg
import pytest

from app.db import get_connection

pytestmark = pytest.mark.skipif(
    not os.environ.get("DB_HOST"), reason="нет БД: тест выполняется в CI с Postgres"
)


def run_as_app(sql: str) -> None:
    """Выполняет SQL под ролью приложения в отдельном соединении."""
    with get_connection() as conn:
        conn.execute(sql)


def test_app_connects_as_notes_app():
    # Проверяем, что приложение действительно ходит в БД под ограниченной ролью.
    with get_connection() as conn:
        row = conn.execute("SELECT current_user AS u").fetchone()
    assert row["u"] == "notes_app"


def test_app_can_read_and_write_data():
    with get_connection() as conn:
        conn.execute("INSERT INTO app.notes (title) VALUES (%s)", ("privileges test",))
        row = conn.execute("SELECT count(*) AS n FROM app.notes").fetchone()
    assert row["n"] >= 1


# Каждая из этих команд должна упасть с ошибкой 42501 insufficient_privilege.
# Это и есть «потолок» для атакующего, захватившего приложение.
@pytest.mark.parametrize(
    "sql",
    [
        "DROP TABLE app.notes",  # удалить таблицу может только владелец
        "TRUNCATE app.notes",  # быстрое удаление всех данных: права не выданы
        "ALTER TABLE app.notes ADD COLUMN evil text",  # менять структуру нельзя
        "CREATE TABLE app.evil (id int)",  # создавать объекты в схеме app нельзя
        "CREATE TABLE public.evil (id int)",  # и в схеме public тоже
        "CREATE ROLE evil LOGIN",  # создавать пользователей нельзя
    ],
)
def test_app_cannot_change_schema(sql):
    with pytest.raises(psycopg.errors.InsufficientPrivilege):
        run_as_app(sql)
