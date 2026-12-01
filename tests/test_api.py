"""Тесты HTTP API. Нужен Postgres, поэтому без DB_HOST они пропускаются."""

import os

import pytest
from fastapi.testclient import TestClient

from app.main import app

pytestmark = pytest.mark.skipif(
    not os.environ.get("DB_HOST"), reason="нет БД: тест выполняется в CI с Postgres"
)

client = TestClient(app)


def test_health():
    assert client.get("/health").json() == {"status": "ok"}


def test_note_crud():
    # Полный цикл: создать -> прочитать -> изменить -> удалить -> убедиться, что пропала.
    created = client.post("/notes", json={"title": "first", "body": "hello"})
    assert created.status_code == 201
    note_id = created.json()["id"]

    assert client.get(f"/notes/{note_id}").json()["title"] == "first"

    updated = client.put(f"/notes/{note_id}", json={"title": "second", "body": ""})
    assert updated.json()["title"] == "second"

    assert client.delete(f"/notes/{note_id}").status_code == 204
    assert client.get(f"/notes/{note_id}").status_code == 404


def test_sql_injection_is_stored_as_plain_text():
    # Классическая инъекция в заголовке. Благодаря параметризации это просто строка:
    # она сохраняется как есть, а таблица остаётся на месте.
    payload = "x'); DROP TABLE app.notes; --"
    created = client.post("/notes", json={"title": payload})
    assert created.status_code == 201
    assert client.get(f"/notes/{created.json()['id']}").json()["title"] == payload
    assert client.get("/notes").status_code == 200  # таблица жива


@pytest.mark.parametrize(
    "body",
    [
        {"title": ""},  # пустой заголовок
        {"title": "a" * 201},  # слишком длинный
        {"title": "ok", "body": "a" * 10_001},  # слишком длинное тело
        {"body": "no title"},  # нет обязательного поля
    ],
)
def test_invalid_input_rejected(body):
    assert client.post("/notes", json=body).status_code == 422


def test_non_integer_id_rejected():
    # Строка вместо числа отклоняется ещё до SQL.
    assert client.get("/notes/1 OR 1=1").status_code == 422
