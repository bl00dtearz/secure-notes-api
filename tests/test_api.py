"""Тесты CRUD заметок через HTTP. Нужен Postgres, поэтому без DB_HOST они пропускаются."""

import os

import pytest

pytestmark = pytest.mark.skipif(
    not os.environ.get("DB_HOST"), reason="нет БД: тест выполняется в CI с Postgres"
)


def test_health(client):
    assert client.get("/health").json() == {"status": "ok"}


def test_note_crud(client, make_user):
    # Полный цикл: создать -> прочитать -> изменить -> удалить -> убедиться, что пропала.
    headers = make_user()["headers"]
    created = client.post("/notes", json={"title": "first", "body": "hello"}, headers=headers)
    assert created.status_code == 201
    note_id = created.json()["id"]

    assert client.get(f"/notes/{note_id}", headers=headers).json()["title"] == "first"

    updated = client.put(f"/notes/{note_id}", json={"title": "second", "body": ""}, headers=headers)
    assert updated.json()["title"] == "second"

    assert client.delete(f"/notes/{note_id}", headers=headers).status_code == 204
    assert client.get(f"/notes/{note_id}", headers=headers).status_code == 404


def test_sql_injection_is_stored_as_plain_text(client, make_user):
    # Классическая инъекция в заголовке. Благодаря параметризации это просто строка:
    # она сохраняется как есть, а таблица остаётся на месте.
    headers = make_user()["headers"]
    payload = "x'); DROP TABLE app.notes; --"
    created = client.post("/notes", json={"title": payload}, headers=headers)
    assert created.status_code == 201
    assert client.get(f"/notes/{created.json()['id']}", headers=headers).json()["title"] == payload
    assert client.get("/notes", headers=headers).status_code == 200  # таблица жива


@pytest.mark.parametrize(
    "body",
    [
        {"title": ""},  # пустой заголовок
        {"title": "a" * 201},  # слишком длинный
        {"title": "ok", "body": "a" * 10_001},  # слишком длинное тело
        {"body": "no title"},  # нет обязательного поля
    ],
)
def test_invalid_input_rejected(client, make_user, body):
    assert client.post("/notes", json=body, headers=make_user()["headers"]).status_code == 422


def test_non_integer_id_rejected(client, make_user):
    # Строка вместо числа отклоняется ещё до SQL.
    assert client.get("/notes/1 OR 1=1", headers=make_user()["headers"]).status_code == 422
