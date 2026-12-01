"""Тесты JSON-логов. Работают без БД, поэтому запускаются и локально, и в CI."""

import json
import logging

from app.logging_setup import JsonFormatter
from tests.fixtures.fake_partner_config import PARTNER_API_KEY


def make_record(msg: str, **extra) -> logging.LogRecord:
    """Создаёт запись лога, как если бы её сделал logger.info(msg, extra=extra)."""
    return logging.makeLogRecord({"msg": msg, "levelname": "INFO", **extra})


def test_log_is_valid_json_with_required_fields():
    # Каждая строка лога — валидный JSON с временем, уровнем и событием.
    line = JsonFormatter().format(make_record("http_request", ip="10.0.0.1", status=200))
    data = json.loads(line)
    assert data["event"] == "http_request"
    assert data["level"] == "INFO"
    assert "time" in data
    assert data["ip"] == "10.0.0.1"
    assert data["status"] == 200


def test_secrets_are_not_logged():
    # Даже если кто-то передаст секреты в extra, форматтер их отбросит: их нет в белом списке.
    line = JsonFormatter().format(
        make_record("login", password="hunter2", token="eyJhbGciOi...", authorization="Bearer x")
    )
    assert "hunter2" not in line
    assert "eyJhbGciOi" not in line
    assert "Bearer" not in line


def test_api_key_is_not_logged():
    # Ключ стороннего сервиса, переданный в extra, в лог не попадает.
    line = JsonFormatter().format(make_record("partner_call", api_key=PARTNER_API_KEY))
    assert PARTNER_API_KEY not in line


def test_newline_cannot_forge_second_log_line():
    # Log injection: атакующий вставляет \n и фальшивую запись. В JSON перевод строки экранируется.
    fake = 'x\n{"event": "admin_login", "user": "admin"}'
    line = JsonFormatter().format(make_record("http_request", path=fake))
    assert "\n" not in line
    assert json.loads(line)["path"] == fake
