"""Модульные тесты JWT и паролей. БД не нужна: тесты запускаются и локально, и в CI.

Каждый тест подделывает токен одним конкретным способом и проверяет, что decode_token его отвергает.
"""

import base64
import json
import time

import jwt
import pytest

from app.auth import (
    create_token,
    decode_token,
    hash_password,
    jwt_audience,
    jwt_issuer,
    jwt_secret,
    verify_password,
)


def b64url(data: dict) -> str:
    """Кодирует часть JWT вручную: base64url без '=' на конце, как требует стандарт."""
    return base64.urlsafe_b64encode(json.dumps(data).encode()).rstrip(b"=").decode()


def claims(**override) -> dict:
    """Правильный набор полей токена; override портит одно из них."""
    now = int(time.time())
    data = {"sub": "1", "iss": jwt_issuer(), "aud": jwt_audience(), "iat": now, "exp": now + 60}
    data.update(override)
    return data


def sign(data: dict, secret: str | None = None, algorithm: str = "HS256") -> str:
    return jwt.encode(data, secret or jwt_secret(), algorithm=algorithm)


# --- Токены ---


def test_valid_token_is_accepted():
    assert decode_token(create_token(42))["sub"] == "42"


def test_expired_token_rejected():
    token = sign(claims(exp=int(time.time()) - 10))
    with pytest.raises(jwt.ExpiredSignatureError):
        decode_token(token)


def test_alg_none_rejected():
    # Классическая атака: заголовок {"alg": "none"} и пустая подпись.
    # Уязвимая библиотека или код без algorithms=[...] принял бы такой токен без проверки.
    token = f"{b64url({'alg': 'none', 'typ': 'JWT'})}.{b64url(claims())}."
    with pytest.raises(jwt.InvalidTokenError):
        decode_token(token)


def test_other_algorithm_rejected():
    # Подписано правильным секретом, но другим алгоритмом: принимаем ТОЛЬКО HS256.
    token = sign(claims(), algorithm="HS512")
    with pytest.raises(jwt.InvalidAlgorithmError):
        decode_token(token)


def test_wrong_secret_rejected():
    # Токен, подписанный чужим ключом (подделка): подпись не сходится.
    token = sign(claims(), secret="attacker-secret-attacker-secret-1234")
    with pytest.raises(jwt.InvalidSignatureError):
        decode_token(token)


def test_wrong_audience_rejected():
    # Токен выпущен для другого сервиса.
    with pytest.raises(jwt.InvalidAudienceError):
        decode_token(sign(claims(aud="some-other-api")))


def test_wrong_issuer_rejected():
    # Токен выпущен другим сервисом.
    with pytest.raises(jwt.InvalidIssuerError):
        decode_token(sign(claims(iss="evil-issuer")))


def test_token_without_exp_rejected():
    # Токен без срока жизни жил бы вечно. Требуем exp явно.
    data = claims()
    del data["exp"]
    with pytest.raises(jwt.MissingRequiredClaimError):
        decode_token(sign(data))


def test_tampered_payload_rejected():
    # Атакующий меняет sub в середине токена, не трогая подпись.
    header, _, signature = create_token(1).split(".")
    forged = f"{header}.{b64url(claims(sub='2'))}.{signature}"
    with pytest.raises(jwt.InvalidSignatureError):
        decode_token(forged)


def test_short_secret_refused(monkeypatch):
    # Короткий секрет HS256 подбирается офлайн. Приложение отказывается с ним работать.
    monkeypatch.setenv("JWT_SECRET", "short")
    with pytest.raises(RuntimeError):
        create_token(1)


# --- Пароли ---


def test_password_hash_is_salted_and_verifiable():
    password = "correct-horse-battery-staple"
    first = hash_password(password)
    second = hash_password(password)
    assert first != second  # случайная соль: одинаковые пароли -> разные хеши
    assert password not in first  # пароль не хранится открытым текстом
    assert verify_password(password, first)
    assert not verify_password("wrong-password-123", first)


def test_password_over_72_bytes_rejected():
    # bcrypt учитывает только 72 байта; длиннее — считаем неверным, а не обрезаем молча.
    assert not verify_password("я" * 40, hash_password("short-password-ok"))
