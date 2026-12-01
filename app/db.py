"""Подключение к Postgres.

Все параметры берём из переменных окружения: в коде нет ни одного пароля.
Значений по умолчанию для логина и пароля тоже нет: если переменная не задана,
приложение упадёт с KeyError при первом запросе к БД, а не попробует подключиться
с каким-то «стандартным» паролем.
"""

import os

import psycopg
from psycopg.rows import dict_row


def get_connection() -> psycopg.Connection:
    """Открывает новое соединение под ролью приложения (notes_app).

    Каждый запрос получает своё соединение: это просто и понятно.
    Для высокой нагрузки нужен пул соединений (psycopg_pool), здесь он не нужен.
    """
    return psycopg.connect(
        host=os.environ["DB_HOST"],
        port=int(os.environ.get("DB_PORT", "5432")),
        dbname=os.environ["DB_NAME"],
        user=os.environ["DB_USER"],
        password=os.environ["DB_PASSWORD"],
        # Не висим бесконечно, если БД недоступна: быстрый отказ лучше зависшего API.
        connect_timeout=5,
        # Строки результата приходят словарями {"id": 1, ...}: их можно сразу вернуть в JSON.
        row_factory=dict_row,
    )
