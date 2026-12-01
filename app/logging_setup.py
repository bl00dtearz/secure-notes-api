"""JSON-логи приложения.

Зачем JSON: такие логи без регулярок разбирает любая система сбора (ELK, Loki, VictoriaLogs),
по ним легко искать события вида «10 неудачных входов с одного IP».

Главное правило безопасности: в лог попадают ТОЛЬКО поля из белого списка.
Даже если кто-то по ошибке передаст в лог пароль или токен, форматтер его отбросит.
Белый список надёжнее чёрного: в чёрный нельзя заранее вписать все секреты.
"""

import json
import logging
from datetime import UTC, datetime

# Белый список дополнительных полей. Ни password, ни token, ни заголовков, ни тела запроса.
ALLOWED_FIELDS = ("user", "ip", "method", "path", "status")


class JsonFormatter(logging.Formatter):
    """Превращает запись лога в одну строку JSON.

    Это класс, потому что так устроен модуль logging: форматтер подключается
    как наследник logging.Formatter с переопределённым методом format().
    """

    def format(self, record: logging.LogRecord) -> str:
        # Обязательные поля: время в UTC (единое для всех серверов), уровень, событие.
        data = {
            "time": datetime.fromtimestamp(record.created, tz=UTC).isoformat(),
            "level": record.levelname,
            "event": record.getMessage(),
        }
        # Дополнительные поля: берём только те, что есть в белом списке.
        for field in ALLOWED_FIELDS:
            if hasattr(record, field):
                data[field] = getattr(record, field)
        # json.dumps экранирует переводы строк: атакующий не сможет подделать
        # «вторую строку лога», вставив \n в свои данные (log injection, CWE-117).
        return json.dumps(data, ensure_ascii=False)


def setup_logging() -> logging.Logger:
    """Настраивает логгер приложения "notes": JSON в stdout.

    stdout, а не файл: в контейнерах логи собирает Docker/Kubernetes,
    а файл внутри контейнера пропадёт вместе с ним.
    """
    logger = logging.getLogger("notes")
    logger.setLevel(logging.INFO)
    # Защита от дублей: при повторном вызове (например, в тестах) не добавляем второй обработчик.
    if not logger.handlers:
        handler = logging.StreamHandler()
        handler.setFormatter(JsonFormatter())
        logger.addHandler(handler)
    # Не передаём записи корневому логгеру, иначе он напечатает их второй раз в обычном формате.
    logger.propagate = False
    return logger
