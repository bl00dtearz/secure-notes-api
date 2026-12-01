# Production-образ API: multi-stage сборка, slim-база, запуск без root.

# ---------- Стадия 1: сборка зависимостей ----------
# Всё, что нужно только для установки пакетов (pip, кэш, временные файлы),
# остаётся в этой стадии и в итоговый образ не попадает.
FROM python:3.14-slim AS builder

# Без кэша pip (меньше слоёв и мусора) и без проверки новой версии pip (лишний сетевой запрос).
ENV PIP_NO_CACHE_DIR=1 \
    PIP_DISABLE_PIP_VERSION_CHECK=1

WORKDIR /build
COPY requirements.txt .
# --prefix: ставим пакеты в отдельную папку, чтобы скопировать в финальный образ только их.
RUN pip install --prefix=/install -r requirements.txt


# ---------- Стадия 2: финальный образ ----------
FROM python:3.14-slim

# PYTHONDONTWRITEBYTECODE: Python не пишет .pyc — приложению не нужно право записи на диск,
#   что позволяет запускать контейнер с read-only файловой системой.
# PYTHONUNBUFFERED: логи сразу уходят в stdout, а не теряются в буфере при падении.
ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1

# 1) Ставим вышедшие security-обновления Debian. Официальный образ python пересобирается
#    не сразу после патча, и в нём бывают пакеты с уже исправленными CVE.
#    Списки apt удаляем в том же RUN, чтобы они не остались в слое.
# 2) Удаляем pip: приложению он не нужен, а атакующий, получивший выполнение кода
#    в контейнере, не сможет им доустановить свои инструменты.
RUN apt-get update \
    && apt-get upgrade --yes \
    && rm -rf /var/lib/apt/lists/* \
    && python -m pip uninstall --yes pip

# Отдельный системный пользователь без shell и домашней папки.
# Числовой UID (10001) нужен Kubernetes: runAsNonRoot проверяет именно число, а не имя.
RUN groupadd --system --gid 10001 app \
    && useradd --system --uid 10001 --gid app --no-create-home --shell /usr/sbin/nologin app

# Только установленные пакеты из стадии сборки.
COPY --from=builder /install /usr/local

WORKDIR /app
# Код принадлежит root и доступен пользователю app только на чтение:
# даже взломав приложение, нельзя подменить его код на диске.
COPY --chown=root:root app ./app

# Всё, что ниже, выполняется не от root. Порт 8000 > 1024, поэтому привилегии для него не нужны.
USER 10001:10001
EXPOSE 8000

# --no-access-log: встроенный access-лог uvicorn пишет полный URL с query string
# (там бывают токены). Свой журнал запросов в JSON ведёт middleware.
CMD ["uvicorn", "app.main:app", "--host", "0.0.0.0", "--port", "8000", "--no-access-log"]
