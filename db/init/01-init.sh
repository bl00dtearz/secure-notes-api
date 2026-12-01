#!/bin/bash
# Первичная настройка БД: две роли с разными правами + схема + миграция.
# Запускается автоматически образом postgres при ПЕРВОМ старте (пустой том),
# а в CI — вручную, тем же самым скриптом (одна логика в обоих местах).
#
# Принцип наименьших привилегий:
#   postgres (суперпользователь) — только этот скрипт, приложение его не знает;
#   notes_owner — владеет схемой app, делает миграции (CREATE/ALTER);
#   notes_app   — роль приложения: только SELECT/INSERT/UPDATE/DELETE.
# Если API взломают (например, через SQL-инъекцию), атакующий получит права notes_app
# и не сможет удалить таблицы, создать свои или прочитать чужие базы.

# -e: остановиться на первой ошибке, а не создать БД "наполовину".
# -o pipefail: ошибка в любой части конвейера считается ошибкой.
set -eo pipefail

# Падаем сразу, если пароль не задан, а не создаём роль с пустым паролем.
: "${POSTGRES_USER:?нужна переменная POSTGRES_USER}"
: "${POSTGRES_DB:?нужна переменная POSTGRES_DB}"
: "${NOTES_OWNER_PASSWORD:?нужна переменная NOTES_OWNER_PASSWORD}"
: "${NOTES_APP_PASSWORD:?нужна переменная NOTES_APP_PASSWORD}"
: "${MIGRATIONS_DIR:?нужна переменная MIGRATIONS_DIR}"

# --- Часть 1: под суперпользователем создаём роли и пустую схему ---
# Пароли передаём как psql-переменные (-v) и подставляем через :'имя'.
# psql сам экранирует значение как строковый литерал, поэтому кавычка в пароле
# не сломает SQL (то же правило, что и параметризованные запросы в приложении).
# 'SQL' в кавычках — bash НЕ подставляет $переменные внутрь текста, это делает только psql.
psql -v ON_ERROR_STOP=1 \
    --username "$POSTGRES_USER" \
    --dbname "$POSTGRES_DB" \
    -v db_name="$POSTGRES_DB" \
    -v owner_pw="$NOTES_OWNER_PASSWORD" \
    -v app_pw="$NOTES_APP_PASSWORD" <<'SQL'
-- Две обычные роли: без SUPERUSER, CREATEDB, CREATEROLE (это значения по умолчанию).
CREATE ROLE notes_owner LOGIN PASSWORD :'owner_pw';
CREATE ROLE notes_app   LOGIN PASSWORD :'app_pw';

-- По умолчанию любая роль (PUBLIC) может подключиться к любой БД.
-- Забираем это и выдаём CONNECT только нашим двум ролям.
REVOKE ALL ON DATABASE :"db_name" FROM PUBLIC;
GRANT CONNECT ON DATABASE :"db_name" TO notes_owner, notes_app;

-- Схему public никто не использует: запрещаем всем создавать в ней объекты.
REVOKE ALL ON SCHEMA public FROM PUBLIC;

-- Наша схема принадлежит notes_owner: только он может создавать в ней таблицы.
CREATE SCHEMA app AUTHORIZATION notes_owner;
SQL

# --- Часть 2: миграции под notes_owner ---
# Таблицы создаёт владелец схемы, а не суперпользователь: так они принадлежат notes_owner,
# и права на них выдаются явно внутри миграции.
# Файлы применяются по порядку имён: 001_..., 002_... (bash сортирует результат *.sql).
# Учёта «какие миграции уже применены» нет: скрипт выполняется только на пустой БД.
# В реальном проекте для этого берут Alembic / Flyway.
for migration in "$MIGRATIONS_DIR"/*.sql; do
    PGPASSWORD="$NOTES_OWNER_PASSWORD" psql -v ON_ERROR_STOP=1 \
        --username notes_owner \
        --dbname "$POSTGRES_DB" \
        -f "$migration"
    echo "init: применена миграция $(basename "$migration")"
done

echo "init: роли notes_owner/notes_app созданы, все миграции применены"
