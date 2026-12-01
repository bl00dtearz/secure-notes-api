-- Миграция 001: таблица заметок.
-- Выполняется под ролью notes_owner (владелец схемы app).

-- Таблица заметок. CHECK-ограничения дублируют проверку длины в API:
-- даже если в коде будет ошибка, БД не примет гигантскую строку (защита в глубину).
-- GENERATED ALWAYS AS IDENTITY: id выдаёт только БД, клиент не может подставить свой.
CREATE TABLE app.notes (
    id         bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    title      text        NOT NULL CHECK (char_length(title) BETWEEN 1 AND 200),
    body       text        NOT NULL DEFAULT '' CHECK (char_length(body) <= 10000),
    created_at timestamptz NOT NULL DEFAULT now()
);

-- Права для приложения: только работа с данными.
-- Ни CREATE, ни DROP, ни ALTER, ни TRUNCATE у notes_app нет.
GRANT USAGE ON SCHEMA app TO notes_app;
GRANT SELECT, INSERT, UPDATE, DELETE ON app.notes TO notes_app;
