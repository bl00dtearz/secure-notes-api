-- Миграция 002: пользователи и владелец заметки.
-- Выполняется под ролью notes_owner (владелец схемы app).

-- Пользователи. Храним только bcrypt-хеш пароля, сам пароль в БД не попадает никогда.
-- role ограничена двумя значениями прямо в БД: опечатка в коде не создаст «роль-призрак».
CREATE TABLE app.users (
    id            bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    username      text        NOT NULL UNIQUE CHECK (char_length(username) BETWEEN 3 AND 50),
    password_hash text        NOT NULL,
    role          text        NOT NULL DEFAULT 'user' CHECK (role IN ('user', 'admin')),
    created_at    timestamptz NOT NULL DEFAULT now()
);

-- У каждой заметки появляется владелец. Заметки из шага 1 были «ничьими»:
-- назначить им владельца нельзя, поэтому удаляем (это учебные данные).
DELETE FROM app.notes;
ALTER TABLE app.notes
    ADD COLUMN owner_id bigint NOT NULL REFERENCES app.users (id) ON DELETE CASCADE;
-- Индекс: все запросы заметок теперь фильтруются по owner_id.
CREATE INDEX notes_owner_id_idx ON app.notes (owner_id);

-- --- Права приложения на уровне КОЛОНОК (защита в глубину) ---
-- users: приложение читает пользователей и регистрирует новых, но вставлять может только
-- username и password_hash. Колонку role оно записать не может вообще: даже через SQL-инъекцию
-- нельзя зарегистрироваться сразу админом или повысить себе роль (UPDATE не выдан).
-- Админа назначает человек вручную под notes_owner (см. README).
GRANT SELECT ON app.users TO notes_app;
GRANT INSERT (username, password_hash) ON app.users TO notes_app;

-- notes: в шаге 1 было выдано UPDATE на всю таблицу. Сужаем: менять можно только
-- title и body. Передать свою заметку другому (сменить owner_id) приложение не может.
REVOKE UPDATE ON app.notes FROM notes_app;
GRANT UPDATE (title, body) ON app.notes TO notes_app;
