# secure-notes-api

Учебный DevSecOps-проект: простое API заметок (FastAPI + Postgres), на котором
по шагам показаны практики безопасности — от прав в БД и JWT до CI-сканеров,
Kubernetes-политик и управления секретами.

- [EXPLAIN.md](EXPLAIN.md) — разбор каждого шага: что сделано, какую угрозу закрывает,
  как сломать руками, вопросы для собеседования.

## Как запустить

```bash
cp .env.example .env          # и заменить change-me-* на случайные значения
docker compose up --build
curl localhost:8000/health    # {"status":"ok"}
```

## API

| Метод и путь | Доступ | Что делает |
|---|---|---|
| `GET /health` | все | БД доступна? |
| `POST /register` | все | регистрация (`username`, `password` ≥ 12 символов) |
| `POST /login` | все | выдаёт JWT в теле и в cookie `access_token` |
| `POST /logout` | все | удаляет cookie |
| `GET/POST /notes`, `GET/PUT/DELETE /notes/{id}` | пользователь | только **свои** заметки |
| `GET /admin` | роль `admin` | статистика |

Админа назначает человек вручную (через API это нельзя специально):
```bash
docker compose exec db psql -U notes_owner -d notes \
  -c "UPDATE app.users SET role = 'admin' WHERE username = 'alice';"
```

## Тесты и линтер

```bash
python -m venv .venv && .venv/Scripts/pip install -r requirements-dev.txt   # Linux/macOS: .venv/bin/pip
ruff check .
pytest -v   # без Postgres тесты БД пропускаются; в CI они идут против настоящего Postgres
```

Проект в разработке, описание будет дополняться с каждым шагом.
