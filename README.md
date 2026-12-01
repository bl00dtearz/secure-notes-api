# secure-notes-api

DevSecOps-проект: API заметок (FastAPI + Postgres), на котором показаны практики
безопасности на всех уровнях — от прав в БД и JWT до CI-сканеров,
Kubernetes-политик и управления секретами.

- [EXPLAIN.md](EXPLAIN.md) — разбор каждого шага: что сделано и какие угрозы это закрывает.
- [docs/kube-bench.md](docs/kube-bench.md) — результаты CIS Kubernetes Benchmark и их разбор.

## Как запустить

```bash
cp .env.example .env          # и заменить change-me-* на случайные значения
docker compose up --build
curl localhost:8000/health    # {"status":"ok"}
```

### В Kubernetes (kind + Cilium)

Нужны docker, kind, kubectl, helm:
```bash
bash scripts/k8s-up.sh       # кластер, Cilium, приложение, сетевые политики
bash scripts/k8s-demo.sh     # проверка политик curl-запросами из подов
bash scripts/kube-bench.sh   # CIS Kubernetes Benchmark
kind delete cluster --name notes
```
То же самое выполняет workflow [k8s](.github/workflows/k8s.yml) на каждый PR.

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

## CI/CD

Все проверки выполняются в GitHub Actions на **GitHub-hosted runner** (`ubuntu-latest`):
GitHub выдаёт чистую временную виртуальную машину на каждый job и уничтожает её после.
Ничего не переживает между запусками — ни секреты, ни заражённые файлы.
Self-hosted runner (своя машина) дешевле и ближе к внутренней сети, но в публичном
репозитории опасен: любой PR из форка может выполнить на нём свой код. Поэтому здесь его нет.

**Workflow** — файл в `.github/workflows/`. Он состоит из **job** (каждый на своей машине, параллельно),
job — из **step** (команды по порядку на одной машине). **Artifact** — файл, который job сохраняет
после завершения (здесь — SBOM релиза).

| Workflow | Когда | Job | Что проверяет | Падает, если |
|---|---|---|---|---|
| [ci](.github/workflows/ci.yml) | PR, push в main | `test` | ruff (вкл. security-правила `S`), pytest против Postgres | ошибка линтера или теста |
| | | `gitleaks` | секреты во **всей** истории git | найден секрет, не внесённый в `.gitleaksignore` |
| | | `semgrep` | SAST: `p/python`, `p/owasp-top-ten` | любая находка |
| | | `trivy-fs` | CVE в `requirements.txt`, ошибки в Dockerfile | CRITICAL/HIGH с доступным исправлением |
| [image](.github/workflows/image.yml) | PR | `image` | сборка образа, сравнение с целевой веткой, trivy | CRITICAL/HIGH с доступным исправлением |
| [release](.github/workflows/release.yml) | тег `v*` | `release` | сборка → trivy → push в GHCR → SBOM (CycloneDX) | CRITICAL/HIGH с доступным исправлением |

Принципы пайплайна:
- **Actions закреплены по SHA коммита**, а не по тегу (`actions/checkout@3d3c42e…  # v7.0.1`):
  тег можно перевесить на вредоносный коммит, SHA — нельзя.
- **Сканеры — Docker-образы с фиксированной версией** (`gitleaks:v8.30.1`, `semgrep:1.187.0`, `trivy:0.76.2`).
- **`permissions: contents: read`** по умолчанию; `packages: write` — только у release.
- Находки выводятся **аннотациями** прямо в PR.
- Блокируются только уязвимости, **у которых есть исправление** (`--ignore-unfixed`):
  без патча от поставщика разработчик не может их закрыть, а CI был бы красным постоянно.
  Полная картина (включая unfixed) — в таблице сравнения образов в Summary job `image`.

## Секреты

Конфигурация — только через переменные окружения ([.env.example](.env.example)); `.env` в `.gitignore`
и `.dockerignore`. gitleaks сканирует всю историю на каждом PR.

### Разбор false positive: `tests/fixtures/fake_partner_config.py`

gitleaks находит `PARTNER_API_KEY = "yAJs…"` по правилу `generic-api-key`: имя переменной содержит
`key`, значение — длинная строка с высокой энтропией.

**Почему это false positive:** строка сгенерирована случайно для теста «ключ API не попадает в лог»,
не принадлежит ни одному сервису и нигде не действует. Проверка: файл создан в этом репозитории,
значение не встречается в конфигурации и коде приложения.

**Как правильно исключить:**
1. Взять **fingerprint** находки из отчёта (`<commit>:<файл>:<правило>:<строка>`) — CI выводит его в аннотации.
2. Добавить в [.gitleaksignore](.gitleaksignore) именно этот fingerprint с комментарием: что это, почему не секрет, кто и когда проверил.

**Как НЕ надо:**
- исключать весь файл или папку `tests/` через `[allowlist]` в конфиге — настоящий ключ, случайно вставленный
  в тест, тоже пропадёт из отчёта;
- отключать правило `generic-api-key` целиком;
- добавлять fingerprint без проверки. Если ключ **настоящий**, его надо **отозвать (rotate)** у поставщика:
  удаление из кода не помогает, он остаётся в истории git и в форках.

## Защита веток и тегов

Правила лежат в репозитории как JSON ([.github/rulesets/](.github/rulesets/)):

| Ruleset | На что | Правила |
|---|---|---|
| [protect-main](.github/rulesets/protect-main.json) | ветка по умолчанию | только через PR; обязательны зелёные `test`, `gitleaks`, `semgrep`, `trivy-fs`, `image`; ветка PR должна быть актуальной; запрет force push и удаления |
| [protect-release-tags](.github/rulesets/protect-release-tags.json) | теги `v*` | создавать может только администратор; изменять (перевешивать) и удалять нельзя |

Применить через GitHub CLI:
```bash
gh api -X POST repos/{owner}/{repo}/rulesets --input .github/rulesets/protect-main.json
gh api -X POST repos/{owner}/{repo}/rulesets --input .github/rulesets/protect-release-tags.json
gh api repos/{owner}/{repo}/rulesets   # проверить
```
Или через интерфейс: **Settings → Rules → Rulesets → New ruleset → Import a ruleset** → выбрать JSON.

`required_approving_review_count: 0` — потому что у проекта один разработчик (свой PR одобрить нельзя).
В команде здесь должно быть ≥ 1.
