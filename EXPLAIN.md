# Разбор шагов

Для каждого шага: что сделано и какие угрозы это закрывает (OWASP / CWE / CIS / MITRE ATT&CK).

---

## Шаг 1. Скелет: FastAPI + Postgres, две роли БД, параметризованный SQL, JSON-логи

### Что сделано

- **API заметок** на FastAPI ([app/main.py](app/main.py)): создать, прочитать, изменить, удалить заметку,
  плюс `/health`. Аутентификации пока нет, она появится в шаге 2.
- **Postgres с тремя уровнями доступа** ([db/init/01-init.sh](db/init/01-init.sh)):
  - `postgres` — суперпользователь, нужен только при первом запуске для создания ролей;
  - `notes_owner` — владелец схемы `app`, под ним выполняется миграция (создание таблиц);
  - `notes_app` — роль приложения: только `SELECT / INSERT / UPDATE / DELETE` на `app.notes`.
  Приложение знает только пароль `notes_app`.
- **Весь SQL параметризованный**: `conn.execute("... WHERE id = %s", (note_id,))`.
  Без ORM и без f-строк в запросах.
- **Логи в JSON** ([app/logging_setup.py](app/logging_setup.py)): одна строка на запрос с полями
  `time, level, event, user, ip, method, path, status`. Поля отбираются по белому списку,
  поэтому пароль или токен попасть в лог не могут.
- **CI** ([.github/workflows/ci.yml](.github/workflows/ci.yml)): ruff и pytest против настоящего Postgres.
  Скрипт инициализации БД в CI тот же, что и в docker compose.

### Какие угрозы закрывает

| Мера | Угроза | Ссылка |
|---|---|---|
| Параметризованный SQL | SQL-инъекция: данные пользователя исполняются как SQL | OWASP Top 10 A03:2021 Injection, CWE-89 |
| Роль `notes_app` без DDL | Если API взломают, атакующий не сможет удалить таблицы, создать свои или новых пользователей БД. Ущерб ограничен данными, к которым у приложения и так есть доступ | Принцип наименьших привилегий; CIS PostgreSQL Benchmark, раздел 4 (роли и привилегии); MITRE ATT&CK T1485 Data Destruction |
| `REVOKE CONNECT ... FROM PUBLIC` | Любая новая роль в кластере по умолчанию может подключиться к любой БД | CIS PostgreSQL Benchmark |
| Белый список полей в логах | Утечка паролей и токенов через логи: логи читает больше людей и систем, чем БД | OWASP A09:2021 Security Logging and Monitoring Failures, CWE-532 |
| JSON-экранирование `\n` | Log injection: подделка записей в журнале | CWE-117 |
| Валидация длины в API и `CHECK` в БД | Мусор и слишком большие данные. Две проверки — это защита в глубину | OWASP A04:2021 Insecure Design |
| Порт БД не опубликован, API только на `127.0.0.1` | Лишняя поверхность атаки в локальной сети | — |
| `permissions: contents: read` в CI | Скомпрометированный action не сможет писать в репозиторий | OWASP CI/CD Top 10: CICD-SEC-5 |

---

## Шаг 2. Аутентификация (bcrypt + JWT), cookie, защита от BOLA, /admin

### Что сделано

- **Регистрация** `POST /register`. Пароль хранится только как bcrypt-хеш
  ([app/auth.py](app/auth.py)), минимум 12 символов, максимум 72 байта (предел bcrypt).
- **Вход** `POST /login`. Проверяем пароль и выдаём JWT, подписанный HS256. В токене поля:
  `sub` (id пользователя), `iss` (кто выпустил), `aud` (для кого), `iat` (когда), `exp` (до когда, 15 минут).
  Токен приходит в теле ответа (для API-клиентов) и в cookie `access_token` (для браузера).
- **Проверка токена** — `jwt.decode(..., algorithms=["HS256"], audience=..., issuer=..., options={"require": [...]})`.
  Каждый параметр явный: алгоритм только HS256, `iss`/`aud` должны совпасть, `exp` обязателен.
- **Роль берётся из БД при каждом запросе**, а не из токена. Если пользователя разжаловали,
  это работает сразу.
- **Заметки только свои (BOLA).** В каждом SQL к `app.notes` есть `AND owner_id = %s`, а `owner_id`
  берётся из проверенного токена, не из запроса. На чужую заметку возвращается **404**, не 403.
- **`GET /admin`** — только для `role = 'admin'`. Без токена возвращается 401, обычному пользователю 403.
- **Права в БД на уровне колонок** ([db/migrations/002_users.sql](db/migrations/002_users.sql)):
  роль приложения может вставить в `users` только `username` и `password_hash`, но не `role`,
  и обновлять в `notes` только `title` и `body`, но не `owner_id`.
  Даже SQL-инъекция не даст стать админом или забрать чужую заметку.

#### Флаги cookie — зачем каждый

| Флаг | Что делает браузер | От чего защищает |
|---|---|---|
| `HttpOnly` | Не даёт JavaScript прочитать cookie (`document.cookie` её не видит) | Кража токена через XSS: внедрённый скрипт не может отправить токен атакующему |
| `Secure` | Отправляет cookie только по HTTPS | Перехват токена в открытом HTTP (публичный Wi-Fi, MITM). `http://localhost` браузеры считают безопасным, поэтому локально работает |
| `SameSite=Strict` | Не прикрепляет cookie к запросам, начатым с **другого** сайта (ссылки, формы, fetch) | CSRF: злая страница не может отправить `POST /notes` от имени залогиненного пользователя |
| `Max-Age=900` | Удаляет cookie через 15 минут | Долгоживущий токен в браузере на чужом компьютере |

#### Как назначить админа

Через API это нельзя сделать специально. Админа назначает человек под ролью-владельцем:
```bash
docker compose exec db psql -U notes_owner -d notes \
  -c "UPDATE app.users SET role = 'admin' WHERE username = 'alice';"
```

### Какие угрозы закрывает

| Мера | Угроза | Ссылка |
|---|---|---|
| bcrypt с солью | Утечка БД: быстрые хеши (MD5/SHA) перебираются на GPU за часы | OWASP A02:2021 Cryptographic Failures, CWE-916 |
| `algorithms=["HS256"]` | Токен с `alg: none` (без подписи) или подмена алгоритма | OWASP A07:2021 Identification and Authentication Failures, CWE-347 |
| Проверка `iss`/`aud`/`exp` | Токен другого сервиса, бессрочный или старый украденный токен | OWASP API2:2023 Broken Authentication |
| Длина `JWT_SECRET` ≥ 32 | Офлайн-подбор слабого секрета HS256 (`hashcat -m 16500`) | CWE-521 |
| Одинаковый ответ и время для «нет логина» / «неверный пароль» | Перебор существующих логинов (user enumeration) | CWE-204, CWE-208 |
| `owner_id` в каждом запросе, 404 на чужое | Доступ к чужим объектам подменой id | **OWASP API1:2023 BOLA**, CWE-639 |
| `/admin` только для роли admin | Вызов админских функций обычным пользователем | **OWASP API5:2023 BFLA**, CWE-285 |
| Права БД на колонки | Повышение привилегий через инъекцию или баг в коде | Defense in depth; MITRE ATT&CK T1078 Valid Accounts |
| Cookie `HttpOnly`/`Secure`/`SameSite` | Кража сессии через XSS, перехват, CSRF | OWASP A01:2021 (CSRF), CWE-1004, CWE-614, CWE-352 |
| `login_failed` в логе с IP | Брутфорс без следов | OWASP A09:2021; MITRE ATT&CK T1110 Brute Force |

---

## Шаг 3. Docker-образ: multi-stage, slim, non-root

### Что сделано

- **Multi-stage [Dockerfile](Dockerfile).** В стадии `builder` pip ставит зависимости в `/install`.
  В финальный образ копируются только установленные пакеты, без кэша и инструментов сборки.
- **База `python:3.14-slim`** вместо полного `python:3.14`: в slim-образе нет компиляторов,
  `git`, `curl`, документации и сотен библиотек, которые приложению не нужны.
- **pip удалён из финального образа.** Атакующий с выполнением кода не сможет доустановить инструменты.
- **Пользователь `app`, UID 10001**: системный, без shell (`/usr/sbin/nologin`) и домашней папки.
  `USER 10001:10001` задан числом, чтобы Kubernetes мог проверить `runAsNonRoot`.
- **Код принадлежит root**, и пользователю `app` он доступен только на чтение.
- **[.dockerignore](.dockerignore)**: `.env`, `.git`, тесты и кэш не попадают в контекст сборки.
- **Ограничения контейнера в [docker-compose.yml](docker-compose.yml)**: `read_only: true`, `tmpfs: /tmp`,
  `cap_drop: [ALL]`, `security_opt: no-new-privileges`.
- **Workflow [image](.github/workflows/image.yml)** на каждый PR собирает образ из PR и из целевой ветки
  и сравнивает их скриптом [scripts/image-report.sh](scripts/image-report.sh)
  (размер, пользователь, уязвимости по trivy 0.76.2).

#### Результат: до / после

| Образ | Размер | Пользователь | CRITICAL | HIGH | MEDIUM | LOW | CRITICAL+HIGH с доступным исправлением |
|---|---|---|---|---|---|---|---|
| До: `python:3.14`, один этап | 421 МБ | root | 3 | 200 | 794 | 1490 | 7 |
| После: multi-stage, `python:3.14-slim` | **51 МБ** | **10001** | **0** | **54** | **80** | **84** | **1** |

Размер уменьшился в 8 раз, число уязвимостей — в 10 раз. Из 54 оставшихся HIGH у 53 пока нет
исправления от поставщика (Debian). Они закрываются обновлением базового образа по мере выхода патчей.
Одна уязвимость с доступным исправлением закрывается в шаге 4, где CI начинает блокировать
сборку при CRITICAL/HIGH.

### Какие угрозы закрывает

| Мера | Угроза | Ссылка |
|---|---|---|
| Non-root пользователь | При выходе из контейнера (уязвимость ядра или runtime) процесс оказывается root на хосте | CIS Docker Benchmark 4.1; MITRE ATT&CK T1611 Escape to Host |
| slim-база, multi-stage, без pip | Лишние пакеты добавляют CVE и дают атакующему готовые инструменты (`curl`, `gcc`, `pip`) | CIS Docker 4.3; MITRE ATT&CK T1105 Ingress Tool Transfer |
| `.dockerignore` с `.env` | Секреты в слоях образа доступны любому, кто его скачал | CWE-538; CIS Docker 4.10 |
| Код только для чтения, `read_only` FS | Подмена кода и закрепление в контейнере | CIS Docker 5.12; MITRE ATT&CK T1505 Server Software Component |
| `cap_drop: ALL` | Linux capabilities (`NET_RAW`, `CHOWN`, `SETUID`…) расширяют возможности атакующего | CIS Docker 5.3 |
| `no-new-privileges` | Повышение прав через setuid-бинарники | CIS Docker 5.25; MITRE ATT&CK T1548 Abuse Elevation Control Mechanism |
| Сравнение образов в каждом PR | Незаметное ухудшение образа (новая база, лишние пакеты) | OWASP CI/CD Top 10: CICD-SEC-3 |
| `BASE_REF` через `env`, а не `${{ }}` в скрипте | Script injection в GitHub Actions через имя ветки | GitHub Security Hardening Guide |

---

## Шаг 4. DevSecOps-пайплайн: gitleaks, semgrep, trivy, релиз в GHCR с SBOM, защита веток

### Что сделано

- **[ci.yml](.github/workflows/ci.yml)** — четыре независимых job на каждый PR:
  `test` (ruff + pytest с Postgres), `gitleaks` (секреты во всей истории git),
  `semgrep` (SAST: `p/python`, `p/owasp-top-ten`), `trivy-fs` (CVE в зависимостях и ошибки в Dockerfile).
- **[image.yml](.github/workflows/image.yml)** — к сравнению образов из шага 3 добавлен security gate:
  job падает при CRITICAL/HIGH, у которых есть исправление.
- **[release.yml](.github/workflows/release.yml)** — по тегу `v*`: сборка → trivy gate → push в GHCR
  (временным `GITHUB_TOKEN`, `--password-stdin`) → SBOM в формате CycloneDX как artifact.
- **Supply chain пайплайна:** actions закреплены по SHA коммита; сканеры — Docker-образы фиксированных версий;
  `permissions: contents: read`, а `packages: write` есть только у release.
- **[scripts/trivy-annotate.sh](scripts/trivy-annotate.sh)** и jq-фильтры в gitleaks/semgrep: каждая находка
  становится аннотацией `::error` прямо в PR.
- **Секреты:** тестовая фикстура со случайным ключом, на которую срабатывает gitleaks. Находка разобрана
  как false positive и исключена точечно по fingerprint в [.gitleaksignore](.gitleaksignore). Разбор — в README, раздел «Секреты».
- **Rulesets как код** ([.github/rulesets/](.github/rulesets/)): `main` — только через PR с пятью зелёными
  проверками, без force push и удаления; теги `v*` создаёт только администратор, перевесить и удалить их нельзя.

#### Первый прогон: что нашли сканеры

| Проверка | Находка | Решение |
|---|---|---|
| gitleaks | `generic-api-key` в `tests/fixtures/fake_partner_config.py:9` | False positive (случайная строка для теста). Исключён один fingerprint в `.gitleaksignore` |
| image (trivy) | CVE-2026-124851 (HIGH) в `libzstd1 1.5.7+dfsg-1`, исправлено в `+deb13u1` | Базовый `python:3.14-slim` ещё не пересобран с патчем. В Dockerfile добавлен `apt-get upgrade` — security-обновления Debian ставятся при каждой сборке |
| semgrep | нет находок | — |
| trivy-fs | нет CRITICAL/HIGH с исправлением в зависимостях и Dockerfile | — |

### Какие угрозы закрывает

| Мера | Угроза | Ссылка |
|---|---|---|
| gitleaks по всей истории | Секрет в коммите: даже удалённый, остаётся в истории и форках | CWE-798; OWASP A07:2021; MITRE ATT&CK T1552.001 Credentials In Files |
| Точечное исключение по fingerprint | Широкий allowlist прячет настоящие утечки | — |
| semgrep (SAST) | Уязвимые паттерны в коде (инъекции, слабая криптография, небезопасная десериализация) до мержа | OWASP A03:2021 Injection, A02:2021 |
| trivy fs + image | Известные CVE в зависимостях и образе | OWASP A06:2021 Vulnerable and Outdated Components |
| trivy misconfig | Опасные настройки Dockerfile (root, `ADD` из URL, секреты в `ENV`) | OWASP A05:2021 Security Misconfiguration; CIS Docker 4.x |
| `apt-get upgrade` при сборке | Известные исправленные CVE в базовом образе | CIS Docker 4.7 |
| Actions по SHA | Подмена action через перевешенный тег (как в инциденте tj-actions/changed-files, 2025) | OWASP CI/CD Top 10 CICD-SEC-3 Dependency Chain Abuse; MITRE ATT&CK T1195.002 |
| Минимальные `permissions` | Скомпрометированный step получает токен с правом записи | CICD-SEC-5 Insufficient PBAC |
| `GITHUB_TOKEN` вместо личного токена | Долгоживущий токен с широкими правами в секретах репозитория | CICD-SEC-6 Insufficient Credential Hygiene |
| SBOM (CycloneDX) | При новой CVE нельзя быстро понять, затронут ли релиз | NIST SSDF PS.3; Executive Order 14028 |
| Ruleset `main` | Мерж в обход проверок, force push, переписывание истории | CICD-SEC-1 Insufficient Flow Control Mechanisms |
| Ruleset тегов `v*` | Перевешивание релизного тега на другой коммит | CICD-SEC-1; MITRE ATT&CK T1195 |

---

## Шаг 5. Kubernetes: kind + Cilium, PSS restricted, hardened workloads, сетевые политики L3–L7

### Что сделано

- **Кластер** ([k8s/kind-config.yaml](k8s/kind-config.yaml)): kind (control-plane + worker) без стандартного CNI,
  вместо него Cilium 1.20.5 ([k8s/cilium-values.yaml](k8s/cilium-values.yaml)). Стандартный CNI kind
  не применяет NetworkPolicy, а Cilium применяет политики и на L3/L4, и на L7 (HTTP).
- **Namespace `notes`** ([k8s/namespace.yaml](k8s/namespace.yaml)) с Pod Security Standards
  `restricted` в режимах enforce, audit и warn: API-сервер не создаст под с root, privileged, hostPath
  и прочим.
- **Workloads** ([k8s/app.yaml](k8s/app.yaml), [k8s/postgres.yaml](k8s/postgres.yaml)):
  `runAsNonRoot`, фиксированный UID, `readOnlyRootFilesystem`, `allowPrivilegeEscalation: false`,
  `capabilities.drop: [ALL]`, `seccompProfile: RuntimeDefault`, requests и limits. Запись возможна
  только в явные `emptyDir`. Postgres тоже работает без root (UID 70).
- **Идентичность и RBAC:** свой ServiceAccount `notes-api` с `automountServiceAccountToken: false`.
  Role даёт ровно одно право: `get` на ConfigMap `notes-api-config` по `resourceNames`.
- **Секреты** создаются скриптом развёртывания со случайными значениями и нигде не печатаются.
  Несекретная конфигурация лежит в ConfigMap.
- **Сетевые политики** ([k8s/network-policies.yaml](k8s/network-policies.yaml)), модель default-deny:

| Откуда → куда | Разрешено |
|---|---|
| `client` (`role=notes-client`) → API :8000 | только `POST /register`, `POST /login`, `GET/POST /notes`, `GET/PUT/DELETE /notes/<id>` (L7) |
| узел (kubelet) → API :8000 | readiness и liveness probes |
| API → kube-dns :53 | DNS |
| API → Postgres :5432 | подключение к БД |
| всё остальное | запрещено (в том числе `/admin`, `/docs`, `/openapi.json`, выход в интернет, доступ к Postgres извне) |

  Allowlist L7 составлен по фактическим потребностям клиента. `/admin` закрыт на уровне сети
  как второй слой поверх проверки роли в приложении. `/docs` и `/openapi.json` закрыты, чтобы не раскрывать схему API.
- **Проверка политик в CI** ([scripts/k8s-demo.sh](scripts/k8s-demo.sh), workflow [k8s](.github/workflows/k8s.yml)):
  кластер поднимается на каждый PR, и curl-запросы из подов сравниваются с ожидаемым результатом.

| Проверка | Ожидание | Результат |
|---|---|---|
| client → `GET /notes` без токена | 401 от приложения (трафик пропущен) | ✅ |
| client → `POST /register`, `GET /notes` с токеном | 201, 200 (цепочка client → API → Postgres работает) | ✅ |
| client → `GET /admin` (с токеном и без) | 403 от Envoy с телом `Access denied`, до приложения запрос не доходит | ✅ |
| client → `GET /docs`, `PATCH /notes/1` | 403 от Envoy | ✅ |
| intruder (другой namespace, без метки) → API | таймаут: пакеты отбрасываются | ✅ |
| API → `1.1.1.1:443` | соединение не устанавливается | ✅ |
| client → Postgres :5432 | соединение не устанавливается | ✅ |

- **`trivy config k8s/`** — отдельный job `trivy-k8s`, падает на CRITICAL/HIGH в манифестах.
- **kube-bench** (CIS Kubernetes Benchmark): 69 PASS / 12 FAIL / 14 WARN, разбор каждого FAIL —
  в [docs/kube-bench.md](docs/kube-bench.md).
- **semgrep** нашёл в Job kube-bench контейнер без `allowPrivilegeEscalation: false`. Исправлено.

### Какие угрозы закрывает

| Мера | Угроза | Ссылка |
|---|---|---|
| Default-deny + allowlist между подами | Lateral movement из скомпрометированного пода к другим сервисам | MITRE ATT&CK T1021; CIS Kubernetes 5.3.2 |
| Egress только DNS + Postgres | Эксфильтрация данных, загрузка инструментов, reverse shell | T1041 Exfiltration Over C2 Channel, T1105 |
| L7-allowlist, `/admin` закрыт сетью | Доступ к админским функциям и скрытым эндпоинтам снаружи | OWASP API5:2023 BFLA, API9:2023 Improper Inventory Management |
| PSS restricted | Запуск привилегированных подов, hostPath, hostNetwork | CIS Kubernetes 5.2.x; T1611 Escape to Host |
| non-root, drop ALL, no privilege escalation, seccomp | Повышение привилегий в контейнере и побег на узел | T1068, T1611; CIS Kubernetes 5.2.5–5.2.9 |
| `readOnlyRootFilesystem` | Закрепление и подмена кода в контейнере | T1505 |
| Без токена ServiceAccount, минимальная Role | Использование токена пода для атаки на Kubernetes API | T1528 Steal Application Access Token; CIS Kubernetes 5.1.5, 5.1.6 |
| requests/limits | Исчерпание ресурсов узла одним подом | T1499 Endpoint Denial of Service |
| Проверка SHA256 бинарника kind | Подмена инструмента при скачивании | T1195.002 |
| kube-bench | Незамеченные ошибки конфигурации control plane и узлов | CIS Kubernetes Benchmark |
