#!/bin/bash
# Проверка сетевых политик реальными запросами curl из разных подов.
# Каждая проверка сравнивает фактический результат с ожидаемым; при расхождении скрипт падает.
# Запуск после scripts/k8s-up.sh.

set -uo pipefail

API="http://notes-api.notes:8000"
failures=0

# Результат проверки: в лог и аннотацией GitHub Actions (если запущено в CI).
report() {
    local status="$1" name="$2" details="$3"
    echo "[$status] $name — $details"
    if [ -n "${GITHUB_ACTIONS:-}" ]; then
        local level=notice
        [ "$status" = "FAIL" ] && level=error
        echo "::$level title=k8s-demo $status::$name — $details"
    fi
    [ "$status" = "FAIL" ] && failures=$((failures + 1))
    return 0
}

# HTTP-код ответа на запрос из пода. При сетевом отказе curl печатает 000 и выходит с ошибкой
# (28 — таймаут: пакеты молча отбрасываются политикой).
http_code() {
    local ns="$1" pod="$2"; shift 2
    kubectl -n "$ns" exec "$pod" -- curl -s -o /dev/null -w '%{http_code}' --max-time 5 "$@"
}

expect_code() {
    local name="$1" expected="$2" ns="$3" pod="$4"; shift 4
    local code
    code=$(http_code "$ns" "$pod" "$@")
    if [ "$code" = "$expected" ]; then
        report PASS "$name" "HTTP $code"
    else
        report FAIL "$name" "ожидали HTTP $expected, получили $code"
    fi
}

echo "=== 1. Легитимный клиент: разрешённые пути проходят до приложения"
expect_code "client GET /notes без токена -> 401 от приложения" 401 client client "$API/notes"

user="demo$RANDOM"
creds="{\"username\":\"$user\",\"password\":\"demo-password-123\"}"
expect_code "client POST /register -> 201" 201 client client \
    -X POST -H 'Content-Type: application/json' -d "$creds" "$API/register"
token=$(kubectl -n client exec client -- curl -s --max-time 5 \
    -X POST -H 'Content-Type: application/json' -d "$creds" "$API/login" \
    | sed -E 's/.*"access_token":"([^"]+)".*/\1/')
expect_code "client GET /notes с токеном -> 200 (app -> postgres работает)" 200 client client \
    -H "Authorization: Bearer $token" "$API/notes"

echo "=== 2. L7-правило: запрещённые пути отклоняет прокси Cilium, до приложения запрос не доходит"
expect_code "client GET /admin -> 403 от Envoy" 403 client client "$API/admin"
expect_code "client GET /admin с токеном -> всё равно 403 от Envoy" 403 client client \
    -H "Authorization: Bearer $token" "$API/admin"
expect_code "client GET /docs -> 403 (схема API не раскрывается)" 403 client client "$API/docs"
expect_code "client PATCH /notes/1 -> 403 (метод не разрешён)" 403 client client -X PATCH "$API/notes/1"

# Ответ на /admin должен прийти от прокси (тело "Access denied"), а не от FastAPI ({"detail": ...}).
# tr убирает \r\n в конце тела ответа Envoy.
body=$(kubectl -n client exec client -- curl -s --max-time 5 "$API/admin" | tr -d '\r\n')
if [ "$body" = "Access denied" ]; then
    report PASS "403 на /admin выдан прокси Cilium" "тело: $body"
else
    report FAIL "403 на /admin выдан прокси Cilium" "тело: $body"
fi

echo "=== 3. Чужой под (namespace intruder, без метки): трафик отбрасывается на L3/L4"
expect_code "intruder GET /notes -> таймаут (000)" 000 intruder intruder "$API/notes"

echo "=== 4. Egress приложения: только DNS и Postgres"
if kubectl -n notes exec deploy/notes-api -- python -c \
    "import socket; socket.create_connection(('1.1.1.1', 443), timeout=5)" 2>/dev/null; then
    report FAIL "notes-api -> интернет (1.1.1.1:443) заблокирован" "соединение установлено"
else
    report PASS "notes-api -> интернет (1.1.1.1:443) заблокирован" "соединение не установлено"
fi

echo "=== 5. Postgres недоступен никому, кроме API"
if kubectl -n client exec client -- curl -s --max-time 5 telnet://postgres.notes:5432 </dev/null; then
    report FAIL "client -> postgres:5432 заблокирован" "соединение установлено"
else
    report PASS "client -> postgres:5432 заблокирован" "соединение не установлено"
fi

echo
if [ "$failures" -gt 0 ]; then
    echo "Провалено проверок: $failures"
    exit 1
fi
echo "Все проверки пройдены"
