#!/bin/bash
# Отчёт по Docker-образам: размер, пользователь, число уязвимостей по уровням (trivy).
# Использование: scripts/image-report.sh <образ> [<образ> ...]
# Печатает Markdown-таблицу. В CI она попадает в сводку job (GITHUB_STEP_SUMMARY).

set -euo pipefail

# Версия trivy закреплена: обновление сканера не меняет результаты незаметно.
TRIVY_IMAGE="aquasec/trivy:0.76.2"

# Сколько уязвимостей нужного уровня в JSON-отчёте trivy.
count() {
    local report="$1" severity="$2"
    jq --arg s "$severity" '[.Results[]?.Vulnerabilities[]? | select(.Severity == $s)] | length' "$report"
}

# Сколько CRITICAL+HIGH уже имеют исправленную версию пакета (их можно закрыть обновлением).
# Остальные — без патча от поставщика: на них нельзя повлиять, только принять риск или сменить базу.
fixable() {
    jq '[.Results[]?.Vulnerabilities[]?
         | select(.Severity == "CRITICAL" or .Severity == "HIGH")
         | select((.FixedVersion // "") != "")] | length' "$1"
}

echo "| Образ | Размер, МБ | Пользователь | CRITICAL | HIGH | MEDIUM | LOW | CRIT+HIGH с исправлением |"
echo "|---|---|---|---|---|---|---|---|"

for image in "$@"; do
    size_mb=$(( $(docker image inspect "$image" --format '{{.Size}}') / 1024 / 1024 ))
    # Пустой User в образе означает root.
    user=$(docker image inspect "$image" --format '{{.Config.User}}')
    user=${user:-root}

    # trivy запускается в контейнере и смотрит образ через Docker socket.
    # Отдельный том trivy-cache: база уязвимостей скачивается один раз на все образы.
    report=$(mktemp)
    docker run --rm \
        -v /var/run/docker.sock:/var/run/docker.sock \
        -v trivy-cache:/root/.cache \
        "$TRIVY_IMAGE" image --quiet --scanners vuln --format json "$image" > "$report"

    echo "| \`$image\` | $size_mb | $user | $(count "$report" CRITICAL) | $(count "$report" HIGH) | $(count "$report" MEDIUM) | $(count "$report" LOW) | $(fixable "$report") |"
    rm -f "$report"
done
