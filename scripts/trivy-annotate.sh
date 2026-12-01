#!/bin/bash
# Превращает JSON-отчёт trivy в аннотации GitHub Actions (::error).
# Аннотации видны прямо на странице PR: не нужно искать находку в длинном логе.
# Использование: scripts/trivy-annotate.sh <отчёт.json>

set -euo pipefail

jq -r '
  .Results[]? | .Target as $target |
  (
    # Уязвимые пакеты: что, какая версия стоит, в какой исправлено
    .Vulnerabilities[]? |
    "::error title=\(.VulnerabilityID) (\(.Severity))::\($target): \(.PkgName) \(.InstalledVersion) -> \(.FixedVersion // "no fix")"
  ),
  (
    # Ошибки конфигурации: файл, строка, правило
    .Misconfigurations[]? |
    "::error file=\($target),line=\(.CauseMetadata.StartLine // 1),title=\(.ID) (\(.Severity))::\(.Title)"
  )
' "$1"
