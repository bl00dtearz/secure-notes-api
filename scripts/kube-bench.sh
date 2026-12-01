#!/bin/bash
# Запускает kube-bench (CIS Kubernetes Benchmark) на control-plane узле и сохраняет отчёт.
# Использование: bash scripts/kube-bench.sh [файл-отчёта]   (по умолчанию kube-bench.txt)

set -euo pipefail

OUT="${1:-kube-bench.txt}"

kubectl apply -f k8s/tools/kube-bench-job.yaml
kubectl -n kube-bench wait --for=condition=complete job/kube-bench --timeout=300s
kubectl -n kube-bench logs job/kube-bench > "$OUT"
kubectl delete -f k8s/tools/kube-bench-job.yaml --wait=false

# Итоги по каждому разделу и общий.
grep -E "checks (PASS|FAIL|WARN|INFO)" "$OUT" | tail -4
