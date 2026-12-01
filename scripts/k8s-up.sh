#!/bin/bash
# Поднимает кластер kind + Cilium и разворачивает приложение.
# Требуется: docker, kind, kubectl, helm. Запуск из корня репозитория: bash scripts/k8s-up.sh

set -euo pipefail

CILIUM_VERSION="${CILIUM_VERSION:-1.20.5}"
IMAGE="ghcr.io/bl00dtearz/secure-notes-api:dev"

echo "--- 1. Кластер kind без стандартного CNI"
kind create cluster --config k8s/kind-config.yaml --wait 0s

echo "--- 2. Cilium (CNI + сетевые политики L3-L7)"
helm repo add cilium https://helm.cilium.io >/dev/null
helm install cilium cilium/cilium --version "$CILIUM_VERSION" \
    --namespace kube-system --values k8s/cilium-values.yaml
kubectl -n kube-system rollout status daemonset/cilium --timeout=300s
kubectl -n kube-system rollout status daemonset/cilium-envoy --timeout=300s
kubectl wait --for=condition=Ready nodes --all --timeout=300s

echo "--- 3. Образ приложения: собрать и загрузить в узлы kind (без registry)"
docker build -t "$IMAGE" .
kind load docker-image "$IMAGE" --name notes

echo "--- 4. Namespace (PSS restricted) и политики — ДО приложения, чтобы не было окна без защиты"
kubectl apply -f k8s/namespace.yaml
kubectl apply -f k8s/network-policies.yaml

echo "--- 5. Секреты: случайные значения, генерируются здесь и нигде не печатаются"
# В шаге с Vault + External Secrets Operator эти Secret будет создавать ESO.
random() { openssl rand -base64 36 | tr -d '/+=\n'; }
APP_PASSWORD="$(random)"
kubectl -n notes create secret generic notes-db \
    --from-literal=superuser-password="$(random)" \
    --from-literal=owner-password="$(random)" \
    --from-literal=app-password="$APP_PASSWORD"
kubectl -n notes create secret generic notes-app \
    --from-literal=db-password="$APP_PASSWORD" \
    --from-literal=jwt-secret="$(random)"
unset APP_PASSWORD

echo "--- 6. Скрипт инициализации БД и миграции — из тех же файлов, что и в docker compose"
kubectl -n notes create configmap notes-db-init --from-file=db/init/
kubectl -n notes create configmap notes-db-migrations --from-file=db/migrations/

echo "--- 7. Postgres и API"
kubectl apply -f k8s/postgres.yaml
kubectl -n notes rollout status deployment/postgres --timeout=300s
kubectl apply -f k8s/app.yaml
kubectl -n notes rollout status deployment/notes-api --timeout=300s

echo "--- 8. Поды для демонстрации политик"
kubectl apply -f k8s/demo/clients.yaml
kubectl wait --for=condition=Ready pod/client -n client --timeout=120s
kubectl wait --for=condition=Ready pod/intruder -n intruder --timeout=120s

kubectl get pods -A -o wide
