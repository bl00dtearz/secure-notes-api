# kube-bench: CIS Kubernetes Benchmark для кластера kind

Запуск: [scripts/kube-bench.sh](../scripts/kube-bench.sh) (Job [k8s/tools/kube-bench-job.yaml](../k8s/tools/kube-bench-job.yaml)),
автоматически в workflow [k8s](../.github/workflows/k8s.yml) на каждый PR.
Полный отчёт — в Summary job `k8s` и в artifact `kube-bench-report`.

Цель: control-plane узел kind (kind v0.33.0, kube-bench v0.17.0), разделы `master`, `etcd`, `node`.

## Итог

| PASS | FAIL | WARN | INFO |
|---|---|---|---|
| 69 | 12 | 14 | 0 |

WARN — проверки с пометкой *Manual*: kube-bench не может проверить их автоматически
(например, «используются ли внешние средства управления секретами»), их оценивает человек.

## Разбор FAIL

| ID | Проверка | Оценка | Риск | Что делать |
|---|---|---|---|---|
| 1.2.16 | Admission-плагин `PodSecurityPolicy` | **False positive** | — | PSP удалён из Kubernetes в 1.25. Его заменила Pod Security Admission, и она включена: namespace `notes` с `enforce: restricted`. Проверка устарела для этой версии кластера |
| 1.2.19 | `--insecure-port=0` | **False positive** | — | Флаг удалён в 1.24, незащищённого порта у API-сервера больше нет |
| 1.2.21, 1.3.2, 1.4.1 | `--profiling=false` у kube-apiserver, controller-manager, scheduler | True positive | Низкий | Эндпоинт `/debug/pprof` раскрывает детали работы компонентов и может нагружать их. Доступен только аутентифицированным, но лишний. Исправляется `kubeadmConfigPatches` в `kind-config.yaml` (`extraArgs: profiling: "false"`) |
| 1.2.22–1.2.25 | Audit-лог API-сервера (`--audit-log-path`, `maxage`, `maxbackup`, `maxsize`) | True positive | **Высокий для прода** | Без audit-лога нельзя расследовать, кто прочитал Secret или создал под (MITRE ATT&CK T1562.008 Disable or Modify Cloud Logs). Нужны audit policy и ротация, логи отправляются в SIEM. В managed-кластерах (EKS, GKE, AKS) включается настройкой провайдера |
| 1.2.6 | `--kubelet-certificate-authority` | True positive | Средний | API-сервер не проверяет сертификат kubelet, поэтому возможен MITM между control plane и узлом. Исправление: `serverTLSBootstrap: true` у kubelet, подтверждение CSR и CA в флаге API-сервера |
| 1.1.12 | Каталог данных etcd принадлежит `etcd:etcd` | Принятый риск (kind) | Низкий | В kind etcd работает от root, отдельного пользователя нет. В проде etcd выносится на отдельные узлы или управляется провайдером |
| 4.2.6 | kubelet `--protect-kernel-defaults=true` | Принятый риск (kind) | Низкий | kubelet должен падать, если параметры ядра отличаются от ожидаемых, а не менять их. Узлы kind — контейнеры на общем ядре хоста, поэтому настраивать ядро под kubelet нельзя |

## Выводы

- 2 из 12 FAIL — **ложные срабатывания** из-за версии бенчмарка, которая проверяет удалённые функции.
  Результат сканера нужно проверять на применимость к версии системы, а не исправлять вслепую.
- Самый важный реальный пробел — **отсутствие audit-лога API-сервера**: это проблема обнаружения
  и расследования, а не предотвращения.
- Часть пунктов относится к control plane, которым в managed Kubernetes управляет провайдер
  (shared responsibility). Там kube-bench запускают с профилями `eks-*`, `gke-*`, `aks-*`.
