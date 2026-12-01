# ВРЕМЕННЫЙ «наивный» Dockerfile шага 1: просто чтобы приложение запускалось в compose.
# Он намеренно не оптимизирован (полный образ python, запуск от root). В шаге 3 его заменит
# multi-stage сборка с непривилегированным пользователем, а trivy сравнит «до» и «после».
FROM python:3.14

WORKDIR /app
COPY requirements.txt .
RUN pip install -r requirements.txt
COPY app ./app

# --no-access-log: встроенный access-лог uvicorn пишет полный URL с query string
# (там бывают токены). Свой журнал запросов в JSON мы ведём в middleware.
CMD ["uvicorn", "app.main:app", "--host", "0.0.0.0", "--port", "8000", "--no-access-log"]
