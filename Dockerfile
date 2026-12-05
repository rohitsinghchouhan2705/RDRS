FROM python:3.12-slim

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1

WORKDIR /app

COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt

COPY app ./app
COPY scripts ./scripts
COPY config.yaml ./config.yaml

RUN mkdir -p /app/data/sandbox /app/data/quarantine /app/logs /app/reports

EXPOSE 8000

CMD ["python", "-m", "app.main", "--serve", "--host", "0.0.0.0", "--port", "8000"]
