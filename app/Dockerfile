FROM python:3.12-slim

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1

WORKDIR /app
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt

COPY main.py .
COPY static/ ./static/
# アプリの実行ユーザーはコードと決済ページのスクリプトを書き換えられない（所有者 root・読み取り専用）
RUN useradd --system --uid 10001 --no-create-home --shell /usr/sbin/nologin labapp \
    && chown -R root:root /app \
    && chmod 0555 /app /app/static \
    && chmod 0444 /app/main.py /app/static/checkout.js

USER 10001
EXPOSE 8000
CMD ["uvicorn", "main:app", "--host", "0.0.0.0", "--port", "8000"]
