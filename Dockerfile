
FROM python:3.12-slim

RUN apt-get update \
    && apt-get install -y --no-install-recommends \
       openssl libnss-wrapper \
    && rm -rf /var/lib/apt/lists/*

WORKDIR /app

COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt

COPY app.py .
COPY templates ./templates
COPY static ./static
COPY docker-entrypoint.sh /usr/local/bin/docker-entrypoint.sh

RUN chmod 0555 /usr/local/bin/docker-entrypoint.sh \
    && mkdir -p /data

ENV PKI_DATA_DIR=/data
ENV PORT=8080
ENV PYTHONDONTWRITEBYTECODE=1

EXPOSE 8080
VOLUME ["/data"]

USER 65532:65532

ENTRYPOINT ["/usr/local/bin/docker-entrypoint.sh"]

CMD ["gunicorn", "--bind", "0.0.0.0:8080", "--workers", "1", "--threads", "4", "--timeout", "180", "app:app"]
