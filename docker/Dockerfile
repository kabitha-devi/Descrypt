FROM python:3.11-slim

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    DESCRYPT_DATA_DIR=/data \
    DESCRYPT_PORT=8765

RUN groupadd --system descrypt && useradd --system --gid descrypt --create-home descrypt

WORKDIR /app

COPY requirements.txt /app/requirements.txt
RUN pip install --no-cache-dir -r /app/requirements.txt

COPY descrypt /app/descrypt

RUN mkdir -p /data && chown -R descrypt:descrypt /data /app

USER descrypt

EXPOSE 8765

# Inside Docker network namespace, bind container interface while docker-compose
# publishes exclusively to 127.0.0.1:8765 on the host and Host middleware enforces localhost/127.0.0.1.
CMD ["python", "-m", "descrypt.service.main", "--host", "0.0.0.0", "--port", "8765", "--i-know-this-is-unsafe"]
