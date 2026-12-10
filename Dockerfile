FROM python:3.12-alpine

ENV PYTHONUNBUFFERED=1 \
    MOSLOG_DATA=/data \
    MOSLOG_HOST=0.0.0.0 \
    MOSLOG_PORT=8080 \
    MOSLOG_INGEST_HOST=0.0.0.0 \
    MOSLOG_INGEST_PORT=1601

RUN adduser -D -u 10001 moslog && mkdir -p /data && chown moslog:moslog /data
WORKDIR /app
COPY app.py /app/app.py
COPY index.html /app/index.html
COPY icon.png /app/icon.png
RUN chmod 644 /app/app.py /app/index.html /app/icon.png

USER moslog
VOLUME ["/data"]
EXPOSE 8080 1601
HEALTHCHECK --interval=30s --timeout=5s --start-period=10s --retries=3 \
  CMD python3 -c "import urllib.request; urllib.request.urlopen('http://127.0.0.1:8080/healthz', timeout=4)"
CMD ["python3", "/app/app.py"]
