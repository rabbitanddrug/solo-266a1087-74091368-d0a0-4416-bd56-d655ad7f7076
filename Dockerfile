FROM python:3.11-slim

ENV PYTHONUNBUFFERED=1 \
    PYTHONDONTWRITEBYTECODE=1 \
    BLOCKSTORE_DATA_DIR=/data \
    BLOCKSTORE_HOST=0.0.0.0 \
    BLOCKSTORE_PORT=8000 \
    PORT=8000

WORKDIR /app

# Stdlib-only service: no pip dependencies required.
COPY blockstore/ /app/

RUN mkdir -p /data && \
    python3 -m py_compile /app/cborio.py /app/storage.py /app/server.py && \
    rm -rf /app/__pycache__

VOLUME ["/data"]
EXPOSE 8000

HEALTHCHECK --interval=5s --timeout=4s --start-period=6s --retries=12 \
    CMD python3 -c "import urllib.request,sys; r=urllib.request.urlopen('http://127.0.0.1:8000/healthz',timeout=3); sys.exit(0 if r.status==200 else 1)"

CMD ["python3", "-u", "/app/server.py"]
