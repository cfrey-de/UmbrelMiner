# Multi-Stage: erst die C-Library kompilieren, dann schlankes Runtime-Image.
FROM gcc:13 AS build
WORKDIR /build
COPY minerlib.c .
# Auf x86 SHA-NI + noetige SSE-Erweiterungen aktivieren (die Laufzeit prueft per
# CPUID, ob sie wirklich genutzt werden koennen). Auf ARM & Co. gibt es diese
# Flags nicht — dort wird der portable skalare Pfad gebaut.
RUN set -eux; arch="$(uname -m)"; \
    if [ "$arch" = "x86_64" ] || [ "$arch" = "i686" ] || [ "$arch" = "i386" ]; then \
        gcc -O3 -funroll-loops -msha -msse4.1 -mssse3 -fPIC -shared -o libminer.so minerlib.c; \
    else \
        gcc -O3 -funroll-loops -fPIC -shared -o libminer.so minerlib.c; \
    fi

FROM python:3.12-slim
# gosu wird gebraucht, um im Entrypoint (als root) nach dem chown die Rechte
# sauber auf den unprivilegierten miner-User fallen zu lassen.
RUN useradd -m -u 1000 miner \
 && apt-get update \
 && apt-get install -y --no-install-recommends gosu \
 && rm -rf /var/lib/apt/lists/*
WORKDIR /app
COPY miner.py /app/miner.py
COPY --from=build /build/libminer.so /app/libminer.so
COPY entrypoint.sh /app/entrypoint.sh
RUN chmod +x /app/entrypoint.sh
ENV WEB_PORT=8080
ENV DATA_DIR=/data
EXPOSE 8080
# Der Entrypoint laeuft als root (chown /data), startet das Mining dann per
# gosu als miner. Kein "USER miner" mehr im Dockerfile.
ENTRYPOINT ["/app/entrypoint.sh"]
CMD ["python3", "-u", "/app/miner.py"]
