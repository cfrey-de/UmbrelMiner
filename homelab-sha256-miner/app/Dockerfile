# Multi-Stage: erst die C-Library kompilieren, dann schlankes Runtime-Image.
FROM gcc:13 AS build
WORKDIR /build
COPY minerlib.c .
# Auf x86 SHA-NI + noetige SSE-Erweiterungen aktivieren (die Laufzeit prueft per
# CPUID, ob sie wirklich genutzt werden koennen). Auf ARM & Co. gibt es diese
# Flags nicht — dort wird der portable skalare Pfad gebaut.
RUN set -eux; arch="$(uname -m)"; \
    if [ "$arch" = "x86_64" ] || [ "$arch" = "i686" ] || [ "$arch" = "i386" ]; then \
        gcc -O3 -msha -msse4.1 -mssse3 -fPIC -shared -o libminer.so minerlib.c; \
    else \
        gcc -O3 -fPIC -shared -o libminer.so minerlib.c; \
    fi

FROM python:3.12-slim
RUN useradd -m -u 1000 miner
WORKDIR /app
COPY miner.py /app/miner.py
COPY --from=build /build/libminer.so /app/libminer.so
USER miner
ENV WEB_PORT=8080
ENV DATA_DIR=/data
EXPOSE 8080
CMD ["python3", "-u", "/app/miner.py"]
