# Multi-Stage: erst die C-Library kompilieren, dann schlankes Runtime-Image.
FROM gcc:13 AS build
WORKDIR /build
COPY minerlib.c .
# -march=native waere riskant (Build-Host != Ziel-CPU). Wir aktivieren SHA-NI
# und die noetigen SSE-Erweiterungen explizit und portabel.
RUN gcc -O3 -msha -msse4.1 -mssse3 -fPIC -shared -o libminer.so minerlib.c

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
