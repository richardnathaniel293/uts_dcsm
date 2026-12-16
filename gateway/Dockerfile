# Tahap 1: kompilasi proto. grpcio-tools (beserta setuptools yang ikut terpasang)
# hanya dibutuhkan di sini dan tidak ikut ke image akhir.
FROM python:3.11-slim AS proto
RUN pip install --no-cache-dir grpcio-tools==1.86.1
COPY proto /proto
RUN mkdir /out && python -m grpc_tools.protoc -I /proto --python_out=/out --grpc_python_out=/out /proto/securedfs.proto

# Tahap 2: image yang dijalankan
FROM python:3.11-slim

ENV PYTHONUNBUFFERED=1

# B-02: paket OS dipatch saat build (temuan Trivy). apt lewat HTTPS, dan build gagal kalau
# indeks paket tidak bisa diambil, supaya patch tidak terlewat diam-diam.
RUN sed -i 's|http://deb.debian.org|https://deb.debian.org|g' /etc/apt/sources.list.d/debian.sources \
    && apt-get update --error-on=any && apt-get upgrade -y && rm -rf /var/lib/apt/lists/* \
    && pip install --no-cache-dir grpcio==1.86.1 protobuf==7.37.0 \
    && pip uninstall -y setuptools wheel

WORKDIR /app

COPY gateway ./gateway
COPY config ./config
COPY --from=proto /out/ ./gateway/

RUN useradd --create-home appuser && mkdir /app/logs && chown appuser /app/logs
USER appuser

WORKDIR /app/gateway

EXPOSE 50051

CMD ["python", "server.py"]