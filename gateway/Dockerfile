FROM python:3.11-slim

ENV PYTHONUNBUFFERED=1

WORKDIR /app

RUN pip install --no-cache-dir grpcio grpcio-tools

COPY proto ./proto
COPY gateway ./gateway
COPY config ./config

RUN python -m grpc_tools.protoc -I proto --python_out=gateway --grpc_python_out=gateway proto/securedfs.proto

RUN useradd --create-home appuser && mkdir /app/logs && chown appuser /app/logs
USER appuser

WORKDIR /app/gateway

EXPOSE 50051

CMD ["python", "server.py"]