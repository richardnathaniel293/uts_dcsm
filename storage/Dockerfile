FROM python:3.11-slim

ENV PYTHONUNBUFFERED=1

WORKDIR /app

RUN pip install --no-cache-dir grpcio grpcio-tools

COPY proto ./proto
COPY storage ./storage

RUN python -m grpc_tools.protoc -I proto --python_out=storage --grpc_python_out=storage proto/securedfs.proto

RUN useradd --create-home appuser && mkdir /data && chown appuser /data
USER appuser

EXPOSE 50061 50062

CMD ["python", "storage/server.py"]