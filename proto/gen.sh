#!/usr/bin/env bash
set -e
cd "$(dirname "$0")/.."

for target in gateway storage client; do
  python -m grpc_tools.protoc -I proto --python_out=$target --grpc_python_out=$target proto/securedfs.proto
done