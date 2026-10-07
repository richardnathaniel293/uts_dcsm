import os
import sys
import json
import time
import hashlib
import subprocess
import grpc

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(ROOT, "client"))

import securedfs_pb2 as pb
import securedfs_pb2_grpc as rpc

GATEWAY_ADDR = os.getenv("GATEWAY_ADDR", "localhost:50051")
CERT_DIR = os.path.join(ROOT, "certs")
FILE = "tc-gaji.txt"
DATA = b"Gaji direksi bulan Oktober: 100 juta\n"
DATA_SHA = hashlib.sha256(DATA).hexdigest()
DEPLOY_LIMIT = 180


def compose(*args):
    return subprocess.run(["docker", "compose", *args], cwd=ROOT, capture_output=True,
                          text=True, encoding="utf-8", errors="replace")


def load(name):
    with open(os.path.join(CERT_DIR, name), "rb") as f:
        return f.read()


def connect(user, timeout=3):
    if user is None:
        credentials = grpc.ssl_channel_credentials(root_certificates=load("ca.crt"))
    else:
        credentials = grpc.ssl_channel_credentials(
            root_certificates=load("ca.crt"),
            private_key=load(f"{user}.key"),
            certificate_chain=load(f"{user}.crt"),
        )
    channel = grpc.secure_channel(GATEWAY_ADDR, credentials)
    grpc.channel_ready_future(channel).result(timeout=timeout)
    return rpc.GatewayStub(channel)


def can_connect(user):
    try:
        connect(user)
        return True
    except grpc.FutureTimeoutError:
        return False


def upload(user, data):
    request = pb.UploadRequest(filename=FILE, content=data, label=pb.SECRET,
                               sha256=hashlib.sha256(data).hexdigest())
    return connect(user).Upload(request)


def download(user):
    return connect(user).Download(pb.FileRequest(filename=FILE))


def status(ok):
    return "diterima" if ok else "ditolak"


def audit_has(user, action, decision):
    output = compose("exec", "-T", "gateway", "cat", "/app/logs/audit.jsonl").stdout
    for line in output.splitlines():
        if not line.strip():
            continue
        entry = json.loads(line)
        if (entry["user"], entry["action"], entry["file"], entry["decision"]) == (user, action, FILE, decision):
            return True
    return False


def tc06_deploy():
    compose("down", "-v")
    start = time.time()
    proc = compose("up", "-d", "--build", "--wait")
    took = time.time() - start
    passed = proc.returncode == 0 and took < DEPLOY_LIMIT
    return passed, f"docker compose up siap (healthy) dalam {took:.0f} detik, batas {DEPLOY_LIMIT} detik"


def tc01_upload():
    reply = upload("alice", DATA)
    backup = compose("exec", "-T", "storage-backup", "sha256sum", f"/data/files/{FILE}").stdout.split()
    replicated = bool(backup) and backup[0] == DATA_SHA
    logged = audit_has("alice", "Upload", "ALLOW")
    passed = reply.success and replicated and logged
    return passed, (f"'{reply.message}' | hash di backup {'cocok' if replicated else 'TIDAK cocok'}"
                    f" | audit ALLOW {'ada' if logged else 'TIDAK ada'}")


def tc02_blp():
    reply = download("charlie")
    denied = not reply.success and "no read-up" in reply.message
    leaked = len(reply.content) > 0
    logged = audit_has("charlie", "Download", "DENY")
    passed = denied and not leaked and logged
    return passed, (f"'{reply.message}' | isi file {'BOCOR' if leaked else 'tidak terkirim'}"
                    f" | audit DENY {'ada' if logged else 'TIDAK ada'}")


def tc03_integrity():
    compose("exec", "-T", "storage-primary", "sh", "-c", f"echo hack >> /data/files/{FILE}")
    reply = download("alice")
    detected = not reply.success and "INTEGRITY" in reply.message
    restored = upload("alice", DATA).success
    return detected, f"'{reply.message}' | file asli diupload ulang: {'ya' if restored else 'GAGAL'}"


def tc04_mtls():
    alice = can_connect("alice")
    mallory = can_connect("mallory")
    no_cert = can_connect(None)
    try:
        rpc.GatewayStub(grpc.insecure_channel(GATEWAY_ADDR)).List(pb.ListRequest(), timeout=3)
        plaintext = True
    except grpc.RpcError:
        plaintext = False
    passed = alice and not mallory and not no_cert and not plaintext
    return passed, (f"alice {status(alice)} | mallory (CA palsu) {status(mallory)}"
                    f" | tanpa sertifikat {status(no_cert)} | tanpa TLS {status(plaintext)}")


def tc05_failover():
    compose("stop", "storage-primary")
    try:
        reply = download("alice")
        intact = hashlib.sha256(reply.content).hexdigest() == DATA_SHA
        passed = reply.success and reply.served_by == "BACKUP" and intact
        detail = f"primary dimatikan -> dilayani {reply.served_by or '-'} | isi file {'utuh' if intact else 'TIDAK utuh'}"
    finally:
        compose("up", "-d", "--wait")
    return passed, detail + " | primary dinyalakan lagi"


TESTS = [
    ("TC-01", "Upload oleh user berwenang + replikasi + audit ALLOW", tc01_upload),
    ("TC-02", "Bell-LaPadula: user PUBLIC baca file SECRET", tc02_blp),
    ("TC-03", "Integritas SHA-256: file diubah ilegal di disk", tc03_integrity),
    ("TC-04", "mTLS: koneksi tanpa sertifikat sah", tc04_mtls),
    ("TC-05", "Failover: primary offline, baca dari backup", tc05_failover),
]


def run(tc_id, name, fn, results):
    print(f"\n>> {tc_id} {name}")
    try:
        passed, detail = fn()
    except Exception as e:
        passed, detail = False, f"error: {e}"
    print(f"   [{'PASS' if passed else 'FAIL'}] {detail}")
    results.append((tc_id, name, passed))
    return passed


def main():
    skip_deploy = "--skip-deploy" in sys.argv
    results = []
    print("=" * 70)
    print(f" Secure Distributed File Storage - Automated Test ({GATEWAY_ADDR})")
    print("=" * 70)

    if skip_deploy:
        print("\n>> TC-06 dilewati (--skip-deploy), memakai stack yang sedang jalan")
    else:
        print("\n(TC-06 menjalankan 'docker compose down -v': semua data & audit log lama dihapus)")
        if not run("TC-06", "Automated deployment dengan docker compose up", tc06_deploy, results):
            print("\nDeploy gagal, test lain dibatalkan.")
            sys.exit(1)

    for tc_id, name, fn in TESTS:
        run(tc_id, name, fn, results)

    total = len(results)
    passed = sum(1 for _, _, ok in results if ok)
    print("\n" + "=" * 70)
    for tc_id, name, ok in results:
        print(f" {'PASS' if ok else 'FAIL'}  {tc_id}  {name}")
    print("=" * 70)
    print(f" Hasil: {passed}/{total} PASS")
    sys.exit(0 if passed == total else 1)


if __name__ == "__main__":
    main()