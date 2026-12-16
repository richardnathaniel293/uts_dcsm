"""K-05: menyalin barang bukti insiden ke folder evidence/<waktu>/ sebelum ada perubahan lain.

Isi folder bukti:
  00-info.txt                 waktu, cluster, alasan pengumpulan
  01-apiserver-audit.jsonl    salinan utuh audit log kube-apiserver (dari node control-plane)
  02-gateway-audit.jsonl      audit log gateway (keputusan ALLOW/DENY) dari log pod
  02b-gateway-audit-pvc.jsonl audit log gateway dari PVC (lengkap walaupun pod pernah restart)
  03-storage-primary.log      log storage primary (dengan timestamp)
  04-storage-backup.log       log storage backup (dengan timestamp)
  05-events.txt               event namespace securedfs
  06-state.txt                pod, service, NetworkPolicy, SA, Role, RoleBinding saat bukti diambil
  07-hash-storage.txt         (opsional, --dengan-hash) SHA-256 file dan metadata di kedua storage
  SHA256SUMS.txt              hash setiap file bukti, supaya perubahan bukti bisa ketahuan

Pemakaian: python scripts/evidence.py --alasan "exec mencurigakan ke storage-primary-0" [--dengan-hash]
"""
import argparse
import hashlib
import os
import subprocess
from datetime import datetime, timezone

REPO = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
NS = "securedfs"
AUDIT_FILE = "/var/log/kubernetes/kube-apiserver-audit.log"


def jalankan(args):
    proses = subprocess.run(args, capture_output=True)
    return proses.stdout + (b"\n[stderr] " + proses.stderr if proses.returncode != 0 and proses.stderr else b"")


def kumpulkan(cluster="dcsm-uas", alasan="", dengan_hash=False):
    ctx = f"kind-{cluster}"
    kubectl = ["kubectl", "--context", ctx, "-n", NS]
    sekarang = datetime.now().astimezone()
    folder = os.path.join(REPO, "evidence", sekarang.strftime("%Y%m%d-%H%M%S"))
    os.makedirs(folder, exist_ok=True)

    def simpan(nama, isi):
        with open(os.path.join(folder, nama), "wb") as f:
            f.write(isi)

    gateway_log = jalankan(kubectl + ["logs", "deploy/gateway"])
    audit_gateway = b"\n".join(b[len(b"[AUDIT] "):] for b in gateway_log.splitlines() if b.startswith(b"[AUDIT] "))

    simpan("01-apiserver-audit.jsonl", jalankan(["docker", "exec", f"{cluster}-control-plane", "cat", AUDIT_FILE]))
    simpan("02-gateway-audit.jsonl", audit_gateway + b"\n")
    # salinan dari PVC tetap lengkap walaupun pod gateway pernah restart (stdout ikut hilang)
    simpan("02b-gateway-audit-pvc.jsonl", jalankan(kubectl + ["exec", "deploy/gateway", "--",
                                                             "cat", "/app/logs/audit.jsonl"]))
    simpan("03-storage-primary.log", jalankan(kubectl + ["logs", "storage-primary-0", "--timestamps"]))
    simpan("04-storage-backup.log", jalankan(kubectl + ["logs", "storage-backup-0", "--timestamps"]))
    simpan("05-events.txt", jalankan(kubectl + ["get", "events", "--sort-by=.lastTimestamp", "-o", "wide"]))
    state = b""
    for target in ("pods,svc,networkpolicy,sa,role,rolebinding", "ingressroutetcp,svc,pods"):
        ns = NS if "pods,svc,networkpolicy" in target else "traefik"
        state += f"$ kubectl -n {ns} get {target} -o wide\n".encode()
        state += jalankan(["kubectl", "--context", ctx, "-n", ns, "get", target, "-o", "wide"]) + b"\n"
    state += b"$ kubectl get clusterrolebindings -o wide\n"
    state += jalankan(["kubectl", "--context", ctx, "get", "clusterrolebindings", "-o", "wide"])
    simpan("06-state.txt", state)
    if dengan_hash:
        hasil = b""
        for pod in ("storage-primary-0", "storage-backup-0"):
            hasil += f"== {pod}\n".encode()
            hasil += jalankan(kubectl + ["exec", pod, "--", "sh", "-c",
                                         "cd /data && sha256sum files/* 2>&1; cat meta/*.json 2>&1"]) + b"\n"
        simpan("07-hash-storage.txt", hasil)

    info = (f"Waktu pengumpulan : {sekarang.isoformat(timespec='seconds')} "
            f"({datetime.now(timezone.utc).isoformat(timespec='seconds')})\n"
            f"Cluster / context : {cluster} / {ctx}\n"
            f"Alasan            : {alasan or '-'}\n"
            f"Dikumpulkan oleh  : scripts/evidence.py\n")
    simpan("00-info.txt", info.encode())

    sums = []
    for nama in sorted(os.listdir(folder)):
        with open(os.path.join(folder, nama), "rb") as f:
            sums.append(f"{hashlib.sha256(f.read()).hexdigest()}  {nama}")
    simpan("SHA256SUMS.txt", ("\n".join(sums) + "\n").encode())
    return folder


def main():
    p = argparse.ArgumentParser(description="Kumpulkan barang bukti insiden SecureDFS")
    p.add_argument("--cluster", default="dcsm-uas")
    p.add_argument("--alasan", default="")
    p.add_argument("--dengan-hash", action="store_true",
                   help="ikut mencatat SHA-256 file di storage (memakai kubectl exec)")
    a = p.parse_args()
    folder = kumpulkan(a.cluster, a.alasan, a.dengan_hash)
    print(f"Bukti tersimpan di {os.path.relpath(folder, REPO)}")
    for nama in sorted(os.listdir(folder)):
        print(f"  {os.path.getsize(os.path.join(folder, nama)):>9}  {nama}")


if __name__ == "__main__":
    main()
