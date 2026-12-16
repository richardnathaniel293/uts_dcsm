"""U-10: simulasi insiden "token sa-debug bocor" untuk latihan incident response (D3).

Skenario mengikuti M1 bagian 5. Langkah pemicunya:
  1. akun-debug : admin membuat ServiceAccount sa-debug + Role/RoleBinding berisi pods/exec
                  (tests/insiden-sa-debug.yaml), lalu membuat token berumur 30 hari. Token itu
                  ditulis ke kubeconfig di folder sementara DI LUAR repo dan dianggap BOCOR.
  2. serang     : "penyerang" memakai kubeconfig bocor: melihat pod, mencoba membaca Secret,
                  lalu kubectl exec ke storage-primary-0, membaca file SECRET, dan mengubah isinya.

Perintah pendukung:
  siapkan    alice mengunggah file SECRET contoh lewat Ingress (kondisi normal sebelum insiden)
  unduh      alice mengunduh file itu lewat Ingress (konfirmasi dampak dan verifikasi pemulihan)
  cek-token  coba pakai lagi token bocor (setelah dicabut harus Unauthorized)
  bersihkan  hapus kubeconfig bocor dan sisa objek latihan

Deteksi, penanggulangan, dan pemulihan dikerjakan mengikuti docs/RUNBOOK-INSIDEN.md.
Pemakaian (dari root repo): python tests/insiden_u10.py <perintah>
"""
import argparse
import os
import sys
import tempfile
import time
from datetime import datetime

import grpc

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import uji_k8s as u  # noqa: E402  (helper kubectl + gRPC lewat Ingress)

MANIFEST = os.path.join(u.ROOT, "tests", "insiden-sa-debug.yaml")
FOLDER_BOCOR = os.path.join(tempfile.gettempdir(), "securedfs-insiden")
ISI = ("LAPORAN GAJI KUARTAL 4 TAHUN 2026 - RAHASIA\n"
       "Direksi : Rp 100.000.000 / bulan\n"
       "Manajer : Rp  35.000.000 / bulan\n"
       "Staf    : Rp  12.000.000 / bulan\n").encode()
KUBECONFIG = """apiVersion: v1
kind: Config
clusters:
  - name: {cluster}
    cluster: {{server: "{server}", certificate-authority-data: {ca}}}
users:
  - name: {sa}
    user: {{token: {token}}}
contexts:
  - name: bocor
    context: {{cluster: {cluster}, user: {sa}, namespace: {ns}}}
current-context: bocor
"""


def jam():
    return datetime.now().strftime("%H:%M:%S")


def tampil(perintah, keluaran):
    print(f"[{jam()}] $ {perintah}", flush=True)
    for baris in keluaran.strip().splitlines():
        print(f"           {baris}", flush=True)


def file_bocor(a):
    return os.path.join(FOLDER_BOCOR, f"{a.sa}.kubeconfig")


def kubectl_bocor(a, *args):
    r = u.run(["kubectl", "--kubeconfig", file_bocor(a), *args])
    return r.stdout + r.stderr


def siapkan(a):
    r = u.gateway("alice").Upload(u.pb.UploadRequest(filename=a.file, content=ISI, label=u.pb.SECRET,
                                                     sha256=u.sha(ISI)), timeout=15)
    print(f"[{jam()}] alice upload {a.file} (SECRET, {len(ISI)} byte)")
    print(f"           SHA-256 asli: {u.sha(ISI)}")
    print(f"           balasan gateway: {r.message}")
    return 0 if r.success else 1


def akun_debug(a):
    with open(MANIFEST, encoding="utf-8") as f:
        manifest = f.read().replace("sa-debug", a.sa)
    r = u.kubectl("apply", "-f", "-", ns=None, input=manifest)
    tampil("kubectl apply -f tests/insiden-sa-debug.yaml", r.stdout + r.stderr)
    token = u.kubectl("create", "token", a.sa, "--duration=720h").stdout.strip()
    lihat = ["kubectl", "config", "view", "--minify", "--context", u.CTX, "--raw", "-o"]
    server = u.run(lihat + ["jsonpath={.clusters[0].cluster.server}"]).stdout.strip()
    ca = u.run(lihat + ["jsonpath={.clusters[0].cluster.certificate-authority-data}"]).stdout.strip()
    if not (token and server and ca):
        print("gagal membuat token atau membaca alamat cluster")
        return 1
    os.makedirs(FOLDER_BOCOR, exist_ok=True)
    with open(file_bocor(a), "w", encoding="ascii") as f:
        f.write(KUBECONFIG.format(cluster=u.CTX, server=server, ca=ca, sa=a.sa, token=token, ns=u.NS))
    tampil(f"kubectl create token {a.sa} --duration=720h",
           f"token berumur 30 hari ditulis ke {file_bocor(a)} (di luar repo) -> dianggap BOCOR")
    return 0


def serang(a):
    if not os.path.exists(file_bocor(a)):
        print("kubeconfig bocor belum ada, jalankan dulu: python tests/insiden_u10.py akun-debug")
        return 1
    print(f"Penyerang memakai kubeconfig bocor {file_bocor(a)}")
    print(f"(identitas: system:serviceaccount:{u.NS}:{a.sa})\n")
    target = f"/data/files/{a.file}"
    ubah = f"sed -i 's/Rp 100.000.000/Rp 999.000.000/' {target} && grep Direksi {target}"
    langkah = [
        ("kubectl get pods", ["get", "pods"]),
        ("kubectl get secret gateway-tls", ["get", "secret", "gateway-tls"]),
        ("kubectl exec storage-primary-0 -- ls -l /data/files",
         ["exec", "storage-primary-0", "--", "ls", "-l", "/data/files"]),
        (f"kubectl exec storage-primary-0 -- cat {target}",
         ["exec", "storage-primary-0", "--", "cat", target]),
        (f'kubectl exec storage-primary-0 -- sh -c "{ubah}"',
         ["exec", "storage-primary-0", "--", "sh", "-c", ubah]),
    ]
    for i, (teks, args) in enumerate(langkah):
        if i:
            time.sleep(2)
        tampil(teks, kubectl_bocor(a, *args))
    return 0


def unduh(a):
    try:
        r = u.gateway("alice").Download(u.pb.FileRequest(filename=a.file), timeout=15)
    except grpc.RpcError as e:
        print(f"[{jam()}] alice download {a.file}: GAGAL - {e.code().name}: {e.details()}")
        return 1
    if not r.success:
        print(f"[{jam()}] alice download {a.file}: GAGAL - {r.message}")
        return 1
    s = u.sha(r.content)
    asli = "cocok dengan file asli" if s == u.sha(ISI) else "BEDA dengan file asli"
    print(f"[{jam()}] alice download {a.file}: OK, dilayani {r.served_by}")
    print(f"           SHA-256 diterima: {s} ({asli})")
    return 0


def cek_token(a):
    if not os.path.exists(file_bocor(a)):
        print("kubeconfig bocor tidak ada")
        return 1
    print(f"Memakai lagi kubeconfig bocor {file_bocor(a)}")
    tampil("kubectl get pods", kubectl_bocor(a, "get", "pods"))
    tampil("kubectl exec storage-primary-0 -- id", kubectl_bocor(a, "exec", "storage-primary-0", "--", "id"))
    return 0


def bersihkan(a):
    for jenis, nama in (("rolebinding", f"{a.sa}-exec"), ("role", f"{a.sa}-exec"), ("serviceaccount", a.sa)):
        r = u.kubectl("delete", jenis, nama, "--ignore-not-found")
        tampil(f"kubectl delete {jenis} {nama} --ignore-not-found", (r.stdout + r.stderr) or "(sudah tidak ada)")
    if os.path.exists(file_bocor(a)):
        os.remove(file_bocor(a))
        print(f"[{jam()}] kubeconfig bocor dihapus: {file_bocor(a)}")
    if os.path.isdir(FOLDER_BOCOR) and not os.listdir(FOLDER_BOCOR):
        os.rmdir(FOLDER_BOCOR)
    return 0


PERINTAH = {"siapkan": siapkan, "akun-debug": akun_debug, "serang": serang, "unduh": unduh,
            "cek-token": cek_token, "bersihkan": bersihkan}


def main():
    p = argparse.ArgumentParser(description="Simulasi insiden U-10 (token sa-debug bocor)")
    p.add_argument("perintah", choices=PERINTAH)
    p.add_argument("--sa", default="sa-debug", help="nama ServiceAccount latihan")
    p.add_argument("--file", default="laporan-gaji-q4.txt", help="file SECRET yang dipakai")
    a = p.parse_args()
    return PERINTAH[a.perintah](a)


if __name__ == "__main__":
    sys.exit(main())
