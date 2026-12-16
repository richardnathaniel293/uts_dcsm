"""Uji UAS di cluster kind: U-01 sampai U-12 dari rencana pengujian M1.

U-10 (skenario insiden lalu runbook pemulihan) dijalankan terpisah lewat tests/insiden_u10.py
mengikuti docs/RUNBOOK-INSIDEN.md, dan hasilnya dilaporkan di D3.

Pemakaian (dari root repo, setelah scripts/deploy.ps1 selesai):
    python tests/uji_k8s.py              # semua uji
    python tests/uji_k8s.py U-04 U-09    # uji tertentu saja
"""
import base64
import hashlib
import json
import os
import shutil
import socket
import subprocess
import sys
import tempfile
import time

import grpc

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(ROOT, "client"))
import securedfs_pb2 as pb  # noqa: E402
import securedfs_pb2_grpc as rpc  # noqa: E402

CTX = os.getenv("KUBE_CONTEXT", "kind-dcsm-uas")
NS = "securedfs"
INGRESS = os.getenv("GATEWAY_ADDR", "127.0.0.1:443")
SNI = os.getenv("GATEWAY_SNI", "gateway.securedfs.local")
CERT_DIR = os.path.join(ROOT, "certs")
IMAGE_RENTAN = os.getenv("UJI_IMAGE_RENTAN", "redis:7.4")  # pembanding yang punya CVE CRITICAL
FILE = "uji-gaji.txt"
DATA = b"Gaji direksi bulan Desember: 100 juta\n"
DATA_SHA = hashlib.sha256(DATA).hexdigest()
CEK_KONEKSI = (
    "import socket,sys\n"
    "for a in sys.argv[1:]:\n"
    "    h,p=a.split(':')\n"
    "    try:\n"
    "        socket.create_connection((h,int(p)),3); print(a,'TERHUBUNG')\n"
    "    except Exception as e:\n"
    "        print(a,'DITOLAK',type(e).__name__)\n"
)


# ------------------------------------------------------------------ helper
def run(args, input=None):
    return subprocess.run(args, capture_output=True, text=True, encoding="utf-8", errors="replace", input=input)


def kubectl(*args, ns=NS, input=None):
    base = ["kubectl", "--context", CTX] + (["-n", ns] if ns else [])
    return run(base + list(args), input=input)


def sha(data):
    return hashlib.sha256(data).hexdigest()


def load(name):
    with open(os.path.join(CERT_DIR, name), "rb") as f:
        return f.read()


def kredensial(user):
    if user is None:
        return grpc.ssl_channel_credentials(root_certificates=load("ca.crt"))
    return grpc.ssl_channel_credentials(load("ca.crt"), load(f"{user}.key"), load(f"{user}.crt"))


def gateway(user, timeout=5):
    channel = grpc.secure_channel(INGRESS, kredensial(user), options=[("grpc.ssl_target_name_override", SNI)])
    grpc.channel_ready_future(channel).result(timeout=timeout)
    return rpc.GatewayStub(channel)


def bisa_konek(user):
    try:
        gateway(user, timeout=4)
        return True
    except grpc.FutureTimeoutError:
        return False


def upload(user, data=DATA):
    request = pb.UploadRequest(filename=FILE, content=data, label=pb.SECRET, sha256=sha(data))
    return gateway(user).Upload(request, timeout=15)


def download(user):
    return gateway(user).Download(pb.FileRequest(filename=FILE), timeout=15)


def audit_gateway(user, action, decision):
    jumlah = 0
    for baris in kubectl("logs", "deploy/gateway").stdout.splitlines():
        if baris.startswith("[AUDIT] "):
            e = json.loads(baris[8:])
            if (e["user"], e["action"], e["file"], e["decision"]) == (user, action, FILE, decision):
                jumlah += 1
    return jumlah


def can_i(aksi, *akun):
    return kubectl("auth", "can-i", *aksi.split(), *akun).stdout.strip() or "error"


def cek_dari(pod, *tujuan):
    out = kubectl("exec", pod, "--", "python", "-c", CEK_KONEKSI, *tujuan).stdout
    hasil = {}
    for baris in out.splitlines():
        bagian = baris.split()
        if len(bagian) >= 2:
            hasil[bagian[0]] = " ".join(bagian[1:])
    return hasil


def ok(teks):
    return teks.startswith("TERHUBUNG")


# ------------------------------------------------------------------- uji
def u01():
    pods = json.loads(kubectl("get", "pods", "-o", "json").stdout)["items"]
    pods += json.loads(kubectl("get", "pods", "-o", "json", ns="traefik").stdout)["items"]
    belum = [p["metadata"]["name"] for p in pods
             if not all(c.get("ready") for c in p["status"].get("containerStatuses", [{}]))]
    node = {p["metadata"]["name"]: p["spec"].get("nodeName", "") for p in pods}
    primary, backup = node.get("storage-primary-0", "-"), node.get("storage-backup-0", "-")
    beda = primary != backup and "control-plane" not in primary + backup
    lulus = len(pods) >= 4 and not belum and beda
    return lulus, [f"{len(pods)} pod (gateway, storage x2, traefik) Ready" if not belum else f"belum Ready: {belum}",
                   f"storage-primary-0 di {primary}, storage-backup-0 di {backup}"]


def u02():
    detail, semua = [], []
    for sa in ("sa-gateway", "sa-storage-primary", "sa-storage-backup"):
        akun = f"--as=system:serviceaccount:{NS}:{sa}"
        hasil = {a: can_i(a, akun) for a in ("get secrets", "list pods", "create pods/exec")}
        semua += hasil.values()
        detail.append(f"{sa}: " + ", ".join(f"{a} {j}" for a, j in hasil.items()))
    return all(j == "no" for j in semua), detail


def u03():
    viewer = ("--as=uji-viewer", "--as-group=securedfs:viewers")
    deployer = ("--as=uji-deployer", "--as-group=securedfs:deployers")
    v = {a: can_i(a, *viewer) for a in ("create pods/exec", "get secrets", "list pods")}
    d = {a: can_i(a, *deployer) for a in ("create pods/exec", "get secrets", "create rolebindings", "patch deployments")}
    lulus = (v["create pods/exec"], v["get secrets"], v["list pods"]) == ("no", "no", "yes") and \
        (d["create pods/exec"], d["get secrets"], d["create rolebindings"], d["patch deployments"]) == ("no", "no", "no", "yes")
    return lulus, ["viewer: " + ", ".join(f"{a} {j}" for a, j in v.items()),
                   "deployer: " + ", ".join(f"{a} {j}" for a, j in d.items())]


def u04():
    manifest = os.path.join(ROOT, "tests", "pod-liar.yaml")
    kubectl("apply", "-f", manifest)
    try:
        kubectl("wait", "--for=condition=Ready", "pod/pod-liar", "--timeout=90s")
        hasil = cek_dari("pod-liar", "storage-primary:50061", "storage-backup:50062", "gateway:50051")
    finally:
        kubectl("delete", "-f", manifest, "--wait=false")
    lulus = len(hasil) == 3 and not any(ok(h) for h in hasil.values())
    return lulus, [f"pod-liar -> {t}: {h}" for t, h in hasil.items()] or ["pod-liar tidak bisa dijalankan"]


def u05():
    gw = cek_dari("deploy/gateway", "storage-primary:50061", "storage-backup:50062")
    pr = cek_dari("storage-primary-0", "storage-backup:50062")
    bk = cek_dari("storage-backup-0", "storage-primary:50061")
    lulus = ok(gw.get("storage-primary:50061", "")) and ok(gw.get("storage-backup:50062", "")) and \
        ok(pr.get("storage-backup:50062", "")) and not ok(bk.get("storage-primary:50061", "TERHUBUNG"))
    return lulus, [f"gateway -> primary:50061 {gw.get('storage-primary:50061')}, -> backup:50062 {gw.get('storage-backup:50062')}",
                   f"primary -> backup:50062 {pr.get('storage-backup:50062')}",
                   f"backup -> primary:50061 {bk.get('storage-primary:50061')}"]


POD_ROOT = """apiVersion: v1
kind: Pod
metadata: {name: uji-root, namespace: securedfs}
spec:
  containers:
    - name: c
      image: securedfs-storage:1.1
      securityContext:
        runAsUser: 0
        allowPrivilegeEscalation: false
        capabilities: {drop: [ALL]}
        seccompProfile: {type: RuntimeDefault}
"""
POD_PRIVILEGED = """apiVersion: v1
kind: Pod
metadata: {name: uji-privileged, namespace: securedfs}
spec:
  containers:
    - name: c
      image: securedfs-storage:1.1
      securityContext: {privileged: true}
"""


def u06():
    detail, lulus = [], True
    for nama, manifest in (("pod root (runAsUser 0)", POD_ROOT), ("pod privileged", POD_PRIVILEGED)):
        p = kubectl("apply", "--dry-run=server", "-f", "-", input=manifest)
        ditolak = p.returncode != 0 and "violates PodSecurity" in p.stderr
        lulus = lulus and ditolak
        if ditolak:
            aturan = p.stderr.split('"restricted:latest": ', 1)[-1]
            alasan = "DITOLAK PodSecurity restricted, melanggar: " + aturan.split(" (", 1)[0]
        else:
            alasan = "DITERIMA " + (p.stdout or p.stderr).strip()[:60]
        detail.append(f"{nama}: {alasan}")
    return lulus, detail


def u07():
    scan = os.path.join(ROOT, "scripts", "scan_kredensial.py")
    folder = tempfile.mkdtemp(prefix="uji-scan-")
    try:
        isi = base64.b64encode(os.urandom(96)).decode()
        kunci = "-----BEGIN " + "PRIVATE KEY-----\n" + isi + "\n-----END " + "PRIVATE KEY-----"
        manifest = ("apiVersion: v1\nkind: Secret\nmetadata:\n  name: bocor\nstringData:\n  tls.key: |\n"
                    + "\n".join("    " + b for b in kunci.splitlines()) + "\n")
        with open(os.path.join(folder, "secret-bocor.yaml"), "w", encoding="utf-8") as f:
            f.write(manifest)
        bocor = run([sys.executable, scan, folder])
    finally:
        shutil.rmtree(folder, ignore_errors=True)
    bersih = run([sys.executable, scan])
    temuan = [b.split("]", 1)[1].split()[0:2] for b in bocor.stdout.splitlines() if "[TEMUAN]" in b]
    lulus = bocor.returncode == 1 and bersih.returncode == 0
    return lulus, [f"manifest yang disisipi private key: exit {bocor.returncode}, temuan: "
                   + ", ".join(" ".join(t) for t in temuan),
                   f"repo bersih: exit {bersih.returncode} ({bersih.stdout.strip().splitlines()[-1]})"]


def u08():
    detail = []
    # TC-01 upload oleh alice + replikasi + audit ALLOW
    n = audit_gateway("alice", "Upload", "ALLOW")
    r = upload("alice")
    di_backup = kubectl("exec", "storage-backup-0", "--", "sha256sum", f"/data/files/{FILE}").stdout.split()[:1]
    tc01 = r.success and di_backup == [DATA_SHA] and audit_gateway("alice", "Upload", "ALLOW") > n
    detail.append(f"TC-01 {'PASS' if tc01 else 'FAIL'}: '{r.message}', hash di backup "
                  f"{'cocok' if di_backup == [DATA_SHA] else 'TIDAK cocok'}, audit ALLOW tercatat")
    # TC-02 Bell-LaPadula: charlie (PUBLIC) membaca file SECRET
    n = audit_gateway("charlie", "Download", "DENY")
    r = download("charlie")
    tc02 = not r.success and "no read-up" in r.message and not r.content and \
        audit_gateway("charlie", "Download", "DENY") > n
    detail.append(f"TC-02 {'PASS' if tc02 else 'FAIL'}: charlie -> '{r.message}', isi file tidak terkirim, audit DENY")
    # TC-03 integritas: file di primary diubah langsung di disk
    kubectl("exec", "storage-primary-0", "--", "sh", "-c", f"echo hack >> /data/files/{FILE}")
    r = download("alice")
    terdeteksi = not r.success and "INTEGRITY" in r.message
    pulih = upload("alice").success
    r2 = download("alice")
    tc03 = terdeteksi and pulih and r2.success and sha(r2.content) == DATA_SHA
    detail.append(f"TC-03 {'PASS' if tc03 else 'FAIL'}: '{r.message[:52]}...', setelah upload ulang sha256 "
                  f"{'cocok' if sha(r2.content) == DATA_SHA else 'TIDAK cocok'}")
    # TC-04 mTLS di Ingress (TLS passthrough, jadi yang memeriksa sertifikat tetap gateway)
    alice, mallory, tanpa = bisa_konek("alice"), bisa_konek("mallory"), bisa_konek(None)
    try:
        rpc.GatewayStub(grpc.insecure_channel(INGRESS)).List(pb.ListRequest(), timeout=4)
        plaintext = True
    except grpc.RpcError:
        plaintext = False
    tc04 = alice and not mallory and not tanpa and not plaintext
    status = {True: "diterima", False: "ditolak"}
    detail.append(f"TC-04 {'PASS' if tc04 else 'FAIL'}: alice {status[alice]}, mallory (CA palsu) {status[mallory]}, "
                  f"tanpa sertifikat {status[tanpa]}, tanpa TLS {status[plaintext]}")
    return tc01 and tc02 and tc03 and tc04, detail


def u09():
    mulai = time.time()
    kubectl("delete", "pod", "storage-primary-0", "--wait=false")
    via_backup = None
    while time.time() - mulai < 30 and via_backup is None:
        try:
            r = download("alice")
            if r.success and r.served_by == "BACKUP":
                via_backup = r
        except grpc.RpcError:
            pass
        time.sleep(0.5)
    kubectl("wait", "--for=condition=Ready", "pod/storage-primary-0", "--timeout=120s")
    kembali = None
    while time.time() - mulai < 150 and kembali is None:
        try:
            r = download("alice")
            if r.success and r.served_by == "PRIMARY":
                kembali = r
        except grpc.RpcError:
            pass
        time.sleep(1)
    durasi = time.time() - mulai
    utuh_b = via_backup is not None and sha(via_backup.content) == DATA_SHA
    utuh_p = kembali is not None and sha(kembali.content) == DATA_SHA
    return utuh_b and utuh_p, [
        f"pod storage-primary-0 dihapus -> download dilayani {'BACKUP, sha256 cocok' if utuh_b else 'TIDAK oleh backup'}",
        f"pod primary kembali dan melayani lagi setelah {durasi:.0f} detik, data di PVC {'utuh' if utuh_p else 'TIDAK utuh'}"]


def u11():
    sys.path.insert(0, os.path.join(ROOT, "client"))
    pf = subprocess.Popen(["kubectl", "--context", CTX, "-n", NS, "port-forward", "pod/storage-primary-0", "15061:50061"],
                          stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    try:
        for _ in range(40):
            try:
                socket.create_connection(("127.0.0.1", 15061), 1).close()
                break
            except OSError:
                time.sleep(0.25)
        addr, opts = "127.0.0.1:15061", [("grpc.ssl_target_name_override", "storage-primary")]

        def coba(channel):
            try:
                rpc.StorageNodeStub(channel).ListFiles(pb.ListRequest(), timeout=4)
                return "DITERIMA"
            except grpc.RpcError as e:
                return f"DITOLAK ({e.code().name})"

        hasil = {
            "tanpa TLS": coba(grpc.insecure_channel(addr)),
            "TLS tanpa sertifikat klien": coba(grpc.secure_channel(addr, kredensial(None), opts)),
            "sertifikat mallory (CA palsu)": coba(grpc.secure_channel(addr, kredensial("mallory"), opts)),
            "sertifikat alice (CA lab, bukan gateway)": coba(grpc.secure_channel(addr, kredensial("alice"), opts)),
            "sertifikat gateway": coba(grpc.secure_channel(addr, kredensial("gateway"), opts)),
        }
    finally:
        pf.terminate()
    nilai = list(hasil.values())
    lulus = all(h.startswith("DITOLAK") for h in nilai[:4]) and nilai[4] == "DITERIMA"
    return lulus, ["langsung ke storage-primary lewat port-forward (melewati NetworkPolicy):"] + \
        [f"  {k}: {v}" for k, v in hasil.items()]


def u12():
    skrip = os.path.join(ROOT, "scripts", "scan-image.ps1")
    dasar = ["powershell", "-NoProfile", "-ExecutionPolicy", "Bypass", "-File", skrip]
    kita = run(dasar)
    laporan = [f for f in os.listdir(os.path.join(ROOT, "reports")) if f.startswith("trivy-securedfs")]
    kritis_kita = [b.split(":", 1)[1].split()[0] for b in kita.stdout.splitlines() if "CRITICAL :" in b]
    detail = [f"securedfs-gateway:1.1 dan securedfs-storage:1.1: CRITICAL {'/'.join(kritis_kita)}, "
              f"exit {kita.returncode} ({'LOLOS' if kita.returncode == 0 else 'GAGAL'}), laporan {len(laporan)} file di reports/"]
    lulus = kita.returncode == 0 and len(laporan) >= 4
    if run(["docker", "image", "inspect", IMAGE_RENTAN]).returncode == 0:
        rentan = run(dasar + ["-Images", IMAGE_RENTAN])
        kritis = [b.split()[1:3] for b in rentan.stdout.splitlines() if "[CRITICAL]" in b]
        contoh = " ".join(kritis[0]) if kritis else "-"
        detail.append(f"pembanding {IMAGE_RENTAN}: {len(kritis)} CVE CRITICAL ({contoh}), exit {rentan.returncode} "
                      f"({'GAGAL, tidak boleh dimuat' if rentan.returncode == 1 else 'LOLOS'})")
        lulus = lulus and rentan.returncode == 1
    else:
        detail.append(f"pembanding {IMAGE_RENTAN} tidak ada di laptop, uji gerbang gagal dilewati")
    return lulus, detail


UJI = [
    ("U-01", "K-04", "Deploy: semua pod Ready, primary dan backup di worker berbeda", u01),
    ("U-02", "K-01", "ServiceAccount aplikasi tidak punya hak ke API", u02),
    ("U-03", "K-01", "Role viewer dan deployer sesuai least privilege", u03),
    ("U-04", "K-02", "Pod liar di namespace tidak bisa konek ke storage/gateway", u04),
    ("U-05", "K-02", "Allowlist: gateway->storage boleh, backup->primary ditolak", u05),
    ("U-06", "K-04", "Pod root/privileged ditolak Pod Security Admission", u06),
    ("U-07", "K-03", "Scan kredensial: gagal saat ada private key, lolos di repo", u07),
    ("U-08", "K-06", "TC-01 s/d TC-04 UTS dijalankan ulang lewat Ingress", u08),
    ("U-09", "K-06", "Pod primary dihapus: dilayani backup, data utuh", u09),
    ("U-11", "B-01", "mTLS antar pod: storage menolak pemanggil tanpa izin", u11),
    ("U-12", "B-02", "Trivy: laporan ada, gerbang gagal kalau ada CVE CRITICAL", u12),
]


def main(pilihan):
    if os.name == "nt":
        os.system("")
    hijau, merah, biasa = "\033[92m", "\033[91m", "\033[0m"
    terpilih = [u for u in UJI if not pilihan or u[0] in pilihan]
    print(f"Uji SecureDFS di {CTX} lewat Ingress {INGRESS} (SNI {SNI})\n")
    ringkas = []
    for kode, kontrol, judul, fungsi in terpilih:
        t = time.time()
        try:
            lulus, detail = fungsi()
        except Exception as e:  # uji yang crash dihitung FAIL
            lulus, detail = False, [f"ERROR {type(e).__name__}: {e}"]
        status = f"{hijau}PASS{biasa}" if lulus else f"{merah}FAIL{biasa}"
        print(f"[{status}] {kode} ({kontrol}) {judul}  [{time.time() - t:.0f} dtk]")
        for d in detail:
            print(f"        {d}")
        ringkas.append((kode, kontrol, lulus))
    lulus = sum(1 for r in ringkas if r[2])
    print(f"\nRingkasan: {lulus}/{len(ringkas)} PASS  " + "  ".join(
        f"{k}:{'PASS' if l else 'FAIL'}" for k, _, l in ringkas))
    return 0 if lulus == len(ringkas) else 1


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
