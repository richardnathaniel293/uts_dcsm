"""K-05: deteksi insiden dari tiga sumber sinyal.

  1. audit log kube-apiserver (di node control-plane): pods/exec, baca Secret, token SA, ubah RBAC
  2. audit log gateway (JSON, dari log pod): keputusan DENY dan kegagalan integritas
  3. log storage primary/backup: INTEGRITY ERROR, pemanggil mTLS yang ditolak, replikasi gagal
  (+ event Warning di namespace securedfs sebagai sinyal tambahan)

Mode pantau (default) mengecek setiap beberapa detik dan menampilkan alert beserta jeda
deteksinya. Alert KRITIS pertama otomatis memicu pengumpulan bukti (scripts/evidence.py).

Pemakaian:
    python scripts/detect.py                    # pantau terus sampai Ctrl+C
    python scripts/detect.py --durasi 120       # pantau 120 detik lalu berhenti
    python scripts/detect.py --sekali --sejak 30   # periksa 30 menit terakhir sekali jalan
"""
import argparse
import json
import os
import re
import subprocess
import sys
import time
from datetime import datetime, timedelta, timezone

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import evidence  # noqa: E402

REPO = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
NS = "securedfs"
AUDIT_FILE = "/var/log/kubernetes/kube-apiserver-audit.log"
ADMIN = {"kubernetes-admin"}
SA_APLIKASI = {"sa-gateway", "sa-storage-primary", "sa-storage-backup"}
PEMBACA_SECRET_WAJAR = ("system:node:", "system:kube-controller-manager", "system:apiserver")
WARNA = {"KRITIS": "\033[91m", "PERINGATAN": "\033[93m", "INFO": "\033[96m"}


def jalankan(args):
    p = subprocess.run(args, capture_output=True, text=True, encoding="utf-8", errors="replace")
    return p.stdout


def ke_waktu(teks):
    """Ubah timestamp RFC3339 (boleh nanodetik dan akhiran Z) ke datetime UTC."""
    teks = teks.strip().replace("Z", "+00:00")
    teks = re.sub(r"(\.\d{6})\d+", r"\1", teks)
    try:
        return datetime.fromisoformat(teks).astimezone(timezone.utc)
    except ValueError:
        return datetime.now(timezone.utc)


class Detektor:
    def __init__(self, cluster, sejak, kumpulkan_bukti, pantau=True):
        self.cluster = cluster
        self.pantau = pantau
        self.kubectl = ["kubectl", "--context", f"kind-{cluster}", "-n", NS]
        self.node = f"{cluster}-control-plane"
        self.sejak = sejak
        self.kumpulkan_bukti = kumpulkan_bukti
        self.baris_audit = None
        self.terlihat = set()
        self.alerts = []
        self.folder_bukti = None
        os.makedirs(os.path.join(REPO, "evidence"), exist_ok=True)
        self.file_alert = os.path.join(REPO, "evidence", "alerts.jsonl")

    # ---------------------------------------------------------------- alert
    def alert(self, kunci, level, sumber, pesan, waktu_kejadian):
        if kunci in self.terlihat:
            return
        self.terlihat.add(kunci)
        kejadian = ke_waktu(waktu_kejadian)
        if self.sejak and kejadian < self.sejak:
            return
        terdeteksi = datetime.now(timezone.utc)
        jeda = max(0.0, (terdeteksi - kejadian).total_seconds())
        data = {"terdeteksi": terdeteksi.isoformat(timespec="seconds"),
                "kejadian": kejadian.isoformat(timespec="seconds"),
                "jeda_detik": round(jeda, 1), "level": level, "sumber": sumber, "pesan": pesan}
        self.alerts.append(data)
        with open(self.file_alert, "a", encoding="utf-8") as f:
            f.write(json.dumps(data, ensure_ascii=False) + "\n")
        lokal = kejadian.astimezone().strftime("%H:%M:%S")
        jeda_teks = f", terdeteksi +{jeda:.0f} dtk" if self.pantau else ""
        print(f"{WARNA.get(level, '')}[{level:<10}]\033[0m {sumber:<13} {pesan}  "
              f"({lokal}{jeda_teks})", flush=True)
        if level == "KRITIS" and self.kumpulkan_bukti and self.folder_bukti is None:
            self.folder_bukti = evidence.kumpulkan(self.cluster, alasan=pesan)
            print(f"             -> bukti otomatis disalin ke {os.path.relpath(self.folder_bukti, REPO)}",
                  flush=True)

    # ------------------------------------------------- sumber 1: audit API
    def cek_audit_api(self):
        if self.baris_audit is None and self.sejak is None:
            self.baris_audit = int(jalankan(["docker", "exec", self.node, "sh", "-c",
                                             f"wc -l < {AUDIT_FILE}"]).strip() or 0)
            return
        mulai = (self.baris_audit or 0) + 1
        keluaran = jalankan(["docker", "exec", self.node, "sh", "-c", f"tail -n +{mulai} {AUDIT_FILE}"])
        baris = keluaran.splitlines()
        if baris and not keluaran.endswith("\n"):
            baris = baris[:-1]
        self.baris_audit = (self.baris_audit or 0) + len(baris)
        for b in baris:
            try:
                self.aturan_audit(json.loads(b))
            except (ValueError, KeyError):
                continue

    def aturan_audit(self, ev):
        ref = ev.get("objectRef", {})
        user = ev["user"]["username"]
        ns, verb = ref.get("namespace"), ev.get("verb")
        res, sub, nama = ref.get("resource"), ref.get("subresource"), ref.get("name", "")
        kode = ev.get("responseStatus", {}).get("code")
        waktu, kunci = ev["stageTimestamp"], ev["auditID"]
        akun_sa = user.startswith("system:serviceaccount:")
        # komponen internal cluster (apiserver, controller, kube-system) bukan sasaran aturan RBAC/SA
        kontroler = user.startswith("system:") and (not akun_sa or user.startswith("system:serviceaccount:kube-system:"))

        if res == "pods" and sub == "exec" and user in ADMIN and "audit.jsonl" in ev.get("requestURI", ""):
            return  # salinan audit gateway oleh scripts/evidence.py sendiri
        if res == "pods" and sub in ("exec", "attach", "portforward") and ns == NS:
            ditolak = kode == 403
            level = "KRITIS" if akun_sa or ditolak else "PERINGATAN"
            aksi = f"percobaan {sub} DITOLAK" if ditolak else sub
            self.alert(kunci, level, "audit-api", f"{user}: {aksi} ke pod {nama}", waktu)
        elif res == "secrets" and ns == NS and verb in ("get", "list", "watch") \
                and user not in ADMIN and not user.startswith(PEMBACA_SECRET_WAJAR):
            aksi = "percobaan baca Secret DITOLAK" if kode == 403 else "baca Secret"
            self.alert(kunci, "KRITIS", "audit-api", f"{user}: {aksi} {nama or '(semua)'}", waktu)
        elif res == "serviceaccounts" and sub == "token" and ns == NS and not user.startswith("system:node:"):
            self.alert(kunci, "PERINGATAN", "audit-api", f"{user}: membuat token untuk ServiceAccount {nama}", waktu)
        elif res == "serviceaccounts" and not sub and ns == NS and verb in ("create", "delete") \
                and nama not in SA_APLIKASI | {"default"} and not kontroler:
            self.alert(kunci, "PERINGATAN", "audit-api", f"{user}: {verb} ServiceAccount {nama}", waktu)
        elif ref.get("apiGroup") == "rbac.authorization.k8s.io" and res in ("rolebindings", "clusterrolebindings") \
                and verb in ("create", "update", "patch", "delete") and not kontroler:
            # binding baru di namespace aplikasi, atau binding ke role kuat di mana pun
            role = (ev.get("requestObject") or {}).get("roleRef", {}).get("name")
            if ns == NS or role in ("cluster-admin", "admin", "edit"):
                self.alert(kunci, "PERINGATAN", "audit-api",
                           f"{user}: {verb} {res} {nama} -> {role or '?'} (ns {ns or 'cluster'})", waktu)

    # --------------------------------------------- sumber 2 dan 3: log pod
    def log_pod(self, target, since):
        args = self.kubectl + ["logs", target, "--timestamps"]
        if since:
            args.append(f"--since={since}")
        for baris in jalankan(args).splitlines():
            waktu, _, pesan = baris.partition(" ")
            if pesan:
                yield waktu, pesan

    def cek_gateway(self, since):
        for waktu, pesan in self.log_pod("deploy/gateway", since):
            if not pesan.startswith("[AUDIT] "):
                continue
            try:
                e = json.loads(pesan[len("[AUDIT] "):])
            except ValueError:
                continue
            kunci = ("gw", waktu, pesan)
            if "INTEGRITY" in e.get("result", ""):
                self.alert(kunci, "KRITIS", "audit-gateway",
                           f"{e['user']} {e['action']} {e['file']}: {e['result']}", waktu)
            elif e.get("decision") == "DENY":
                self.alert(kunci, "PERINGATAN", "audit-gateway",
                           f"DENY {e['user']} {e['action']} {e['file']}: {e['reason']}", waktu)

    def cek_storage(self, since):
        for pod in ("storage-primary-0", "storage-backup-0"):
            for waktu, pesan in self.log_pod(pod, since):
                kunci = (pod, waktu, pesan)
                rendah = pesan.lower()
                if "INTEGRITY ERROR" in pesan:
                    self.alert(kunci, "KRITIS", "log-storage", f"{pod}: {pesan}", waktu)
                elif "DITOLAK: pemanggil" in pesan:
                    self.alert(kunci, "KRITIS", "log-storage", f"{pod}: {pesan}", waktu)
                elif "replikasi" in rendah and "gagal" in rendah:
                    self.alert(kunci, "PERINGATAN", "log-storage", f"{pod}: {pesan}", waktu)
                elif "Handshake failed" in pesan:
                    self.alert((pod, waktu[:19]), "PERINGATAN", "log-storage",
                               f"{pod}: handshake TLS ditolak (pemanggil tanpa sertifikat sah)", waktu)

    def cek_events(self):
        try:
            data = json.loads(jalankan(self.kubectl + ["get", "events", "-o", "json"]) or "{}")
        except ValueError:
            return
        for e in data.get("items", []):
            if e.get("type") != "Warning":
                continue
            waktu = e.get("lastTimestamp") or e.get("eventTime") or e["metadata"]["creationTimestamp"]
            obj = e.get("involvedObject", {})
            self.alert(("ev", e["metadata"]["uid"], e.get("count")), "INFO", "event-cluster",
                       f"{obj.get('kind')} {obj.get('name')}: {e.get('reason')} - {e.get('message', '')[:90]}", waktu)

    def putaran(self, since):
        self.cek_audit_api()
        self.cek_gateway(since)
        self.cek_storage(since)
        self.cek_events()


def main():
    if os.name == "nt":
        os.system("")  # aktifkan warna ANSI di console Windows
    p = argparse.ArgumentParser(description="Deteksi insiden SecureDFS dari 3 sumber log")
    p.add_argument("--cluster", default="dcsm-uas")
    p.add_argument("--interval", type=float, default=3.0, help="jeda antar pengecekan (detik)")
    p.add_argument("--durasi", type=float, default=0, help="berhenti setelah N detik (0 = terus)")
    p.add_argument("--sekali", action="store_true", help="periksa sekali lalu keluar")
    p.add_argument("--sejak", type=float, default=0, help="untuk --sekali: hanya kejadian N menit terakhir")
    p.add_argument("--tanpa-bukti", action="store_true", help="jangan kumpulkan bukti otomatis")
    a = p.parse_args()

    if a.sekali:
        sejak = datetime.now(timezone.utc) - timedelta(minutes=a.sejak) if a.sejak else datetime.min.replace(tzinfo=timezone.utc)
        d = Detektor(a.cluster, sejak, kumpulkan_bukti=False, pantau=False)
        d.baris_audit = 0
        d.putaran(f"{int(a.sejak)}m" if a.sejak else None)
    else:
        d = Detektor(a.cluster, None, kumpulkan_bukti=not a.tanpa_bukti)
        d.cek_audit_api()
        mulai = datetime.now(timezone.utc)
        d.sejak = mulai
        print(f"Memantau cluster {a.cluster} (audit API, audit gateway, log storage, event) "
              f"setiap {a.interval:g} detik. Ctrl+C untuk berhenti.", flush=True)
        try:
            while True:
                d.putaran(f"{int(a.interval) + 30}s")
                if a.durasi and (datetime.now(timezone.utc) - mulai).total_seconds() >= a.durasi:
                    break
                time.sleep(a.interval)
        except KeyboardInterrupt:
            pass

    kritis = sum(1 for x in d.alerts if x["level"] == "KRITIS")
    print(f"Selesai: {len(d.alerts)} alert ({kritis} KRITIS). Riwayat alert: evidence/alerts.jsonl")
    return 2 if kritis else (1 if d.alerts else 0)


if __name__ == "__main__":
    sys.exit(main())
