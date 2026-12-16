"""Analisis insiden (K-05): susun timeline dari folder bukti scripts/evidence.py.

Sumber yang digabung dan diurutkan berdasarkan waktu:
  apiserver   01-apiserver-audit.jsonl     semua aksi akun yang dicurigai + aksi admin terhadap akun itu,
                                           exec ke pod storage (perintahnya dibaca dari requestURI)
  gateway     02b-gateway-audit-pvc.jsonl  keputusan gateway untuk file yang diselidiki
  storage     03/04-storage-*.log          baris log storage tentang file itu
  detect      evidence/alerts.jsonl        alert dari scripts/detect.py beserta jeda deteksinya
Waktu ditampilkan dalam zona waktu laptop (WIB di laptop kami).

Pemakaian (dari root repo):
    python scripts/timeline.py --sejak 06:00                  # folder bukti terbaru, akun sa-debug
    python scripts/timeline.py evidence/20261217-061500 --akun sa-debug --file laporan-gaji-q4.txt
"""
import argparse
import json
import os
import re
import sys
from datetime import datetime, timezone
from urllib.parse import parse_qs, urlparse

REPO = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


def waktu(teks):
    teks = re.sub(r"(\.\d{6})\d+", r"\1", teks.strip().replace("Z", "+00:00"))
    return datetime.fromisoformat(teks).astimezone()


def baris_json(path):
    if not os.path.exists(path):
        return
    with open(path, encoding="utf-8", errors="replace") as f:
        for baris in f:
            try:
                yield json.loads(baris)
            except ValueError:
                continue


def ringkas(teks):
    """Pendekkan hash SHA-256 dan nama akun panjang supaya satu kejadian muat satu baris."""
    teks = re.sub(r"\b([0-9a-f]{16})[0-9a-f]{48}\b", r"\1...", teks)
    return teks.replace("system:serviceaccount:securedfs:", "sa:")


def dari_apiserver(folder, akun):
    terlihat = set()  # exec tercatat dua kali (ResponseStarted + ResponseComplete)
    for ev in baris_json(os.path.join(folder, "01-apiserver-audit.jsonl")):
        if ev.get("auditID") in terlihat:
            continue
        terlihat.add(ev.get("auditID"))
        ref, user = ev.get("objectRef", {}), ev.get("user", {}).get("username", "")
        res, sub, nama = ref.get("resource", ""), ref.get("subresource", ""), ref.get("name", "")
        kode = ev.get("responseStatus", {}).get("code")
        terkait = akun in user or (akun in nama and res in ("serviceaccounts", "roles", "rolebindings"))
        exec_storage = res == "pods" and sub == "exec" and nama.startswith("storage-")
        if not (terkait or exec_storage):
            continue
        siapa = user.replace("system:serviceaccount:securedfs:", "sa:")
        if sub == "exec":
            args = parse_qs(urlparse(ev.get("requestURI", "")).query).get("command", [])
            # skrip multi-baris (mis. python -c dari pulihkan.py) cukup ditulis jumlah barisnya
            perintah = " ".join(f"<skrip {a.count(chr(10)) + 1} baris>" if "\n" in a else a for a in args)
            teks = f"{siapa} exec ke {nama}: {perintah} ({kode})"
        else:
            objek = f"{res}/{sub}" if sub else res
            teks = f"{siapa} {ev.get('verb')} {objek} {nama} ({kode})"
        yield waktu(ev["stageTimestamp"]), "apiserver", teks


def dari_gateway(folder, file):
    for e in baris_json(os.path.join(folder, "02b-gateway-audit-pvc.jsonl")):
        if e.get("file") == file:
            hasil = e.get("result") or e.get("reason", "")
            yield waktu(e["timestamp"]), "gateway", f"{e['user']} {e['action']} {e['decision']}: {hasil}"


def dari_storage(folder, file):
    for nama, label in (("03-storage-primary.log", "storage-primary"), ("04-storage-backup.log", "storage-backup")):
        path = os.path.join(folder, nama)
        if not os.path.exists(path):
            continue
        with open(path, encoding="utf-8", errors="replace") as f:
            for baris in f:
                stempel, _, pesan = baris.strip().partition(" ")
                if file in pesan or "INTEGRITY" in pesan:
                    try:
                        yield waktu(stempel), label, pesan
                    except ValueError:
                        continue


def dari_detect(akun, file):
    for a in baris_json(os.path.join(REPO, "evidence", "alerts.jsonl")):
        if akun in a["pesan"] or file in a["pesan"] or "storage" in a["pesan"]:
            yield (waktu(a["terdeteksi"]), "detect",
                   f"ALERT {a['level']}: {a['pesan']} (kejadian {waktu(a['kejadian']):%H:%M:%S}, +{a['jeda_detik']:g} dtk)")


def main():
    p = argparse.ArgumentParser(description="Timeline insiden dari folder bukti")
    p.add_argument("folder", nargs="?", help="folder hasil scripts/evidence.py (default: yang terbaru)")
    p.add_argument("--akun", default="sa-debug", help="akun yang dicurigai")
    p.add_argument("--file", default="laporan-gaji-q4.txt", help="file yang diselidiki")
    p.add_argument("--sejak", default="00:00", help="jam mulai (HH:MM) pada tanggal folder bukti")
    p.add_argument("--sampai", default="", help="jam akhir (HH:MM:SS) pada tanggal folder bukti")
    p.add_argument("--tanpa-alert", action="store_true", help="jangan ikutkan evidence/alerts.jsonl")
    a = p.parse_args()

    if a.folder:
        folder = os.path.abspath(a.folder.rstrip("/\\"))
    else:
        induk = os.path.join(REPO, "evidence")
        semua = sorted(d for d in os.listdir(induk) if re.match(r"^\d{8}-\d{6}$", d))
        if not semua:
            sys.exit("belum ada folder bukti di evidence/")
        folder = os.path.join(induk, semua[-1])
    tanggal = datetime.strptime(os.path.basename(folder)[:8], "%Y%m%d").date()

    def batas(jam, akhir):
        if not jam:
            return datetime.max.replace(tzinfo=timezone.utc) if akhir else datetime.min.replace(tzinfo=timezone.utc)
        bagian = [int(x) for x in jam.split(":")] + [0, 0]
        return datetime(tanggal.year, tanggal.month, tanggal.day, *bagian[:3]).astimezone()

    mulai, akhir = batas(a.sejak, False), batas(a.sampai, True)
    kejadian = list(dari_apiserver(folder, a.akun)) + list(dari_gateway(folder, a.file)) + \
        list(dari_storage(folder, a.file)) + ([] if a.tanpa_alert else list(dari_detect(a.akun, a.file)))
    kejadian = sorted((k for k in kejadian if mulai <= k[0] <= akhir), key=lambda k: k[0])

    print(f"Timeline insiden dari {os.path.relpath(folder, REPO)} (akun {a.akun}, file {a.file}, "
          f"zona waktu {datetime.now().astimezone():%z})\n")
    for t, sumber, teks in kejadian:
        print(f"{t:%H:%M:%S}  {sumber:<16} {ringkas(teks)}")
    print(f"\n{len(kejadian)} kejadian.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
