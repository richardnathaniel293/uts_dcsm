"""Runbook pemulihan (U-10): periksa dan pulihkan file dari Storage Backup ke Storage Primary.

Integritas setiap file diperiksa dengan cara yang sama seperti storage saat Get: SHA-256 isi file
dibandingkan dengan SHA-256 di metadata. Backup hanya dipakai sebagai sumber kalau isinya cocok
dengan metadatanya sendiri. Penulisan ke primary memakai file sementara di /data lalu rename,
jadi storage tidak pernah melayani file yang setengah tertulis.

Pemakaian (dari root repo):
    python scripts/pulihkan.py --cek                          # bandingkan semua file
    python scripts/pulihkan.py --cek laporan-gaji-q4.txt      # + baris yang berubah di file itu
    python scripts/pulihkan.py laporan-gaji-q4.txt            # salin file + metadata dari backup
"""
import argparse
import base64
import difflib
import json
import re
import subprocess
import sys

NS = "securedfs"
PRIMARY, BACKUP = "storage-primary-0", "storage-backup-0"
NAMA_AMAN = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]*$")

# Dijalankan di dalam container storage (python sudah ada di image). Keluarannya JSON.
BACA = r'''
import base64, hashlib, json, os, sys
ambil, hasil = set(sys.argv[1:]), {}
def isi(p):
    with open(p, "rb") as f:
        return f.read()
for m in sorted(os.listdir("/data/meta")):
    if not m.endswith(".meta.json"):
        continue
    nama, pm, pf = m[:-10], os.path.join("/data/meta", m), os.path.join("/data/files", m[:-10])
    data = isi(pf) if os.path.isfile(pf) else None
    e = {"meta": json.loads(isi(pm)), "sha": hashlib.sha256(data).hexdigest() if data is not None else None}
    if nama in ambil and data is not None:
        e["isi"], e["meta_mentah"] = base64.b64encode(data).decode(), base64.b64encode(isi(pm)).decode()
    hasil[nama] = e
for f in sorted(os.listdir("/data/files")):
    if f not in hasil:
        hasil[f] = {"meta": None, "sha": hashlib.sha256(isi(os.path.join("/data/files", f))).hexdigest()}
print(json.dumps(hasil))
'''

TULIS = r'''
import base64, hashlib, json, os, sys
d = json.load(sys.stdin)
for folder, b64, akhiran in (("/data/files", d["isi"], ""), ("/data/meta", d["meta_mentah"], ".meta.json")):
    sementara = os.path.join("/data", ".pulih-" + d["nama"] + akhiran)
    with open(sementara, "wb") as f:
        f.write(base64.b64decode(b64))
        f.flush()
        os.fsync(f.fileno())
    os.replace(sementara, os.path.join(folder, d["nama"] + akhiran))
with open(os.path.join("/data/files", d["nama"]), "rb") as f:
    sha = hashlib.sha256(f.read()).hexdigest()
with open(os.path.join("/data/meta", d["nama"] + ".meta.json")) as f:
    print(json.dumps({"sha": sha, "meta_sha": json.load(f)["sha256"]}))
'''


def kubectl(cluster, args, masukan=None):
    p = subprocess.run(["kubectl", "--context", f"kind-{cluster}", "-n", NS] + args,
                       input=masukan, capture_output=True)
    if p.returncode != 0:
        sys.exit(f"kubectl {' '.join(args[:3])} gagal: {p.stderr.decode(errors='replace').strip()}")
    return p.stdout


def baca(cluster, pod, ambil=()):
    return json.loads(kubectl(cluster, ["exec", pod, "--", "python", "-c", BACA, *ambil]))


def status(e):
    if e is None:
        return "TIDAK ADA"
    if e["meta"] is None:
        return "TANPA META"
    if e["sha"] is None:
        return "FILE HILANG"
    return "UTUH" if e["sha"] == e["meta"]["sha256"] else "RUSAK"


def pendek(h):
    return h[:16] if h else "-"


def cek(a):
    beda = [a.file] if a.file else []
    p, b = baca(a.cluster, PRIMARY, beda), baca(a.cluster, BACKUP, beda)
    print(f"Pemeriksaan SHA-256 isi file vs metadata di {PRIMARY} dan {BACKUP}\n")
    print(f"{'Nama file':<24}{'Primary':<13}{'Backup':<13}{'SHA-256 primary':<18}{'SHA-256 backup':<18}SHA-256 metadata")
    rusak = 0
    for nama in sorted(set(p) | set(b)):
        ep, eb = p.get(nama), b.get(nama)
        meta = (eb or ep or {}).get("meta") or {}
        sp, sb = status(ep), status(eb)
        rusak += (sp != "UTUH") + (sb != "UTUH")
        print(f"{nama:<24}{sp:<13}{sb:<13}{pendek(ep and ep['sha']):<18}{pendek(eb and eb['sha']):<18}"
              f"{pendek(meta.get('sha256'))}")
    for nama in beda:
        if nama in p and nama in b and "isi" in p[nama] and "isi" in b[nama]:
            lama = base64.b64decode(b[nama]["isi"]).decode(errors="replace").splitlines()
            baru = base64.b64decode(p[nama]["isi"]).decode(errors="replace").splitlines()
            print(f"\nBaris yang berbeda di {nama} (--- backup, +++ primary):")
            for baris in difflib.unified_diff(lama, baru, "backup", "primary", n=0, lineterm=""):
                if not baris.startswith("@@"):
                    print(f"  {baris}")
    print(f"\nHasil: {rusak} salinan bermasalah." if rusak else "\nHasil: semua salinan utuh.")
    return 1 if rusak else 0


def pulihkan(a):
    nama = a.file
    if not NAMA_AMAN.match(nama):
        sys.exit(f"nama file tidak valid: {nama}")
    b = baca(a.cluster, BACKUP, [nama]).get(nama)
    if status(b) != "UTUH":
        sys.exit(f"Backup untuk {nama} berstatus {status(b)}, tidak bisa dipakai sebagai sumber pemulihan.")
    p = baca(a.cluster, PRIMARY).get(nama)
    print(f"Pemulihan {nama}: sumber {BACKUP}, tujuan {PRIMARY}")
    print(f"  backup  : {status(b):<10} isi {pendek(b['sha'])}  metadata {pendek(b['meta']['sha256'])}")
    print(f"  primary : {status(p):<10} isi {pendek(p and p['sha'])}  "
          f"metadata {pendek(p and p['meta'] and p['meta']['sha256'])}  (sebelum)")
    if status(p) == "UTUH" and p["sha"] == b["sha"] and p["meta"] == b["meta"]:
        print("Primary sudah sama dengan backup, tidak ada yang ditulis.")
        return 0
    data = json.dumps({"nama": nama, "isi": b["isi"], "meta_mentah": b["meta_mentah"]}).encode()
    hasil = json.loads(kubectl(a.cluster, ["exec", "-i", PRIMARY, "--", "python", "-c", TULIS], data))
    print(f"  primary : {'UTUH' if hasil['sha'] == hasil['meta_sha'] else 'RUSAK':<10} isi {pendek(hasil['sha'])}  "
          f"metadata {pendek(hasil['meta_sha'])}  (sesudah)")
    if hasil["sha"] == hasil["meta_sha"] == b["sha"]:
        print(f"HASIL: PULIH, SHA-256 primary = backup = metadata ({b['sha']})")
        return 0
    print("HASIL: GAGAL, SHA-256 primary belum sama dengan backup")
    return 1


def main():
    p = argparse.ArgumentParser(description="Periksa dan pulihkan file SecureDFS dari backup ke primary")
    p.add_argument("file", nargs="?", help="file yang dipulihkan (atau, dengan --cek, ditampilkan bedanya)")
    p.add_argument("--cek", action="store_true", help="hanya bandingkan, tidak menulis apa pun")
    p.add_argument("--cluster", default="dcsm-uas")
    a = p.parse_args()
    if a.cek:
        return cek(a)
    if not a.file:
        p.error("sebutkan file yang dipulihkan, atau pakai --cek")
    return pulihkan(a)


if __name__ == "__main__":
    sys.exit(main())
