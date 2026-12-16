"""K-03: pemeriksa kredensial sebelum deploy.

Memeriksa file di repo (yang ter-track atau belum di-ignore), manifest, dan isi image
supaya private key, Secret, token, atau password tidak ikut tersimpan di git maupun image.

Pemakaian:
    python scripts/scan_kredensial.py                      # periksa repo
    python scripts/scan_kredensial.py FOLDER_ATAU_FILE ...  # periksa path tertentu
    python scripts/scan_kredensial.py --image securedfs-gateway:1.1

Exit code 0 = lolos, 1 = ada temuan (dipakai skrip deploy sebagai gerbang).
"""
import os
import re
import subprocess
import sys

REPO = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
MAX_SIZE = 2 * 1024 * 1024
EXT_TERLARANG = (".key", ".pem", ".p12", ".pfx", ".jks", ".kubeconfig")
NAMA_TERLARANG = ("kubeconfig", ".env", "id_rsa", "id_ed25519")

ATURAN = [
    ("PRIVATE KEY", re.compile(r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----")),
    ("TOKEN JWT/ServiceAccount", re.compile(r"eyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}")),
    ("TOKEN GitHub", re.compile(r"\bgh[pousr]_[A-Za-z0-9]{30,}")),
    ("ACCESS KEY AWS", re.compile(r"\bAKIA[0-9A-Z]{16}\b")),
    ("PASSWORD plaintext", re.compile(r"(?i)\b(password|passwd|pwd)[ \t]*[:=][ \t]*[\"']?[^\s\"'#{}]{4,}")),
]
SECRET_YAML = re.compile(r"^kind:\s*Secret\s*$", re.M)
DATA_YAML = re.compile(r"^(data|stringData):", re.M)
ENV_INLINE = re.compile(
    r"-\s*name:\s*([A-Z0-9_]*(PASSWORD|PASSWD|SECRET|TOKEN|API_?KEY|PRIVATE_?KEY)[A-Z0-9_]*)\s*\n\s*value:", re.I)


def samarkan(teks):
    teks = teks.strip()
    return teks[:18] + "..." if len(teks) > 18 else teks


def daftar_file(path):
    """File di bawah path. Kalau path adalah repo git, pakai daftar git (ter-track + belum di-ignore)."""
    if os.path.isfile(path):
        return [path]
    git = subprocess.run(["git", "-C", path, "ls-files", "-co", "--exclude-standard"],
                         capture_output=True, text=True, encoding="utf-8", errors="replace")
    if git.returncode == 0 and git.stdout.strip():
        return [os.path.join(path, f) for f in git.stdout.splitlines() if f.strip()]
    hasil = []
    for akar, folder, files in os.walk(path):
        folder[:] = [d for d in folder if d not in (".git", "__pycache__")]
        hasil += [os.path.join(akar, f) for f in files]
    return hasil


def periksa_file(path, dasar):
    temuan = []
    nama = os.path.basename(path).lower()
    relatif = os.path.relpath(path, dasar)
    if nama.endswith(EXT_TERLARANG) or nama in NAMA_TERLARANG:
        temuan.append((relatif, 0, "FILE KREDENSIAL", nama))
    try:
        if os.path.getsize(path) > MAX_SIZE:
            return temuan
        with open(path, "rb") as f:
            data = f.read()
    except OSError:
        return temuan
    if b"\0" in data[:4096]:
        return temuan
    teks = data.decode("utf-8", errors="replace")
    for nomor, baris in enumerate(teks.splitlines(), 1):
        for label, pola in ATURAN:
            m = pola.search(baris)
            if m:
                temuan.append((relatif, nomor, label, samarkan(m.group(0))))
    if nama.endswith((".yaml", ".yml")):
        for dokumen in re.split(r"^---\s*$", teks, flags=re.M):
            if SECRET_YAML.search(dokumen) and DATA_YAML.search(dokumen):
                temuan.append((relatif, 0, "MANIFEST SECRET", "kind: Secret berisi data"))
        for m in ENV_INLINE.finditer(teks):
            nomor = teks.count("\n", 0, m.start()) + 1
            temuan.append((relatif, nomor, "ENV INLINE", f"{m.group(1)} ditulis langsung di manifest"))
    return temuan


def periksa_image(image):
    perintah = ("grep -rlE -- '-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----' /app /home /root 2>/dev/null; "
                "find /app /home /root -type f \\( -name '*.key' -o -name '*.pem' -o -name '*.p12' "
                "-o -name '*.pfx' -o -name 'kubeconfig' -o -name '.env' \\) 2>/dev/null; true")
    proses = subprocess.run(["docker", "run", "--rm", "--user", "0", "--network", "none",
                             "--entrypoint", "sh", image, "-c", perintah],
                            capture_output=True, text=True, encoding="utf-8", errors="replace")
    if proses.returncode != 0:
        return [(image, 0, "GAGAL MEMERIKSA IMAGE", proses.stderr.strip()[:80])]
    return [(f"{image}:{f}", 0, "KREDENSIAL DI IMAGE", f) for f in sorted(set(proses.stdout.split()))]


def main(argv):
    images, paths = [], []
    i = 0
    while i < len(argv):
        if argv[i] == "--image" and i + 1 < len(argv):
            images.append(argv[i + 1])
            i += 2
        else:
            paths.append(argv[i])
            i += 1
    if not paths and not images:
        paths = [REPO]

    temuan, jumlah_file = [], 0
    for path in paths:
        dasar = path if os.path.isdir(path) else os.path.dirname(path)
        for f in daftar_file(path):
            jumlah_file += 1
            temuan += periksa_file(f, dasar)
    for image in images:
        temuan += periksa_image(image)

    sasaran = ", ".join(paths + [f"image {i}" for i in images])
    print(f"Scan kredensial: {jumlah_file} file, {len(images)} image ({sasaran})")
    for lokasi, baris, label, cuplikan in temuan:
        posisi = f"{lokasi}:{baris}" if baris else lokasi
        print(f"  [TEMUAN] {label:<24} {posisi}  ->  {cuplikan}")
    if temuan:
        print(f"HASIL: GAGAL, {len(temuan)} temuan. Hapus kredensial dari repo/image sebelum deploy.")
        return 1
    print("HASIL: LOLOS, tidak ada kredensial yang tertinggal.")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
