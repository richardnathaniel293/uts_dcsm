# Runbook Insiden: akun dengan hak `pods/exec` disalahgunakan (U-10)

Runbook ini dipakai kalau `scripts/detect.py` mengeluarkan alert **KRITIS** berikut:

- `exec ke pod ...` oleh akun yang bukan admin, misalnya `system:serviceaccount:securedfs:sa-debug`
- `percobaan baca Secret DITOLAK`, yaitu akun asing yang mencoba membaca Secret
- `INTEGRITY ERROR` dari `audit-gateway` atau `log-storage`, yaitu isi file tidak cocok dengan SHA-256 di metadata

Akun yang punya `pods/exec` bisa langsung masuk ke container storage. Jalur itu melewati semua kontrol
gateway (mTLS klien, RBAC, Bell-LaPadula), jadi penyerang bisa membaca dan mengubah file apa pun di `/data`.
Laporan latihan insiden ini ada di D3 (Incident Response Report).

Semua perintah dijalankan dari root repo memakai context `kind-dcsm-uas`.

## 0. Pemicu latihan (hanya untuk latihan U-10)

```powershell
python tests/insiden_u10.py siapkan      # kondisi normal: alice upload laporan-gaji-q4.txt (SECRET)
python scripts/detect.py                 # di terminal terpisah, biarkan jalan selama latihan
python tests/insiden_u10.py akun-debug   # miskonfigurasi sa-debug (pods/exec) + token 30 hari "bocor"
python tests/insiden_u10.py serang       # penyerang: lihat pod, coba baca Secret, exec, ubah file SECRET
```

Token bocor ditulis ke `%TEMP%\securedfs-insiden\`, di luar repo, supaya tidak pernah ikut ter-commit.

## 1. Deteksi dan konfirmasi dampak

1. Catat dari alert: **akun** yang dipakai, **pod** yang dimasuki, dan **waktu kejadian**.
2. Konfirmasi dampak dengan membaca file lewat jalur normal:
   ```powershell
   python tests/insiden_u10.py unduh     # atau download lewat client/cli.py
   ```
   Kalau file sudah diubah, storage menolak dengan `INTEGRITY ERROR`. Gateway sengaja tidak pindah ke
   Backup untuk kasus ini (failover hanya untuk `UNAVAILABLE`/`DEADLINE_EXCEEDED`), supaya file rusak tidak
   tertutupi diam-diam.
3. **Jangan hapus atau restart pod storage dulu.** Log stdout storage ikut hilang kalau pod dibuat ulang.

## 2. Penanggulangan: cabut akses akun

```powershell
kubectl -n securedfs get rolebinding -o wide                 # cari binding yang memberi hak ke akun itu
kubectl -n securedfs delete rolebinding sa-debug-exec        # hak exec langsung hilang
kubectl -n securedfs delete serviceaccount sa-debug          # semua token akun ini langsung tidak berlaku
python tests/insiden_u10.py cek-token                        # harus: error ... (Unauthorized)
```

Token ServiceAccount terikat ke UID akunnya. Setelah ServiceAccount dihapus, token itu ditolak walaupun
masa berlakunya belum habis. Kalau akunnya adalah akun aplikasi yang tidak boleh dihapus, hapus
RoleBinding-nya saja, lalu cek dengan
`kubectl auth can-i create pods/exec -n securedfs --as=system:serviceaccount:securedfs:<akun>` (harus `no`).

## 3. Amankan bukti sebelum mengubah apa pun

```powershell
python scripts/evidence.py --alasan "exec <akun> ke <pod>, file <nama> diubah" --dengan-hash
```

Folder `evidence/<waktu>/` berisi:

- salinan audit kube-apiserver, audit gateway (stdout dan PVC), dan log kedua storage
- event dan state namespace
- SHA-256 semua file di kedua storage
- `SHA256SUMS.txt`, supaya perubahan pada bukti bisa ketahuan

Alert KRITIS pertama sudah memicu satu salinan otomatis. Salinan kedua ini diambil setelah akses dicabut
dan sebelum file dipulihkan. Folder `evidence/` di-gitignore.

## 4. Analisis

```powershell
python scripts/timeline.py --sejak <HH:MM> --tanpa-alert    # timeline dari 3 sumber log (folder bukti terbaru)
python scripts/pulihkan.py --cek <nama-file>                # status SHA-256 primary/backup + baris yang berubah
```

Pertanyaan yang harus terjawab:

| Pertanyaan | Dari mana |
|---|---|
| Perintah apa saja yang dijalankan penyerang? | `timeline.py`, perintah exec dibaca dari `requestURI` audit |
| Pod mana yang dimasuki? | `timeline.py` / alert `exec ke pod` |
| File mana yang diubah, dan apakah Backup masih utuh? | `pulihkan.py --cek` |
| Apakah Secret ikut terbaca? | audit `secrets` (kode 200 = terbaca, 403 = ditolak) |

Tindakan tambahan sesuai hasil analisis:

- **Private key mTLS di pod yang dimasuki.** Setiap pod menyimpan private key-nya di `/run/secrets`
  (Secret `gateway-tls`, `storage-primary-tls`, atau `storage-backup-tls`). Perintah exec satu kali
  tercatat lengkap di `requestURI` audit, tapi perintah di dalam shell interaktif (`kubectl exec -it ... sh`)
  tidak. Jadi kalau exec-nya shell interaktif, atau terlihat membaca `/run/secrets`, anggap key itu bocor.
  Buat ulang sertifikat dengan `certs/gen_certs.sh`. Skrip ini juga membuat CA baru, jadi sertifikat klien
  alice/bob/charlie ikut diganti. Lalu jalankan `scripts/deploy.ps1`, yang membuat ulang ketiga Secret
  dengan `kubectl create secret` dan me-restart pod.
- **Secret berhasil terbaca (kode 200)**: rotasi isi Secret tersebut.
- **Backup juga rusak**: jangan pakai `pulihkan.py`. Minta pemilik file mengunggah ulang file aslinya lewat
  gateway. Upload hanya diterima kalau SHA-256 dari klien cocok.

## 5. Pemulihan

```powershell
python scripts/pulihkan.py <nama-file>       # salin file + metadata dari Backup (hanya kalau Backup UTUH)
python tests/insiden_u10.py unduh            # download harus OK, dilayani PRIMARY, SHA-256 cocok
python scripts/pulihkan.py --cek             # semua salinan harus UTUH
```

`pulihkan.py` menulis lewat file sementara lalu rename, jadi storage tidak pernah melayani file setengah
tertulis. Exec yang dilakukan admin saat pemulihan tetap tercatat di audit dan muncul sebagai PERINGATAN
di `detect.py`.

## 6. Pembersihan dan penutupan

```powershell
kubectl -n securedfs delete role sa-debug-exec
kubectl -n securedfs get serviceaccount,role,rolebinding     # hanya akun aplikasi + Role deployer/viewer
python tests/insiden_u10.py bersihkan                        # latihan saja: hapus kubeconfig bocor
python scripts/evidence.py --alasan "bukti akhir setelah pemulihan" --dengan-hash
```

Tutup insiden dengan laporan berisi timeline, bukti log, analisis dampak, tindakan, dan rekomendasi (D3).
