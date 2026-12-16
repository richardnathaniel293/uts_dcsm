# Secure Distributed File Storage di Kubernetes — Project UAS DCSM

Kelompok:
- Richard Nathaniel Gunadi (160423079)
- Clarence Damario Halim (160423044)

Sistem Secure Distributed File Storage dari UTS dipindahkan ke cluster Kubernetes lokal **kind** bernama `dcsm-uas`,
dengan 1 control-plane dan 2 worker. Logika aplikasinya tetap sama dengan UTS:

- API Gateway gRPC dengan mTLS, RBAC, Bell-LaPadula, dan audit log JSON
- Storage Primary dan Storage Backup dengan cek SHA-256 dan replikasi

Di atasnya dipasang kontrol keamanan K-01 sampai K-06, ditambah dua bonus: B-01 (mTLS antar pod) dan B-02 (scan
image dengan Trivy). Desain dan threat model ada di D1. Laporan insiden U-10 ada di D3. Prosedur penanganan
insiden ada di [docs/RUNBOOK-INSIDEN.md](docs/RUNBOOK-INSIDEN.md).

## Arsitektur

```
Laptop (client/cli.py, tests/)
   |  gRPC + mTLS ke 127.0.0.1:443, SNI gateway.securedfs.local
   v
Traefik (namespace traefik): IngressRouteTCP, TLS passthrough
   |
   v  namespace securedfs: Pod Security restricted, NetworkPolicy default-deny
gateway (Deployment) --mTLS--> storage-primary-0 (StatefulSet + PVC) --mTLS, replikasi--> storage-backup-0 (StatefulSet + PVC)
   |                                                                                          ^
   +----------------------------- mTLS, baca kalau Primary mati ------------------------------+
```

Traefik tidak membuka TLS, jadi sertifikat klien tetap diperiksa langsung oleh gateway, dan identitas user
diambil dari CN sertifikat. Storage Primary dan Storage Backup selalu ditempatkan di worker yang berbeda
(podAntiAffinity). Audit kube-apiserver ditulis ke node control-plane, di luar pod aplikasi.

## Isi repository

| Path | Isi |
|---|---|
| `k8s/kind-cluster.yaml`, `k8s/audit-policy.yaml` | Cluster kind (port 443 untuk Ingress, audit log kube-apiserver) dan audit policy |
| `k8s/namespace.yaml`, `k8s/rbac.yaml`, `k8s/networkpolicy.yaml` | Namespace dengan Pod Security restricted, RBAC, NetworkPolicy |
| `k8s/storage-primary.yaml`, `k8s/storage-backup.yaml`, `k8s/gateway.yaml` | Workload aplikasi, Service, ServiceAccount, PVC |
| `k8s/traefik-crds.yaml`, `k8s/traefik.yaml` | Traefik dan IngressRouteTCP |
| `scripts/deploy.ps1` | Build, scan, dan deploy semuanya dengan satu perintah |
| `scripts/scan_kredensial.py` | K-03: mencari private key, token, atau password di repo, manifest, atau image |
| `scripts/scan-image.ps1` | B-02: scan image dengan Trivy, gagal kalau ada CVE CRITICAL |
| `scripts/detect.py`, `scripts/evidence.py` | K-05: deteksi dari tiga sumber log dan pengumpul bukti |
| `scripts/timeline.py`, `scripts/pulihkan.py` | Timeline insiden dan pemulihan file dari Backup ke Primary |
| `tests/uji_k8s.py` | Uji otomatis U-01 sampai U-12 (U-10 dijalankan terpisah) |
| `tests/insiden_u10.py`, `tests/insiden-sa-debug.yaml` | Latihan insiden U-10 |
| `tests/pod-liar.yaml` | Pod tanpa izin NetworkPolicy untuk U-04 |
| `tests/run_tests.py` | Uji TC-01 sampai TC-04 versi UTS (docker compose) |
| `docs/RUNBOOK-INSIDEN.md` | Runbook penanganan insiden |
| `gateway/`, `storage/`, `client/` | Kode aplikasi dan Dockerfile |
| `proto/` | `securedfs.proto` dan `gen.sh` untuk membuat stub gRPC |
| `certs/gen_certs.sh` | Pembuat CA dan semua sertifikat (hasilnya tidak di-commit) |
| `config/users.json` | Role dan clearance user, dimuat ke cluster sebagai ConfigMap |
| `samples/` | File contoh untuk diunggah |
| `docker-compose.yml` | Cara menjalankan versi UTS tanpa Kubernetes |

## Prasyarat

- Windows 10/11 dengan PowerShell 5.1, karena skrip deploy ditulis untuk PowerShell
- Docker Desktop yang sedang berjalan
- kind v0.33.0 dan kubectl v1.34
- Python 3.11 atau lebih baru, dengan `pip install grpcio grpcio-tools protobuf`
- Git Bash (dari Git for Windows) untuk menjalankan `bash` dan `openssl`
- Port 443 di 127.0.0.1 belum dipakai program lain
- Koneksi internet saat pertama kali, untuk mengunduh image `kindest/node`, `python:3.11-slim`, `traefik`, dan
  `aquasec/trivy`

Versi yang kami pakai: Docker 29.4.3, kind v0.33.0, kubectl v1.34.1, node image kindest/node v1.34.11, Traefik
v3.8.2, dan Trivy 0.77.0. Node image, Traefik, dan Trivy dipin sampai digest-nya.

## Menjalankan ulang dari nol

Semua perintah dijalankan dari root repository.

**1. Ambil kode**

```powershell
git clone https://github.com/richardnathaniel293/uts_dcsm.git
cd uts_dcsm
```

**2. Buat sertifikat dan stub gRPC** (di Git Bash)

```bash
bash certs/gen_certs.sh
bash proto/gen.sh
```

`gen_certs.sh` membuat CA lab, sertifikat gateway, storage-primary, storage-backup, dan user alice, bob, serta
charlie. Skrip ini juga membuat sertifikat mallory dari CA palsu, yang dipakai untuk pengujian. Semua hasilnya
ada di `certs/` dan di-gitignore. `gen.sh` membuat stub gRPC untuk CLI dan skrip uji. Image Docker membuat
stub-nya sendiri saat build.

**3. Deploy**

```powershell
powershell -ExecutionPolicy Bypass -File scripts\deploy.ps1
```

Urutan yang dijalankan skrip ini:

1. Cek prasyarat dan sertifikat.
2. K-03: scan kredensial di repo. Deploy berhenti kalau ada temuan.
3. Membuat cluster kind `dcsm-uas` dari `k8s/kind-cluster.yaml`. Langkah ini dilewati kalau cluster sudah ada.
4. Build image `securedfs-gateway:1.1` dan `securedfs-storage:1.1`.
5. B-02: scan kedua image dengan Trivy. Deploy berhenti kalau ada CVE CRITICAL.
6. Memuat image ke semua node dengan `kind load`, tanpa registry.
7. Membuat namespace, RBAC, Secret TLS, dan ConfigMap `users.json`. Secret dibuat dengan `kubectl create secret`,
   bukan dari file YAML.
8. Menerapkan NetworkPolicy, storage, gateway, lalu Traefik.
9. Menunggu semua pod siap, lalu menampilkan node, pod, Service, PVC, NetworkPolicy, dan IngressRouteTCP.

Waktu kami coba dari nol, deploy selesai dalam 89 detik. Kalau dijalankan lagi di cluster yang sudah ada, cluster
tidak dibuat ulang. Secret tetap dibuat ulang, dan pod di-restart supaya memakai image, Secret, dan ConfigMap
terbaru. Kalau membuat cluster secara manual dengan `kind create cluster`, jalankan dari root repository, karena
`kind-cluster.yaml` menunjuk `k8s/audit-policy.yaml` dengan path relatif.

**4. Pakai lewat Ingress**

```powershell
cd client
$env:GATEWAY_ADDR = "127.0.0.1:443"; $env:GATEWAY_SNI = "gateway.securedfs.local"; python cli.py alice
```

File hosts tidak perlu diubah, karena nama SNI dikirim lewat `GATEWAY_SNI`. User yang tersedia (dari
`config/users.json`):

| User | Role | Clearance |
|---|---|---|
| alice | admin | SECRET |
| bob | staff | CONFIDENTIAL |
| charlie | staff | PUBLIC |

## Pengujian

```powershell
python tests/uji_k8s.py              # semua uji
python tests/uji_k8s.py U-04 U-09    # uji tertentu
```

| ID | Kontrol | Langkah | Ekspektasi |
|---|---|---|---|
| U-01 | K-04 | Cek status pod di namespace `securedfs` dan `traefik`, dan node tempat storage berjalan | Semua pod Ready, storage-primary-0 dan storage-backup-0 di worker yang berbeda |
| U-02 | K-01 | `kubectl auth can-i` sebagai sa-gateway, sa-storage-primary, dan sa-storage-backup untuk get secrets, list pods, dan create pods/exec | Semua `no` |
| U-03 | K-01 | `kubectl auth can-i` sebagai grup viewer dan deployer | Viewer hanya boleh list pods. Deployer boleh patch deployments, tetapi tidak boleh exec, membaca Secret, atau membuat RoleBinding |
| U-04 | K-02 | Jalankan `tests/pod-liar.yaml`, lalu coba konek ke storage-primary, storage-backup, dan gateway | Ketiganya gagal |
| U-05 | K-02 | Uji koneksi dari gateway, storage-primary, dan storage-backup | Gateway ke kedua storage dan primary ke backup tersambung, backup ke primary ditolak |
| U-06 | K-04 | `kubectl apply --dry-run=server` untuk pod root (runAsUser 0) dan pod privileged | Keduanya ditolak Pod Security restricted |
| U-07 | K-03 | Scan kredensial pada manifest Secret yang disisipi private key, lalu pada repo | Manifest: exit 1 dengan temuan. Repo: exit 0 |
| U-08 | K-06 | TC-01 sampai TC-04 UTS lewat Ingress: upload alice, charlie membaca file SECRET, file di primary diubah langsung di disk, koneksi dengan berbagai sertifikat | Upload tereplikasi dan audit ALLOW. charlie DENY (no read-up). INTEGRITY ERROR, lalu pulih setelah upload ulang. Hanya sertifikat alice yang diterima |
| U-09 | K-06 | Hapus pod storage-primary-0, lalu download berulang | Dilayani BACKUP dengan SHA-256 cocok, lalu PRIMARY lagi dengan data di PVC utuh |
| U-10 | K-05 | Latihan insiden, lihat bagian berikut | Terdeteksi dalam waktu kurang dari 1 menit, akses dicabut, file pulih dengan SHA-256 valid |
| U-11 | B-01 | Port-forward langsung ke storage-primary, lalu panggil tanpa TLS, TLS tanpa sertifikat, dengan sertifikat mallory, alice, dan gateway | Hanya sertifikat gateway yang diterima |
| U-12 | B-02 | Jalankan `scan-image.ps1` untuk image aplikasi dan image pembanding `redis:7.4` | Image aplikasi lolos dan laporannya tersimpan di `reports/`. Image pembanding gagal karena ada CVE CRITICAL |

Untuk U-12, unduh dulu image pembandingnya dengan `docker pull redis:7.4`. Tanpa image itu, bagian pembanding
dilewati.

## Deteksi dan latihan insiden (K-05, U-10)

```powershell
python scripts/detect.py                         # pantau terus, Ctrl+C untuk berhenti
python scripts/detect.py --sekali --sejak 30     # periksa kejadian 30 menit terakhir, sekali saja
python scripts/evidence.py --alasan "catatan" --dengan-hash   # salin bukti secara manual
```

`detect.py` membaca audit kube-apiserver, audit gateway, log storage, dan Event setiap 3 detik. Semua alert
disimpan di `evidence/alerts.jsonl`. Alert KRITIS pertama otomatis menyalin bukti ke `evidence/<waktu>/` beserta
`SHA256SUMS.txt`. Folder `evidence/` di-gitignore.

Latihan insiden U-10 dipicu dengan langkah berikut. Jalankan `detect.py` di terminal lain sebelum langkah kedua.

```powershell
python tests/insiden_u10.py siapkan      # alice mengunggah laporan-gaji-q4.txt (SECRET)
python tests/insiden_u10.py akun-debug   # miskonfigurasi: sa-debug dengan pods/exec, token 720 jam "bocor"
python tests/insiden_u10.py serang       # exec ke storage-primary-0, membaca dan mengubah file SECRET
python tests/insiden_u10.py unduh        # download alice gagal dengan INTEGRITY ERROR
```

Penanganannya mengikuti [runbook](docs/RUNBOOK-INSIDEN.md), dengan context `kind-dcsm-uas`:

```powershell
kubectl -n securedfs delete rolebinding sa-debug-exec
kubectl -n securedfs delete serviceaccount sa-debug
python tests/insiden_u10.py cek-token    # harus Unauthorized
python scripts/evidence.py --alasan "exec sa-debug ke storage-primary-0" --dengan-hash
python scripts/timeline.py --sejak HH:MM
python scripts/pulihkan.py --cek laporan-gaji-q4.txt
python scripts/pulihkan.py laporan-gaji-q4.txt
python tests/insiden_u10.py unduh        # harus OK dengan SHA-256 cocok
kubectl -n securedfs delete role sa-debug-exec
python tests/insiden_u10.py bersihkan
```

Token latihan disimpan di `%TEMP%\securedfs-insiden\`, di luar repository, supaya tidak mungkin ikut ter-commit.

## Kontrol keamanan

| Kontrol | Implementasi | File | Uji |
|---|---|---|---|
| K-01 RBAC least privilege | ServiceAccount aplikasi tanpa RoleBinding dan tanpa token ter-mount. Role `securedfs-deployer` dan `securedfs-viewer` tanpa exec dan tanpa akses baca Secret | `k8s/rbac.yaml` | U-02, U-03 |
| K-02 NetworkPolicy | Default-deny ingress dan egress. Yang dibuka hanya DNS, Traefik ke gateway:50051, gateway ke primary:50061 dan backup:50062, serta primary ke backup:50062 | `k8s/networkpolicy.yaml` | U-04, U-05 |
| K-03 Secret dan kredensial | Sertifikat dibuat lokal dan di-gitignore. Secret dibuat dengan `kubectl create secret`, `ca.key` tidak masuk cluster, dan scan kredensial menjadi gerbang deploy | `certs/gen_certs.sh`, `scripts/deploy.ps1`, `scripts/scan_kredensial.py` | U-07 |
| K-04 Hardening | Pod Security restricted. Container non-root dengan root filesystem read-only, drop ALL, seccomp RuntimeDefault, requests/limits, dan probe | `k8s/namespace.yaml`, manifest workload, `k8s/traefik.yaml` | U-01, U-06 |
| K-05 Audit log dan deteksi | Audit kube-apiserver, audit gateway (stdout dan PVC), log storage, dan Event, dibaca oleh `detect.py` dan `evidence.py` | `k8s/audit-policy.yaml`, `scripts/detect.py`, `scripts/evidence.py` | U-10 |
| K-06 Integritas data | SHA-256 dicek klien dan storage, replikasi sync ke Backup untuk file SECRET dan CONFIDENTIAL, dan baca pindah ke Backup kalau Primary mati | `gateway/`, `storage/` (logika dari UTS) | U-08, U-09 |
| B-01 mTLS antar pod (bonus) | gRPC mTLS dari gateway ke storage dan dari primary ke backup, ditambah allowlist CN pemanggil | `gateway/server.py`, `storage/server.py` | U-11 |
| B-02 Scan image (bonus) | Trivy dijalankan sebelum image dimuat ke cluster, gagal kalau ada CVE CRITICAL, dan Dockerfile dibuat multi-stage | `scripts/scan-image.ps1`, `gateway/Dockerfile`, `storage/Dockerfile` | U-12 |

## Catatan keamanan repository

- Private key, sertifikat, dan kubeconfig tidak pernah di-commit (`certs/*`, `*.key`, dan `*.pem` ada di
  `.gitignore`), dan scan kredensial menjadi gerbang pertama deploy.
- Secret TLS dibuat dengan `kubectl create secret`, bukan `kubectl apply`, supaya private key tidak tersimpan di
  annotation `last-applied-configuration`.
- Sertifikat yang sempat ter-commit di UTS sudah dirotasi di commit `b97537d`, lalu untuk tahap final semua
  sertifikat dibuat ulang dengan CA baru.

## Membersihkan

```powershell
kind delete cluster --name dcsm-uas
```

Folder `reports/` (laporan Trivy) dan `evidence/` (bukti insiden) dibuat otomatis oleh skrip dan di-gitignore.

## Versi UTS (docker compose)

`docker-compose.yml` dan `tests/run_tests.py` adalah cara menjalankan dan menguji versi UTS tanpa Kubernetes. Di
mode ini mTLS antar service (B-01) tidak aktif, karena variabel lingkungannya tidak diset.