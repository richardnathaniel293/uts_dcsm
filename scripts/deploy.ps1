param(
    [string]$NamaCluster = "dcsm-uas",
    [string]$KonfigKind = "k8s/kind-cluster.yaml"
)

$ctx = "kind-$NamaCluster"
$repo = Split-Path -Parent $PSScriptRoot
$mulai = Get-Date
$tag = "1.1"
$traefikImage = "traefik:v3.8.2"
$traefikDigest = "sha256:941d9c397e4e3a22376d0c7d188c441375f42ff6314330a67ab9ea5a21c32968"

function Assert-Berhasil([string]$langkah) {
    if ($LASTEXITCODE -ne 0) {
        throw "GAGAL di langkah: $langkah (exit code $LASTEXITCODE)"
    }
}

function Write-Langkah([string]$teks) {
    Write-Host ""
    Write-Host "==> $teks" -ForegroundColor Cyan
}

# Secret selalu dibuat ulang dengan kubectl create (bukan apply), supaya private key
# tidak ikut tersimpan di annotation last-applied-configuration.
function New-SecretTls([string]$nama, [string[]]$file) {
    kubectl --context $ctx -n securedfs delete secret $nama --ignore-not-found | Out-Null
    $argumen = @("--context", $ctx, "-n", "securedfs", "create", "secret", "generic", $nama)
    foreach ($f in $file) { $argumen += "--from-file=certs/$f" }
    kubectl @argumen
    Assert-Berhasil "secret $nama"
}

Push-Location $repo
try {
    Write-Langkah "Cek prasyarat"
    foreach ($alat in "docker", "kind", "kubectl", "python") {
        if (-not (Get-Command $alat -ErrorAction SilentlyContinue)) {
            throw "$alat belum terpasang"
        }
    }
    docker info --format "{{.ServerVersion}}" | Out-Null
    Assert-Berhasil "Docker Desktop belum jalan"
    $wajib = "ca.crt", "gateway.crt", "gateway.key", "storage-primary.crt", "storage-primary.key",
             "storage-backup.crt", "storage-backup.key"
    foreach ($file in $wajib) {
        if (-not (Test-Path "certs/$file")) {
            throw "certs/$file tidak ada. Buat sertifikat dulu dengan: bash certs/gen_certs.sh"
        }
    }
    if (-not (Test-Path "config/users.json")) { throw "config/users.json tidak ada" }

    Write-Langkah "K-03: scan kredensial di repo (gerbang sebelum deploy)"
    python scripts/scan_kredensial.py
    Assert-Berhasil "scan kredensial menemukan kredensial di repo"

    Write-Langkah "Cluster kind $NamaCluster"
    $daftarCluster = kind get clusters 2>$null
    if ($daftarCluster -contains $NamaCluster) {
        Write-Host "Cluster sudah ada, tidak dibuat ulang"
    }
    else {
        kind create cluster --name $NamaCluster --config $KonfigKind
        Assert-Berhasil "kind create cluster"
    }
    kubectl --context $ctx wait --for=condition=Ready nodes --all --timeout=180s
    Assert-Berhasil "menunggu node Ready"

    Write-Langkah "Build image $tag"
    docker build -f gateway/Dockerfile -t "securedfs-gateway:$tag" .
    Assert-Berhasil "build gateway"
    docker build -f storage/Dockerfile -t "securedfs-storage:$tag" .
    Assert-Berhasil "build storage"

    Write-Langkah "B-02: scan image dengan Trivy (gagal kalau ada CVE CRITICAL)"
    & "$PSScriptRoot\scan-image.ps1" -Images "securedfs-gateway:$tag", "securedfs-storage:$tag"
    Assert-Berhasil "scan Trivy menemukan CVE CRITICAL"

    Write-Langkah "Muat image ke semua node"
    kind load docker-image "securedfs-gateway:$tag" "securedfs-storage:$tag" --name $NamaCluster
    Assert-Berhasil "kind load"
    docker image inspect $traefikImage 2>$null | Out-Null
    if ($LASTEXITCODE -ne 0) {
        docker pull $traefikImage
        Assert-Berhasil "pull Traefik"
    }
    $digest = docker image inspect $traefikImage --format "{{json .RepoDigests}}"
    if ($digest -notmatch $traefikDigest) { throw "digest $traefikImage tidak sama dengan yang dipin" }
    # Image Traefik multi-arch: simpan versi amd64 saja lalu muat sebagai arsip
    $arsip = Join-Path $env:TEMP "securedfs-traefik.tar"
    docker save --platform linux/amd64 -o $arsip $traefikImage
    Assert-Berhasil "docker save Traefik"
    kind load image-archive $arsip --name $NamaCluster
    Assert-Berhasil "kind load Traefik"
    Remove-Item $arsip

    Write-Langkah "Namespace, RBAC, Secret, ConfigMap"
    $sudahAda = kubectl --context $ctx -n securedfs get deployment gateway --ignore-not-found -o name 2>$null
    kubectl --context $ctx apply -f k8s/namespace.yaml -f k8s/rbac.yaml
    Assert-Berhasil "namespace dan RBAC"
    New-SecretTls "gateway-tls" @("ca.crt", "gateway.crt", "gateway.key")
    New-SecretTls "storage-primary-tls" @("ca.crt", "storage-primary.crt", "storage-primary.key")
    New-SecretTls "storage-backup-tls" @("ca.crt", "storage-backup.crt", "storage-backup.key")
    kubectl --context $ctx -n securedfs delete configmap gateway-users --ignore-not-found | Out-Null
    kubectl --context $ctx -n securedfs create configmap gateway-users --from-file=config/users.json
    Assert-Berhasil "configmap gateway-users"

    Write-Langkah "NetworkPolicy, storage, gateway"
    kubectl --context $ctx apply -f k8s/networkpolicy.yaml -f k8s/storage-primary.yaml -f k8s/storage-backup.yaml -f k8s/gateway.yaml
    Assert-Berhasil "apply workload"

    Write-Langkah "Ingress Traefik (IngressRouteTCP, TLS passthrough)"
    kubectl --context $ctx apply --server-side -f k8s/traefik-crds.yaml | Out-Null
    Assert-Berhasil "CRD Traefik"
    kubectl --context $ctx wait --for=condition=Established crd/ingressroutetcps.traefik.io --timeout=60s
    Assert-Berhasil "menunggu CRD Traefik"
    kubectl --context $ctx apply -f k8s/traefik.yaml
    Assert-Berhasil "apply Traefik"

    if ($sudahAda) {
        Write-Langkah "Restart pod supaya memakai image, Secret, dan ConfigMap terbaru"
        kubectl --context $ctx -n securedfs rollout restart statefulset/storage-primary statefulset/storage-backup deployment/gateway
        Assert-Berhasil "rollout restart"
    }

    Write-Langkah "Menunggu semua pod siap"
    foreach ($workload in "statefulset/storage-primary", "statefulset/storage-backup", "deployment/gateway") {
        kubectl --context $ctx -n securedfs rollout status $workload --timeout=180s
        Assert-Berhasil "rollout $workload"
    }
    kubectl --context $ctx -n traefik rollout status deployment/traefik --timeout=180s
    Assert-Berhasil "rollout traefik"

    Write-Langkah "Hasil"
    kubectl --context $ctx get nodes -o wide
    kubectl --context $ctx get pods -n securedfs -o wide
    kubectl --context $ctx get pods -n traefik -o wide
    kubectl --context $ctx -n securedfs get svc,pvc,networkpolicy
    kubectl --context $ctx -n traefik get ingressroutetcp
    $durasi = [int]((Get-Date) - $mulai).TotalSeconds
    Write-Host ""
    Write-Host "Deploy selesai dalam $durasi detik" -ForegroundColor Green
    Write-Host "Akses lewat Ingress (dari folder client):"
    Write-Host '  $env:GATEWAY_ADDR = "127.0.0.1:443"; $env:GATEWAY_SNI = "gateway.securedfs.local"; python cli.py alice'
}
finally {
    Pop-Location
}
