param(
    [string]$NamaCluster = "dcsm-uas",
    [string]$KonfigKind = "k8s/kind-cluster.yaml"
)

$ctx = "kind-$NamaCluster"
$repo = Split-Path -Parent $PSScriptRoot
$mulai = Get-Date

function Assert-Berhasil([string]$langkah) {
    if ($LASTEXITCODE -ne 0) {
        throw "GAGAL di langkah: $langkah (exit code $LASTEXITCODE)"
    }
}

function Write-Langkah([string]$teks) {
    Write-Host ""
    Write-Host "==> $teks" -ForegroundColor Cyan
}

Push-Location $repo
try {
    Write-Langkah "Cek prasyarat"
    foreach ($alat in "docker", "kind", "kubectl") {
        if (-not (Get-Command $alat -ErrorAction SilentlyContinue)) {
            throw "$alat belum terpasang"
        }
    }
    docker info --format "{{.ServerVersion}}" | Out-Null
    Assert-Berhasil "Docker Desktop belum jalan"
    foreach ($file in "certs/ca.crt", "certs/gateway.crt", "certs/gateway.key", "config/users.json") {
        if (-not (Test-Path $file)) {
            throw "$file tidak ada. Buat sertifikat dulu dengan: bash certs/gen_certs.sh"
        }
    }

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

    Write-Langkah "Build image"
    docker build -f gateway/Dockerfile -t securedfs-gateway:1.0 .
    Assert-Berhasil "build gateway"
    docker build -f storage/Dockerfile -t securedfs-storage:1.0 .
    Assert-Berhasil "build storage"

    Write-Langkah "Muat image ke semua node"
    kind load docker-image securedfs-gateway:1.0 securedfs-storage:1.0 --name $NamaCluster
    Assert-Berhasil "kind load"

    Write-Langkah "Namespace, Secret, ConfigMap"
    $sudahAda = kubectl --context $ctx -n securedfs get deployment gateway --ignore-not-found -o name 2>$null
    kubectl --context $ctx apply -f k8s/namespace.yaml
    Assert-Berhasil "namespace"
    kubectl --context $ctx -n securedfs delete secret gateway-tls --ignore-not-found
    kubectl --context $ctx -n securedfs create secret generic gateway-tls --from-file=certs/ca.crt --from-file=certs/gateway.crt --from-file=certs/gateway.key
    Assert-Berhasil "secret gateway-tls"
    kubectl --context $ctx -n securedfs delete configmap gateway-users --ignore-not-found
    kubectl --context $ctx -n securedfs create configmap gateway-users --from-file=config/users.json
    Assert-Berhasil "configmap gateway-users"

    Write-Langkah "Storage primary dan backup"
    kubectl --context $ctx apply -f k8s/storage-primary.yaml -f k8s/storage-backup.yaml
    Assert-Berhasil "apply storage"

    Write-Langkah "Gateway"
    kubectl --context $ctx apply -f k8s/gateway.yaml
    Assert-Berhasil "apply gateway"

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

    Write-Langkah "Hasil"
    kubectl --context $ctx get nodes -o wide
    kubectl --context $ctx -n securedfs get pods,svc,pvc -o wide
    $durasi = [int]((Get-Date) - $mulai).TotalSeconds
    Write-Host ""
    Write-Host "Deploy selesai dalam $durasi detik" -ForegroundColor Green
    Write-Host "Akses gateway: kubectl -n securedfs port-forward svc/gateway 50051:50051"
}
finally {
    Pop-Location
}