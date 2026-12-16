# B-02: scan image dengan Trivy (lewat container aquasec/trivy) sebelum image dimuat ke kind.
# Gagal (exit 1) kalau ada CVE CRITICAL. Laporan lengkap disimpan di folder reports/.
#
# Pemakaian: powershell -ExecutionPolicy Bypass -File scripts\scan-image.ps1 [-Images img1,img2]
param(
    [string[]]$Images = @("securedfs-gateway:1.1", "securedfs-storage:1.1")
)
$ErrorActionPreference = "Stop"
$repo = Split-Path -Parent $PSScriptRoot
$trivy = "aquasec/trivy:0.77.0@sha256:6c905f47039ccead7e05e9c452b9a880e02d5a410d7eb6b70fa71fd9f7f54a36"
$reports = Join-Path $repo "reports"
New-Item -ItemType Directory -Force $reports | Out-Null
docker volume create trivy-cache | Out-Null
$mountReports = "${reports}:/reports"

$gagal = @()
foreach ($img in $Images) {
    $nama = "trivy-" + ($img -replace '[:/]', '_')
    Write-Host "== Trivy: $img"
    # Laporan JSON lengkap (semua severity) + tabel HIGH/CRITICAL yang mudah dibaca
    docker run --rm -v /var/run/docker.sock:/var/run/docker.sock -v trivy-cache:/root/.cache/trivy -v $mountReports `
        $trivy image --quiet --format json --output "/reports/$nama.json" $img
    if ($LASTEXITCODE -ne 0) { throw "Trivy gagal men-scan $img" }
    docker run --rm -v /var/run/docker.sock:/var/run/docker.sock -v trivy-cache:/root/.cache/trivy -v $mountReports `
        $trivy image --quiet --skip-db-update --severity HIGH,CRITICAL --format table --output "/reports/$nama.txt" $img
    if ($LASTEXITCODE -ne 0) { throw "Trivy gagal menulis laporan tabel untuk $img" }

    $data = Get-Content -Raw (Join-Path $reports "$nama.json") | ConvertFrom-Json
    $vuln = @($data.Results | ForEach-Object { $_.Vulnerabilities } | Where-Object { $_ })
    $hitung = @{}
    foreach ($sev in "CRITICAL", "HIGH", "MEDIUM", "LOW", "UNKNOWN") {
        $semua = @($vuln | Where-Object { $_.Severity -eq $sev })
        $patch = @($semua | Where-Object { $_.FixedVersion })
        $hitung[$sev] = "{0} ({1} ada patch)" -f $semua.Count, $patch.Count
    }
    $os = $data.Metadata.OS
    Write-Host ("   base OS  : {0} {1}" -f $os.Family, $os.Name)
    Write-Host ("   CRITICAL : {0}" -f $hitung["CRITICAL"])
    Write-Host ("   HIGH     : {0}" -f $hitung["HIGH"])
    Write-Host ("   MEDIUM   : {0}   LOW: {1}" -f $hitung["MEDIUM"], $hitung["LOW"])
    Write-Host "   laporan  : reports\$nama.json, reports\$nama.txt"
    $kritis = @($vuln | Where-Object { $_.Severity -eq "CRITICAL" })
    if ($kritis.Count -gt 0) {
        foreach ($v in $kritis) { Write-Host ("   [CRITICAL] {0} {1} {2} -> {3}" -f $v.VulnerabilityID, $v.PkgName, $v.InstalledVersion, $v.FixedVersion) }
        $gagal += $img
    }
}

if ($gagal.Count -gt 0) {
    Write-Host "HASIL: GAGAL, ada CVE CRITICAL di: $($gagal -join ', '). Image tidak boleh dimuat ke cluster." -ForegroundColor Red
    exit 1
}
Write-Host "HASIL: LOLOS, tidak ada CVE CRITICAL." -ForegroundColor Green
exit 0
