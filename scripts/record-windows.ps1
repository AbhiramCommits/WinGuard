<#
.SYNOPSIS
    Runs the real collector and agent on Windows and records what they see.

.DESCRIPTION
    For a throwaway machine such as a CI runner, as administrator: it trusts a new test
    certificate so that the test program counts as signed, and it installs the agent as a
    service for one minute.

    1. Normal use: a build, Python, Node, PowerShell and a browser, with the agent sending to
       the API.
    2. Each test in native/testtarget, three times, each with a fresh agent.
    3. The agent as a service under LocalService, as the installer sets it up.
#>
param(
    [ValidateSet("normal", "tests", "between", "service", "all")]
    [string]$Part = "all",
    [string]$Out = "recordings",
    [int]$NormalSeconds = 120,
    [int]$Repeats = 3
)

$ErrorActionPreference = "Stop"
$root = Split-Path -Parent $PSScriptRoot
Set-Location $root
New-Item -ItemType Directory -Force $Out | Out-Null
$Out = (Resolve-Path $Out).Path

dotnet publish src/WinGuard.Agent -c Release -o artifacts/agent --nologo -v quiet
if ($LASTEXITCODE -ne 0) { throw "the agent did not build" }
if ($Part -in "normal", "all") { dotnet publish src/WinGuard.Api -c Release -o artifacts/api --nologo -v quiet }
foreach ($name in "winguard_native", "testtarget") {
    cmake -S native/$name -B artifacts/$name -A x64 | Out-Null
    cmake --build artifacts/$name --config Release | Out-Null
    if ($LASTEXITCODE -ne 0) { throw "$name did not build" }
}
Copy-Item (Get-ChildItem artifacts/winguard_native -Recurse -Filter winguard_native.dll)[0] artifacts/agent
$agentDir = (Resolve-Path artifacts/agent).Path

# A game is normally signed by its maker. The DLL stays unsigned.
$target = Join-Path $root "artifacts/target"
$elsewhere = Join-Path $env:PUBLIC "winguard-elsewhere"
New-Item -ItemType Directory -Force $target, $elsewhere | Out-Null
Copy-Item (Get-ChildItem artifacts/testtarget -Recurse -Filter game.exe)[0] $target
$harmless = (Get-ChildItem artifacts/testtarget -Recurse -Filter harmless.dll)[0]
Copy-Item $harmless $target
Copy-Item $harmless $elsewhere
$game = Join-Path $target "game.exe"
$certificate = New-SelfSignedCertificate -Type CodeSigningCert -Subject "CN=WinGuard test maker" -CertStoreLocation Cert:\LocalMachine\My
Export-Certificate -Cert $certificate -FilePath artifacts/test.cer | Out-Null
Import-Certificate -FilePath artifacts/test.cer -CertStoreLocation Cert:\LocalMachine\Root | Out-Null
$signed = Set-AuthenticodeSignature -FilePath $game -Certificate $certificate
if ($signed.Status -ne "Valid") { throw "could not sign the test program: $($signed.Status)" }

function Start-Agent([string]$File, [double]$Seconds, [hashtable]$Settings = @{}) {
    $env:Capture__Path = Join-Path $Out $File
    $env:Capture__Seconds = $Seconds
    foreach ($key in $Settings.Keys) { Set-Item "env:$key" $Settings[$key] }
    $log = Join-Path $Out ($File -replace "jsonl$", "log")
    $process = Start-Process "$agentDir\WinGuard.Agent.exe" -WorkingDirectory $agentDir -PassThru -NoNewWindow `
        -RedirectStandardOutput $log -RedirectStandardError "$log.err"
    $null = $process.Handle   # keeps the exit code and CPU time readable afterwards
    foreach ($key in $Settings.Keys) { Remove-Item "env:$key" }
    Remove-Item env:Capture__Path, env:Capture__Seconds
    $process
}

# 1. Normal use
if ($Part -in "normal", "all") {
$summary = [ordered]@{}
$url = "http://localhost:5199"
$database = Join-Path $root "artifacts/real.db"
$env:ASPNETCORE_ENVIRONMENT = "Production"
$env:ASPNETCORE_URLS = $url
$env:Database__Provider = "Sqlite"
$env:Database__MigrateOnStartup = "true"
$env:ConnectionStrings__Sqlite = "Data Source=$database"
$env:Security__Signing__Enabled = "true"
$env:Security__Signing__MasterSecret = "dev-only-master-secret-change-me"
$api = Start-Process "artifacts/api/WinGuard.Api.exe" -WorkingDirectory (Resolve-Path artifacts/api) -PassThru -NoNewWindow `
    -RedirectStandardOutput "$Out/api.log" -RedirectStandardError "$Out/api.err"
foreach ($i in 1..60) {
    try { Invoke-RestMethod "$url/healthz" -TimeoutSec 2 | Out-Null; break } catch { Start-Sleep 1 }
}

$edge = "${env:ProgramFiles(x86)}\Microsoft\Edge\Application\msedge.exe"
$use = @(
    Start-Process python -ArgumentList '-c "import time,json,ssl,sqlite3; time.sleep(600)"' -PassThru -NoNewWindow
    Start-Process node -ArgumentList '-e "setInterval(()=>{for(let i=0;i<1e6;i++)Math.sqrt(i)},200)"' -PassThru -NoNewWindow
    Start-Process pwsh -ArgumentList '-NoProfile -Command "while(1){Get-Process|Out-Null;Start-Sleep 1}"' -PassThru -NoNewWindow
    Start-Process notepad -PassThru
    Start-Process $edge -ArgumentList "--headless=new --no-first-run --remote-debugging-port=9333 --user-data-dir=$env:TEMP\edge https://learn.microsoft.com" -PassThru
    Start-Process $game -ArgumentList "clean 600" -PassThru -NoNewWindow
)
Start-Sleep 5
$agent = Start-Agent "normal.jsonl" $NormalSeconds @{ Api__Enabled = "true"; Api__BaseUrl = $url; Api__HeartbeatIntervalSeconds = "5" }
$clock = [Diagnostics.Stopwatch]::StartNew()
$peak = 0
$build = Start-Process dotnet -ArgumentList "build src/WinGuard.Api -c Debug --nologo -v quiet" -PassThru -NoNewWindow
while (-not $agent.HasExited -and $clock.Elapsed.TotalSeconds -lt $NormalSeconds * 4) {
    $agent.Refresh()
    if (-not $agent.HasExited) { $peak = [Math]::Max($peak, $agent.WorkingSet64) }
    Start-Sleep -Milliseconds 500
}
if (-not $agent.HasExited) { $agent.Kill(); Write-Warning "the agent did not stop in time" }
$agent.WaitForExit()
$elapsed = $clock.Elapsed.TotalSeconds
$recent = Invoke-RestMethod "$url/api/v1/detections/recent?limit=1000"
$hosts = Invoke-RestMethod "$url/api/v1/hosts"
$agentLog = Get-Content "$Out/normal.log"
$summary = [ordered]@{
    os = (Get-CimInstance Win32_OperatingSystem).Caption
    build = [Environment]::OSVersion.Version.ToString()
    logicalCpus = [Environment]::ProcessorCount
    processes = @(Get-Process).Count
    seconds = [Math]::Round($elapsed, 1)
    agentCpuSeconds = [Math]::Round($agent.TotalProcessorTime.TotalSeconds, 1)
    agentPeakMemoryMb = [Math]::Round($peak / 1MB, 1)
    agentDetections = [int]([regex]::Match("$agentLog", "and (\d+) detections").Groups[1].Value)
    apiHostStatus = "$(@($hosts | ForEach-Object { $_ })[0].status)"
    apiDetectionsShown = @($recent | ForEach-Object { $_ }).Count   # the API returns at most 1000
    apiRequestsAccepted = @($agentLog -match " - 202").Count
    apiRequestsTooLarge = @($agentLog -match "with 413").Count
}
$use | ForEach-Object { Stop-Process -Id $_.Id -Force -ErrorAction SilentlyContinue }
Stop-Process -Id $api.Id -Force
$summary | ConvertTo-Json | Set-Content "$Out/normal.json"
$summary | Format-Table | Out-Host
}

# 2. Tests
$near = Join-Path $target "harmless.dll"
$far = Join-Path $elsewhere "harmless.dll"
$tests = [ordered]@{
    "clean" = "clean 60"
    "load-near" = "load 60 `"$near`""
    "load-far" = "load 60 `"$far`""
    "inject" = "inject 60 `"$far`""
    "patch" = "patch 60"
    "header" = "header 60"
    "private" = "private 60"
    "rwx" = "rwx 60"
}
if ($Part -in "tests", "all") {
foreach ($round in 1..$Repeats) {
    foreach ($name in $tests.Keys) {
        $process = Start-Process $game -ArgumentList $tests[$name] -PassThru -NoNewWindow -RedirectStandardOutput "$Out/$name-$round.txt"
        Start-Sleep 2
        $agent = Start-Agent "$name-$round.jsonl" 4 @{ Win32Telemetry__TargetProcessNames__0 = "game.exe" }
        if (-not $agent.WaitForExit(60000)) { $agent.Kill() }
        Get-Process game -ErrorAction SilentlyContinue | Stop-Process -Force
    }
}
}

if ($Part -in "between", "all") {
foreach ($round in 1..$Repeats) {
    # Things that start and end between two sweeps, 30 seconds apart as in the settings
    foreach ($name in "short", "brief") {
        $agent = Start-Agent "$name-$round.jsonl" 33 @{ Win32Telemetry__TargetProcessNames__0 = "game.exe" }
        Start-Sleep 8
        if ($name -eq "short") { $line = "short 5" } else { $line = "brief 3 `"$far`"" }
        $process = Start-Process $game -ArgumentList $line -PassThru -NoNewWindow -RedirectStandardOutput "$Out/$name-$round.txt"
        if (-not $agent.WaitForExit(90000)) { $agent.Kill() }
    }
}
}

# 3. As a service
if ($Part -in "service", "all") {
$summary = [ordered]@{}
$service = "C:\WinGuardTest"
Copy-Item artifacts/agent $service -Recurse -Force
New-Item -ItemType Directory -Force "$service\data\spool" | Out-Null
$settings = Get-Content "$service\appsettings.json" -Raw | ConvertFrom-Json
$settings | Add-Member Capture ([pscustomobject]@{ Path = "$service\data\spool\service.jsonl"; Seconds = 0 })
$settings | ConvertTo-Json -Depth 9 | Set-Content "$service\appsettings.json"
$total = @(Get-Process).Count
try {
    & packaging/install-service.ps1 -InstallPath $service | Out-Host
    Start-Sleep 45
    $summary.serviceStatus = "$((Get-Service WinGuardAgent).Status)"
    $summary.serviceProcesses = $total
    # Uninstalling deletes the folder the recording is in.
    Copy-Item "$service\data\spool\service.jsonl" "$Out/service.jsonl"
    & packaging/uninstall-service.ps1 -InstallPath $service | Out-Host
} catch { $summary.serviceStatus = "failed: $_" }
Start-Sleep 3
Get-WinEvent -LogName Application -MaxEvents 40 -ErrorAction SilentlyContinue | Where-Object { $_.Message -match "WinGuard" } |
    ForEach-Object { $_.Message.Substring(0, [Math]::Min(600, $_.Message.Length)) } | Set-Content "$Out/service-events.log"

$summary | ConvertTo-Json | Set-Content "$Out/service.json"
$summary | Format-Table | Out-Host
}
Get-ChildItem $Out | Select-Object Name, Length | Format-Table | Out-Host
