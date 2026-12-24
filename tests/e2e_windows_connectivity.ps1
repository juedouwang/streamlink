<#
.SYNOPSIS
    WARNING: DISPOSABLE WINDOWS CI ONLY. Installs and removes services and configuration.
    Real Windows End-to-End Connectivity & Packaging Test Suite for StreamLink.
    Designed for GitHub Actions windows-latest (Admin=true) and compatible with both
    Windows PowerShell 5.1 and PowerShell 7+ (pure ASCII, no PS7-only chaining operators).
#>

param(
    [string]$ExePath = ".\StreamLink.exe",
    [string]$SignalingBridge = ".\tests\e2e_signaling_server.mjs",
    [int]$SignalingPort = 18787,
    [string]$EasyTierVersion = "2.6.4",
    [string]$WireGuardVersion = "1.1.1"
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
if ($env:GITHUB_ACTIONS -ne 'true' -or $env:RUNNER_ENVIRONMENT -ne 'github-hosted') {
    throw 'Disposable GitHub-hosted Windows CI only. Never run on a configured machine.'
}
. "$PSScriptRoot\e2e_apollo_path.ps1"
$ProgressPreference = 'SilentlyContinue'
[Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12

function Write-Step {
    param([string]$Message)
    Write-Host ""
    Write-Host ("=" * 72)
    Write-Host ("[E2E] " + $Message)
    Write-Host ("=" * 72)
}

function Format-WinArg {
    param([string]$Arg)
    if ($null -eq $Arg -or $Arg.Length -eq 0) {
        return '""'
    }
    if ($Arg -notmatch '[\s"]') {
        return $Arg
    }
    $escaped = $Arg -replace '(\\*)"', '$1$1\"'
    $escaped = $escaped -replace '(\\+)$', '$1$1'
    return '"' + $escaped + '"'
}

function Format-WinArgList {
    param([string[]]$Arguments)
    if ($null -eq $Arguments -or $Arguments.Count -eq 0) {
        return ''
    }
    $parts = @()
    foreach ($a in $Arguments) {
        $parts += (Format-WinArg $a)
    }
    return ($parts -join ' ')
}

function Invoke-NativeProcess {
    param(
        [Parameter(Mandatory = $true)][string]$FilePath,
        [string[]]$Arguments = @(),
        [string]$WorkingDirectory = '',
        [int]$TimeoutSeconds = 120
    )

    $psi = New-Object System.Diagnostics.ProcessStartInfo
    $psi.FileName = $FilePath
    $psi.Arguments = Format-WinArgList $Arguments
    if (-not [string]::IsNullOrWhiteSpace($WorkingDirectory)) {
        $psi.WorkingDirectory = $WorkingDirectory
    }
    $psi.UseShellExecute = $false
    $psi.RedirectStandardOutput = $true
    $psi.RedirectStandardError = $true
    $psi.StandardOutputEncoding = [System.Text.Encoding]::UTF8
    $psi.StandardErrorEncoding = [System.Text.Encoding]::UTF8
    $psi.CreateNoWindow = $true

    $proc = New-Object System.Diagnostics.Process
    $proc.StartInfo = $psi
    $started = $proc.Start()
    if (-not $started) {
        throw ("Failed to start process: " + $FilePath)
    }

    $stdoutTask = $proc.StandardOutput.ReadToEndAsync()
    $stderrTask = $proc.StandardError.ReadToEndAsync()

    $exited = $proc.WaitForExit($TimeoutSeconds * 1000)
    if (-not $exited) {
        try { $proc.Kill() } catch {}
        throw ("Process timed out after " + $TimeoutSeconds + "s: " + $FilePath + " " + $psi.Arguments)
    }
    # Ensure asynchronous output readers drain completely
    $proc.WaitForExit()

    $stdout = $stdoutTask.GetAwaiter().GetResult()
    $stderr = $stderrTask.GetAwaiter().GetResult()
    $code = $proc.ExitCode
    $proc.Dispose()

    return [PSCustomObject]@{
        ExitCode = $code
        Stdout   = $stdout
        Stderr   = $stderr
    }
}

function Start-BackgroundProcess {
    param(
        [Parameter(Mandatory = $true)][string]$FilePath,
        [string[]]$Arguments = @(),
        [string]$WorkingDirectory = '',
        [Parameter(Mandatory = $true)][string]$StdoutPath,
        [Parameter(Mandatory = $true)][string]$StderrPath
    )

    $argStr = Format-WinArgList $Arguments
    $spParams = @{
        FilePath               = $FilePath
        ArgumentList           = $argStr
        RedirectStandardOutput = $StdoutPath
        RedirectStandardError  = $StderrPath
        NoNewWindow            = $true
        PassThru               = $true
    }
    if (-not [string]::IsNullOrWhiteSpace($WorkingDirectory)) {
        $spParams['WorkingDirectory'] = $WorkingDirectory
    }
    return Start-Process @spParams
}

function Stop-ProcessSafe {
    param($Process, [string]$Label = 'process')
    if ($null -eq $Process) { return }
    try {
        if (-not $Process.HasExited) {
            Stop-Process -Id $Process.Id -Force -ErrorAction SilentlyContinue
            $Process.WaitForExit(5000) | Out-Null
            Write-Host ("[CLEANUP] Stopped " + $Label + " (PID " + $Process.Id + ")")
        }
    } catch {
        Write-Host ("[CLEANUP] Warning stopping " + $Label + ": " + $_.Exception.Message)
    }
}

function Show-LogTail {
    param([string]$Path, [string]$Label)
    if (Test-Path $Path) {
        $txt = Get-Content -Path $Path -Raw -ErrorAction SilentlyContinue
        if (-not [string]::IsNullOrWhiteSpace($txt)) {
            Write-Host ("--- " + $Label + " ---")
            Write-Host $txt.TrimEnd()
        }
    }
}

function Invoke-DownloadWithFallback {
    param(
        [Parameter(Mandatory = $true)][string[]]$Urls,
        [Parameter(Mandatory = $true)][string]$DestPath,
        [Parameter(Mandatory = $true)][long]$MinBytes,
        [Parameter(Mandatory = $true)][string]$Label
    )

    if (Test-Path $DestPath) {
        $existing = (Get-Item $DestPath).Length
        if ($existing -ge $MinBytes) {
            Write-Host ("[DOWNLOAD] Reusing cached " + $Label + " (" + $existing + " bytes)")
            return
        }
    }

    $partPath = $DestPath + ".part"
    $lastErr = ''
    foreach ($u in $Urls) {
        try {
            if (Test-Path $partPath) { Remove-Item -Force $partPath -ErrorAction SilentlyContinue }
            Write-Host ("[DOWNLOAD] Fetching " + $Label + " from " + $u)
            Invoke-WebRequest -Uri $u -OutFile $partPath -UseBasicParsing -TimeoutSec 120
            $len = (Get-Item $partPath).Length
            if ($len -ge $MinBytes) {
                Move-Item -Path $partPath -Destination $DestPath -Force
                Write-Host ("[DOWNLOAD] Verified " + $Label + " (" + $len + " bytes)")
                return
            }
            $lastErr = ("File too small (" + $len + " < " + $MinBytes + ") from " + $u)
        } catch {
            $lastErr = ($u + ": " + $_.Exception.Message)
            Write-Host ("[DOWNLOAD] Mirror failed: " + $lastErr)
        }
    }
    if (Test-Path $partPath) { Remove-Item -Force $partPath -ErrorAction SilentlyContinue }
    throw ("Failed to download " + $Label + ": " + $lastErr)
}

function Write-Utf8NoBom {
    param([string]$Path, [string]$Content)
    $enc = New-Object System.Text.UTF8Encoding($false)
    [System.IO.File]::WriteAllText($Path, $Content.Replace("`r`n", "`n"), $enc)
}

function Test-TcpEchoOverTunnel {
    param(
        [string]$ServerIp,
        [string]$ClientIp,
        [int]$Port
    )

    $listener = $null
    $client = $null
    $serverClient = $null
    try {
        $serverAddr = [System.Net.IPAddress]::Parse($ServerIp)
        $clientAddr = [System.Net.IPAddress]::Parse($ClientIp)

        $listener = New-Object System.Net.Sockets.TcpListener($serverAddr, $Port)
        $listener.Start()
        $acceptTask = $listener.AcceptTcpClientAsync()

        $localEp = New-Object System.Net.IPEndPoint($clientAddr, 0)
        $client = New-Object System.Net.Sockets.TcpClient($localEp)
        $connectTask = $client.ConnectAsync($serverAddr, $Port)

        if (-not $connectTask.Wait(8000)) {
            throw ("TCP connect timed out: " + $ClientIp + " -> " + $ServerIp + ":" + $Port)
        }
        $connectTask.GetAwaiter().GetResult()

        if (-not $acceptTask.Wait(8000)) {
            throw ("TCP accept timed out on " + $ServerIp + ":" + $Port)
        }
        $serverClient = $acceptTask.GetAwaiter().GetResult()

        $client.ReceiveTimeout = 5000
        $client.SendTimeout = 5000
        $serverClient.ReceiveTimeout = 5000
        $serverClient.SendTimeout = 5000

        $pingMsg = "STREAMLINK-ET-E2E-PING"
        $pongMsg = "STREAMLINK-ET-E2E-PONG"
        $pingBytes = [System.Text.Encoding]::ASCII.GetBytes($pingMsg)
        $pongBytes = [System.Text.Encoding]::ASCII.GetBytes($pongMsg)

        $cStream = $client.GetStream()
        $sStream = $serverClient.GetStream()

        $cStream.Write($pingBytes, 0, $pingBytes.Length)
        $cStream.Flush()

        $buf1 = New-Object byte[] $pingBytes.Length
        $read1 = 0
        while ($read1 -lt $pingBytes.Length) {
            $n = $sStream.Read($buf1, $read1, $pingBytes.Length - $read1)
            if ($n -le 0) { throw "Unexpected EOF reading ping on EasyTier TCP server" }
            $read1 += $n
        }
        $gotPing = [System.Text.Encoding]::ASCII.GetString($buf1)
        if ($gotPing -ne $pingMsg) {
            throw ("TCP echo server received unexpected payload: " + $gotPing)
        }

        $sStream.Write($pongBytes, 0, $pongBytes.Length)
        $sStream.Flush()

        $buf2 = New-Object byte[] $pongBytes.Length
        $read2 = 0
        while ($read2 -lt $pongBytes.Length) {
            $n = $cStream.Read($buf2, $read2, $pongBytes.Length - $read2)
            if ($n -le 0) { throw "Unexpected EOF reading pong on EasyTier TCP client" }
            $read2 += $n
        }
        $gotPong = [System.Text.Encoding]::ASCII.GetString($buf2)
        if ($gotPong -ne $pongMsg) {
            throw ("TCP echo client received unexpected payload: " + $gotPong)
        }

        Write-Host ("[PASS] TCP echo verified across EasyTier VIPs: " + $ClientIp + " <-> " + $ServerIp + ":" + $Port)
    } finally {
        if ($null -ne $client) { try { $client.Dispose() } catch {} }
        if ($null -ne $serverClient) { try { $serverClient.Dispose() } catch {} }
        if ($null -ne $listener) { try { $listener.Stop() } catch {} }
    }
}

function Test-HelperAdmission {
    $paths = Invoke-StreamLinkHelper ping
    if ($paths.role -ne 'host' -or $paths.network_mode -ne 'all_scenario') {
        throw 'CI Helper must use the all_scenario host profile'
    }
    $null = Invoke-StreamLinkHelper ensure_stream_firewall
    $null = Invoke-StreamLinkHelper ensure_stream_firewall
    # Exercise DisplayName + Direction pipeline form so NetSecurity parameter-set bugs cannot regress.
    foreach ($legacy in @('Apollo-Block-126','Apollo-StreamLink-VLAN')) {
        $null = Get-NetFirewallRule -DisplayName $legacy -ErrorAction SilentlyContinue | Where-Object { $_.Direction -eq 'Inbound' }
    }
    foreach ($network in @('WG','ET')) {
        $subnet = if ($network -eq 'WG') { 127 } else { 126 }
        $rule = Get-NetFirewallRule -PolicyStore ActiveStore -Name "StreamLink-$network-ICMPv4"
        $address = $rule | Get-NetFirewallAddressFilter
        $port = $rule | Get-NetFirewallPortFilter
        if (@($rule).Count -ne 1 -or $rule.Enabled -ne 'True' -or $rule.Action -ne 'Allow' -or
            $rule.Direction -ne 'Inbound' -or $port.Protocol -notin @('ICMPv4','1') -or
            "$($port.IcmpType)" -notmatch '^8(:Any)?$' -or
            "$($address.LocalAddress)" -ne "10.126.$subnet.1" -or
            "$($address.RemoteAddress)" -ne "10.126.$subnet.2") {
            throw "Unexpected $network ICMP rule"
        }
    }
    # No Apollo installation on the runner. Exercise safe fallback and readback.
    $request = @{ owner_id = [guid]::NewGuid().ToString('N'); policy = 'allow_fallback'; epoch = 1; lease_ms = 15000 }
    $written = Invoke-StreamLinkHelper set_apollo126_gate $request
    $rejected = $false
    try {
        $null = Invoke-StreamLinkHelper set_apollo126_gate $request
    } catch {
        if ($_.Exception.Message -ne ("Helper $ExpectedHelperVersion failed: set_apollo126_gate")) { throw }
        $rejected = $true
    }
    if (!$rejected) { throw 'Duplicate gate epoch accepted' }
    $gate = Invoke-StreamLinkHelper get_apollo126_gate
    foreach ($status in @($written, $gate)) {
        if ($status.epoch -ne 1 -or $status.desired -ne 'allow_fallback' -or
            $status.effective -ne 'allowed' -or $status.verified -ne $true) {
            throw 'Unexpected fallback gate readback'
        }
    }
    # A missing Apollo executable cannot produce a verified block. The write
    # may return an IPC error; always inspect the actual state independently.
    try {
        $request.policy = 'prefer127'
        $request.epoch = 2
        try {
            $null = Invoke-StreamLinkHelper set_apollo126_gate $request
        } catch {
            if ($_.Exception.Message -ne ("Helper $ExpectedHelperVersion failed: set_apollo126_gate")) { throw }
        }
        $gate = Invoke-StreamLinkHelper get_apollo126_gate
        if ($gate.epoch -ne 2 -or $gate.desired -ne 'prefer127' -or
            $gate.effective -ne 'degraded' -or $gate.verified -ne $false) {
            throw 'Missing Apollo must result in an unverified degraded gate'
        }
    } finally {
        $request.policy = 'allow_fallback'
        $request.epoch = 3
        $restored = Invoke-StreamLinkHelper set_apollo126_gate $request
        if ($restored.epoch -ne 3 -or $restored.effective -ne 'allowed' -or !$restored.verified) {
            throw 'Failed to restore fallback after degraded gate check'
        }
    }
    $wfpE2e = Invoke-NativeProcess -FilePath $resolvedExe -Arguments @('--test-wfp-e2e') -TimeoutSeconds 30
    if ($wfpE2e.Stdout) { Write-Host $wfpE2e.Stdout.TrimEnd() }
    if ($wfpE2e.ExitCode -ne 0) {
        throw ("WFP E2E self-test failed (exit=" + $wfpE2e.ExitCode + "): " + $wfpE2e.Stderr)
    }
    $flow = Invoke-StreamLinkHelper get_apollo_flow_stats
    if ($flow.session -notin @('idle','unknown') -or $flow.stream_path -notin @('none','unknown')) {
        throw 'Unexpected video on clean runner'
    }
    Write-Host "[PASS] Helper $ExpectedHelperVersion admission, monitoring and ICMP rules"
}

# Resolve inputs & prepare clean ASCII temp workspace
if (-not (Test-Path $ExePath)) {
    throw ("StreamLink binary not found: " + $ExePath)
}
if (-not (Test-Path $SignalingBridge)) {
    throw ("Signaling bridge script not found: " + $SignalingBridge)
}

$resolvedExe = (Resolve-Path $ExePath).Path
$resolvedBridge = (Resolve-Path $SignalingBridge).Path
$isAdmin = ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole(
    [Security.Principal.WindowsBuiltInRole]::Administrator
)
Write-Host ("[INFO] Binary: " + $resolvedExe)
Write-Host ("[INFO] Bridge: " + $resolvedBridge)
Write-Host ("[INFO] IsAdmin: " + $isAdmin)
if (-not $isAdmin) {
    throw "Windows E2E connectivity suite requires Administrator privileges (Wintun / WireGuard tunnel service)."
}

$baseTemp = if (-not [string]::IsNullOrWhiteSpace($env:RUNNER_TEMP)) { $env:RUNNER_TEMP } else { [System.IO.Path]::GetTempPath() }
$workDir = Join-Path $baseTemp ("streamlink-e2e-" + [Guid]::NewGuid().ToString("N").Substring(0, 8))
$dlDir = Join-Path $baseTemp "streamlink-e2e-cache"
$cfgDir = Join-Path $workDir "rendered_configs"
New-Item -ItemType Directory -Force -Path $workDir | Out-Null
New-Item -ItemType Directory -Force -Path $dlDir | Out-Null
New-Item -ItemType Directory -Force -Path $cfgDir | Out-Null

try {
    # =========================================================================
    # STEP A: StreamLink.exe --self-test
    # =========================================================================
    Write-Step "Step A: StreamLink.exe --self-test"
    $resA = Invoke-NativeProcess -FilePath $resolvedExe -Arguments @('--self-test') -TimeoutSeconds 60
    if ($resA.Stdout) { Write-Host $resA.Stdout.TrimEnd() }
    if ($resA.Stderr) { Write-Host ("[STDERR] " + $resA.Stderr.TrimEnd()) }
    if ($resA.ExitCode -ne 0) {
        throw ("Step A failed: --self-test exited with code " + $resA.ExitCode)
    }
    if ($resA.Stdout -notmatch 'STREAMLINK SELF-TEST OK!') {
        throw "Step A failed: stdout missing 'STREAMLINK SELF-TEST OK!'"
    }
    if ($resA.Stdout -notmatch 'FrontendEmbedded=true') {
        throw "Step A failed: release binary missing embedded frontend assets (FrontendEmbedded=true not found)"
    }
    Write-Host "[PASS] Step A completed."

    # =========================================================================
    # STEP B: Real Rust reqwest + HMAC-SHA256 <-> worker.js Web Crypto E2E
    # =========================================================================
    Write-Step "Step B: Signaling Worker E2E (Rust reqwest + HMAC <-> worker.js)"
    $nodeExe = (Get-Command node -ErrorAction Stop).Source
    $sigOut = Join-Path $workDir "signaling.out.log"
    $sigErr = Join-Path $workDir "signaling.err.log"
    $sigUrl = "http://127.0.0.1:" + $SignalingPort
    $nodeProc = $null

    try {
        # First verify the Node bridge itself passes its self-test on Windows Node 22
        $bridgeSelf = Invoke-NativeProcess -FilePath $nodeExe -Arguments @($resolvedBridge, '--self-test') -TimeoutSeconds 30
        if ($bridgeSelf.Stdout) { Write-Host $bridgeSelf.Stdout.TrimEnd() }
        if ($bridgeSelf.Stderr) { Write-Host ("[STDERR] " + $bridgeSelf.Stderr.TrimEnd()) }
        if ($bridgeSelf.ExitCode -ne 0) {
            throw ("Signaling bridge --self-test failed with code " + $bridgeSelf.ExitCode)
        }

        $nodeProc = Start-BackgroundProcess -FilePath $nodeExe -Arguments @($resolvedBridge, '--port', "$SignalingPort") -StdoutPath $sigOut -StderrPath $sigErr

        $ready = $false
        for ($i = 0; $i -lt 50; $i++) {
            if ($nodeProc.HasExited) {
                Show-LogTail -Path $sigOut -Label "signaling.out.log"
                Show-LogTail -Path $sigErr -Label "signaling.err.log"
                throw ("Signaling server exited prematurely with code " + $nodeProc.ExitCode)
            }
            try {
                $health = Invoke-RestMethod -Uri ($sigUrl + "/health") -Method Get -TimeoutSec 2
                if ($health.ok -eq $true) {
                    $ready = $true
                    break
                }
            } catch {}
            Start-Sleep -Milliseconds 300
        }
        if (-not $ready) {
            Show-LogTail -Path $sigOut -Label "signaling.out.log"
            Show-LogTail -Path $sigErr -Label "signaling.err.log"
            throw ("Signaling server did not become ready at " + $sigUrl)
        }
        Write-Host ("[INFO] Local signaling bridge ready at " + $sigUrl)

        $resB = Invoke-NativeProcess -FilePath $resolvedExe -Arguments @('--test-signaling', $sigUrl) -TimeoutSeconds 60
        if ($resB.Stdout) { Write-Host $resB.Stdout.TrimEnd() }
        if ($resB.Stderr) { Write-Host ("[STDERR] " + $resB.Stderr.TrimEnd()) }
        if ($resB.ExitCode -ne 0) {
            Show-LogTail -Path $sigOut -Label "signaling.out.log"
            Show-LogTail -Path $sigErr -Label "signaling.err.log"
            throw ("Step B failed: --test-signaling exited with code " + $resB.ExitCode)
        }
        if ($resB.Stdout -notmatch 'SIGNALING E2E OK!') {
            throw "Step B failed: stdout missing 'SIGNALING E2E OK!'"
        }
        Write-Host "[PASS] Step B completed."
    } finally {
        Stop-ProcessSafe -Process $nodeProc -Label "e2e_signaling_server"
    }

    # =========================================================================
    # STEP C: Render real WireGuard & EasyTier configs via StreamLink.exe
    # =========================================================================
    Write-Step "Step C: StreamLink.exe --render-e2e-configs"
    $resC = Invoke-NativeProcess -FilePath $resolvedExe -Arguments @('--render-e2e-configs', $cfgDir) -TimeoutSeconds 60
    if ($resC.Stdout) { Write-Host $resC.Stdout.TrimEnd() }
    if ($resC.Stderr) { Write-Host ("[STDERR] " + $resC.Stderr.TrimEnd()) }
    if ($resC.ExitCode -ne 0) {
        throw ("Step C failed: --render-e2e-configs exited with code " + $resC.ExitCode)
    }
    if ($resC.Stdout -notmatch 'E2E CONFIGS RENDERED OK!') {
        throw "Step C failed: stdout missing 'E2E CONFIGS RENDERED OK!'"
    }

    $wgHostConf = Join-Path $cfgDir "wg_v6.conf"
    $wgClientConf = Join-Path $cfgDir "wg_v6_client.conf"
    $etHostConf = Join-Path $cfgDir "et_host.toml"
    $etClientConf = Join-Path $cfgDir "et_client.toml"
    $metaPath = Join-Path $cfgDir "meta.json"

    foreach ($f in @($wgHostConf, $wgClientConf, $etHostConf, $etClientConf, $metaPath)) {
        if (-not (Test-Path $f)) {
            throw ("Step C failed: missing rendered file " + $f)
        }
        if ((Get-Item $f).Length -le 0) {
            throw ("Step C failed: rendered file is empty " + $f)
        }
    }

    $meta = Get-Content -Path $metaPath -Raw -Encoding UTF8 | ConvertFrom-Json
    foreach ($field in @('host_wg_pub', 'client_wg_pub', 'wg_port', 'et_network_name', 'et_network_secret', 'link_code')) {
        if ([string]::IsNullOrWhiteSpace([string]$meta.$field)) {
            throw ("Step C failed: meta.json missing non-empty field " + $field)
        }
    }

    $etHostRaw = (Get-Content -Path $etHostConf -Raw -Encoding UTF8).Replace("`r`n", "`n")
    $etClientRaw = (Get-Content -Path $etClientConf -Raw -Encoding UTF8).Replace("`r`n", "`n")
    $wgHostRaw = (Get-Content -Path $wgHostConf -Raw -Encoding UTF8).Replace("`r`n", "`n")

    if ($etHostRaw -match '\[::\]:11010' -or $etClientRaw -match '\[::\]:11010') {
        throw "Step C failed: EasyTier config must never emit [::]:11010 on Windows"
    }
    if ($etHostRaw -notmatch [regex]::Escape($meta.et_network_name)) {
        throw "Step C failed: et_host.toml missing generated network_name"
    }
    if ($wgHostRaw -notmatch ("ListenPort\s*=\s*" + $meta.wg_port)) {
        throw "Step C failed: wg_v6.conf missing expected ListenPort"
    }
    Write-Host ("[INFO] Rendered LinkCode length=" + $meta.link_code.Length + " | WG Port=" + $meta.wg_port + " | ET Net=" + $meta.et_network_name)
    Write-Host "[PASS] Step C completed."

    # =========================================================================
    # STEP D: Real EasyTier Dual-Node Windows E2E
    # =========================================================================
    Write-Step ("Step D: Real EasyTier v" + $EasyTierVersion + " Dual-Node Windows E2E")
    $etZipName = "easytier-windows-x86_64-v" + $EasyTierVersion + ".zip"
    $etZipPath = Join-Path $dlDir $etZipName
    $etRelPath = "https://github.com/EasyTier/EasyTier/releases/download/v" + $EasyTierVersion + "/" + $etZipName
    Invoke-DownloadWithFallback -Label ("EasyTier v" + $EasyTierVersion) -DestPath $etZipPath -MinBytes 5000000 -Urls @(
        $etRelPath,
        ("https://gh-proxy.com/" + $etRelPath),
        ("https://edgeone.gh-proxy.com/" + $etRelPath),
        ("https://gh.dpik.top/" + $etRelPath)
    )

    $etDir = Join-Path $workDir "easytier"
    $etExtractTmp = Join-Path $workDir "easytier_tmp"
    New-Item -ItemType Directory -Force -Path $etDir | Out-Null
    Expand-Archive -Force -Path $etZipPath -DestinationPath $etExtractTmp
    Get-ChildItem -Path $etExtractTmp -Recurse -File | Copy-Item -Destination $etDir -Force
    Remove-Item -Recurse -Force $etExtractTmp -ErrorAction SilentlyContinue

    $etCore = Join-Path $etDir "easytier-core.exe"
    $etCli = Join-Path $etDir "easytier-cli.exe"
    if (-not (Test-Path $etCore) -or -not (Test-Path $etCli)) {
        throw "Step D failed: easytier-core.exe or easytier-cli.exe missing after extraction"
    }

    $instIdA = [Guid]::NewGuid().ToString()
    $instIdB = [Guid]::NewGuid().ToString()

    # Build Node A (10.126.126.1/24, port 11010, RPC 15888) directly from StreamLink's rendered et_host.toml
    # Preserve StreamLink's [network_identity], listeners, and public [[peer]] entries so public dial is also exercised.
    $nodeAToml = "instance_name = `"e2e-host`"`ninstance_id = `"" + $instIdA + "`"`n" + $etHostRaw
    $nodeAToml = [regex]::Replace($nodeAToml, '(?m)^hostname\s*=\s*".*"$', 'hostname = "sl-e2e-host"')
    $nodeAToml = $nodeAToml.Replace('dev_name = "easytier0"', 'dev_name = "et_e2e_a"')
    $nodeAToml = $nodeAToml.TrimEnd() + "`nbind_device = false`n"

    # Build Node B (10.126.126.2/24, port 11011, RPC 15889) from StreamLink's rendered et_client.toml
    # Connect directly to Node A over tcp://127.0.0.1:11010 and udp://127.0.0.1:11010 (bind_device=false required on Windows loopback).
    $nodeBBase = [regex]::Replace($etClientRaw, '(?m)^\[\[peer\]\]\s*\nuri\s*=\s*"[^"]*"\s*\n?', '')
    $nodeBToml = "instance_name = `"e2e-client`"`ninstance_id = `"" + $instIdB + "`"`n" + $nodeBBase
    $nodeBToml = [regex]::Replace($nodeBToml, '(?m)^hostname\s*=\s*".*"$', 'hostname = "sl-e2e-client"')
    $nodeBToml = $nodeBToml.Replace('udp://0.0.0.0:11010', 'udp://0.0.0.0:11011')
    $nodeBToml = $nodeBToml.Replace('tcp://0.0.0.0:11010', 'tcp://0.0.0.0:11011')
    $nodeBToml = $nodeBToml.Replace('dev_name = "easytier0"', 'dev_name = "et_e2e_b"')
    $localPeersBlock = "`n[[peer]]`nuri = `"tcp://127.0.0.1:11010`"`n`n[[peer]]`nuri = `"udp://127.0.0.1:11010`"`n`n[flags]"
    $nodeBToml = $nodeBToml.Replace('[flags]', $localPeersBlock)
    $nodeBToml = $nodeBToml.TrimEnd() + "`nbind_device = false`n"

    $nodeAConfPath = Join-Path $workDir "et_node_a.toml"
    $nodeBConfPath = Join-Path $workDir "et_node_b.toml"
    Write-Utf8NoBom -Path $nodeAConfPath -Content $nodeAToml
    Write-Utf8NoBom -Path $nodeBConfPath -Content $nodeBToml

    $nodeAOut = Join-Path $workDir "et_node_a.out.log"
    $nodeAErr = Join-Path $workDir "et_node_a.err.log"
    $nodeBOut = Join-Path $workDir "et_node_b.out.log"
    $nodeBErr = Join-Path $workDir "et_node_b.err.log"

    $etProcA = $null
    $etProcB = $null
    $fwRules = @('StreamLink-E2E-ET-ICMP', 'StreamLink-E2E-ET-TCP')

    try {
        foreach ($r in $fwRules) { Remove-NetFirewallRule -DisplayName $r -ErrorAction SilentlyContinue }
        New-NetFirewallRule -DisplayName 'StreamLink-E2E-ET-ICMP' -Direction Inbound -Action Allow -Protocol ICMPv4 -RemoteAddress '10.126.126.0/24' -Profile Any | Out-Null
        New-NetFirewallRule -DisplayName 'StreamLink-E2E-ET-TCP' -Direction Inbound -Action Allow -Protocol TCP -LocalPort 51829 -RemoteAddress '10.126.126.0/24' -Profile Any | Out-Null

        # EasyTier v2.5+ requires --rpc-portal CLI flag (TOML rpc_portal was removed in #1427)
        $etProcA = Start-BackgroundProcess -FilePath $etCore -WorkingDirectory $etDir -Arguments @('-c', $nodeAConfPath, '--rpc-portal', '127.0.0.1:15888') -StdoutPath $nodeAOut -StderrPath $nodeAErr
        Start-Sleep -Seconds 2
        $etProcB = Start-BackgroundProcess -FilePath $etCore -WorkingDirectory $etDir -Arguments @('-c', $nodeBConfPath, '--rpc-portal', '127.0.0.1:15889') -StdoutPath $nodeBOut -StderrPath $nodeBErr

        $peersConnected = $false
        $peerAOut = ''
        $peerBOut = ''
        for ($i = 0; $i -lt 30; $i++) {
            if ($etProcA.HasExited) {
                Show-LogTail -Path $nodeAOut -Label "et_node_a.out.log"
                Show-LogTail -Path $nodeAErr -Label "et_node_a.err.log"
                throw ("EasyTier Node A exited prematurely with code " + $etProcA.ExitCode)
            }
            if ($etProcB.HasExited) {
                Show-LogTail -Path $nodeBOut -Label "et_node_b.out.log"
                Show-LogTail -Path $nodeBErr -Label "et_node_b.err.log"
                throw ("EasyTier Node B exited prematurely with code " + $etProcB.ExitCode)
            }

            $pa = Invoke-NativeProcess -FilePath $etCli -Arguments @('-p', '127.0.0.1:15888', 'peer') -TimeoutSeconds 10
            $pb = Invoke-NativeProcess -FilePath $etCli -Arguments @('-p', '127.0.0.1:15889', 'peer') -TimeoutSeconds 10
            $peerAOut = $pa.Stdout
            $peerBOut = $pb.Stdout

            if ($pa.ExitCode -eq 0 -and $pb.ExitCode -eq 0 -and ($peerAOut -match '10\.126\.126\.2') -and ($peerBOut -match '10\.126\.126\.1') -and ($peerAOut -match 'sl-e2e-client') -and ($peerBOut -match 'sl-e2e-host')) {
                $peersConnected = $true
                break
            }
            Start-Sleep -Seconds 1
        }

        Write-Host "--- EasyTier Node A (10.126.126.1) peer table ---"
        Write-Host $peerAOut.TrimEnd()
        Write-Host "--- EasyTier Node B (10.126.126.2) peer table ---"
        Write-Host $peerBOut.TrimEnd()

        if (-not $peersConnected) {
            Show-LogTail -Path $nodeAOut -Label "et_node_a.out.log"
            Show-LogTail -Path $nodeAErr -Label "et_node_a.err.log"
            Show-LogTail -Path $nodeBOut -Label "et_node_b.out.log"
            Show-LogTail -Path $nodeBErr -Label "et_node_b.err.log"
            throw "Step D failed: EasyTier Node A and Node B did not discover each other within 30s"
        }

        # Best-effort public peer connector telemetry from Node A (uses StreamLink's DEFAULT_PUBLIC_ET_PEERS)
        $connA = Invoke-NativeProcess -FilePath $etCli -Arguments @('-p', '127.0.0.1:15888', 'connector') -TimeoutSeconds 10
        Write-Host "--- EasyTier Node A connector table (including public peers) ---"
        Write-Host $connA.Stdout.TrimEnd()
        if ($connA.Stdout -match 'Connected') {
            Write-Host "[INFO] Public EasyTier peer handshake also succeeded from CI runner."
        } else {
            Write-Host "[INFO] Public EasyTier peers did not report Connected on this runner (non-fatal; local dual-node mesh verified)."
        }

        # Wait for both Wintun IPv4 addresses to appear and leave Tentative DAD state
        $ipsReady = $false
        for ($i = 0; $i -lt 15; $i++) {
            $ip1 = Get-NetIPAddress -AddressFamily IPv4 -IPAddress '10.126.126.1' -ErrorAction SilentlyContinue | Select-Object -First 1
            $ip2 = Get-NetIPAddress -AddressFamily IPv4 -IPAddress '10.126.126.2' -ErrorAction SilentlyContinue | Select-Object -First 1
            if ($ip1 -and $ip2 -and ($ip1.AddressState -eq 'Preferred') -and ($ip2.AddressState -eq 'Preferred')) {
                $ipsReady = $true
                break
            }
            Start-Sleep -Seconds 1
        }
        if (-not $ipsReady) {
            throw "Step D failed: Wintun IPv4 addresses 10.126.126.1 / 10.126.126.2 did not reach Preferred state"
        }
        Write-Host "[PASS] Both EasyTier Wintun adapters bound: 10.126.126.1 (et_e2e_a) & 10.126.126.2 (et_e2e_b)"

        # ICMP ping in both directions across the virtual tunnel IPs
        $ping1 = Invoke-NativeProcess -FilePath 'ping.exe' -Arguments @('-n', '3', '-w', '2000', '-S', '10.126.126.1', '10.126.126.2') -TimeoutSeconds 20
        Write-Host $ping1.Stdout.TrimEnd()
        if ($ping1.ExitCode -ne 0) {
            throw ("Step D failed: ICMP ping 10.126.126.1 -> 10.126.126.2 failed (exit " + $ping1.ExitCode + ")")
        }

        $ping2 = Invoke-NativeProcess -FilePath 'ping.exe' -Arguments @('-n', '3', '-w', '2000', '-S', '10.126.126.2', '10.126.126.1') -TimeoutSeconds 20
        Write-Host $ping2.Stdout.TrimEnd()
        if ($ping2.ExitCode -ne 0) {
            throw ("Step D failed: ICMP ping 10.126.126.2 -> 10.126.126.1 failed (exit " + $ping2.ExitCode + ")")
        }

        # Real TCP echo roundtrip across 10.126.126.2 -> 10.126.126.1:51829
        Test-TcpEchoOverTunnel -ServerIp '10.126.126.1' -ClientIp '10.126.126.2' -Port 51829
        Write-Host "[PASS] Step D completed."
    } finally {
        Stop-ProcessSafe -Process $etProcB -Label "easytier-core Node B"
        Stop-ProcessSafe -Process $etProcA -Label "easytier-core Node A"
        foreach ($r in $fwRules) { Remove-NetFirewallRule -DisplayName $r -ErrorAction SilentlyContinue }
    }

    # =========================================================================
    # STEP E: Real WireGuard MSI install + Host wg_v6.conf tunnel service E2E
    # =========================================================================
    Write-Step ("Step E: Real WireGuard v" + $WireGuardVersion + " MSI Install & Tunnel Service Verification")
    $wgMsiName = "wireguard-amd64-" + $WireGuardVersion + ".msi"
    $wgMsiPath = Join-Path $dlDir $wgMsiName
    $wgMsiUrl = "https://download.wireguard.com/windows-client/" + $wgMsiName

    $wgExe = "C:\Program Files\WireGuard\wireguard.exe"
    $wgCli = "C:\Program Files\WireGuard\wg.exe"

    if (-not (Test-Path $wgExe) -or -not (Test-Path $wgCli)) {
        Invoke-DownloadWithFallback -Label ("WireGuard v" + $WireGuardVersion + " MSI") -DestPath $wgMsiPath -MinBytes 1000000 -Urls @($wgMsiUrl)
        $msiRes = Invoke-NativeProcess -FilePath 'msiexec.exe' -Arguments @('/i', $wgMsiPath, '/qn', 'DO_NOT_LAUNCH=1') -TimeoutSeconds 180
        Write-Host ("[INFO] msiexec exit code: " + $msiRes.ExitCode)
        if ($msiRes.ExitCode -ne 0 -and $msiRes.ExitCode -ne 3010 -and $msiRes.ExitCode -ne 1638) {
            if ($msiRes.Stderr) { Write-Host ("[STDERR] " + $msiRes.Stderr.TrimEnd()) }
            throw ("Step E failed: WireGuard MSI install exited with code " + $msiRes.ExitCode)
        }
        Start-Sleep -Seconds 2
    }

    if (-not (Test-Path $wgExe) -or -not (Test-Path $wgCli)) {
        throw ("Step E failed: WireGuard binaries missing after MSI install (" + $wgExe + ", " + $wgCli + ")")
    }
    Write-Host ("[PASS] Verified WireGuard binaries: " + $wgExe + " & " + $wgCli)

    $wgIface = 'wg_v6'
    if (($meta.PSObject.Properties.Name -contains 'wg_interface') -and -not [string]::IsNullOrWhiteSpace([string]$meta.wg_interface)) {
        $wgIface = [string]$meta.wg_interface
    }
    $wgSvcName = 'WireGuardTunnel$' + $wgIface
    $wgStageDir = 'C:\Tools\StreamLinkE2E'
    $wgStageConf = Join-Path $wgStageDir ($wgIface + '.conf')
    New-Item -ItemType Directory -Force -Path $wgStageDir | Out-Null
    Copy-Item -Path $wgHostConf -Destination $wgStageConf -Force

    try {
        # Ensure clean slate before installing (only uninstall if a prior tunnel service already exists)
        if (Get-Service -Name $wgSvcName -ErrorAction SilentlyContinue) {
            $preUn = Invoke-NativeProcess -FilePath $wgExe -Arguments @('/uninstalltunnelservice', $wgIface) -TimeoutSeconds 30
            Write-Host ("[INFO] Pre-existing tunnel service removed (exit=" + $preUn.ExitCode + ")")
            for ($i = 0; $i -lt 10; $i++) {
                if (-not (Get-Service -Name $wgSvcName -ErrorAction SilentlyContinue)) { break }
                Start-Sleep -Milliseconds 500
            }
        }

        $instRes = Invoke-NativeProcess -FilePath $wgExe -Arguments @('/installtunnelservice', $wgStageConf) -TimeoutSeconds 60
        if ($instRes.Stdout) { Write-Host $instRes.Stdout.TrimEnd() }
        if ($instRes.Stderr) { Write-Host ("[STDERR] " + $instRes.Stderr.TrimEnd()) }
        if ($instRes.ExitCode -ne 0) {
            throw ("Step E failed: /installtunnelservice exited with code " + $instRes.ExitCode)
        }

        $wgShowOut = ''
        $wgReady = $false
        for ($i = 0; $i -lt 20; $i++) {
            $showRes = Invoke-NativeProcess -FilePath $wgCli -Arguments @('show', $wgIface) -TimeoutSeconds 15
            if ($showRes.ExitCode -eq 0 -and ($showRes.Stdout -match 'public key:') -and ($showRes.Stdout -match 'listening port:')) {
                $wgShowOut = $showRes.Stdout
                $wgReady = $true
                break
            }
            Start-Sleep -Milliseconds 500
        }

        if (-not $wgReady) {
            throw ("Step E failed: wg.exe show " + $wgIface + " did not report an active interface")
        }

        Write-Host ("--- wg.exe show " + $wgIface + " ---")
        Write-Host $wgShowOut.TrimEnd()

        $expectedHostPub = [string]$meta.host_wg_pub
        $expectedClientPub = [string]$meta.client_wg_pub
        $expectedPort = [string]$meta.wg_port

        if ($wgShowOut -notmatch ("public key:\s*" + [regex]::Escape($expectedHostPub))) {
            throw ("Step E failed: WireGuard public key mismatch! Expected: " + $expectedHostPub)
        }
        if ($wgShowOut -notmatch ("listening port:\s*" + [regex]::Escape($expectedPort))) {
            throw ("Step E failed: WireGuard listening port mismatch! Expected: " + $expectedPort)
        }
        if ($wgShowOut -notmatch ("peer:\s*" + [regex]::Escape($expectedClientPub))) {
            throw ("Step E failed: WireGuard peer public key mismatch! Expected: " + $expectedClientPub)
        }
        if ($wgShowOut -notmatch 'allowed ips:\s*10\.126\.127\.2/32') {
            throw "Step E failed: WireGuard allowed ips mismatch (expected 10.126.127.2/32)"
        }

        $wgIp = Get-NetIPAddress -AddressFamily IPv4 -IPAddress '10.126.127.1' -ErrorAction SilentlyContinue
        if (-not $wgIp) {
            throw "Step E failed: WireGuard interface IP 10.126.127.1 not found on host"
        }

        Write-Host ("[PASS] WireGuard tunnel " + $wgIface + " active with exact host pubkey, peer pubkey, port " + $expectedPort + ", and IP 10.126.127.1.")
        Write-Host "[PASS] Step E completed."
    } finally {
        try {
            if (Get-Service -Name $wgSvcName -ErrorAction SilentlyContinue) {
                $unRes = Invoke-NativeProcess -FilePath $wgExe -Arguments @('/uninstalltunnelservice', $wgIface) -TimeoutSeconds 60
                Write-Host ("[CLEANUP] /uninstalltunnelservice " + $wgIface + " exit=" + $unRes.ExitCode)
                for ($i = 0; $i -lt 15; $i++) {
                    if (-not (Get-Service -Name $wgSvcName -ErrorAction SilentlyContinue)) { break }
                    Start-Sleep -Milliseconds 500
                }
            }
        } catch {
            Write-Host ("[CLEANUP] Warning uninstalling WireGuard tunnel: " + $_.Exception.Message)
        }
        Remove-Item -Recurse -Force $wgStageDir -ErrorAction SilentlyContinue
    }

    # =========================================================================
    # STEP F: Real StreamLinkHelper Windows Service + Fast Parallel Reapply E2E
    # =========================================================================
    Write-Step "Step F: Real StreamLinkHelper Windows Service & Fast Parallel Reapply E2E"
    $existingRules = @(Get-NetFirewallRule -Name 'StreamLink-*' -ErrorAction SilentlyContinue | Select-Object -ExpandProperty Name)
    try {
        $instHelper = Invoke-NativeProcess -FilePath $resolvedExe -Arguments @('--install-helper-e2e', $etDir) -TimeoutSeconds 60
        if ($instHelper.Stdout) { Write-Host $instHelper.Stdout.TrimEnd() }
        if ($instHelper.Stderr) { Write-Host ("[STDERR] " + $instHelper.Stderr.TrimEnd()) }
        if ($instHelper.ExitCode -ne 0) {
            throw ("Step F failed: --install-helper-e2e exited with code " + $instHelper.ExitCode)
        }
        if ($instHelper.Stdout -notmatch 'HELPER INSTALL E2E OK!') {
            throw "Step F failed: stdout missing 'HELPER INSTALL E2E OK!'"
        }

        $helperSvc = Get-Service -Name 'StreamLinkHelper' -ErrorAction Stop
        if ($helperSvc.Status -ne 'Running') {
            throw ("Step F failed: StreamLinkHelper service is not Running (Status=" + $helperSvc.Status + ")")
        }
        if (-not (Test-Path 'C:\ProgramData\StreamLink\ipc\runtime.json')) {
            throw "Step F failed: C:\ProgramData\StreamLink\ipc\runtime.json missing"
        }

        Test-HelperAdmission

        # Pass 1: Cold reapply via IPC (installs easytier service & wg_v6 in parallel)
        $ipc1 = Invoke-NativeProcess -FilePath $resolvedExe -Arguments @('--test-helper-ipc') -TimeoutSeconds 60
        if ($ipc1.Stdout) { Write-Host ("[Pass 1] " + $ipc1.Stdout.TrimEnd()) }
        if ($ipc1.Stderr) { Write-Host ("[STDERR] " + $ipc1.Stderr.TrimEnd()) }
        if ($ipc1.ExitCode -ne 0 -or $ipc1.Stdout -notmatch 'HELPER IPC E2E OK!') {
            throw ("Step F Pass 1 failed (exit=" + $ipc1.ExitCode + ")")
        }

        $etSvc1 = Get-Service -Name 'easytier' -ErrorAction Stop
        $wgSvc1 = Get-Service -Name $wgSvcName -ErrorAction Stop
        if ($etSvc1.Status -ne 'Running' -or $wgSvc1.Status -ne 'Running') {
            throw ("Step F Pass 1 failed: services not running (et=" + $etSvc1.Status + ", wg=" + $wgSvc1.Status + ")")
        }

        # Pass 2: Warm fast-path reapply via IPC (in-place EasyTier restart + parallel WG reload)
        $ipc2 = Invoke-NativeProcess -FilePath $resolvedExe -Arguments @('--test-helper-ipc') -TimeoutSeconds 60
        if ($ipc2.Stdout) { Write-Host ("[Pass 2] " + $ipc2.Stdout.TrimEnd()) }
        if ($ipc2.Stderr) { Write-Host ("[STDERR] " + $ipc2.Stderr.TrimEnd()) }
        if ($ipc2.ExitCode -ne 0 -or $ipc2.Stdout -notmatch 'HELPER IPC E2E OK!') {
            throw ("Step F Pass 2 failed (exit=" + $ipc2.ExitCode + ")")
        }

        $etSvc2 = Get-Service -Name 'easytier' -ErrorAction Stop
        $wgSvc2 = Get-Service -Name $wgSvcName -ErrorAction Stop
        if ($etSvc2.Status -ne 'Running' -or $wgSvc2.Status -ne 'Running') {
            throw ("Step F Pass 2 failed: services not running (et=" + $etSvc2.Status + ", wg=" + $wgSvc2.Status + ")")
        }
        Write-Host "[PASS] Step F completed (StreamLinkHelper SCM service + fast parallel tunnel reapply verified)."
    } finally {
        try {
            if (Get-Service -Name 'StreamLinkHelper' -ErrorAction SilentlyContinue) {
                Stop-Service -Name 'StreamLinkHelper' -Force -ErrorAction SilentlyContinue
                & sc.exe delete StreamLinkHelper 2>&1 | Out-Null
            }
            if (Get-Service -Name 'easytier' -ErrorAction SilentlyContinue) {
                Stop-Service -Name 'easytier' -Force -ErrorAction SilentlyContinue
                if (Test-Path $etCli) { & $etCli service uninstall 2>&1 | Out-Null }
                if (Get-Service -Name 'easytier' -ErrorAction SilentlyContinue) {
                    & sc.exe delete easytier 2>&1 | Out-Null
                }
            }
            Get-Process -Name 'easytier-core' -ErrorAction SilentlyContinue | Stop-Process -Force -ErrorAction SilentlyContinue
            if (Get-Service -Name $wgSvcName -ErrorAction SilentlyContinue) {
                & $wgExe /uninstalltunnelservice $wgIface 2>&1 | Out-Null
            }
            Remove-Item -Recurse -Force 'C:\ProgramData\StreamLink' -ErrorAction SilentlyContinue
            Remove-Item -Recurse -Force 'C:\Tools\WireGuard' -ErrorAction SilentlyContinue
        } catch {
            Write-Host ("[CLEANUP] Step F warning: " + $_.Exception.Message)
        } finally {
            Get-NetFirewallRule -Name 'StreamLink-*' -ErrorAction SilentlyContinue |
                Where-Object { $_.Name -notin $existingRules -and $_.Group -eq 'StreamLink' } | Remove-NetFirewallRule
            foreach ($name in @('StreamLinkHelper', 'easytier', $wgSvcName)) {
                for ($i = 0; $i -lt 20; $i++) {
                    if (!(Get-Service -Name $name -ErrorAction SilentlyContinue)) { break }
                    Start-Sleep -Milliseconds 250
                }
                if (Get-Service -Name $name -ErrorAction SilentlyContinue) {
                    throw "Service remains after cleanup: $name"
                }
            }
        }
    }

    Write-Step "ALL WINDOWS E2E CONNECTIVITY CHECKS PASSED!"
} finally {
    Remove-Item -Recurse -Force $workDir -ErrorAction SilentlyContinue
}
