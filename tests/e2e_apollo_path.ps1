# Run on the Apollo host with both virtual adapters present. No service,
# registry, route or firewall changes. The operator controls the remote client.
[CmdletBinding()]
param(
    [ValidateSet('Cold127','Fallback126','Recovery126','Next127','DirectDenied')]
    [string]$Scenario = 'Cold127',
    [ValidateSet('Console','Tray')][string]$Launcher = 'Console',
    [int]$WgAdapter,
    [int]$EtAdapter,
    [ValidateRange(1,65535)][int]$VideoPort = 47998,
    [string]$ReportPath = ("apollo-" + [guid]::NewGuid().ToString('N') + ".json")
)

# Also used by disposable CI. Local Helper frames have a big-endian length.
function Invoke-StreamLinkHelper {
    param([string]$Action, [hashtable]$Fields = @{})
    $runtime = Get-Content -Raw -Encoding UTF8 -LiteralPath 'C:\ProgramData\StreamLink\ipc\runtime.json' | ConvertFrom-Json
    $request = @{ action = $Action; token = $runtime.token } + $Fields
    $body = [Text.Encoding]::UTF8.GetBytes(($request | ConvertTo-Json -Compress))
    $socket = New-Object Net.Sockets.TcpClient
    try {
        $socket.ReceiveTimeout = 20000
        $socket.SendTimeout = 3000
        $socket.Connect([Net.IPAddress]::Loopback, [int]$runtime.port)
        $stream = $socket.GetStream()
        $reader = New-Object IO.BinaryReader($stream)
        $header = [BitConverter]::GetBytes([Net.IPAddress]::HostToNetworkOrder([int]$body.Length))
        $stream.Write($header, 0, 4)
        $stream.Write($body, 0, $body.Length)
        $length = [Net.IPAddress]::NetworkToHostOrder($reader.ReadInt32())
        if ($length -lt 1 -or $length -gt 1048576) { throw 'Invalid Helper frame' }
        $bytes = $reader.ReadBytes($length)
        if ($bytes.Length -ne $length) { throw 'Incomplete Helper frame' }
        $response = [Text.Encoding]::UTF8.GetString($bytes) | ConvertFrom-Json
        if (!$response.ok -or $response.version -ne $ExpectedHelperVersion) { throw "Helper $ExpectedHelperVersion failed: $Action" }
        return $response.data
    } finally {
        $socket.Dispose()
    }
}
$cargoTomlPath = Join-Path $PSScriptRoot '..\src-tauri\Cargo.toml'
$cargoToml = Get-Content -Raw -Encoding UTF8 -LiteralPath $cargoTomlPath
$versionMatch = [regex]::Match($cargoToml, '(?m)^version = "([^"]+)"')
if (!$versionMatch.Success) { throw 'Unable to determine StreamLink Helper version' }
$ExpectedHelperVersion = $versionMatch.Groups[1].Value

if ($MyInvocation.InvocationName -eq '.') { return }

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
if ($WgAdapter -le 0 -or $EtAdapter -le 0 -or $WgAdapter -eq $EtAdapter) {
    throw 'Specify distinct -WgAdapter and -EtAdapter numbers from tshark -D'
}
if (Test-Path -LiteralPath $ReportPath) { throw 'Use a new report filename' }

$recovery = $Scenario -eq 'Recovery126'
$denied = $Scenario -eq 'DirectDenied'
$expected = if ($denied) { 'none' } elseif ($Scenario.EndsWith('126')) { 'et126' } else { 'wg127' }
$seconds = if ($recovery) { 120 } else { 60 }
$lead = if ($recovery) { 15 } else { 30 }
$duration = $seconds + $lead
$errorsFound = New-Object 'Collections.Generic.HashSet[string]'
$samples = New-Object Collections.ArrayList
$result = [ordered]@{
    scenario = $Scenario; launcher = $Launcher; expected = $expected
    startedUtc = [DateTime]::UtcNow.ToString('o'); observationSeconds = $seconds
    helperVersion = $null; videoPort = $VideoPort; bytes127 = 0L; bytes126 = 0L
    samples = $samples; passed = $false
}
function Get-TunnelProcesses {
    $services = @(Get-CimInstance Win32_Service -Filter "Name='WireGuardTunnel`$wg_v6' OR Name='easytier'" |
        Sort-Object Name | Select-Object -ExpandProperty ProcessId)
    if ($services.Count -ne 2 -or $services -contains 0) { throw 'Expected both tunnel services' }
    return ($services -join ',')
}

$stage = 'preflight'
$capture = $null
try {
    $first = Invoke-StreamLinkHelper get_apollo_flow_stats
    $owner = Get-Process -Id $first.apollo_pid
    $result.apolloVersion = $owner.MainModule.FileVersionInfo.FileVersion
    $result.streamLinkVersion = (Get-Process -Name StreamLink | Select-Object -First 1).MainModule.FileVersionInfo.FileVersion
    if (!(Get-NetUDPEndpoint -LocalPort $VideoPort -OwningProcess $owner.Id -ErrorAction SilentlyContinue) -and $recovery) {
        throw 'Video socket is not owned by Apollo'
    }
    $result.helperVersion = $ExpectedHelperVersion
    if ($recovery) {
        if ($first.session -ne 'active' -or $first.stream_path -ne 'et126') { throw 'Start on 126' }
    } elseif ($first.session -ne 'idle') { throw 'Start idle' }
    $processes = Get-TunnelProcesses
    $apollo = $first.apollo_pid
    $stage = 'capture-start'
    $capture = New-Object Diagnostics.Process
    $capture.StartInfo.FileName = (Get-Command tshark.exe -ErrorAction Stop).Source
    $capture.StartInfo.UseShellExecute = $false
    $capture.StartInfo.CreateNoWindow = $true
    $capture.StartInfo.RedirectStandardOutput = $true
    $capture.StartInfo.RedirectStandardError = $true
    # Capture only the video direction. Never persist payloads or raw log lines.
    $filter = "udp src port $VideoPort and ((src host 10.126.127.1 and dst host 10.126.127.2) or (src host 10.126.126.1 and dst host 10.126.126.2))"
    $capture.StartInfo.Arguments = "-f ""$filter"" -i $WgAdapter -i $EtAdapter -a duration:$duration -n -T fields -e frame.time_epoch -e frame.interface_id -e ip.src -e udp.length"
    if (!$capture.Start()) { throw 'Capture did not start' }
    $output = $capture.StandardOutput.ReadToEndAsync()
    $diagnostics = $capture.StandardError.ReadToEndAsync()
    $timer = [Diagnostics.Stopwatch]::StartNew()
    $start = [DateTimeOffset]::UtcNow.ToUnixTimeMilliseconds() / 1000.0
    $stage = 'observation'
    $prompted = $false
    $active = $recovery
    $previous = 0
    while (!$capture.HasExited -and $timer.Elapsed.TotalSeconds -lt $duration) {
        $t = [int][Math]::Floor($timer.Elapsed.TotalSeconds)
        if ($t - $previous -gt 5) { [void]$errorsFound.Add('sampling-gap') }
        $previous = $t
        if (!$prompted -and $t -ge 3) {
            $prompted = $true
            if ($recovery) { Write-Host 'Restore client 127 reachability now. Keep the session active.' }
            else { Write-Host "Attempt launch via $Launcher now. Keep motion on screen until completion." }
        }
        Write-Progress -Activity $Scenario -Status "$t / $duration s" -PercentComplete (100 * $t / $duration)
        $flow = Invoke-StreamLinkHelper get_apollo_flow_stats
        $gate = Invoke-StreamLinkHelper get_apollo126_gate
        if ($flow.session -notin @('idle','starting','active','ending','unknown') -or
            $flow.stream_path -notin @('none','wg127','et126','mixed','unknown','other') -or
            $gate.effective -notin @('allowed','blocked_new_126','direct_blocked_126','degraded')) { throw 'Unexpected telemetry' }
        [void]$samples.Add([ordered]@{ second = $t; session = $flow.session; path = $flow.stream_path
            gate = $gate.effective; verified = [bool]$gate.verified; bps127 = $flow.video_127_bps; bps126 = $flow.video_126_bps })
        if ($flow.session -eq 'active') { $active = $true }
        if ($active -and $flow.session -ne 'active') { [void]$errorsFound.Add('session-interrupted') }
        if ($denied -and ($active -or !$gate.verified -or $gate.effective -ne 'direct_blocked_126')) {
            [void]$errorsFound.Add('direct-policy-failed')
        }
        if ($flow.apollo_pid -ne $apollo -or $owner.HasExited -or (Get-TunnelProcesses) -ne $processes) {
            [void]$errorsFound.Add('process-changed')
        }
        if ($t -ge $lead -or $recovery) {
            if ($flow.stream_path -ne $expected -or (!$denied -and !$active)) { [void]$errorsFound.Add('telemetry-mismatch') }
            if (!$denied -and !(Get-NetUDPEndpoint -LocalPort $VideoPort -OwningProcess $apollo -ErrorAction SilentlyContinue)) {
                [void]$errorsFound.Add('video-socket-mismatch')
            }
            if ($recovery -and $t -ge $lead -and !(Test-Connection 10.126.127.2 -Count 1 -Quiet)) {
                [void]$errorsFound.Add('127-not-restored')
            }
        }
        Start-Sleep -Milliseconds 900
    }
    $stage = 'capture-completion'
    if (!$capture.WaitForExit(10000) -or $capture.ExitCode -ne 0 -or $timer.Elapsed.TotalSeconds -lt $duration - 1) {
        throw 'Incomplete capture'
    }
    if ($diagnostics.Result -match '(?i)[1-9]\d* packets dropped|dropped:\s*[1-9]') { [void]$errorsFound.Add('capture-loss') }
    if (!$samples.Count -or $samples[-1].second -lt $duration - 5) { [void]$errorsFound.Add('missing-samples') }
    $stage = 'packet-analysis'
    $last = if ($recovery) { 0 } else { $lead }
    foreach ($line in $output.Result.Split([char]10)) {
        if (!$line.Trim()) { continue }
        $stamp, $id, $source, $length = $line.Trim().Split([char]9)
        $time = [double]::Parse($stamp, [Globalization.CultureInfo]::InvariantCulture) - $start
        $bytes = [int]$length - 8
        if ($bytes -le 0) { continue }
        if ($source -eq '10.126.127.1' -and $id -eq '0') { $result.bytes127 += $bytes; $path = 'wg127' }
        elseif ($source -eq '10.126.126.1' -and $id -eq '1') { $result.bytes126 += $bytes; $path = 'et126' }
        else { throw 'Adapter mismatch' }
        if ($path -ne $expected) { [void]$errorsFound.Add('unexpected-video-route') }
        if ($time - $last -gt 3) { [void]$errorsFound.Add('video-gap') }
        $last = [Math]::Max([double]$last, $time)
    }
    if (!$denied -and $duration - $last -gt 3) { [void]$errorsFound.Add('missing-video') }
    $result.passed = $errorsFound.Count -eq 0
} catch {
    [void]$errorsFound.Add($stage)
} finally {
    if ($capture) {
        try { if (!$capture.HasExited) { $capture.Kill() } } catch {}
        $capture.Dispose()
    }
    Write-Progress -Activity $Scenario -Completed
    $result.failures = @($errorsFound)
    $result.finishedUtc = [DateTime]::UtcNow.ToString('o')
    $json = $result | ConvertTo-Json -Depth 5
    $json | Out-File -LiteralPath $ReportPath -Encoding utf8 -NoClobber
    Write-Output $json
}
if (!$result.passed) { throw 'Apollo acceptance failed; see JSON failures' }
