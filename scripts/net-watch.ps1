<#
.SYNOPSIS
    Monitoramento continuo somente leitura (NOC) de latencia, banda e erros da interface com exportacao CSV.

.DESCRIPTION
    Coleta amostras periodicas de latencia ICMP (gateway padrao, 1.1.1.1, salto ISP opcional e
    alvos extras), throughput de rede (RX/TX em kbps) e deltas de erros/descartes do adaptador,
    exibindo alertas de picos/perda em tempo real e salvando serie temporal em CSV (.\reports\)
    com separador decimal universal (ponto, InvariantCulture).

    100% somente leitura: nao altera configuracoes de rede, registro ou sistema.
    Compativel com Windows PowerShell 5.1 e PowerShell 7+.

.PARAMETER IntervalSeconds
    Intervalo alvo em segundos entre cada amostra (padrao: 3, intervalo: 1..60).

.PARAMETER DurationSeconds
    Duracao total da coleta em segundos. Use 0 (padrao) para rodar continuamente ate Ctrl+C.

.PARAMETER AdapterName
    Nome do adaptador de rede a monitorar. Quando omitido, detecta o adaptador da rota padrao.

.PARAMETER ExtraTargets
    Lista opcional de IPs ou hostnames adicionais para monitorar (ex.: servidor de jogo, VPN, 8.8.8.8).

.PARAMETER DiscoverIspHop
    Quando ativado, executa uma sonda somente leitura com TTL=2..4 para identificar automaticamente
    o primeiro salto externo (ISP) apos o roteador local.

.PARAMETER SpikeThresholdMs
    Limite em milissegundos para marcar uma amostra como SPIKE (padrao: 80 ms).

.PARAMETER NoCsv
    Nao grava arquivo CSV em .\reports\; exibe apenas no console.

.EXAMPLE
    powershell -ExecutionPolicy Bypass -File .\scripts\net-watch.ps1

.EXAMPLE
    powershell -ExecutionPolicy Bypass -File .\scripts\net-watch.ps1 -DurationSeconds 60 -DiscoverIspHop

.EXAMPLE
    powershell -ExecutionPolicy Bypass -File .\scripts\net-watch.ps1 -IntervalSeconds 2 -ExtraTargets '8.8.8.8' -SpikeThresholdMs 60
#>

[CmdletBinding()]
param(
    [ValidateRange(1, 60)]
    [int]$IntervalSeconds = 3,

    [ValidateRange(0, 86400)]
    [int]$DurationSeconds = 0,

    [string]$AdapterName,

    [string[]]$ExtraTargets = @(),

    [switch]$DiscoverIspHop,

    [ValidateRange(10, 5000)]
    [int]$SpikeThresholdMs = 80,

    [switch]$NoCsv
)

$ErrorActionPreference = 'SilentlyContinue'
$invariantCulture = [System.Globalization.CultureInfo]::InvariantCulture

function Get-WatchAdapter {
    param(
        [object[]]$UpAdapters,
        [string]$RequestedName
    )

    if (-not [string]::IsNullOrWhiteSpace($RequestedName)) {
        return ($UpAdapters | Where-Object { $_.Name -eq $RequestedName } | Select-Object -First 1)
    }

    $defaultRoute = Get-NetRoute -DestinationPrefix '0.0.0.0/0' -ErrorAction SilentlyContinue |
        Sort-Object -Property RouteMetric, InterfaceMetric |
        Select-Object -First 1

    if ($defaultRoute) {
        $byIndex = $UpAdapters | Where-Object { $_.ifIndex -eq $defaultRoute.InterfaceIndex } | Select-Object -First 1
        if ($byIndex) { return $byIndex }
    }

    return ($UpAdapters | Select-Object -First 1)
}

function Get-FirstExternalHop {
    param(
        [string]$ProbeDestination = '1.1.1.1',
        [string]$GatewayAddress
    )

    $pingClient = $null
    try {
        $pingClient = New-Object -TypeName System.Net.NetworkInformation.Ping
        $buffer = [System.Text.Encoding]::ASCII.GetBytes('win-net-audit')
        for ($ttl = 2; $ttl -le 4; $ttl++) {
            $options = New-Object -TypeName System.Net.NetworkInformation.PingOptions($ttl, $true)
            $reply = $pingClient.Send($ProbeDestination, 1500, $buffer, $options)
            if ($reply -and $reply.Address) {
                $hopIp = $reply.Address.ToString()
                if (($hopIp -ne '0.0.0.0') -and ($hopIp -ne $GatewayAddress) -and ($hopIp -ne $ProbeDestination)) {
                    return $hopIp
                }
            }
        }
    } catch {
        $null = $_
    } finally {
        if ($pingClient) { $pingClient.Dispose() }
    }
    return $null
}

function Invoke-SinglePing {
    param(
        [System.Net.NetworkInformation.Ping]$Client,
        [string]$Target,
        [int]$TimeoutMs = 1000
    )

    try {
        $reply = $Client.Send($Target, $TimeoutMs)
        if ($reply -and $reply.Status -eq [System.Net.NetworkInformation.IPStatus]::Success) {
            return [int]$reply.RoundtripTime
        }
    } catch {
        $null = $_
    }
    return -1
}

function ConvertTo-SafeColumnName {
    param(
        [string]$Target,
        [hashtable]$UsedLabels
    )
    $clean = ($Target -replace '[^a-zA-Z0-9]', '_')
    $candidate = "Target_${clean}_ms"
    $suffix = 2
    while ($UsedLabels.ContainsKey($candidate)) {
        $candidate = "Target_${clean}_${suffix}_ms"
        $suffix++
    }
    $UsedLabels[$candidate] = $true
    return $candidate
}

$upAdapters = @(Get-NetAdapter -ErrorAction SilentlyContinue | Where-Object { $_.Status -eq 'Up' })
$adapterObj = Get-WatchAdapter -UpAdapters $upAdapters -RequestedName $AdapterName
if (-not $adapterObj) {
    if (-not [string]::IsNullOrWhiteSpace($AdapterName)) {
        $availableNames = ($upAdapters | Select-Object -ExpandProperty Name) -join ', '
        Write-Host "ERRO: Adaptador '$AdapterName' nao encontrado ou inativo. Ativos: $availableNames" -ForegroundColor Red
    } else {
        Write-Host "ERRO: Nenhum adaptador de rede ativo encontrado." -ForegroundColor Red
    }
    exit 1
}

$targetAdapter = $adapterObj.Name
$gateway = (Get-NetRoute -DestinationPrefix '0.0.0.0/0' -ErrorAction SilentlyContinue |
    Sort-Object -Property RouteMetric, InterfaceMetric |
    Select-Object -First 1).NextHop

$ispHop = $null
if ($DiscoverIspHop) {
    $ispHop = Get-FirstExternalHop -GatewayAddress $gateway
}

$cleanExtras = @($ExtraTargets |
    ForEach-Object { if ($_) { $_ -split '[,;]' } } |
    ForEach-Object { $_.Trim() } |
    Where-Object { -not [string]::IsNullOrWhiteSpace($_) } |
    Select-Object -Unique)

$usedLabels = @{}
$monitorTargets = @()
if ($gateway -and $gateway -ne '0.0.0.0') {
    $usedLabels['Gateway_ms'] = $true
    $monitorTargets += [PSCustomObject]@{ Label = 'Gateway_ms'; Address = $gateway }
}
if ($ispHop) {
    $usedLabels['IspHop_ms'] = $true
    $monitorTargets += [PSCustomObject]@{ Label = 'IspHop_ms'; Address = $ispHop }
}
$usedLabels['CF_1111_ms'] = $true
$monitorTargets += [PSCustomObject]@{ Label = 'CF_1111_ms'; Address = '1.1.1.1' }
foreach ($extra in $cleanExtras) {
    if ($extra -notin @($gateway, $ispHop, '1.1.1.1')) {
        $monitorTargets += [PSCustomObject]@{
            Label   = (ConvertTo-SafeColumnName -Target $extra -UsedLabels $usedLabels)
            Address = $extra
        }
    }
}

$csvPath = $null
if (-not $NoCsv) {
    $baseDir = if (-not [string]::IsNullOrWhiteSpace($PSScriptRoot)) {
        Split-Path -Path $PSScriptRoot -Parent
    } else {
        (Get-Location).Path
    }
    $reportDir = Join-Path -Path $baseDir -ChildPath 'reports'
    New-Item -ItemType Directory -Path $reportDir -Force | Out-Null
    $csvPath = Join-Path -Path $reportDir -ChildPath ("net-watch_{0}.csv" -f (Get-Date -Format 'yyyyMMdd_HHmmss'))
}

Write-Host "`n================================================================" -ForegroundColor DarkCyan
Write-Host "  WIN-NET-AUDIT | Monitoramento Continuo NOC (Somente Leitura)" -ForegroundColor Cyan
Write-Host "  Adaptador : $targetAdapter ($($adapterObj.LinkSpeed))" -ForegroundColor Cyan
Write-Host "  Intervalo : ${IntervalSeconds}s | Duracao: $(if ($DurationSeconds -gt 0) { "${DurationSeconds}s" } else { 'continuo (Ctrl+C para parar)' })" -ForegroundColor Cyan
Write-Host "  Alvos     : $(($monitorTargets | ForEach-Object { "$($_.Label)=$($_.Address)" }) -join ' | ')" -ForegroundColor Cyan
if ($csvPath) {
    Write-Host "  CSV       : $csvPath" -ForegroundColor Cyan
}
Write-Host "================================================================`n" -ForegroundColor DarkCyan

$pingClient = New-Object -TypeName System.Net.NetworkInformation.Ping
$prevStat = Get-NetAdapterStatistics -Name $targetAdapter -ErrorAction SilentlyContinue
$prevTimestamp = Get-Date
$startTime = $prevTimestamp

$sampleCount = 0
$spikeCount = 0
$lossSampleCount = 0
$totalErrorDelta = 0
$totalDiscardDelta = 0
$historyByTarget = @{}
foreach ($mt in $monitorTargets) {
    $historyByTarget[$mt.Label] = New-Object -TypeName System.Collections.ArrayList
}

try {
    $csvHeaderWritten = $false
    $nextWakeTime = $startTime.AddSeconds($IntervalSeconds)

    while ($true) {
        $waitMs = [int]($nextWakeTime - (Get-Date)).TotalMilliseconds
        if ($waitMs -gt 0) {
            Start-Sleep -Milliseconds $waitMs
        }

        $now = Get-Date
        $elapsed = ($now - $prevTimestamp).TotalSeconds
        if ($elapsed -le 0) { $elapsed = $IntervalSeconds }

        $currStat = Get-NetAdapterStatistics -Name $targetAdapter -ErrorAction SilentlyContinue
        $rxKbps = 0.0
        $txKbps = 0.0
        $rxErrDelta = 0
        $txErrDelta = 0
        $rxDiscDelta = 0

        if ($prevStat -and $currStat) {
            $rxDeltaBytes = [math]::Max(0, [double]($currStat.ReceivedBytes - $prevStat.ReceivedBytes))
            $txDeltaBytes = [math]::Max(0, [double]($currStat.SentBytes - $prevStat.SentBytes))
            $rxKbps = [math]::Round(($rxDeltaBytes * 8) / ($elapsed * 1000), 1)
            $txKbps = [math]::Round(($txDeltaBytes * 8) / ($elapsed * 1000), 1)
            $rxErrDelta = [math]::Max(0, [int64]($currStat.ReceivedPacketErrors - $prevStat.ReceivedPacketErrors))
            $txErrDelta = [math]::Max(0, [int64]($currStat.OutboundPacketErrors - $prevStat.OutboundPacketErrors))
            $rxDiscDelta = [math]::Max(0, [int64]($currStat.ReceivedDiscardedPackets - $prevStat.ReceivedDiscardedPackets))
        }

        $prevStat = $currStat
        $prevTimestamp = $now

        $rowOrdered = [ordered]@{
            Timestamp = $now.ToString('yyyy-MM-dd HH:mm:ss', $invariantCulture)
        }

        $hasLoss = $false
        $hasSpike = $false
        $pingDisplayParts = @()

        foreach ($mt in $monitorTargets) {
            $rtt = Invoke-SinglePing -Client $pingClient -Target $mt.Address
            $rowOrdered[$mt.Label] = $rtt
            $null = $historyByTarget[$mt.Label].Add($rtt)

            if ($rtt -lt 0) {
                $hasLoss = $true
                $pingDisplayParts += "$($mt.Label)=TIMEOUT"
            } else {
                if ($rtt -ge $SpikeThresholdMs) { $hasSpike = $true }
                $pingDisplayParts += "$($mt.Label)=${rtt}ms"
            }
        }

        $status = 'OK'
        if ($hasLoss) {
            $status = 'LOSS'
            $lossSampleCount++
        } elseif ($hasSpike) {
            $status = 'SPIKE'
            $spikeCount++
        }

        $totalErrorDelta += ($rxErrDelta + $txErrDelta)
        $totalDiscardDelta += $rxDiscDelta

        $rxStr = $rxKbps.ToString('0.0', $invariantCulture)
        $txStr = $txKbps.ToString('0.0', $invariantCulture)

        $rowOrdered['RX_kbps'] = $rxStr
        $rowOrdered['TX_kbps'] = $txStr
        $rowOrdered['RxErrorsDelta'] = $rxErrDelta
        $rowOrdered['TxErrorsDelta'] = $txErrDelta
        $rowOrdered['RxDiscardsDelta'] = $rxDiscDelta
        $rowOrdered['Status'] = $status

        $rowObj = [PSCustomObject]$rowOrdered
        $sampleCount++

        $lineColor = switch ($status) {
            'LOSS'  { 'Red' }
            'SPIKE' { 'Yellow' }
            default { 'Gray' }
        }
        $lineText = "[{0}] [{1,-5}] {2} | RX={3} kbps TX={4} kbps | Err={5} Disc={6}" -f `
            $now.ToString('HH:mm:ss', $invariantCulture), $status, ($pingDisplayParts -join ' | '), $rxStr, $txStr, ($rxErrDelta + $txErrDelta), $rxDiscDelta
        Write-Host $lineText -ForegroundColor $lineColor

        if ($csvPath) {
            if (-not $csvHeaderWritten) {
                $rowObj | Export-Csv -Path $csvPath -NoTypeInformation -Encoding UTF8
                $csvHeaderWritten = $true
            } else {
                $rowObj | Export-Csv -Path $csvPath -NoTypeInformation -Append -Encoding UTF8
            }
        }

        if (($DurationSeconds -gt 0) -and ((($now - $startTime).TotalSeconds) -ge $DurationSeconds)) {
            break
        }

        $nextWakeTime = $nextWakeTime.AddSeconds($IntervalSeconds)
        if ($nextWakeTime -lt (Get-Date)) {
            $nextWakeTime = (Get-Date).AddMilliseconds(200)
        }
    }
} finally {
    if ($pingClient) { $pingClient.Dispose() }

    Write-Host "`n=== RESUMO DO MONITORAMENTO ($sampleCount AMOSTRAS) ===" -ForegroundColor Cyan
    $targetSummaries = @()
    foreach ($mt in $monitorTargets) {
        $allVals = @($historyByTarget[$mt.Label])
        $validVals = @($allVals | Where-Object { $_ -ge 0 })
        $sent = $allVals.Count
        $recv = $validVals.Count
        $lossPct = if ($sent -gt 0) { [math]::Round((($sent - $recv) / [double]$sent) * 100, 1) } else { 0.0 }

        if ($recv -gt 0) {
            $m = $validVals | Measure-Object -Minimum -Maximum -Average
            $jitter = 0.0
            if ($recv -gt 1) {
                $dSum = 0.0
                for ($k = 1; $k -lt $recv; $k++) {
                    $dSum += [math]::Abs($validVals[$k] - $validVals[$k - 1])
                }
                $jitter = [math]::Round($dSum / ($recv - 1), 1)
            }
            $targetSummaries += [PSCustomObject]@{
                Alvo      = "$($mt.Label) ($($mt.Address))"
                Amostras  = $sent
                Perda_Pct = $lossPct
                Min_ms    = [math]::Round($m.Minimum, 1)
                Avg_ms    = [math]::Round($m.Average, 1)
                Max_ms    = [math]::Round($m.Maximum, 1)
                Jitter_ms = $jitter
            }
        } else {
            $targetSummaries += [PSCustomObject]@{
                Alvo      = "$($mt.Label) ($($mt.Address))"
                Amostras  = $sent
                Perda_Pct = 100.0
                Min_ms    = -1
                Avg_ms    = -1
                Max_ms    = -1
                Jitter_ms = -1
            }
        }
    }

    if ($targetSummaries.Count -gt 0) {
        $targetSummaries | Format-Table -AutoSize
    }

    Write-Host ("Picos (>= {0}ms): {1} | Amostras com perda: {2} | Novos erros NIC: {3} | Novos descartes: {4}" -f `
        $SpikeThresholdMs, $spikeCount, $lossSampleCount, $totalErrorDelta, $totalDiscardDelta) -ForegroundColor Yellow

    if ($csvPath -and (Test-Path -Path $csvPath)) {
        Write-Host "CSV salvo em: $csvPath" -ForegroundColor Green
    }
}
