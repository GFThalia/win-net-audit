<#
.SYNOPSIS
    Auditoria somente leitura (SOC + NOC) de conexoes de rede, placa de rede e latencia no Windows.

.DESCRIPTION
    Executa verificacoes de seguranca (SOC) e conectividade/performance (NOC) sem realizar
    qualquer alteracao no sistema:
      - Conexoes TCP externas ativas com agrupamento de sockets, caminho do executavel e
        validacao de assinatura digital Authenticode (com cache por binario)
      - Portas TCP em escuta em todas as interfaces (0.0.0.0 / ::) com status de assinatura
      - Persistencia basica (Run/RunOnce em HKCU/HKLM/WOW6432Node e pastas Startup)
      - Integridade de trafego (arquivo hosts, proxy do Windows e servidores DNS IPv4/IPv6)
      - Saude do adaptador primario (driver, velocidade de link, erros/descartes e banda)
      - Auditoria passiva de propriedades avancadas da NIC (EEE, Green Ethernet, Power Saving,
        GigaLite, Flow Control, Interrupt Moderation e Buffers) via RegistryKeyword (independente de idioma)
      - Latencia, jitter e perda de pacotes (compativel com PowerShell 5.1 e PowerShell 7+)

.PARAMETER ExportReport
    Salva um relatorio JSON estruturado em .\reports\ (pasta ignorada pelo .gitignore).

.PARAMETER ExportTxt
    Salva um relatorio legivel em texto puro (.txt) em .\reports\, pronto para abrir no
    Bloco de Notas ou anexar em chamados de TI/suporte.

.PARAMETER AdapterName
    Nome do adaptador de rede a auditar. Quando omitido, detecta automaticamente o adaptador
    associado a rota padrao (0.0.0.0/0).

.PARAMETER PingTargets
    Lista opcional de alvos extras ou customizados para teste de latencia/jitter.
    Quando omitido, testa o gateway padrao e 1.1.1.1.

.PARAMETER PingCount
    Quantidade de amostras ICMP por alvo (padrao: 4, intervalo: 1..20).

.EXAMPLE
    powershell -ExecutionPolicy Bypass -File .\scripts\net-audit.ps1

.EXAMPLE
    powershell -ExecutionPolicy Bypass -File .\scripts\net-audit.ps1 -ExportReport -ExportTxt

.EXAMPLE
    powershell -ExecutionPolicy Bypass -File .\scripts\net-audit.ps1 -PingCount 8 -PingTargets '1.1.1.1','8.8.8.8'
#>

[CmdletBinding()]
param(
    [switch]$ExportReport,

    [switch]$ExportTxt,

    [string]$AdapterName,

    [string[]]$PingTargets,

    [ValidateRange(1, 20)]
    [int]$PingCount = 4
)

$ErrorActionPreference = 'SilentlyContinue'

function Test-SuspiciousPath {
    param([string]$FilePath)
    if ([string]::IsNullOrWhiteSpace($FilePath)) { return $false }
    return ($FilePath -match '\\Temp\\|\\Users\\Public\\|\\Downloads\\|\\\$Recycle\.Bin\\')
}

function Get-ProcessMeta {
    param(
        [int]$ProcessId,
        [hashtable]$ProcessCache,
        [hashtable]$SignatureCache
    )

    if ($ProcessCache.ContainsKey($ProcessId)) {
        return $ProcessCache[$ProcessId]
    }

    $proc = Get-Process -Id $ProcessId -ErrorAction SilentlyContinue
    $procName = if ($proc) { $proc.ProcessName } else { "PID:$ProcessId" }
    $exePath = $null
    if ($proc) {
        try {
            $exePath = $proc.MainModule.FileName
        } catch {
            $exePath = $null
        }
    }

    $sigStatus = 'System/Protected'
    $signerSubject = ''
    if (-not [string]::IsNullOrWhiteSpace($exePath)) {
        if ($SignatureCache.ContainsKey($exePath)) {
            $cachedSig = $SignatureCache[$exePath]
            $sigStatus = $cachedSig.Status
            $signerSubject = $cachedSig.Signer
        } else {
            $sig = Get-AuthenticodeSignature -FilePath $exePath -ErrorAction SilentlyContinue
            $sigStatus = if ($sig -and ($null -ne $sig.Status)) { $sig.Status.ToString() } else { 'UnknownError' }
            $signerSubject = if ($sig -and $sig.SignerCertificate -and $sig.SignerCertificate.Subject) {
                $sig.SignerCertificate.Subject
            } else {
                ''
            }
            $SignatureCache[$exePath] = [PSCustomObject]@{
                Status = $sigStatus
                Signer = $signerSubject
            }
        }
    }

    $meta = [PSCustomObject]@{
        Process = $procName
        Path    = if ($exePath) { $exePath } else { '(sistema/protegido)' }
        RawPath = $exePath
        Signed  = $sigStatus
        Signer  = $signerSubject
    }
    $ProcessCache[$ProcessId] = $meta
    return $meta
}

function Get-PrimaryAdapter {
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

function Get-NicAdvancedAudit {
    param([string]$Name)

    if ([string]::IsNullOrWhiteSpace($Name)) { return @() }

    $props = @(Get-NetAdapterAdvancedProperty -Name $Name -ErrorAction SilentlyContinue)
    if ($props.Count -eq 0) { return @() }

    # Regras orientadas por RegistryKeyword (universal em EN/PT-BR/PT-PT/etc.) com fallback por DisplayName
    $rules = @(
        @{
            Category      = 'PowerSaving'
            Keywords      = @('*EEE', 'AdvancedEEE', 'EEELinkAdvertisement', 'EnableGreenEthernet', 'PowerSavingMode', 'UltraLowPowerMode')
            NameRegex     = 'Energy.?Efficient|Energia.?Eficiente|Green.?Ethernet|Ethernet.?Verde|Power.?Saving|Ultra.?Low.?Power|Advanced.?EEE'
            WarnIfEnabled = $true
            Note          = 'Economia de energia na NIC pode causar micro-quedas ou picos de ping.'
        },
        @{
            Category      = 'GigabitCap'
            Keywords      = @('GigaLite', 'AutoDisableGigabit')
            NameRegex     = 'Gigabit.?Lite|Auto.?Desa[c]?tivar.?Gigabit|Auto.?Disable.?Gigabit'
            WarnIfEnabled = $true
            Note          = 'Pode derrubar a negociacao de 1 Gbps para 100 Mbps em inatividade.'
        },
        @{
            Category      = 'Latency'
            Keywords      = @('*FlowControl', '*InterruptModeration')
            NameRegex     = '^Flow Control$|^Control[eo] de Fluxo$|^Interrupt Moderation$|^Modera.*Interrup'
            WarnIfEnabled = $true
            Note          = 'Pode adicionar latencia/buffer extra em trafego sensivel a tempo real.'
        },
        @{
            Category      = 'LinkAndBuffers'
            Keywords      = @('*SpeedDuplex', '*ReceiveBuffers', '*TransmitBuffers')
            NameRegex     = 'Speed.*Duplex|Velocidade.*Duplex|Receive.?Buffers|Transmit.?Buffers|Receber.*Interm|Transmitir.*Interm'
            WarnIfEnabled = $false
            Note          = 'Informativo (negociacao de link e buffers de RX/TX).'
        }
    )

    $findings = @()
    $seenKeywords = @{}

    foreach ($rule in $rules) {
        $matchedProps = @($props | Where-Object {
            ($_.RegistryKeyword -and ($rule.Keywords -contains $_.RegistryKeyword)) -or
            ($_.DisplayName -and ($_.DisplayName -match $rule.NameRegex))
        })

        foreach ($prop in $matchedProps) {
            $dedupKey = if ($prop.RegistryKeyword) { $prop.RegistryKeyword } else { $prop.DisplayName }
            if ($seenKeywords.ContainsKey($dedupKey)) { continue }
            $seenKeywords[$dedupKey] = $true

            $rawReg = if ($null -ne $prop.RegistryValue) { ($prop.RegistryValue -join ',') } else { '' }
            $dispVal = if ($null -ne $prop.DisplayValue) { $prop.DisplayValue.ToString() } else { '' }

            $isDisabled = ($rawReg -eq '0') -or ($dispVal -match '^(Disabled|Desativado|Desactivado|Off|0)$')
            $flag = 'OK'
            if ($rule.WarnIfEnabled -and (-not $isDisabled)) {
                $flag = 'ALERTA'
            } elseif (-not $rule.WarnIfEnabled) {
                $flag = 'INFO'
            }

            $findings += [PSCustomObject]@{
                Flag     = $flag
                Category = $rule.Category
                Keyword  = $dedupKey
                Setting  = $prop.DisplayName
                Value    = $dispVal
                RegValue = $rawReg
                Note     = if ($flag -eq 'ALERTA') { $rule.Note } else { '' }
            }
        }
    }

    return @($findings | Sort-Object -Property Flag, Category, Setting)
}

function Measure-PingTarget {
    param(
        [string]$Target,
        [int]$Count = 4,
        [int]$TimeoutMs = 1500
    )

    $pingClient = $null
    $rtts = @()
    try {
        $pingClient = New-Object -TypeName System.Net.NetworkInformation.Ping
        for ($i = 0; $i -lt $Count; $i++) {
            try {
                $reply = $pingClient.Send($Target, $TimeoutMs)
                if ($reply -and $reply.Status -eq [System.Net.NetworkInformation.IPStatus]::Success) {
                    $rtts += [double]$reply.RoundtripTime
                }
            } catch {
                $null = $_
            }
            if ($i -lt ($Count - 1)) {
                Start-Sleep -Milliseconds 150
            }
        }
    } finally {
        if ($pingClient) { $pingClient.Dispose() }
    }

    $received = $rtts.Count
    $lossPct = [math]::Round((($Count - $received) / [double]$Count) * 100, 1)

    if ($received -gt 0) {
        $stats = $rtts | Measure-Object -Minimum -Maximum -Average
        $jitter = 0.0
        if ($received -gt 1) {
            $diffSum = 0.0
            for ($j = 1; $j -lt $received; $j++) {
                $diffSum += [math]::Abs($rtts[$j] - $rtts[$j - 1])
            }
            $jitter = [math]::Round($diffSum / ($received - 1), 1)
        }
        return [PSCustomObject]@{
            Target    = $Target
            Sent      = $Count
            Received  = $received
            Loss_Pct  = $lossPct
            Min_ms    = [math]::Round($stats.Minimum, 1)
            Avg_ms    = [math]::Round($stats.Average, 1)
            Max_ms    = [math]::Round($stats.Maximum, 1)
            Jitter_ms = $jitter
        }
    }

    return [PSCustomObject]@{
        Target    = $Target
        Sent      = $Count
        Received  = 0
        Loss_Pct  = 100.0
        Min_ms    = -1
        Avg_ms    = -1
        Max_ms    = -1
        Jitter_ms = -1
    }
}

$processCache = @{}
$signatureCache = @{}

Write-Host "`n================================================================" -ForegroundColor DarkCyan
Write-Host "  WIN-NET-AUDIT | Auditoria SOC & NOC (Somente Leitura)" -ForegroundColor Cyan
Write-Host "  Data/Hora: $(Get-Date -Format 'yyyy-MM-dd HH:mm:ss')" -ForegroundColor Cyan
Write-Host "================================================================`n" -ForegroundColor DarkCyan

# --- [SOC] 1. Conexoes TCP externas ativas ---
Write-Host "=== [SOC] 1. CONEXOES TCP EXTERNAS ATIVAS ===" -ForegroundColor Yellow
$rawExternalConns = @(Get-NetTCPConnection -State Established, SynSent -ErrorAction SilentlyContinue |
    Where-Object { $_.RemoteAddress -notmatch '^(127\.|::ffff:127\.|::1$|0\.0\.0\.0$|::$)' })

$groupedConns = @($rawExternalConns | Group-Object -Property OwningProcess, State, RemoteAddress, RemotePort)
$activeConnections = @($groupedConns | ForEach-Object {
    $sample = $_.Group[0]
    $meta = Get-ProcessMeta -ProcessId $sample.OwningProcess -ProcessCache $processCache -SignatureCache $signatureCache
    $isAlert = ($meta.Signed -notin @('Valid', 'System/Protected')) -or (Test-SuspiciousPath -FilePath $meta.RawPath)

    [PSCustomObject]@{
        Flag    = if ($isAlert) { 'ALERTA' } else { 'OK' }
        Process = $meta.Process
        PID     = $sample.OwningProcess
        Sockets = $_.Count
        State   = $sample.State.ToString()
        Remote  = "$($sample.RemoteAddress):$($sample.RemotePort)"
        Signed  = $meta.Signed
        Signer  = $meta.Signer
        Path    = $meta.Path
    }
} | Sort-Object -Property Flag, Process, Remote)

if ($activeConnections.Count -gt 0) {
    $activeConnections | Select-Object -Property Flag, Process, PID, Sockets, State, Remote, Signed, Path | Format-Table -AutoSize
} else {
    Write-Host "Nenhuma conexao TCP externa ativa encontrada." -ForegroundColor Green
}

# --- [SOC] 2. Portas em escuta (0.0.0.0 / ::) ---
Write-Host "=== [SOC] 2. PORTAS EM ESCUTA (0.0.0.0 / ::) ===" -ForegroundColor Yellow
$rawListening = @(Get-NetTCPConnection -State Listen -ErrorAction SilentlyContinue |
    Where-Object { $_.LocalAddress -in @('0.0.0.0', '::') })

$groupedListening = @($rawListening | Group-Object -Property LocalPort, OwningProcess)
$listeningPorts = @($groupedListening | ForEach-Object {
    $sample = $_.Group[0]
    $addresses = (($_.Group | Select-Object -ExpandProperty LocalAddress -Unique | Sort-Object) -join ', ')
    $meta = Get-ProcessMeta -ProcessId $sample.OwningProcess -ProcessCache $processCache -SignatureCache $signatureCache
    $isAlert = ($meta.Signed -notin @('Valid', 'System/Protected')) -or (Test-SuspiciousPath -FilePath $meta.RawPath)
    [PSCustomObject]@{
        Flag      = if ($isAlert) { 'ALERTA' } else { 'OK' }
        Port      = $sample.LocalPort
        Addresses = $addresses
        Process   = $meta.Process
        PID       = $sample.OwningProcess
        Signed    = $meta.Signed
        Signer    = $meta.Signer
        Path      = $meta.Path
    }
} | Sort-Object -Property Port, Process)

if ($listeningPorts.Count -gt 0) {
    $listeningPorts | Select-Object -Property Flag, Port, Addresses, Process, PID, Signed, Path | Format-Table -AutoSize
} else {
    Write-Host "Nenhuma porta TCP em escuta global encontrada." -ForegroundColor Green
}

# --- [SOC] 3. Persistencia (Run/RunOnce Keys & Startup) ---
Write-Host "=== [SOC] 3. INICIALIZACAO (RUN/RUNONCE KEYS & STARTUP) ===" -ForegroundColor Yellow
$runRegistryPaths = @(
    @{ Label = 'HKCU\Run'; Path = 'HKCU:\Software\Microsoft\Windows\CurrentVersion\Run' },
    @{ Label = 'HKCU\RunOnce'; Path = 'HKCU:\Software\Microsoft\Windows\CurrentVersion\RunOnce' },
    @{ Label = 'HKLM\Run'; Path = 'HKLM:\Software\Microsoft\Windows\CurrentVersion\Run' },
    @{ Label = 'HKLM\RunOnce'; Path = 'HKLM:\Software\Microsoft\Windows\CurrentVersion\RunOnce' },
    @{ Label = 'HKLM\WOW64\Run'; Path = 'HKLM:\Software\WOW6432Node\Microsoft\Windows\CurrentVersion\Run' }
)

$runEntries = @()
foreach ($entry in $runRegistryPaths) {
    if (-not (Test-Path -Path $entry.Path)) { continue }
    $regItem = Get-ItemProperty -Path $entry.Path -ErrorAction SilentlyContinue
    if (-not $regItem) { continue }
    $props = $regItem.PSObject.Properties | Where-Object { $_.Name -notmatch '^PS' }
    foreach ($item in $props) {
        $runEntries += [PSCustomObject]@{
            Hive  = $entry.Label
            Name  = $item.Name
            Value = $item.Value
        }
    }
}

if ($runEntries.Count -gt 0) {
    $runEntries | Format-Table -AutoSize
} else {
    Write-Host "Nenhuma entrada encontrada nas chaves Run/RunOnce." -ForegroundColor Green
}

$startupFiles = @(Get-ChildItem -Path @(
    "$env:APPDATA\Microsoft\Windows\Start Menu\Programs\Startup",
    'C:\ProgramData\Microsoft\Windows\Start Menu\Programs\Startup'
) -File -ErrorAction SilentlyContinue)
if ($startupFiles.Count -gt 0) {
    Write-Host "Arquivos nas pastas Startup:" -ForegroundColor Yellow
    $startupFiles | Select-Object -Property FullName | Format-Table -AutoSize
} else {
    Write-Host "Pastas Startup vazias (0 arquivos)." -ForegroundColor Green
}

# --- [SOC] 4. Hosts, Proxy e DNS ---
Write-Host "`n=== [SOC] 4. HOSTS, PROXY E DNS ===" -ForegroundColor Yellow
$hostsEntries = @(Get-Content -Path "$env:SystemRoot\System32\drivers\etc\hosts" -ErrorAction SilentlyContinue |
    Where-Object { $_ -and $_ -notmatch '^\s*#' })
if ($hostsEntries.Count -gt 0) {
    Write-Host "Entradas ativas em hosts:" -ForegroundColor Magenta
    $hostsEntries
} else {
    Write-Host "Arquivo hosts limpo (0 entradas ativas)." -ForegroundColor Green
}

$proxySettings = Get-ItemProperty -Path 'HKCU:\Software\Microsoft\Windows\CurrentVersion\Internet Settings' -ErrorAction SilentlyContinue |
    Select-Object -Property ProxyEnable, ProxyServer, AutoConfigURL
$proxySettings | Format-List

$dnsServers = @(Get-DnsClientServerAddress -ErrorAction SilentlyContinue |
    ForEach-Object {
        $cleanAddresses = @($_.ServerAddresses | Where-Object { $_ -notmatch '^fec0:0:0:ffff::' })
        if ($cleanAddresses.Count -gt 0) {
            [PSCustomObject]@{
                InterfaceAlias = $_.InterfaceAlias
                Family         = if ($_.AddressFamily -eq 2) { 'IPv4' } elseif ($_.AddressFamily -eq 23) { 'IPv6' } else { $_.AddressFamily.ToString() }
                DNS            = ($cleanAddresses -join ', ')
            }
        }
    } | Sort-Object -Property InterfaceAlias, Family)
if ($dnsServers.Count -gt 0) {
    $dnsServers | Format-Table -AutoSize
} else {
    Write-Host "Nenhum servidor DNS configurado encontrado." -ForegroundColor Yellow
}

# --- [NOC] 5. Saude da interface, trafego e erros ---
Write-Host "=== [NOC] 5. ADAPTADORES, ERROS E TRAFEGO ===" -ForegroundColor Yellow
$rawUpAdapters = @(Get-NetAdapter -ErrorAction SilentlyContinue | Where-Object { $_.Status -eq 'Up' })
$adapters = @($rawUpAdapters | Select-Object -Property Name, InterfaceDescription, LinkSpeed, DriverVersion, DriverDate, DriverProvider)
if ($adapters.Count -gt 0) {
    $adapters | Format-Table -AutoSize
} else {
    Write-Host "Nenhum adaptador de rede ativo (Status=Up) encontrado." -ForegroundColor Red
}

$primaryAdapterObj = Get-PrimaryAdapter -UpAdapters $rawUpAdapters -RequestedName $AdapterName
if ((-not [string]::IsNullOrWhiteSpace($AdapterName)) -and (-not $primaryAdapterObj)) {
    $availableNames = ($rawUpAdapters | Select-Object -ExpandProperty Name) -join ', '
    Write-Host "[AVISO] Adaptador '$AdapterName' nao encontrado ou inativo. Ativos: $availableNames" -ForegroundColor Red
}
$primaryAdapterName = if ($primaryAdapterObj) { $primaryAdapterObj.Name } else { $null }

$linkWarnings = @()
if ($primaryAdapterObj) {
    if (($primaryAdapterObj.InterfaceDescription -match 'GbE|Gigabit|2\.5G|10G') -and ($primaryAdapterObj.LinkSpeed -match '^100\s*Mbps$|^10\s*Mbps$')) {
        $warnMsg = "Adaptador '$primaryAdapterName' ($($primaryAdapterObj.InterfaceDescription)) negociado em $($primaryAdapterObj.LinkSpeed) (verifique cabo Cat5e/Cat6, porta do roteador ou Speed & Duplex)."
        $linkWarnings += $warnMsg
        Write-Host "[AVISO LINK] $warnMsg" -ForegroundColor Magenta
    }
}

$trafficSummary = $null
if ($primaryAdapterName) {
    $stat1 = Get-NetAdapterStatistics -Name $primaryAdapterName -ErrorAction SilentlyContinue
    Start-Sleep -Seconds 2
    $stat2 = Get-NetAdapterStatistics -Name $primaryAdapterName -ErrorAction SilentlyContinue
    if ($stat1 -and $stat2) {
        $rxKbps = [math]::Round((($stat2.ReceivedBytes - $stat1.ReceivedBytes) * 8) / 2000, 1)
        $txKbps = [math]::Round((($stat2.SentBytes - $stat1.SentBytes) * 8) / 2000, 1)
        $trafficSummary = [PSCustomObject]@{
            Adapter    = $primaryAdapterName
            RX_kbps    = $rxKbps
            TX_kbps    = $txKbps
            RxErrors   = $stat2.ReceivedPacketErrors
            TxErrors   = $stat2.OutboundPacketErrors
            RxDiscards = $stat2.ReceivedDiscardedPackets
        }
        $trafficSummary | Format-Table -AutoSize
    }
}

# --- [NOC] 6. Auditoria passiva das propriedades avancadas da NIC ---
Write-Host "=== [NOC] 6. PROPRIEDADES AVANCADAS DA NIC (SOMENTE LEITURA) ===" -ForegroundColor Yellow
$nicAudit = @(Get-NicAdvancedAudit -Name $primaryAdapterName)
if ($nicAudit.Count -gt 0) {
    $nicAudit | Select-Object -Property Flag, Category, Keyword, Setting, Value | Format-Table -AutoSize
    $nicAlerts = @($nicAudit | Where-Object { $_.Flag -eq 'ALERTA' })
    if ($nicAlerts.Count -gt 0) {
        Write-Host "Observacao: propriedades marcadas como ALERTA podem afetar latencia/estabilidade (nenhuma configuracao foi alterada)." -ForegroundColor Yellow
    } else {
        Write-Host "Nenhum recurso de economia de energia/latencia da NIC marcado como alerta." -ForegroundColor Green
    }
} elseif ($primaryAdapterName) {
    Write-Host "Propriedades avancadas da NIC indisponiveis para '$primaryAdapterName'." -ForegroundColor DarkYellow
} else {
    Write-Host "Auditoria avancada da NIC ignorada (nenhum adaptador selecionado)." -ForegroundColor DarkYellow
}

# --- [NOC] 7. Latencia, Jitter e Perda de Pacotes ---
Write-Host "`n=== [NOC] 7. LATENCIA, JITTER E PERDA DE PACOTES ($PingCount AMOSTRAS) ===" -ForegroundColor Yellow
$gateway = (Get-NetRoute -DestinationPrefix '0.0.0.0/0' -ErrorAction SilentlyContinue |
    Sort-Object -Property RouteMetric, InterfaceMetric |
    Select-Object -First 1).NextHop

$resolvedTargets = @()
if ($PingTargets -and $PingTargets.Count -gt 0) {
    $resolvedTargets = @($PingTargets |
        ForEach-Object { if ($_) { $_ -split '[,;]' } } |
        ForEach-Object { $_.Trim() } |
        Where-Object { -not [string]::IsNullOrWhiteSpace($_) } |
        Select-Object -Unique)
} else {
    if ($gateway -and $gateway -ne '0.0.0.0') { $resolvedTargets += $gateway }
    $resolvedTargets += '1.1.1.1'
}

$pingResults = @()
foreach ($target in $resolvedTargets) {
    $pingResults += Measure-PingTarget -Target $target -Count $PingCount
}
$pingResults | Format-Table -AutoSize

# --- Resumo Executivo ---
$socConnAlerts = @($activeConnections | Where-Object { $_.Flag -eq 'ALERTA' })
$socConnAlertCount = $socConnAlerts.Count
$socAlertProcCount = @($socConnAlerts | Group-Object -Property Process, PID).Count
$socListenAlertCount = @($listeningPorts | Where-Object { $_.Flag -eq 'ALERTA' }).Count
$nicAlertCount = @($nicAudit | Where-Object { $_.Flag -eq 'ALERTA' }).Count
$pingLossTargets = @($pingResults | Where-Object { $_.Loss_Pct -gt 0 }).Count
$nicErrorTotal = if ($trafficSummary) {
    [int64]$trafficSummary.RxErrors + [int64]$trafficSummary.TxErrors + [int64]$trafficSummary.RxDiscards
} else {
    0
}

$summary = [PSCustomObject]@{
    PrimaryAdapter       = $primaryAdapterName
    SocAlertProcesses    = $socAlertProcCount
    SocConnectionAlerts  = $socConnAlertCount
    SocListeningAlerts   = $socListenAlertCount
    HostsActiveEntries   = $hostsEntries.Count
    ProxyEnabled         = [bool]($proxySettings -and $proxySettings.ProxyEnable -eq 1)
    NicLatencyAlerts     = $nicAlertCount
    LinkSpeedWarnings    = $linkWarnings.Count
    NicErrorDiscardTotal = $nicErrorTotal
    PingTargetsWithLoss  = $pingLossTargets
}

Write-Host "=== RESUMO RAPIDO (SOC / NOC) ===" -ForegroundColor Cyan
$summary | Format-List
if ($socAlertProcCount -gt 0) {
    Write-Host "Nota SOC: $socAlertProcCount processo(s) unico(s) em ALERTA ($socConnAlertCount destino(s)). Ferramentas locais ou builds sem assinatura digital podem gerar falso positivo esperado." -ForegroundColor Yellow
}

# --- Exportacao opcional (JSON e/ou TXT) ---
if ($ExportReport -or $ExportTxt) {
    $baseDir = if (-not [string]::IsNullOrWhiteSpace($PSScriptRoot)) {
        Split-Path -Path $PSScriptRoot -Parent
    } else {
        (Get-Location).Path
    }
    $reportDir = Join-Path -Path $baseDir -ChildPath 'reports'
    New-Item -ItemType Directory -Path $reportDir -Force | Out-Null
    $stamp = Get-Date -Format 'yyyyMMdd_HHmmss'

    if ($ExportReport) {
        $reportPath = Join-Path -Path $reportDir -ChildPath ("net-audit_{0}.json" -f $stamp)
        $payload = [PSCustomObject]@{
            GeneratedAt       = (Get-Date -Format 'o')
            Summary           = $summary
            ActiveConnections = $activeConnections
            ListeningPorts    = $listeningPorts
            RunKeys           = $runEntries
            StartupFiles      = @($startupFiles | Select-Object -ExpandProperty FullName)
            HostsActiveLines  = $hostsEntries
            Proxy             = $proxySettings
            DnsServers        = $dnsServers
            Adapters          = $adapters
            LinkWarnings      = $linkWarnings
            TrafficSample     = $trafficSummary
            NicAdvancedAudit  = $nicAudit
            PingSummary       = $pingResults
        }
        $payload | ConvertTo-Json -Depth 5 | Out-File -FilePath $reportPath -Encoding UTF8
        Write-Host "Relatorio JSON salvo em: $reportPath" -ForegroundColor Green
    }

    if ($ExportTxt) {
        $txtPath = Join-Path -Path $reportDir -ChildPath ("net-audit_{0}.txt" -f $stamp)
        $txtLines = @()
        $txtLines += '================================================================'
        $txtLines += '  WIN-NET-AUDIT | Relatorio SOC & NOC (Somente Leitura)'
        $txtLines += "  Data/Hora: $(Get-Date -Format 'yyyy-MM-dd HH:mm:ss')"
        $txtLines += '================================================================'
        $txtLines += ''
        $txtLines += '=== RESUMO RAPIDO (SOC / NOC) ==='
        $txtLines += (($summary | Format-List | Out-String -Width 160).Trim())
        if ($socAlertProcCount -gt 0) {
            $txtLines += "Nota SOC: $socAlertProcCount processo(s) unico(s) em ALERTA ($socConnAlertCount destino(s)). Ferramentas locais ou builds sem assinatura digital podem gerar falso positivo esperado."
        }
        $txtLines += ''
        $txtLines += '=== [SOC] 1. CONEXOES TCP EXTERNAS ATIVAS ==='
        $txtLines += if ($activeConnections.Count -gt 0) {
            (($activeConnections | Select-Object -Property Flag, Process, PID, Sockets, State, Remote, Signed, Path | Format-Table -AutoSize | Out-String -Width 220).Trim())
        } else { 'Nenhuma conexao TCP externa ativa encontrada.' }
        $txtLines += ''
        $txtLines += '=== [SOC] 2. PORTAS EM ESCUTA (0.0.0.0 / ::) ==='
        $txtLines += if ($listeningPorts.Count -gt 0) {
            (($listeningPorts | Select-Object -Property Flag, Port, Addresses, Process, PID, Signed, Path | Format-Table -AutoSize | Out-String -Width 220).Trim())
        } else { 'Nenhuma porta TCP em escuta global encontrada.' }
        $txtLines += ''
        $txtLines += '=== [SOC] 3. INICIALIZACAO (RUN/RUNONCE KEYS & STARTUP) ==='
        $txtLines += if ($runEntries.Count -gt 0) {
            (($runEntries | Format-Table -AutoSize | Out-String -Width 220).Trim())
        } else { 'Nenhuma entrada encontrada nas chaves Run/RunOnce.' }
        $txtLines += if ($startupFiles.Count -gt 0) {
            "Arquivos Startup:`n" + (($startupFiles | Select-Object -ExpandProperty FullName) -join "`n")
        } else { 'Pastas Startup vazias (0 arquivos).' }
        $txtLines += ''
        $txtLines += '=== [SOC] 4. HOSTS, PROXY E DNS ==='
        $txtLines += if ($hostsEntries.Count -gt 0) { $hostsEntries -join "`n" } else { 'Arquivo hosts limpo (0 entradas ativas).' }
        $txtLines += (($proxySettings | Format-List | Out-String -Width 160).Trim())
        $txtLines += if ($dnsServers.Count -gt 0) { (($dnsServers | Format-Table -AutoSize | Out-String -Width 160).Trim()) } else { 'Nenhum DNS encontrado.' }
        $txtLines += ''
        $txtLines += '=== [NOC] 5. ADAPTADORES, ERROS E TRAFEGO ==='
        $txtLines += if ($adapters.Count -gt 0) { (($adapters | Format-Table -AutoSize | Out-String -Width 200).Trim()) } else { 'Nenhum adaptador ativo.' }
        if ($linkWarnings.Count -gt 0) { $txtLines += ($linkWarnings | ForEach-Object { "[AVISO LINK] $_" }) }
        if ($trafficSummary) { $txtLines += (($trafficSummary | Format-Table -AutoSize | Out-String -Width 160).Trim()) }
        $txtLines += ''
        $txtLines += '=== [NOC] 6. PROPRIEDADES AVANCADAS DA NIC (SOMENTE LEITURA) ==='
        $txtLines += if ($nicAudit.Count -gt 0) {
            (($nicAudit | Select-Object -Property Flag, Category, Keyword, Setting, Value | Format-Table -AutoSize | Out-String -Width 200).Trim())
        } else { 'Propriedades avancadas indisponiveis.' }
        $txtLines += ''
        $txtLines += "=== [NOC] 7. LATENCIA, JITTER E PERDA DE PACOTES ($PingCount AMOSTRAS) ==="
        $txtLines += (($pingResults | Format-Table -AutoSize | Out-String -Width 160).Trim())
        $txtLines += ''
        $txtLines += 'Auditoria concluida (nenhuma configuracao do sistema foi alterada).'

        $txtLines | Out-File -FilePath $txtPath -Encoding UTF8
        Write-Host "Relatorio TXT salvo em : $txtPath" -ForegroundColor Green
    }
}

Write-Host "Auditoria concluida (nenhuma configuracao do sistema foi alterada)." -ForegroundColor Cyan
