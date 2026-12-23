# win-net-audit

[![PowerShell Lint](https://github.com/GFThalia/win-net-audit/actions/workflows/lint.yml/badge.svg)](https://github.com/GFThalia/win-net-audit/actions/workflows/lint.yml)
![PowerShell](https://img.shields.io/badge/PowerShell-5.1%20%7C%207%2B-5391FE?logo=powershell&logoColor=white)
![Platform](https://img.shields.io/badge/Platform-Windows-0078D6?logo=windows&logoColor=white)
![Mode](https://img.shields.io/badge/Mode-Read--Only-2ea44f)
[![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg)](LICENSE)

Scripts PowerShell **100% somente leitura** para auditoria rápida de **SOC (Segurança)** e monitoramento **NOC (Saúde de Rede e Latência)** em estações Windows.

Nenhum script modifica configurações, altera o registro, instala drivers ou encerra processos — apenas coleta e destaca sinais relevantes para triagem técnica, sendo compatível com **Windows PowerShell 5.1** e **PowerShell 7+**.

## Scripts incluídos

### 1. `scripts/net-audit.ps1` — Auditoria SOC + NOC (snapshot)

#### 🛡️ SOC (Segurança)
- **Conexões TCP externas ativas (`Established` / `SynSent`):** agrupa sockets por processo e destino, valida a **assinatura digital Authenticode** (`Get-AuthenticodeSignature`) e marca `ALERTA` para binários sem assinatura ou rodando em pastas incomuns (`\Temp\`, `\Users\Public\`, `\Downloads\`, `\$Recycle.Bin\`).
- **Portas em escuta (`0.0.0.0` / `::`):** agrupa portas dual-stack (`0.0.0.0, ::`) por processo e valida a assinatura digital do executável dono da porta.
- **Persistência em Inicialização:** lista chaves `Run` / `RunOnce` (`HKCU`, `HKLM` e `HKLM\WOW6432Node`) e arquivos nas pastas `Startup`.
- **Persistência em Tarefas Agendadas (`MITRE ATT&CK T1053.005`):** analisa tarefas ativas fora de `\Microsoft\Windows\*` **e** qualquer tarefa (inclusive dentro de `\Microsoft\`) que apresente indicadores suspeitos — **LOLBins** (`powershell`, `cmd`, `mshta`, `wscript`, `cscript`, `rundll32`, `regsvr32`, `certutil`, `bitsadmin`), argumentos ofuscados/URLs (`-enc`, `-w hidden`, `IEX`, `http(s)://`), caminhos graváveis suspeitos, tarefas ocultas (`Hidden=True`) ou binários sem assinatura em contexto privilegiado (`SYSTEM`/`Highest`). Quando executado como Administrador, também verifica **Ghost Tasks (técnica Tarrask)** em `TaskCache\Tree` (chaves sem valor `SD`).
- **Integridade de tráfego:** checa entradas ativas no arquivo `hosts`, configuração de proxy do Windows (`ProxyEnable` / `ProxyServer` / `AutoConfigURL`) e servidores DNS IPv4/IPv6.

#### 📡 NOC (Conectividade, NIC e Performance)
- **Adaptador primário inteligente:** detecta automaticamente a interface ligada à rota padrão (`0.0.0.0/0`), evitando falsos positivos em adaptadores virtuais (VPN/WSL/Hyper-V), com opção `-AdapterName`.
- **Saúde do link e tráfego:** velocidade do link (`LinkSpeed`) com alerta quando adaptadores Gigabit negociam em `10/100 Mbps`, versão/data do driver, amostra de banda (RX/TX em kbps), `RxErrors`, `TxErrors` e `RxDiscards`.
- **Auditoria passiva da NIC (independente de idioma):** verifica propriedades avançadas por `RegistryKeyword` (funciona em Windows EN, PT-BR, PT-PT etc.) — `EEE`, `Advanced EEE`, `Green Ethernet`, `Power Saving Mode`, `Gigabit Lite`, `Auto Disable Gigabit`, `Flow Control`, `Interrupt Moderation`, `Speed & Duplex` e buffers RX/TX — sinalizando `ALERTA` em recursos que podem causar picos de ping ou micro-quedas, sem alterar nada.
- **Latência, Jitter e Perda de Pacotes:** coleta ICMP via `.NET Ping` (mesmo comportamento em PS 5.1 e PS 7+) para o gateway padrão e `1.1.1.1` (ou alvos customizados em `-PingTargets`), calculando `Min`, `Avg`, `Max`, `Jitter` e `Loss %`.

### 2. `scripts/net-watch.ps1` — Monitoramento Contínuo NOC (CSV)

Acompanha a rede em tempo real durante partidas, chamadas ou investigação de quedas intermitentes:
- Monitora **gateway local**, **`1.1.1.1`**, **primeiro salto externo do ISP** (opcional com `-DiscoverIspHop`) e alvos extras (`-ExtraTargets`).
- Registra throughput (`RX_kbps` / `TX_kbps`) e deltas por ciclo de `RxErrors`, `TxErrors` e `RxDiscards`.
- Destaca linhas com `SPIKE` (acima de `-SpikeThresholdMs`, padrão `80 ms`) e `LOSS` em tempo real.
- Exporta série temporal em `.\reports\net-watch_YYYYMMDD_HHMMSS.csv` (ignorado pelo `.gitignore`) e exibe resumo consolidado (`Avg`, `Max`, `Jitter`, `% Perda`, picos e erros) ao encerrar ou pressionar `Ctrl+C`.

## Como usar

### Modo rápido (2 cliques — ideal para usuário final)
1. Baixe ou clone o repositório (`Code → Download ZIP` e extraia a pasta).
2. Dê **duplo clique** em **`run-audit.bat`**.
3. A janela exibirá toda a auditoria e ficará aberta ao final (`Pressione qualquer tecla...`) enquanto salva automaticamente em **`reports\`** (com o mesmo timestamp):
   - `net-audit_YYYYMMDD_HHMMSS.txt` — relatório em **pirâmide invertida** (Resumo Executivo → **Apenas Alertas para Triagem sem truncamento** → Anexos Técnicos Completos), pronto para abrir no Bloco de Notas ou anexar em chamados de TI;
   - `net-audit_YYYYMMDD_HHMMSS.json` — relatório estruturado para análise técnica/automação.

### Modo PowerShell (linha de comando)
1. Clone o repositório:
   ```powershell
   git clone https://github.com/GFThalia/win-net-audit.git
   cd win-net-audit
   ```

2. Execute a auditoria rápida (SOC + NOC) apenas na tela:
   ```powershell
   powershell -ExecutionPolicy Bypass -File .\scripts\net-audit.ps1
   ```

3. Salve também o relatório em `.txt` e/ou `.json` (em `.\reports\`):
   ```powershell
   powershell -ExecutionPolicy Bypass -File .\scripts\net-audit.ps1 -ExportTxt -ExportReport
   ```

4. Execute o monitoramento contínuo em CSV (ex.: por 60 segundos com detecção automática do salto ISP):
   ```powershell
   powershell -ExecutionPolicy Bypass -File .\scripts\net-watch.ps1 -DurationSeconds 60 -DiscoverIspHop
   ```

5. Exemplos avançados:
   ```powershell
   # Auditoria com 8 pings e alvos customizados
   powershell -ExecutionPolicy Bypass -File .\scripts\net-audit.ps1 -PingCount 8 -PingTargets '1.1.1.1','8.8.8.8'

   # Monitoramento continuo ate Ctrl+C com alvo extra e limite de pico em 60 ms
   powershell -ExecutionPolicy Bypass -File .\scripts\net-watch.ps1 -IntervalSeconds 2 -ExtraTargets '8.8.8.8' -SpikeThresholdMs 60
   ```

## Exemplo de saída (anonimizado)

```text
================================================================
  WIN-NET-AUDIT | Auditoria SOC & NOC (Somente Leitura)
  Data/Hora: 2026-01-15 14:30:00
================================================================

=== [SOC] 1. CONEXOES TCP EXTERNAS ATIVAS ===
Flag Process PID  Sockets State       Remote              Signed Path
---- ------- ---  ------- -----       ------              ------ ----
OK   browser 4120       2 Established 198.51.100.24:443   Valid  C:\Program Files\Browser\browser.exe
OK   svchost 1840       1 Established 203.0.113.10:443    System (sistema/protegido)

=== [SOC] 2. PORTAS EM ESCUTA (0.0.0.0 / ::) ===
Flag Port Addresses   Process  PID  Signed           Path
---- ---- ---------   -------  ---  ------           ----
OK    135 0.0.0.0, :: svchost  1024 System/Protected (sistema/protegido)
OK    445 0.0.0.0, :: System      4 System/Protected (sistema/protegido)

=== [NOC] 7. LATENCIA, JITTER E PERDA DE PACOTES (4 AMOSTRAS) ===
Target      Sent Received Loss_Pct Min_ms Avg_ms Max_ms Jitter_ms
------      ---- -------- -------- ------ ------ ------ ---------
192.168.1.1    4        4        0    0,4    0,5    0,8       0,2
1.1.1.1        4        4        0   18,0   19,2   21,0       1,1

=== RESUMO RAPIDO (SOC / NOC) ===
PrimaryAdapter       : Ethernet
SocAlertProcesses    : 0
SocConnectionAlerts  : 0
SocListeningAlerts   : 0
HostsActiveEntries   : 0
ProxyEnabled         : False
NicLatencyAlerts     : 0
LinkSpeedWarnings    : 0
NicErrorDiscardTotal : 0
PingTargetsWithLoss  : 0
```

## Estrutura do projeto

```text
win-net-audit/
├── .github/workflows/lint.yml   # Validacao automatica via PSScriptAnalyzer
├── scripts/
│   ├── net-audit.ps1            # Auditoria snapshot SOC + NOC (somente leitura)
│   └── net-watch.ps1            # Monitoramento continuo NOC com CSV (somente leitura)
├── run-audit.bat                # Atalho 2-cliques (gera .txt + .json em reports\)
├── .gitignore                   # Evita subir relatorios com IPs/dados locais
├── LICENSE                      # Licenca MIT
└── README.md
```

## Privacidade

A pasta `reports/` e extensões de saída (`*.json`, `*.csv`, `*.log`, `*.txt`) estão incluídas no `.gitignore` para evitar que relatórios contendo endereços IP locais, gateways ou nomes de usuário do Windows sejam enviados acidentalmente em commits.

## Licença

Distribuído sob a licença [MIT](LICENSE).
