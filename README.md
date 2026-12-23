# win-net-audit

Scripts PowerShell **100% somente leitura** para auditoria rápida de **SOC (Segurança)** e monitoramento **NOC (Saúde de Rede e Latência)** em estações Windows.

Nenhum script modifica configurações, altera o registro, instala drivers ou encerra processos — apenas coleta e destaca sinais relevantes para triagem técnica, sendo compatível com **Windows PowerShell 5.1** e **PowerShell 7+**.

## Scripts incluídos

### 1. `scripts/net-audit.ps1` — Auditoria SOC + NOC (snapshot)

#### 🛡️ SOC (Segurança)
- **Conexões TCP externas ativas (`Established` / `SynSent`):** lista processo, PID, IP/porta remota, caminho do executável e valida a **assinatura digital Authenticode** (`Get-AuthenticodeSignature`), marcando `ALERTA` para binários sem assinatura ou rodando em pastas incomuns (`\Temp\`, `\Users\Public\`, `\Downloads\`, `\$Recycle.Bin\`).
- **Portas em escuta (`0.0.0.0` / `::`):** identifica serviços aceitando conexões externas na máquina.
- **Persistência básica:** lista chaves `Run` / `RunOnce` (`HKCU`, `HKLM` e `HKLM\WOW6432Node`) e arquivos nas pastas `Startup`.
- **Integridade de tráfego:** checa entradas ativas no arquivo `hosts`, configuração de proxy do Windows (`ProxyEnable` / `ProxyServer` / `AutoConfigURL`) e servidores DNS IPv4.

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

1. Clone o repositório:
   ```powershell
   git clone https://github.com/GFThalia/win-net-audit.git
   cd win-net-audit
   ```

2. Execute a auditoria rápida (SOC + NOC):
   ```powershell
   powershell -ExecutionPolicy Bypass -File .\scripts\net-audit.ps1
   ```

3. Salve também o relatório estruturado em JSON (em `.\reports\`):
   ```powershell
   powershell -ExecutionPolicy Bypass -File .\scripts\net-audit.ps1 -ExportReport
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

## Estrutura do projeto

```text
win-net-audit/
├── .github/workflows/lint.yml   # Validacao automatica via PSScriptAnalyzer
├── scripts/
│   ├── net-audit.ps1            # Auditoria snapshot SOC + NOC (somente leitura)
│   └── net-watch.ps1            # Monitoramento continuo NOC com CSV (somente leitura)
├── .gitignore                   # Evita subir relatorios com IPs/dados locais
├── LICENSE                      # Licenca MIT
└── README.md
```

## Privacidade

A pasta `reports/` e extensões de saída (`*.json`, `*.csv`, `*.log`, `*.txt`) estão incluídas no `.gitignore` para evitar que relatórios contendo endereços IP locais, gateways ou nomes de usuário do Windows sejam enviados acidentalmente em commits.

## Licença

Distribuído sob a licença [MIT](LICENSE).
