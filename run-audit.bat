@echo off
chcp 65001 >nul
title WIN-NET-AUDIT - Auditoria SOC & NOC (Somente Leitura)

echo ================================================================
echo   WIN-NET-AUDIT - Iniciando auditoria SOC & NOC (somente leitura)
echo   Nenhuma configuracao do sistema sera alterada.
echo ================================================================
echo.

powershell -NoProfile -ExecutionPolicy Bypass -File "%~dp0scripts\net-audit.ps1" -ExportReport -ExportTxt

echo.
echo ================================================================
echo   Arquivos salvos na pasta: %~dp0reports\
echo   - Arquivo .txt : leitura rapida (Bloco de Notas / envio ao TI)
echo   - Arquivo .json: formato estruturado para analise tecnica
echo ================================================================
echo.
pause
