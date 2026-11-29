@echo off
:: Pro Network Sniffer - Launcher con auto-elevación a Administrador
:: Verifica Npcap y ejecuta como Admin

title Pro Network Sniffer v2.1.0 - Iniciando...

:: ============================================================
:: AUTO-ELEVACIÓN A ADMINISTRADOR
:: ============================================================
net session >nul 2>&1
if %errorLevel% neq 0 (
    echo.
    echo  ╔═════════════════════════════════════════════════════════╗
    echo  ║  Solicitando permisos de ADMINISTRADOR...             ║
    echo  ╚═════════════════════════════════════════════════════════╝
    echo.
    powershell -Command "Start-Process '%~f0' -Verb RunAs"
    exit /b
)

:: ============================================================
:: YA SOMOS ADMIN - VERIFICACIONES
:: ============================================================
cls
echo  ╔═════════════════════════════════════════════════════════╗
echo  ║  Pro Network Sniffer v2.1.0                             ║
echo  ║  Autor: Ricardo Rodriguez Fuentes                       ║
echo  ╚═════════════════════════════════════════════════════════╝
echo.

:: Verificar Npcap
echo [1/3] Verificando Npcap...
reg query "HKLM\SOFTWARE\Npcap" /v Version >nul 2>&1
if %errorLevel% neq 0 (
    echo.
    echo  ⚠️  Npcap NO está instalado.
    echo.
    echo  La captura de paquetes REQUIERE Npcap con "WinPcap API-compatible Mode".
    echo.
    echo  Descargar: https://npcap.com/#download
    echo  (Marca la casilla: Install Npcap in WinPcap API-compatible Mode)
    echo.
    pause
    exit /b
) else (
    for /f "tokens=3" %%a in ('reg query "HKLM\SOFTWARE\Npcap" /v Version 2^>nul') do set NPCAP_VER=%%a
    echo      OK - Npcap versión %NPCAP_VER% detectado
)

:: Verificar que el .exe existe junto al .bat
set EXE_NAME=ProSniffer_v2.1.0.exe
if not exist "%~dp0%EXE_NAME%" (
    echo.
    echo  ❌ No se encuentra %EXE_NAME% en la misma carpeta que este .bat
    echo     Copia ambos archivos juntos.
    echo.
    pause
    exit /b
)
echo [2/3] Ejecutable encontrado: %EXE_NAME%

:: Verificar arquitectura (solo 64-bit)
echo [3/3] Verificando arquitectura...
if not defined PROCESSOR_ARCHITEW6432 (
    if "%PROCESSOR_ARCHITECTURE%"=="x86" (
        echo.
        echo  ❌ Este ejecutable es de 64 bits. Requiere Windows 10/11 x64.
        echo.
        pause
        exit /b
    )
)
echo      OK - Windows x64 detectado

echo.
echo  ═════════════════════════════════════════════════════════
echo  Iniciando Pro Network Sniffer...
echo  ═════════════════════════════════════════════════════════
echo.

:: Ejecutar el sniffer
cd /d "%~dp0"
start "" "%~dp0%EXE_NAME%"

:: Pequeña pausa para ver que arrancó
timeout /t 2 >nul