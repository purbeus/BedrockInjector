@echo off
setlocal
set "RT_DIR=%~dp0"
if "%RT_DIR:~-1%"=="\" set "RT_DIR=%RT_DIR:~0,-1%"
set "AUDIT_SCRIPT=C:\Users\kaize\Documents\Projects\BedrockInjector\tools\collect_audit.py"
set "AUDIT_OUT=C:\Users\kaize\Documents\Projects\BedrockInjector\docs\audits\bedrock_audit_latest.txt"
python "%AUDIT_SCRIPT%" --runtime-dir "%RT_DIR%" --out "%AUDIT_OUT%"
if errorlevel 1 (
    echo [ERROR] Audit collector failed.
    pause
    exit /b 1
)
echo Done! Audited: %RT_DIR%
echo Output: %AUDIT_OUT%
if exist "%AUDIT_OUT%" (
    start "" explorer.exe /select,"%AUDIT_OUT%"
)
endlocal
