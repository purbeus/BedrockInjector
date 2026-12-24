@echo off
setlocal
set "AUDIT_SCRIPT=C:\Users\kaize\Documents\Projects\BedrockInjector\tools\collect_audit.py"
set "AUDIT_OUT=C:\Users\kaize\Documents\Projects\BedrockInjector\docs\audits\bedrock_audit_latest.txt"
python "%AUDIT_SCRIPT%"
if errorlevel 1 (
    echo [ERROR] Audit collector failed.
    pause
    exit /b 1
)
echo Done! Output: %AUDIT_OUT%
if exist "%AUDIT_OUT%" (
    start "" explorer.exe /select,"%AUDIT_OUT%"
)
endlocal
