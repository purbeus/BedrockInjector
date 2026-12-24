@echo off
setlocal
set "TAG=v1.0.0"
set /p TAG="Enter release tag [default: v1.0.0]: "
python "C:\Users\kaize\Documents\Projects\BedrockInjector\tools\package_release.py" --tag "%TAG%"
if errorlevel 1 (
    echo [ERROR] Release packaging failed.
    pause
    exit /b 1
)
echo Done!
endlocal
