@echo off
setlocal EnableDelayedExpansion

if "%1"=="doctor" (
    npm.cmd --prefix apps/agent-runner run doctor
    exit /b %ERRORLEVEL%
)

if "%1"=="bench" (
    cargo run -p ai2pcd -- bench
    exit /b %ERRORLEVEL%
)

:: Check if ai2pcd is running
tasklist /fi "imagename eq ai2pcd.exe" 2>NUL | find /i "ai2pcd.exe" >NUL
if errorlevel 1 (
    echo [*] Starting ai2pcd background kernel...
    start "" cargo run -p ai2pcd -- start --overlay
    timeout /t 2 /nobreak >NUL
)

:: Dispatch to agent runner
npm.cmd --prefix apps/agent-runner run dev -- %*
