@echo off
setlocal
set ROOT=%~dp0..
set ISCC=
for %%P in ("%ProgramFiles(x86)%\Inno Setup 6\ISCC.exe" "%ProgramFiles%\Inno Setup 6\ISCC.exe") do (
  if exist %%~P set ISCC=%%~P
)
if "%ISCC%"=="" (
  echo [ERROR] Inno Setup 6 not found. Install from https://jrsoftware.org/isinfo.php
  exit /b 1
)
if not exist "%ROOT%\target\release\lanlink-agent.exe" (
  echo [ERROR] Agent binary missing. Run: cargo build --release
  exit /b 1
)
if not exist "%~dp0defaults.toml" (
  echo [ERROR] defaults.toml missing.
  exit /b 1
)
if not exist "%~dp0ChineseSimplified.isl" (
  powershell -NoProfile -Command "try { Invoke-WebRequest -UseBasicParsing -Uri 'https://raw.githubusercontent.com/jrsoftware/issrc/main/Files/Languages/ChineseSimplified.isl' -OutFile '%~dp0ChineseSimplified.isl' } catch { exit 0 }" >nul 2>&1
)
echo [BUILD] Compiling LanLink installer...
"%ISCC%" "%~dp0LanLink.iss"
if errorlevel 1 (
  echo [ERROR] ISCC failed.
  exit /b 1
)
echo [OK] Output: %~dp0output\LanLink-Setup-1.0.1.exe
endlocal
