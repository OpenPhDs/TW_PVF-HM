@echo off
chcp 65001 >nul
setlocal

set "HERE=%~dp0"
set "PYTHONUTF8=1"
set "SRC=%HERE%Script.pvf"
set "OUT=%HERE%黑猫_Script_tool_openable_classicrot.pvf"

if not "%~1"=="" set "SRC=%~1"
if not "%~2"=="" set "OUT=%~2"
set "SUMMARY=%OUT%.summary.json"
if not "%~3"=="" set "SUMMARY=%~3"

if not exist "%SRC%" (
  echo [ERROR] Source PVF not found:
  echo %SRC%
  pause
  exit /b 1
)

where python >nul 2>nul
if errorlevel 1 (
  echo [ERROR] python not found in PATH
  pause
  exit /b 1
)

echo [SRC] %SRC%
echo [OUT] %OUT%
echo [SUMMARY] %SUMMARY%
echo [MODE] classic-header auto-detect private-rot3/xor32/classic -> classic-rot

echo.
python "%HERE%pvf_headerless_to_classic_converter.py" convert --src "%SRC%" --out "%OUT%" --force --summary "%SUMMARY%"
if errorlevel 1 (
  echo.
  echo [FAILED]
  pause
  exit /b 1
)

echo.
echo [DONE]
pause
