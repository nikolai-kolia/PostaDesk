@echo off
chcp 65001 >nul
cd /d "%~dp0"
if exist ".venv\Scripts\python.exe" goto dependencies
python -c "import sys; sys.exit(sys.version_info < (3, 11))" >nul 2>nul
if errorlevel 1 goto pylauncher
python -m venv .venv || goto failed
goto dependencies
:pylauncher
py -3 -c "import sys; sys.exit(sys.version_info < (3, 11))" >nul 2>nul
if errorlevel 1 goto nopython
py -3 -m venv .venv || goto failed
:dependencies
if not exist ".venv\.postadesk-ready-v2" (
  ".venv\Scripts\python.exe" -m pip install -r requirements.txt || goto failed
  ".venv\Scripts\python.exe" -m playwright install chromium --no-shell || goto failed
  type nul > ".venv\.postadesk-ready-v2"
)
".venv\Scripts\python.exe" run.py --open
if errorlevel 1 goto failed
exit /b
:nopython
echo Требуется Python 3.11 или новее. Добавьте python в PATH при установке.
:failed
pause
exit /b 1

