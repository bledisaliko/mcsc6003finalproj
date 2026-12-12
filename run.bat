@echo off
REM FileSecure - run from Python source (Windows).
REM Creates/repairs a local .venv, installs runtime dependencies, starts the app.
setlocal
cd /d "%~dp0"

set "PY=.venv\Scripts\python.exe"
if exist "%PY%" (
  "%PY%" -c "import sys; sys.exit(0 if sys.version_info >= (3, 11) else 1)" >nul 2>&1 || goto :makevenv
  goto :deps
)

:makevenv
echo Creating a local Python virtual environment in .venv ...
where py >nul 2>&1 && (py -3 -m venv --clear .venv) || (python -m venv --clear .venv)
if not exist "%PY%" (
  echo Python 3.11 or later is required. Install it from https://www.python.org/downloads/ and try again.
  pause
  exit /b 1
)

:deps
"%PY%" -m pip install --disable-pip-version-check -q -r requirements.txt
if errorlevel 1 (
  echo Dependency installation failed.
  pause
  exit /b 1
)

start "" "%~dp0.venv\Scripts\pythonw.exe" "%~dp0main.py" %*
endlocal
