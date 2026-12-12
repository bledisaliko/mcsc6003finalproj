@echo off
REM FileSecure - reproducible Windows build (one-folder distribution).
REM Output: dist\FileSecure\FileSecure.exe, dist\FileSecure_Windows.zip,
REM and ..\FileSecure_Final\03_FileSecure_Windows.zip (submission folder beside the project).
setlocal
cd /d "%~dp0"

set "PY=.venv\Scripts\python.exe"
"%PY%" -c "import sys; sys.exit(0 if sys.version_info >= (3, 11) else 1)" >nul 2>&1
if errorlevel 1 (
  echo Creating a local Python virtual environment in .venv ...
  where py >nul 2>&1 && (py -3 -m venv --clear .venv) || (python -m venv --clear .venv)
)
if not exist "%PY%" ( echo Python 3.11 or later is required. & exit /b 1 )

"%PY%" -m pip install --disable-pip-version-check -q -r requirements-dev.txt || exit /b 1

echo Running tests ...
"%PY%" -m pytest tests -q || ( echo Tests failed - build stopped. & exit /b 1 )

echo Building with PyInstaller ...
"%PY%" -m PyInstaller --noconfirm --clean FileSecure.spec || exit /b 1

copy /y docs\WINDOWS_QUICK_START.txt dist\FileSecure\QUICK_START.txt >nul
powershell -NoProfile -Command "Compress-Archive -Path dist\FileSecure -DestinationPath dist\FileSecure_Windows.zip -Force" || exit /b 1
if not exist ..\FileSecure_Final mkdir ..\FileSecure_Final
copy /y dist\FileSecure_Windows.zip ..\FileSecure_Final\03_FileSecure_Windows.zip >nul
echo.
echo Build complete: dist\FileSecure\FileSecure.exe
echo Archive:        dist\FileSecure_Windows.zip  (copied to ..\FileSecure_Final\03_FileSecure_Windows.zip)
endlocal
