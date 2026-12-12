# FileSecure — Installation Guide

FileSecure is a Windows desktop application written in Python 3.11+. It needs no server or internet connection at run time.

Application data is stored per user in `%LOCALAPPDATA%\FileSecure\` (database, encrypted vault, audit key, logs). To use a separate folder, start with `--data-dir <folder>` or set the `FILESECURE_DATA_DIR` environment variable.

## Method 1 — Windows executable (no Python needed)

1. Download `03_FileSecure_Windows.zip` (submission package) or `FileSecure_Windows.zip` (GitHub release).
2. Right-click → **Extract All…** (do not run it from inside the ZIP).
3. Open the extracted `FileSecure` folder and double-click **`FileSecure.exe`**.
   Windows SmartScreen may warn about an unsigned app: choose **More info → Run anyway**.
4. First run: create the administrator account on the setup screen.
5. Log in as the administrator → **User Management** to create an Auditor (and Standard Users), or let users self-register from the login screen.

To start over with an empty installation, close the app and delete `%LOCALAPPDATA%\FileSecure`.

## Method 2 — Python source

Requirements: Windows 10/11, Python 3.11 or later from python.org (tick "Add python.exe to PATH" or use the `py` launcher).

Easiest: double-click **`run.bat`** in the project folder. It creates `.venv` (or repairs it if the copied one does not work), installs `requirements.txt` and starts the app.

Manual commands (PowerShell, in the project folder):

```powershell
py -3 -m venv .venv
.\.venv\Scripts\Activate.ps1
python -m pip install -r requirements.txt
python main.py
```

If PowerShell blocks `Activate.ps1`, run `Set-ExecutionPolicy -Scope Process Bypass` first, or use `.\.venv\Scripts\python.exe main.py` directly.

Separate demo environment with pre-made accounts (passwords are typed at the prompt):

```powershell
python setup_demo.py --data-dir demo_data
python main.py --data-dir demo_data
```

## Method 3 — Tests and security scans

```powershell
python -m pip install -r requirements-dev.txt
python -m pytest tests -v
bandit -r gui main.py app_context.py config.py database.py storage.py audit.py setup_demo.py auth.py crypto.py file_service.py integrity.py rbac.py validation.py
pip-audit -r requirements-dev.txt
pip-audit -r requirements.txt
python tools\gui_walkthrough.py docs\screenshots\windows      # optional: automated GUI run + screenshots
```

## Building the Windows executable

Double-click **`build.bat`** (or run it in a terminal). It installs the dev requirements, runs the tests, builds `dist\FileSecure\FileSecure.exe` from `FileSecure.spec` (PyInstaller one-folder mode), creates `dist\FileSecure_Windows.zip` and copies it to `..\FileSecure_Final\03_FileSecure_Windows.zip` (the submission folder beside the project).

## Troubleshooting

| Problem | Fix |
|---|---|
| `Python 3.11 or later is required` | Install Python from python.org, then rerun `run.bat`. |
| The copied `.venv` does not start | `run.bat` recreates it automatically (`venv --clear`). It came from another computer (`C:\Python314`). |
| App does not start | See `%LOCALAPPDATA%\FileSecure\logs\filesecure.log`. |
| Account locked | Wait 15 minutes, or an administrator uses **User Management → Unlock**. |
