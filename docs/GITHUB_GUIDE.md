# Publishing FileSecure to GitHub (private repository)

Nothing has been published. These steps need Git for Windows and a GitHub account. Run them in PowerShell from the project folder, **after** the cleanup and the Windows rebuild.

## 1. Create the local repository and review what will be committed

```powershell
git init -b main
git add .
git status --short
git ls-files | Select-String -Pattern '\.(db|key|head|log|sqlite3?)$|vault/|demo_data|dist/|build/|_baseline_original|FileSecure_Final|submission|\.venv|\.idea|__pycache__|^gui\.py$'
```

The last command must print **nothing**. Also read through `git ls-files` once: it should list only source, `gui/`, `tests/`, `tools/`, `assets/`, `docs/`, scripts, requirements, README and TASK_PROGRESS. The test files contain synthetic test passwords only; no real credentials, keys or databases are in the project.

## 2. Commit honestly

```powershell
git commit -m "FileSecure 1.0.0: auth/RBAC/validation (Bilgehan Tugcu), crypto/integrity/file service (Dumith Chequer Do Couto Bou Habib), GUI, storage, audit, integration, tests, docs and packaging (Bledar Saliko); file_service.py includes Bledar's documented integration changes"
```

This is a single honest commit. Do not create back-dated commits for teammates. If Bilgehan and Dumith want their authorship shown by GitHub itself, they can push their own original files from their accounts **before** this commit.

## 3. Create the private repository and push

1. github.com → **New repository** → name `FileSecure` → **Private** → do not add a README, `.gitignore` or licence.
2. Push:

```powershell
git remote add origin https://github.com/<your-username>/FileSecure.git
git push -u origin main
```

## 4. Share

Repository → **Settings → Collaborators → Add people**: Bilgehan, Dumith, and the professor's GitHub account (or follow the course's instructions for instructor access).

## 5. Release v1.0.0 with the Windows build

1. Run `build.bat` and complete the packaged-executable checklist in `docs/TEST_RESULTS.md` §6.
2. Repository → **Releases → Draft a new release** → tag `v1.0.0` → title "FileSecure 1.0.0" → attach `dist\FileSecure_Windows.zip` → **Publish**.

The executable is attached to the release only. `dist/` is ignored, so it is never committed to the source history.
