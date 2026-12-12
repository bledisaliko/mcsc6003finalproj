# PyInstaller spec for FileSecure (one-folder build: dist/FileSecure/FileSecure.exe).
# Build with build.bat (Windows) or: python -m PyInstaller --noconfirm --clean FileSecure.spec
from PyInstaller.utils.hooks import collect_data_files

datas = collect_data_files("customtkinter") + [
    ("assets/filesecure.ico", "assets"),
    ("assets/filesecure.png", "assets"),
]

a = Analysis(
    ["main.py"],
    pathex=[],
    datas=datas,
    hiddenimports=["argon2._ffi", "_cffi_backend"],
    excludes=["pytest", "bandit", "pip_audit"],
    noarchive=False,
)
pyz = PYZ(a.pure)
exe = EXE(
    pyz,
    a.scripts,
    [],
    exclude_binaries=True,
    name="FileSecure",
    console=False,
    icon="assets/filesecure.ico",
    upx=False,
)
coll = COLLECT(exe, a.binaries, a.datas, name="FileSecure", upx=False)
