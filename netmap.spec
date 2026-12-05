# -*- mode: python ; coding: utf-8 -*-
#
# PyInstaller spec for NetMap.
#
# Build with:
#     python -m PyInstaller netmap.spec
#
# What this bundles:
#   • launcher.py           — startup entry point (opens browser + starts server)
#   • server.py             — HTTP/HTTPS API + file server
#   • inventory.py          — network scanner (replaces old xmlbuilder.py)
#   • www/index.html        — full frontend
#
# What lives NEXT TO the .exe at runtime (not bundled):
#   • netmap.crt / netmap.key   — auto-generated on first launch
#   • site_config.json          — per-plant config (users create via ⚙ Settings)
#   • Whatever XML the user passes as argv[1]
#   • layout.json, presence.json, live_status.json, etc. — created next to XML

from PyInstaller.utils.hooks import collect_submodules

# ── Single file or folder ───────────────────────────────────────────────────
# False = dist\NetMap\ folder with NetMap.exe inside (recommended). Nothing is
#         unpacked to %TEMP% on start, so antivirus has far less to hold up —
#         starts in about a second. Copy / share the WHOLE NetMap folder.
# True  = one NetMap.exe. It unpacks itself to %TEMP% on every start; company
#         antivirus often holds or blocks that, giving a blank CMD window.
ONE_FILE = False

block_cipher = None

# All third-party deps that inventory.py + server.py need
hiddenimports = [
    'paramiko', 'cryptography',
    'requests', 'urllib3',
] + collect_submodules('cryptography')

# inventory.py is imported dynamically by server.py, so it must be discoverable.
datas = [
    ('www/index.html', 'www'),
    ('inventory.py',   '.'),          # module lives next to the .exe entry
]

a = Analysis(
    ['launcher.py'],
    pathex=['.'],
    binaries=[],
    datas=datas,
    hiddenimports=hiddenimports + ['inventory', 'server'],
    hookspath=[],
    hooksconfig={},
    runtime_hooks=[],
    excludes=[
        # tkinter/Tcl left out: the launcher uses Windows' own dialogs instead.
        # (Tcl/Tk is 1000+ small files a one-file exe unpacks — and antivirus
        #  scans — on every start.)
        'tkinter', '_tkinter', 'tcl', 'tk', 'turtle', 'idlelib',
        'matplotlib', 'PIL', 'PyQt5', 'PyQt6',
        'numpy', 'pandas', 'scipy', 'IPython', 'setuptools', 'pkg_resources',
        'lxml',                       # replaced with stdlib xml.etree
    ],
    win_no_prefer_redirects=False,
    win_private_assemblies=False,
    cipher=block_cipher,
    noarchive=False,
)

pyz = PYZ(a.pure, a.zipped_data, cipher=block_cipher)

_exe_opts = dict(
    name='NetMap',
    debug=False,
    bootloader_ignore_signals=False,
    strip=False,
    upx=False,                 # UPX-packed files are often flagged by antivirus
    upx_exclude=[],
    console=True,
    disable_windowed_traceback=False,
    argv_emulation=False,
    target_arch=None,
    codesign_identity=None,
    entitlements_file=None,
    icon=None,
)

if ONE_FILE:
    exe = EXE(pyz, a.scripts, a.binaries, a.zipfiles, a.datas, [],
              runtime_tmpdir=None, **_exe_opts)
else:
    exe = EXE(pyz, a.scripts, [], exclude_binaries=True, **_exe_opts)
    coll = COLLECT(exe, a.binaries, a.zipfiles, a.datas,
                   strip=False, upx=False, upx_exclude=[], name='NetMap')
