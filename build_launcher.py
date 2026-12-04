"""
Build helper for NetMap.exe.

Run:      python build_launcher.py

  1. Checks that required Python packages are installed.
  2. Runs PyInstaller with netmap.spec.
  3. Copies netmap.spec output into a ready-to-ship folder.
  4. Prints instructions for first launch.
"""
import subprocess, sys, shutil, os
from pathlib import Path

REQUIRED = ["paramiko", "cryptography", "requests", "urllib3"]
# Tray icon. Without them NetMap.exe still runs, but has no tray icon
# (then it is stopped with "Stop NetMap" in the page).
TRAY = {"pystray": "pystray", "PIL": "pillow"}

def check_deps():
    missing = []
    for pkg in REQUIRED:
        try:
            __import__(pkg)
        except ImportError:
            missing.append(pkg)
    if missing:
        print(f"[!] Missing packages: {missing}")
        print(f"    Install with: pip install {' '.join(missing)}")
        sys.exit(1)
    tray_missing = []
    for mod, pkg in TRAY.items():
        try: __import__(mod)
        except ImportError: tray_missing.append(pkg)
    if tray_missing:
        print(f"[!] Tray icon packages missing: {tray_missing}")
        print(f"    Install with: pip install {' '.join(tray_missing)}")
        ans = input("    Build without a tray icon anyway? [y/N] ").strip().lower()
        if ans != "y":
            sys.exit(1)
    # PyInstaller itself
    try:
        import PyInstaller
    except ImportError:
        print("[!] PyInstaller missing. Install with: pip install pyinstaller")
        sys.exit(1)

def check_files():
    required_files = ['launcher.py', 'server.py', 'inventory.py', 'netmap.spec',
                      'www/index.html', 'netmap.ico']
    missing = [f for f in required_files if not Path(f).exists()]
    if missing:
        print(f"[!] Missing required files: {missing}")
        print(f"    Run this from the project root directory.")
        sys.exit(1)

def clean():
    for d in ['build', 'dist', '__pycache__']:
        if Path(d).exists():
            shutil.rmtree(d)
            print(f"[·] Cleaned {d}/")

def build():
    print("[→] Running PyInstaller...")
    result = subprocess.run(
        [sys.executable, "-m", "PyInstaller", "netmap.spec", "--clean"],
        capture_output=False
    )
    if result.returncode != 0:
        print("[!] PyInstaller failed.")
        sys.exit(1)

def show_result():
    exe = Path("dist/NetMap.exe")
    if exe.exists():
        size_mb = exe.stat().st_size / (1024*1024)
        print()
        print(f"[✓] Built: {exe.resolve()} ({size_mb:.1f} MB)")
        print()
        print("First launch:")
        print("  1. Copy NetMap.exe to the target machine (or shared drive)")
        print("  2. Double-click it, or:  NetMap.exe \"C:\\floorplan\\to plan\\inventory.xml\"")
        print("     A second copy on the same PC:  NetMap.exe \"...inventory.xml\" --port=8001")
        print("  3. No window opens: NetMap sits in the tray (by the clock).")
        print("     Right-click it for Open NetMap / Open log / Open data folder / Quit.")
        print("  4. The browser opens at https://localhost:8000")
        print("     — first time only: 'Advanced -> Proceed' on the certificate warning")
        print("  5. Problems? Read netmap.log next to NetMap.exe")
        print()
    else:
        print("[!] Build produced no NetMap.exe — check errors above.")

if __name__ == "__main__":
    print("=== NetMap build ===")
    check_deps()
    check_files()
    clean()
    build()
    show_result()
