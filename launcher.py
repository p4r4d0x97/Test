"""
NetMap launcher — the entry point PyInstaller wraps as NetMap.exe.

Runs in a normal console (CMD) window: everything NetMap prints shows there.
Close the window (or Ctrl+C) to stop NetMap.

Flow:
  1. Which XML: argv (first non-flag), else the last one used (netmap_last.txt next
     to NetMap.exe), else a file picker.
  2. If NetMap already runs on that port -> just open the browser and quit.
  3. Start the server here; the browser opens as soon as it really listens.

Examples:
  NetMap.exe "C:\\floorplan\\to plan\\inventory.xml"
  NetMap.exe "C:\\floorplan\\to plan\\inventory.xml" --port=8001     (a second copy)
"""

import sys, os, socket, threading, webbrowser
from pathlib import Path

FROZEN = getattr(sys, 'frozen', False)
if FROZEN:
    bundle_dir = Path(sys._MEIPASS)
    if str(bundle_dir) not in sys.path:
        sys.path.insert(0, str(bundle_dir))
    APP_DIR = Path(sys.executable).resolve().parent
else:
    bundle_dir = Path(__file__).resolve().parent
    APP_DIR = bundle_dir


def _clean(s: str) -> str:
    """Strip surrounding quotes and whitespace (CMD sometimes keeps literal quotes)."""
    if s is None: return ""
    s = s.strip()
    while len(s) >= 2 and s[0] == s[-1] and s[0] in ('"', "'"):
        s = s[1:-1].strip()
    return s


def _parse_port_flag() -> int:
    """'--port=NNNN' or '--port NNNN' -> NNNN, else 0."""
    args = sys.argv[1:]
    for i, a in enumerate(args):
        if a.startswith('--port='):
            try: return int(a.split('=', 1)[1])
            except ValueError: pass
        if a == '--port' and i + 1 < len(args):
            try: return int(args[i + 1])
            except ValueError: pass
    return 0


def _memo_path() -> Path:
    """Remembers the last XML (per port) next to NetMap.exe."""
    p = _parse_port_flag()
    return APP_DIR / (f"netmap_last_{p}.txt" if p else "netmap_last.txt")


# ── Windows' own dialogs (no tkinter / Tcl in the exe: that alone is 1000+ small
#    files a one-file exe would unpack — and antivirus would scan — on every start) ──
def _win_msgbox(title: str, text: str, flags: int) -> int:
    import ctypes
    return ctypes.windll.user32.MessageBoxW(0, text, title, flags | 0x00010000 | 0x00040000)  # SETFOREGROUND | TOPMOST


def _win_file_dialog(save: bool, title: str, initial: str = "") -> str:
    import ctypes
    from ctypes import wintypes

    class OPENFILENAMEW(ctypes.Structure):
        _fields_ = [("lStructSize", wintypes.DWORD), ("hwndOwner", wintypes.HWND),
                    ("hInstance", wintypes.HINSTANCE), ("lpstrFilter", wintypes.LPCWSTR),
                    ("lpstrCustomFilter", wintypes.LPWSTR), ("nMaxCustFilter", wintypes.DWORD),
                    ("nFilterIndex", wintypes.DWORD), ("lpstrFile", wintypes.LPWSTR),
                    ("nMaxFile", wintypes.DWORD), ("lpstrFileTitle", wintypes.LPWSTR),
                    ("nMaxFileTitle", wintypes.DWORD), ("lpstrInitialDir", wintypes.LPCWSTR),
                    ("lpstrTitle", wintypes.LPCWSTR), ("Flags", wintypes.DWORD),
                    ("nFileOffset", wintypes.WORD), ("nFileExtension", wintypes.WORD),
                    ("lpstrDefExt", wintypes.LPCWSTR), ("lCustData", wintypes.LPARAM),
                    ("lpfnHook", ctypes.c_void_p), ("lpTemplateName", wintypes.LPCWSTR),
                    ("pvReserved", ctypes.c_void_p), ("dwReserved", wintypes.DWORD),
                    ("FlagsEx", wintypes.DWORD)]

    buf = ctypes.create_unicode_buffer(initial, 1024)
    ofn = OPENFILENAMEW()
    ofn.lStructSize = ctypes.sizeof(OPENFILENAMEW)
    ofn.lpstrFilter = "XML files (*.xml)\0*.xml\0All files (*.*)\0*.*\0\0"
    ofn.lpstrFile = ctypes.cast(buf, wintypes.LPWSTR)
    ofn.nMaxFile = 1024
    ofn.lpstrTitle = title
    ofn.lpstrDefExt = "xml"
    # OFN_EXPLORER | OFN_NOCHANGEDIR | (save: OVERWRITEPROMPT | PATHMUSTEXIST  —  open: FILEMUSTEXIST | PATHMUSTEXIST)
    ofn.Flags = 0x00080000 | 0x00000008 | ((0x00000002 | 0x00000800) if save else (0x00001000 | 0x00000800))
    fn = ctypes.windll.comdlg32.GetSaveFileNameW if save else ctypes.windll.comdlg32.GetOpenFileNameW
    return buf.value if fn(ctypes.byref(ofn)) else ""


def _pick_xml_via_dialog() -> str:
    """Pick (or create) an inventory XML. '' = cancelled."""
    if os.name != "nt":
        print("[launcher] No XML given. Start with:  NetMap \"path/to/inventory.xml\"")
        return ""
    # MB_YESNOCANCEL | MB_ICONQUESTION → 6 = Yes, 7 = No, 2 = Cancel
    choice = _win_msgbox("NetMap - select inventory",
                         "Do you already have an inventory XML file?\n\n"
                         "Yes  ->  browse for the existing file\n"
                         "No   ->  create a new empty inventory\n"
                         "Cancel  ->  quit", 0x3 | 0x20)
    if choice == 2:
        return ""
    if choice == 6:
        path = _win_file_dialog(False, "Select your NetMap inventory XML")
    else:
        path = _win_file_dialog(True, "Choose location for new inventory.xml", "inventory.xml")
        if path:
            p = Path(path)
            if not p.exists():
                try:
                    p.write_text('<?xml version="1.0" encoding="utf-8"?>\n<inventory>\n</inventory>\n',
                                 encoding='utf-8')
                except Exception as e:
                    _win_msgbox("NetMap", f"Could not create {p}:\n{e}", 0x10)
                    return ""
    return _clean(path or "")


def resolve_xml_path() -> str:
    args = sys.argv[1:]
    for i, a in enumerate(args):
        if a.startswith('-'): continue
        if i > 0 and args[i - 1] == "--port": continue      # the number after "--port"
        arg = _clean(a)
        if arg:
            p = Path(arg).expanduser()
            try: p = p.resolve()
            except Exception: pass
            return str(p)
    memo = _memo_path()
    if memo.exists():
        try:
            saved = _clean(memo.read_text(encoding='utf-8'))
            if saved and Path(saved).exists():
                print(f"[launcher] Using last XML: {saved}")
                return saved
        except Exception:
            pass
    return _pick_xml_via_dialog()


def port_open(port: int) -> bool:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.settimeout(0.3)
        return s.connect_ex(('127.0.0.1', port)) == 0


def _configured_port(xml_path: str) -> int:
    """--port, else Settings (site_config.json beside the XML), else 8000."""
    p = _parse_port_flag()
    if p: return p
    try:
        import json
        cfg = json.loads((Path(xml_path).parent / "site_config.json").read_text(encoding="utf-8"))
        return int((cfg.get("netmap") or {}).get("port") or 8000)
    except Exception:
        return 8000


def _pause():
    """Keep the window open after an error so it can be read."""
    try: input("\nPress Enter to close this window...")
    except Exception: pass


def main():
    print("NetMap starting...", flush=True)
    xml_path = resolve_xml_path()
    if not xml_path:
        print("[launcher] No XML file selected. Exiting.")
        return

    port = _configured_port(xml_path)
    if port_open(port):
        print(f"[launcher] NetMap already runs on port {port} - opening the browser.")
        webbrowser.open(f"https://localhost:{port}")
        return

    try:
        _memo_path().write_text(xml_path, encoding='utf-8')
    except Exception as e:
        print(f"[launcher] could not save memo: {e}")

    # The server reads the XML path and --port from argv itself
    pf = _parse_port_flag()
    sys.argv = [sys.argv[0], xml_path] + ([f"--port={pf}"] if pf else [])

    print("Loading NetMap...", flush=True)
    import server

    def _open_when_ready():
        if server.SERVER_READY.wait(timeout=120) and server.SERVER_INSTANCE is not None:
            webbrowser.open(f"https://localhost:{getattr(server, 'PORT', port) or port}")
    threading.Thread(target=_open_when_ready, daemon=True).start()

    try:
        server.main()          # runs here until the window is closed / Ctrl+C / "Stop NetMap"
    except KeyboardInterrupt:
        print("\n[launcher] Stopped (Ctrl+C).")
    except OSError as e:
        print(f"\n[launcher] NetMap could not start on port {port}: {e}")
        print("           Another program may be using that port.")
        _pause()
    except SystemExit:
        raise
    except Exception:
        import traceback
        traceback.print_exc()
        _pause()


if __name__ == "__main__":
    main()
