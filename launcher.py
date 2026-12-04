"""
NetMap launcher — the entry point PyInstaller wraps as NetMap.exe.

Windowless: NetMap.exe runs with no console window. Instead:
  • everything the server prints goes to netmap.log (netmap_8001.log for --port=8001)
    next to NetMap.exe; it is kept under 5 MB, the previous one becomes .old.log
  • a tray icon (bottom-right, by the clock) has Open NetMap / Open log / Open data
    folder / Quit; double-click the icon opens NetMap
  • pings, PowerShell, net use … run with their windows hidden, so nothing flashes
  • if NetMap cannot start, a message box says why (with the log path)
  • starting NetMap.exe again while it already runs on that port just opens the browser

Flow:
  1. Which XML: argv (first non-flag), else the last one used (netmap_last.txt),
     else a file picker.
  2. Start the server in the background, wait until it really listens, open the browser.
  3. Tray icon until Quit (or "Stop NetMap" in the page).

Run it with a console instead (for troubleshooting): NetMap.exe --console
(that only shows output when built with console=True; the log is always written).
"""

import sys, os, time, socket, threading, webbrowser, subprocess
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

# No console attached (console=False build) → stdout/stderr are None
WINDOWLESS = sys.stdout is None or sys.stderr is None
IS_WINDOWS = os.name == "nt"


# ── small helpers ────────────────────────────────────────────────────────────
def _clean(s: str) -> str:
    """Strip surrounding quotes and whitespace (CMD sometimes keeps literal quotes)."""
    if s is None: return ""
    s = s.strip()
    while len(s) >= 2 and s[0] == s[-1] and s[0] in ('"', "'"):
        s = s[1:-1].strip()
    return s


def _parse_port_flag() -> int:
    """'--port=NNNN' or '--port NNNN' → NNNN, else 0."""
    args = sys.argv[1:]
    for i, a in enumerate(args):
        if a.startswith('--port='):
            try: return int(a.split('=', 1)[1])
            except ValueError: pass
        if a == '--port' and i + 1 < len(args):
            try: return int(args[i + 1])
            except ValueError: pass
    return 0


def _suffix() -> str:
    p = _parse_port_flag()
    return f"_{p}" if p else ""


def _memo_path() -> Path:
    """Remembers the last XML per port, next to NetMap.exe."""
    return APP_DIR / f"netmap_last{_suffix()}.txt"


LOG_PATH = APP_DIR / f"netmap{_suffix()}.log"


# ── log file instead of a console ────────────────────────────────────────────
class _LogWriter:
    """File-like object: timestamps each line, never raises, keeps the file small."""
    MAX = 5 * 1024 * 1024

    def __init__(self, path: Path):
        self.path = path
        self._lock = threading.Lock()
        self._bol = True
        self._open()

    def _open(self):
        try:
            if self.path.exists() and self.path.stat().st_size > self.MAX:
                old = self.path.with_suffix(".old.log")
                try: old.unlink()
                except OSError: pass
                self.path.rename(old)
        except OSError:
            pass
        self.f = open(self.path, "a", encoding="utf-8", errors="replace", buffering=1)

    def write(self, s):
        if not s: return 0
        try:
            with self._lock:
                out = []
                for part in str(s).splitlines(keepends=True):
                    if self._bol:
                        out.append(time.strftime("%Y-%m-%d %H:%M:%S  "))
                    out.append(part)
                    self._bol = part.endswith("\n")
                self.f.write("".join(out))
                if self.f.tell() > self.MAX:
                    self.f.close(); self._open()
        except Exception:
            pass
        return len(s)

    def flush(self):
        try: self.f.flush()
        except Exception: pass

    def isatty(self): return False
    def fileno(self): return self.f.fileno()


def _setup_logging():
    w = _LogWriter(LOG_PATH)
    if WINDOWLESS:
        sys.stdout = w
        sys.stderr = w
    else:
        # console build: show on screen AND keep the log
        class _Tee:
            def __init__(self, a, b): self.a, self.b = a, b
            def write(self, s):
                try: self.a.write(s)
                except Exception: pass
                return self.b.write(s)
            def flush(self):
                for x in (self.a, self.b):
                    try: x.flush()
                    except Exception: pass
            def isatty(self): return False
        sys.stdout = _Tee(sys.__stdout__, w)
        sys.stderr = _Tee(sys.__stderr__, w)
    print(f"──────── NetMap starting (pid {os.getpid()}) ────────")


# ── hide the windows of helper programs (ping, powershell, net use, …) ────────
def _hide_child_windows():
    """In a windowless NetMap every console program it starts would pop up its own
    black window. Give them CREATE_NO_WINDOW — unless the call already chose its own
    flags (VNC viewer) or deliberately opens a window ('start …', e.g. the SSH window)."""
    if not IS_WINDOWS:
        return
    NO_WIN = getattr(subprocess, "CREATE_NO_WINDOW", 0x08000000)
    _orig_init = subprocess.Popen.__init__

    def _init(self, args, *a, **kw):
        try:
            shell_start = False
            if kw.get("shell"):
                cmd = args if isinstance(args, str) else " ".join(map(str, args))
                shell_start = cmd.lstrip().lower().startswith("start ")
            if not kw.get("creationflags") and not shell_start:
                kw["creationflags"] = NO_WIN
                si = kw.get("startupinfo") or subprocess.STARTUPINFO()
                si.dwFlags |= subprocess.STARTF_USESHOWWINDOW
                si.wShowWindow = 0      # SW_HIDE
                kw["startupinfo"] = si
        except Exception:
            pass
        _orig_init(self, args, *a, **kw)

    subprocess.Popen.__init__ = _init


# ── messages for the user (no console to read) ───────────────────────────────
def _message(title: str, text: str, error: bool = False):
    try:
        import tkinter as tk
        from tkinter import messagebox
        root = tk.Tk(); root.withdraw(); root.attributes('-topmost', True)
        (messagebox.showerror if error else messagebox.showinfo)(title, text)
        root.destroy()
    except Exception:
        if IS_WINDOWS:
            try:
                import ctypes
                ctypes.windll.user32.MessageBoxW(0, text, title, 0x10 if error else 0x40)
            except Exception:
                pass


# ── which XML ────────────────────────────────────────────────────────────────
def _pick_xml_via_dialog() -> str:
    """Native file browser to pick (or create) an inventory XML. '' = cancelled."""
    try:
        import tkinter as tk
        from tkinter import filedialog, messagebox
    except Exception as e:
        print(f"[launcher] tkinter unavailable: {e}")
        return ""
    root = tk.Tk(); root.withdraw(); root.attributes('-topmost', True)
    choice = messagebox.askyesnocancel(
        "NetMap — select inventory",
        "Do you already have an inventory XML file?\n\n"
        "Yes  →  browse for the existing file\n"
        "No   →  create a new empty inventory\n"
        "Cancel  →  quit",
    )
    if choice is None:
        root.destroy(); return ""
    if choice:
        path = filedialog.askopenfilename(
            title="Select your NetMap inventory XML",
            filetypes=[("XML files", "*.xml"), ("All files", "*.*")],
            defaultextension=".xml")
    else:
        path = filedialog.asksaveasfilename(
            title="Choose location for new inventory.xml",
            initialfile="inventory.xml",
            filetypes=[("XML files", "*.xml")], defaultextension=".xml")
        if path:
            p = Path(path)
            if not p.exists():
                try:
                    p.write_text('<?xml version="1.0" encoding="utf-8"?>\n<inventory>\n</inventory>\n',
                                 encoding='utf-8')
                except Exception as e:
                    messagebox.showerror("NetMap", f"Could not create {p}:\n{e}")
                    root.destroy(); return ""
    root.destroy()
    return _clean(path or "")


def resolve_xml_path() -> str:
    for a in sys.argv[1:]:
        if a.startswith('-'): continue
        prev = sys.argv[sys.argv.index(a) - 1] if sys.argv.index(a) > 0 else ""
        if prev == "--port": continue          # the number after "--port"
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
                return saved
        except Exception:
            pass
    return _pick_xml_via_dialog()


# ── server ───────────────────────────────────────────────────────────────────
def port_open(port: int) -> bool:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.settimeout(0.3)
        return s.connect_ex(('127.0.0.1', port)) == 0


def _configured_port(xml_path: str) -> int:
    """The port the server will use: --port, else Settings (site_config.json beside the XML), else 8000."""
    p = _parse_port_flag()
    if p: return p
    try:
        import json
        cfg = json.loads((Path(xml_path).parent / "site_config.json").read_text(encoding="utf-8"))
        return int((cfg.get("netmap") or {}).get("port") or 8000)
    except Exception:
        return 8000


STATE = {"port": 0, "error": None}


def _run_server(xml_path: str):
    try:
        import server
        server.main()
    except SystemExit as e:
        if e.code not in (0, None):
            STATE["error"] = f"NetMap stopped (exit code {e.code})."
    except OSError as e:
        STATE["error"] = (f"NetMap could not start on port {STATE['port']}:\n{e}\n\n"
                          "Another program may be using that port.")
        print(f"[launcher] server error: {e}")
    except Exception as e:
        import traceback
        traceback.print_exc()
        STATE["error"] = f"NetMap could not start:\n{type(e).__name__}: {e}"
    finally:
        try:
            import server
            server.SERVER_READY.set()       # wake the launcher if it is still waiting
        except Exception:
            pass


def open_netmap():
    port = STATE["port"] or 8000
    webbrowser.open(f"https://localhost:{port}")


# ── tray icon ────────────────────────────────────────────────────────────────
def _tray_image(sz: int = 64):
    """The NetMap mark: five linked nodes on a dark rounded square. Drawn at 4× and
    shrunk, so it stays smooth at any size."""
    from PIL import Image, ImageDraw
    k = 4; S = sz * k
    f = S / 64.0
    img = Image.new("RGBA", (S, S), (0, 0, 0, 0))
    d = ImageDraw.Draw(img)
    d.rounded_rectangle((2 * f, 2 * f, S - 3 * f, S - 3 * f), radius=int(14 * f),
                        fill=(8, 20, 36, 255), outline=(0, 200, 255, 255), width=max(1, int(3 * f)))
    pts = [(20, 20), (44, 20), (32, 44), (16, 44), (48, 44)]
    pts = [(x * f, y * f) for x, y in pts]
    for a, b in [(0, 2), (1, 2), (2, 3), (2, 4), (0, 1)]:
        d.line([pts[a], pts[b]], fill=(0, 200, 255, 255), width=max(1, int(3 * f)))
    r = 5 * f
    for (x, y) in pts:
        d.ellipse((x - r, y - r, x + r, y + r), fill=(32, 212, 104, 255))
    return img.resize((sz, sz), Image.LANCZOS)


def _open_path(p: Path):
    try:
        if IS_WINDOWS: os.startfile(str(p))
        else: subprocess.Popen(["xdg-open", str(p)])
    except Exception as e:
        print(f"[launcher] could not open {p}: {e}")


def _quit(icon=None):
    print("[launcher] quit from tray")
    try:
        import server
        server.stop_server()
    except Exception:
        pass
    if icon is not None:
        try: icon.stop()
        except Exception: pass


def run_tray(xml_path: str, server_thread: threading.Thread):
    """Tray icon until Quit. Returns False if the tray is not available (no pystray/Pillow)."""
    try:
        import pystray
        from pystray import MenuItem as Item, Menu
    except Exception as e:
        print(f"[launcher] no tray icon ({e}) — use 'Stop NetMap' in the page to quit")
        return False
    port = STATE["port"]
    try:
      icon = pystray.Icon(
        f"NetMap{port}", _tray_image(), f"NetMap - port {port}",
        Menu(
            Item("Open NetMap", lambda i, it: open_netmap(), default=True),
            Item("Open log", lambda i, it: _open_path(LOG_PATH)),
            Item("Open data folder", lambda i, it: _open_path(Path(xml_path).parent)),
            Menu.SEPARATOR,
            Item("Quit NetMap", lambda i, it: _quit(i)),
        ))
    except Exception as e:
        print(f"[launcher] tray icon failed ({type(e).__name__}: {e}) - use 'Stop NetMap' in the page to quit")
        return False

    def _watch():
        # the server can also stop from the page ("Stop NetMap") → remove the icon then
        server_thread.join()
        try: icon.stop()
        except Exception: pass
    threading.Thread(target=_watch, daemon=True).start()
    try:
        icon.run()
    except Exception as e:
        # the tray could not be shown — keep NetMap running without it
        print(f"[launcher] tray icon failed ({type(e).__name__}: {e}) — use 'Stop NetMap' in the page to quit")
        return False
    return True


# ── main ─────────────────────────────────────────────────────────────────────
def main():
    _setup_logging()
    if WINDOWLESS:
        _hide_child_windows()

    xml_path = resolve_xml_path()
    if not xml_path:
        print("[launcher] No XML file selected. Exiting.")
        return

    port = _configured_port(xml_path)
    STATE["port"] = port

    # Already running on this port → just open it
    if port_open(port):
        print(f"[launcher] NetMap already runs on port {port} — opening the browser")
        open_netmap()
        return

    try:
        _memo_path().write_text(xml_path, encoding='utf-8')
    except Exception as e:
        print(f"[launcher] could not save memo: {e}")

    # The server reads the XML path and --port from argv itself
    sys.argv = [sys.argv[0], xml_path] + ([f"--port={_parse_port_flag()}"] if _parse_port_flag() else [])

    import server
    t = threading.Thread(target=_run_server, args=(xml_path,), name="netmap-server", daemon=True)
    t.start()

    server.SERVER_READY.wait(timeout=60)
    if STATE["error"] or not t.is_alive():
        msg = STATE["error"] or "NetMap stopped while starting."
        print(f"[launcher] {msg}")
        _message("NetMap", f"{msg}\n\nDetails are in:\n{LOG_PATH}", error=True)
        return
    STATE["port"] = getattr(server, "PORT", port) or port
    print(f"[launcher] ready on https://localhost:{STATE['port']}")
    open_netmap()

    if not run_tray(xml_path, t):
        t.join()          # no tray: run until stopped from the page
    else:
        t.join(timeout=10)
    print("[launcher] bye")


if __name__ == "__main__":
    try:
        main()
    except Exception as e:
        import traceback
        try: traceback.print_exc()
        except Exception: pass
        _message("NetMap", f"NetMap hit an error:\n{type(e).__name__}: {e}\n\nDetails are in:\n{LOG_PATH}", error=True)
