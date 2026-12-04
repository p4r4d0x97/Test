"""
NetMap launcher — the entry point PyInstaller wraps as NetMap.exe.

Flow:
  1. Determine which XML to open:
     - If argv[1] provided → use that (strip stray quotes/whitespace).
     - Else if netmap_last.txt has a valid saved path → use that.
     - Else pop a Windows file picker (via tkinter) so the user can browse.
  2. Save the resolved path to netmap_last.txt for next launch.
  3. Start the server thread (which serves HTTPS from netmap.crt).
  4. Wait for the port to be listening.
  5. Open the default browser at https://localhost:PORT.

Nothing plant-specific lives here — plant config is in site_config.json
next to the XML, and is edited via NetMap's Settings UI.
"""

import sys, os, time, socket, threading, webbrowser
from pathlib import Path

# When bundled by PyInstaller, sys._MEIPASS is where our extra files land.
if getattr(sys, 'frozen', False):
    bundle_dir = Path(sys._MEIPASS)
    if str(bundle_dir) not in sys.path:
        sys.path.insert(0, str(bundle_dir))
else:
    bundle_dir = Path(__file__).parent


def _clean(s: str) -> str:
    """Strip surrounding quotes and whitespace from a path string.
    Windows CMD sometimes includes literal quote chars in argv when the
    path contains spaces — this ensures we get a clean path either way."""
    if s is None: return ""
    s = s.strip()
    # Strip matched surrounding quotes
    while len(s) >= 2 and s[0] == s[-1] and s[0] in ('"', "'"):
        s = s[1:-1].strip()
    return s


def _memo_path() -> Path:
    """Path to the memo file that remembers the last-used XML.
    When running from a PyInstaller exe, sys.executable is the exe path;
    we put the memo next to it (writable location). Otherwise use cwd.
    Per-port suffix so multiple simultaneous instances don't overwrite
    each other's saved path."""
    base = Path(sys.executable).parent if getattr(sys, 'frozen', False) else Path.cwd()
    port = _parse_port_flag()
    suffix = f"_{port}" if port else ""
    return base / f"netmap_last{suffix}.txt"


def _pick_xml_via_dialog() -> str:
    """Open a native Windows file browser to pick or create an inventory XML.
    Returns the selected path, or empty string if the user cancelled."""
    try:
        import tkinter as tk
        from tkinter import filedialog, messagebox
    except Exception as e:
        print(f"[launcher] tkinter unavailable: {e}")
        return ""

    # Hidden root window — we only want the dialogs
    root = tk.Tk()
    root.withdraw()
    root.attributes('-topmost', True)   # bring dialog to front

    # Ask: open existing or create new?
    choice = messagebox.askyesnocancel(
        "NetMap — select inventory",
        "Do you already have an inventory XML file?\n\n"
        "Yes  →  browse for the existing file\n"
        "No   →  create a new empty inventory\n"
        "Cancel  →  quit",
    )
    if choice is None:
        root.destroy()
        return ""

    if choice:
        # Browse for existing file
        path = filedialog.askopenfilename(
            title="Select your NetMap inventory XML",
            filetypes=[("XML files", "*.xml"), ("All files", "*.*")],
            defaultextension=".xml",
        )
    else:
        # Ask where to create a new file
        path = filedialog.asksaveasfilename(
            title="Choose location for new inventory.xml",
            initialfile="inventory.xml",
            filetypes=[("XML files", "*.xml")],
            defaultextension=".xml",
        )
        if path:
            # Create a minimal valid XML if not already there
            p = Path(path)
            if not p.exists():
                try:
                    p.write_text(
                        '<?xml version="1.0" encoding="utf-8"?>\n<inventory>\n</inventory>\n',
                        encoding='utf-8')
                except Exception as e:
                    messagebox.showerror("NetMap",
                        f"Could not create {p}:\n{e}")
                    root.destroy()
                    return ""

    root.destroy()
    return _clean(path or "")


def resolve_xml_path() -> str:
    """Figure out which XML to load. Priority:
      1. argv[1] (quote-stripped)
      2. saved memo (if still exists)
      3. native file browser
    """
    # 1. Command-line argument (must strip quotes because Windows CMD sometimes
    #    embeds literal quotes when passing paths that contain spaces).
    #    Skip any argv entries that look like flags (--port=NNNN).
    if len(sys.argv) > 1:
        for a in sys.argv[1:]:
            if a.startswith('-'): continue
            arg = _clean(a)
            if arg:
                p = Path(arg).expanduser()
                try:
                    p = p.resolve()
                except Exception:
                    pass
                return str(p)

    # 2. Remembered path from last successful launch
    memo = _memo_path()
    if memo.exists():
        try:
            saved = _clean(memo.read_text(encoding='utf-8'))
            if saved and Path(saved).exists():
                return saved
        except Exception:
            pass

    # 3. Prompt the user with a real file browser
    picked = _pick_xml_via_dialog()
    if picked:
        return picked

    # Nothing worked — bail cleanly
    print("[launcher] No XML file selected. Exiting.")
    sys.exit(0)


def port_open(port: int) -> bool:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.settimeout(0.3)
        return s.connect_ex(('127.0.0.1', port)) == 0


def open_browser_when_ready(port: int):
    for _ in range(60):
        if port_open(port):
            webbrowser.open(f"https://localhost:{port}")
            return
        time.sleep(0.5)
    print(f"[!] Server not up on {port} within 30s. "
          f"Open https://localhost:{port} manually.")


def _parse_port_flag() -> int:
    """Look for '--port=NNNN' or '--port NNNN' in argv. Returns 0 if absent.
    Useful for testing multiple instances on one machine, or as a per-user
    override when the site config port collides with something else."""
    args = sys.argv[1:]
    for i, a in enumerate(args):
        if a.startswith('--port='):
            try: return int(a.split('=', 1)[1])
            except: pass
        if a == '--port' and i + 1 < len(args):
            try: return int(args[i + 1])
            except: pass
    return 0


def main():
    xml_path = resolve_xml_path()
    if not xml_path:
        return

    # Remember for next launch
    try:
        _memo_path().write_text(xml_path, encoding='utf-8')
    except Exception as e:
        print(f"[launcher] could not save memo: {e}")

    # Optional --port override for running multiple instances on one PC (testing)
    port_override = _parse_port_flag()

    # Rewrite argv so server.py sees the clean path only (no flags)
    sys.argv = [sys.argv[0], xml_path]

    import server
    if port_override > 0:
        server.PORT = port_override
        print(f"[launcher] port override → {port_override}")
    port = getattr(server, 'PORT', 8000)

    threading.Thread(target=open_browser_when_ready, args=(port,),
                     daemon=True).start()

    if hasattr(server, 'main'):
        server.main()


if __name__ == "__main__":
    main()
