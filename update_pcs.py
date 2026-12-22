"""Push C:\\temp to remote PCs and restart a process.

Run from an administrator account that has admin rights on the remote PCs:
    python update_pcs.py
computers.txt (one PC name or IP per line) goes next to this script.
"""
import shutil
import socket
import subprocess
import time
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

# ---------- settings ----------
PROCESS = "xxxx.exe"
SOURCE = Path(r"C:\temp")
REMOTE_SHARE = r"\\{pc}\C$\temp"
REMOTE_EXE = rf"C:\temp\{PROCESS}"
RUN_AS = "INTERACTIVE"   # logged-on user's desktop; use "SYSTEM" for a background program
PARALLEL = 10            # number of PCs handled at the same time
TASK_NAME = "RestartAfterUpdate"
HERE = Path(__file__).resolve().parent


def run(args):
    """Run a Windows command; raise an error if it fails."""
    r = subprocess.run(args, capture_output=True, text=True,
                       errors="replace", timeout=60)
    if r.returncode != 0:
        raise RuntimeError(f"{args[0]}: {(r.stderr or r.stdout).strip()}")
    return r.stdout


def is_online(pc):
    """Check the file sharing port (more reliable than ping)."""
    try:
        with socket.create_connection((pc, 445), timeout=3):
            return True
    except OSError:
        return False


def is_running(pc):
    out = run(["tasklist", "/S", pc, "/FI", f"IMAGENAME eq {PROCESS}",
               "/FO", "CSV", "/NH"])
    return f'"{PROCESS.lower()}"' in out.lower()


def kill(pc):
    if not is_running(pc):
        return
    run(["taskkill", "/S", pc, "/F", "/IM", PROCESS])
    for _ in range(10):
        time.sleep(1)
        if not is_running(pc):
            return
    raise RuntimeError(f"{PROCESS} is still running after kill")


def start(pc):
    run(["schtasks", "/Create", "/S", pc, "/TN", TASK_NAME,
         "/TR", REMOTE_EXE, "/SC", "ONCE", "/ST", "00:00",
         "/RU", RUN_AS, "/RL", "HIGHEST", "/F"])
    try:
        run(["schtasks", "/Run", "/S", pc, "/TN", TASK_NAME])
        time.sleep(5)
        if not is_running(pc):
            raise RuntimeError(f"{PROCESS} did not start (is a user logged on?)")
    finally:
        run(["schtasks", "/Delete", "/S", pc, "/TN", TASK_NAME, "/F"])


def update(pc):
    if not is_online(pc):
        return pc, "OFFLINE", ""

    errors = []
    try:
        kill(pc)
    except Exception as e:
        return pc, "ERROR", f"stop failed: {e}"

    try:
        shutil.copytree(SOURCE, REMOTE_SHARE.format(pc=pc), dirs_exist_ok=True)
    except Exception as e:
        errors.append(f"copy failed: {e}")

    # start again even if the copy failed, so the PC is not left without it
    try:
        start(pc)
    except Exception as e:
        errors.append(f"start failed: {e}")

    if errors:
        return pc, "ERROR", " | ".join(errors)
    print(f"{pc}: done")
    return pc, "FINISHED", ""


def main():
    if not (SOURCE / PROCESS).is_file():
        raise SystemExit(f"{SOURCE / PROCESS} not found, nothing was changed.")

    lines = (HERE / "computers.txt").read_text(encoding="utf-8-sig").splitlines()
    pcs = list(dict.fromkeys(x.strip() for x in lines if x.strip()))

    with ThreadPoolExecutor(max_workers=PARALLEL) as pool:
        results = list(pool.map(update, pcs))

    report = []
    for status in ("OFFLINE", "ERROR", "FINISHED"):
        group = [r for r in results if r[1] == status]
        report.append(f"\n=== {status} ({len(group)}) ===")
        report += [f"{pc}  {msg}".rstrip() for pc, _, msg in group]

    text = "\n".join(report)
    print(text)
    (HERE / "results.txt").write_text(text, encoding="utf-8")


if __name__ == "__main__":
    main()
