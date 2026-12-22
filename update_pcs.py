"""Push C:\\temp to remote PCs and restart a process.

Run from an administrator account that has admin rights on the remote PCs:
    python update_pcs.py
computers.txt (one PC name or IP per line) goes next to this script.
"""
import shutil
import socket
import subprocess
import threading
import time
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

# ---------- settings ----------
PROCESS = "caafrontend.exe"
APP_DIR = r"C:\_mit\drx_caafrontend\cpm"   # where the program is on the remote PC
WAIT_AFTER_KILL = 10     # seconds to wait before copying
COPY_TRIES = 5           # retry if files are still locked
SOURCE = Path(r"C:\temp")
REMOTE_SHARE = r"\\{pc}\C$\temp"
RUN_AS = "INTERACTIVE"   # logged-on user's desktop; use "SYSTEM" for a background program
PSEXEC = str(Path(__file__).resolve().parent / "PsExec.exe")
PARALLEL = 10            # number of PCs handled at the same time
TASK_NAME = "RestartAfterUpdate"
HERE = Path(__file__).resolve().parent
LOCK = threading.Lock()


def run(args):
    """Run a Windows command; raise an error if it fails."""
    r = subprocess.run(args, capture_output=True, text=True,
                       errors="replace", timeout=180)
    if r.returncode != 0:
        lines = [x.strip() for x in (r.stdout + "\n" + r.stderr).splitlines() if x.strip()]
        raise RuntimeError(f"exit code {r.returncode}: {' / '.join(lines[-3:])}")
    return r.stdout


def log(pc, message):
    """Show progress on screen and keep it in log.txt."""
    line = f"{time.strftime('%H:%M:%S')}  {pc:<20} {message}"
    with LOCK:
        print(line, flush=True)
        with open(HERE / "log.txt", "a", encoding="utf-8") as f:
            f.write(line + "\n")


def remote(pc, *command):
    """Run a command on the remote PC through PsExec (file sharing port only)."""
    return run([PSEXEC, rf"\\{pc}", "-accepteula", "-nobanner", "-s", *command])


def is_online(pc):
    """Check the file sharing port (more reliable than ping)."""
    try:
        with socket.create_connection((pc, 445), timeout=3):
            return True
    except OSError:
        return False


def is_running(pc):
    out = remote(pc, "tasklist", "/FI", f"IMAGENAME eq {PROCESS}",
                 "/FO", "CSV", "/NH")
    return f'"{PROCESS.lower()}"' in out.lower()


def kill(pc):
    if not is_running(pc):
        log(pc, f"{PROCESS} was not running")
        return
    log(pc, f"stopping {PROCESS} ...")
    remote(pc, "taskkill", "/F", "/IM", PROCESS)
    for _ in range(10):
        if not is_running(pc):
            log(pc, f"OK: {PROCESS} stopped")
            return
        time.sleep(2)
    raise RuntimeError(f"{PROCESS} is still running after kill")


def copy(pc):
    for attempt in range(1, COPY_TRIES + 1):
        try:
            log(pc, f"copying files (try {attempt} of {COPY_TRIES}) ...")
            shutil.copytree(SOURCE, REMOTE_SHARE.format(pc=pc), dirs_exist_ok=True)
            log(pc, "OK: files copied")
            return
        except shutil.Error as e:   # some files failed
            problem = "; ".join(f"{dst}: {why}" for _, dst, why in e.args[0][:3])
        except OSError as e:
            problem = str(e)
        log(pc, f"copy problem: {problem}")
        if attempt < COPY_TRIES:
            time.sleep(5)
    raise RuntimeError(problem)


def start(pc):
    log(pc, f"starting {PROCESS} ...")
    # "start /D" makes the program run from its own folder
    remote(pc, "schtasks", "/Create", "/TN", TASK_NAME,
           "/TR", f"cmd /c start /D {APP_DIR} {PROCESS}",
           "/SC", "ONCE", "/ST", "00:00",
           "/RU", RUN_AS, "/RL", "HIGHEST", "/F")
    try:
        remote(pc, "schtasks", "/Run", "/TN", TASK_NAME)
        time.sleep(5)
        if not is_running(pc):
            raise RuntimeError(f"{PROCESS} did not start (is a user logged on?)")
        log(pc, f"OK: {PROCESS} is running")
    finally:
        remote(pc, "schtasks", "/Delete", "/TN", TASK_NAME, "/F")


def update(pc):
    log(pc, "checking if online ...")
    if not is_online(pc):
        log(pc, "OFFLINE")
        return pc, "OFFLINE", ""
    log(pc, "OK: online")

    try:
        kill(pc)
    except Exception as e:
        log(pc, f"ERROR stop failed: {e}")
        return pc, "ERROR", f"stop failed: {e}"

    errors = []
    log(pc, f"waiting {WAIT_AFTER_KILL} seconds")
    time.sleep(WAIT_AFTER_KILL)
    try:
        copy(pc)
    except Exception as e:
        errors.append(f"copy failed: {e}")
        log(pc, f"ERROR {errors[-1]}")

    # start again even if the copy failed, so the PC is not left without it
    try:
        start(pc)
    except Exception as e:
        errors.append(f"start failed: {e}")
        log(pc, f"ERROR {errors[-1]}")

    if errors:
        return pc, "ERROR", " | ".join(errors)
    log(pc, "FINISHED")
    return pc, "FINISHED", ""


def main():
    if not Path(PSEXEC).is_file():
        raise SystemExit("Put PsExec.exe next to this script.")
    if not SOURCE.is_dir() or not any(SOURCE.iterdir()):
        raise SystemExit(f"{SOURCE} is missing or empty, nothing was changed.")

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
