"""
NetMap XML inventory builder — refactored to:
  • Use Python stdlib xml.etree.ElementTree (no lxml dependency; bundles cleanly)
  • Read all plant-specific configuration from site_config.json (no hardcoded values)
  • Skip optional collectors whose config is empty (printer, WinRM, rack mapping, ...)
  • Be importable as a module from NetMap's ➕ button (no more subprocess dance)
  • Never persist credentials anywhere

Callable entry points:
  • run_full_scan(cfg, username, password, port=22, mode='full', known_macs=None,
                  progress_cb=None)                     — full network scan
  • firewall_warmup(cfg, username, password, port=22)   — quick firewall ARP dump only
  • manual_add_device(cfg, mac, ip, name, vlan, ...)    — add one device by hand

For legacy standalone use, `python inventory.py` still works — it prompts for
credentials and reads config from site_config.json in the current directory
(or accepts a --config path).
"""

from __future__ import annotations
import getpass, re, time, socket, os, uuid, subprocess, argparse, json, sys, threading, base64
from dataclasses import dataclass, field
from datetime import datetime
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from enum import Enum

# Optional deps — imported lazily so the module loads even without them.
# The scanner needs them; manual_add and config loading don't.
try:
    import paramiko
except ImportError:
    paramiko = None
try:
    import requests, urllib3
    urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)
except ImportError:
    requests = None

import xml.etree.ElementTree as ET


# ─── Defaults ───────────────────────────────────────────────────────────
# These reproduce the original hardcoded values so a plant that hasn't
# customized anything still gets a working scan.
DEFAULT_PS_SCRIPT = r"""# ── NetMap scan script — runs on each Windows PC through WinRM ─────────────
# Every output line NAME:value (name in capitals) is saved in the XML:
#   SERIAL: → <serial>   OS: → <os>   LAST_USER: → <last-user>
# Put # in front of a line to switch it off for your scans.

# Serial number from the BIOS
$serial = (Get-WmiObject Win32_BIOS).SerialNumber.Trim()

# All IPv4 addresses — the one that is not the scanned IP becomes <second-ip>
$ips = (Get-NetIPAddress -AddressFamily IPv4 |
        Where-Object { $_.IPAddress -notlike '127.*' -and $_.IPAddress -notlike '169.*' } |
        Select-Object -ExpandProperty IPAddress) -join ','

# Designation: folder checks from Settings (folder → designation)
$designations = @()
{{FOLDER_CHECKS}}

Write-Output ('SERIAL:' + $serial)
Write-Output ('IPS:' + $ips)
Write-Output ('DESIGNATION:' + ($designations -join ','))

# ── Your own fields — take away the # to collect them ──────────────────────
# Write-Output ('OS:' + (Get-CimInstance Win32_OperatingSystem).Caption)
# Write-Output ('LAST_USER:' + (Get-CimInstance Win32_ComputerSystem).UserName)
# Write-Output ('PC_MODEL:' + (Get-CimInstance Win32_ComputerSystem).Model)
# Write-Output ('RAM_GB:' + [math]::Round((Get-CimInstance Win32_ComputerSystem).TotalPhysicalMemory/1GB))
"""

DEFAULT_CONFIG = {
    "firewall": {
        "host": "",
        "arp_command_sequence": [
            "config vdom",
            "edit 1_internal",
            "get sys arp",
        ],
        # Regex with three groups: ip, mac, vlan
        "arp_regex": (
            r"([0-9]{1,3}\.[0-9]{1,3}\.[0-9]{1,3}\.[0-9]{1,3})"
            r"\s+[0-9]{1,8}"
            r"\s+([0-9a-f]{2}:[0-9a-f]{2}:[0-9a-f]{2}"
            r":[0-9a-f]{2}:[0-9a-f]{2}:[0-9a-f]{2})"
            r"\s+vl([0-9]{4})"
        ),
    },
    "switches": {
        "ips": [],
        "command_sequence": [
            "",
            "config terminal",
            "terminal more disable",
            "show i-sid mac-address-entry | exclude Port",
            "terminal more enable",
        ],
        # Regex with two groups: mac, port
        "mac_port_regex": r"[0-9]{8}\s+learned\s+([0-9a-f]{2}:[0-9a-f]{2}:[0-9a-f]{2}:[0-9a-f]{2}:[0-9a-f]{2}:[0-9a-f]{2}\s+).{1,5}:(1\/\/\b\d{1,2}\b)",
    },
    "rack_mapping": {},        # {"10.93.8.10": "Rack02"}
    "vlan_type_map": {},        # {"pc":["22","23"], "switch":["8","9"], ...}
    "vlan_icon_map": {},        # {"22":"💻","28":"🖨️"} — overrides default icon per VLAN
    "location_tag_map": {},     # {"C:\\Temp\\Production": "production_line"}
    "printer": {
        "vlan_whitelist": [],   # ["28","151"] — empty = collector disabled
        "model_map": {},        # {"HP": "hp", ...}
    },
    "winrm": {
        # If empty, the whole WinRM serial/second-NIC/designation collector is skipped
        # which PCs: Settings → Mapping → Windows PC VLANs + name prefixes (netmap.admin_tools)
        # Editable PowerShell script, one command per line. Runs on every
        # Windows PC through WinRM. A line starting with # is switched off.
        "ps_script": DEFAULT_PS_SCRIPT,
    },
    "wifi_vlans": [],           # VLAN IDs skipped in port-uniqueness check
    "workers": {
        "general": 8,
        "switch":  30,
    },
    "timeouts": {
        # All in seconds
        "ping":         1,       # per-device ping timeout during scan
        "winrm":        30,      # WinRM Invoke-Command timeout per device
        "ssh_connect":  10,      # SSH handshake to firewall/switches
    },
    "output": {
        "xml_file": "inventory.xml",
    },
    "netmap": {
        # NetMap's own runtime settings that vary per plant
        "dhcp_vlans": [],       # ["1010","1088","1048"] — for ping mode selection
        "poe_vlans":  [],       # VLANs whose devices support PoE port cycling
        # ── Runtime tuning (all in seconds unless noted) ──
        "port":                    8000,     # HTTPS listen port
        "vlan_pause":              15,       # ping pause between VLAN groups
        "presence_ttl":            60,       # user considered offline after N sec no heartbeat
        "status_freshness_max":  900,        # live-status entry stale after N sec (15 min default)
        "xml_history_max":        30,        # how many XML snapshots to retain
        "audit_log_max":       10000,        # audit log entry cap
        "layout_max_mb":          50,        # layout.json size cap in MB
        "snapshot_enabled":     True,        # take daily layout snapshots
        "snapshot_time":     "03:00",        # HH:MM 24h local time
        "snapshot_max":           30,        # keep this many snapshots (rotating)
        # Which devices get which admin actions on the map (all empty = none).
        "admin_tools": {
            "web_vlans":        [],   # "Open web page" button (printers, cameras…)
            "pc_vlans":         [],   # Windows tools: restart / shutdown / C$ / commands
            "pc_name_prefixes": [],   # …only for names starting with one of these (empty = any name)
            "port_vlans":       [],   # "Restart switch port" action
            "vnc_vlans":        [],   # right-click "VNC" — opens the VNC viewer on this PC
        },
        "ssh_highlight": [            # Live SSH: words shown in colour (red, green, amber, blue, purple)
            {"pattern": "shutdown", "color": "red"},
        ],
        "dhcp_ip_history": 5,         # previous IPs kept per DHCP device (<last-ip>)
        "poe_offer_minutes": 10,      # offer a PoE restart after a PoE device is offline this long (0 = never)
        "host_devices": [],           # physical hosts (IP, MAC or name) that can have extra NICs / VMs attached
        "switch_ports": {},           # {"10.93.8.5": 24} — port count per switch for the port map (default 48)
        "vnc": {
            "viewer": "",             # path to vncviewer.exe; empty = look in the usual install folders
            "args":   "{host}",       # command line; {host} = device name or IP, {ip}, {name}
            "by":     "name",         # "name" (falls back to IP) or "ip"
        },
        # ── Switch commands used by PoE restart, port restart and "open at ports" ──
        "switch_cmds": {
            "enter":       ["enable", "configure terminal"],     # sent first, one per line
            "iface":       "interface gigabitethernet {ports}",  # {ports} = 1/3 or 1/3,1/5,1/7
            "port_prefix": "1/",                                 # added to a port written as just "3"
            "poe_off":     "poe poe-shutdown",
            "poe_on":      "no poe-shutdown",
            "poe_wait":    5,                                    # seconds between off and on
            "port_off":    "shutdown",
            "port_on":     "no shutdown",
            "port_wait":   5,
            "cmd_wait":    1.0,                                  # seconds after each command
        },
        # Windows PC actions
        "pc_power_args":      "/t 0 /f",    # extra arguments for shutdown /r and /s
        "remote_cmd_timeout": 60,           # seconds a "Run command" on a PC may take
        "online_check_timeout": 1.5,        # seconds for the quick "is it online" check before actions
        "copy_max_mb": 500,                 # most data (MB) one "Copy files" run may carry
        "copy_parallel": 8,                 # PCs copied to at the same time
        "pcx_stats_seconds": 5,             # PC Explorer: how often CPU/RAM/network are refreshed
        "pcx_scan_seconds": 30,             # PC Explorer: longest a folder scan (recent / biggest / search) may run
        "pcx_scan_max": 300000,             # PC Explorer: most files one scan looks at
        "pcx_search_text_mb": 5,            # PC Explorer: how much of each file is searched for text
        # Live SSH
        "live_ssh_max":  25,                # switches in one Live SSH window
        "live_ssh_idle": 90,                # seconds without the window polling → disconnect
        # Status history kept per device (on/off changes)
        "history_transitions": 300,
        "strip_from_names":       [],        # substrings to remove from names during scan (e.g. [".corp.local"])
        "strip_case_insensitive": True,      # case-insensitive strip (default)
        # Inactive devices → old_data.xml
        "stale_days":             50,        # not online this long → moved to old_data.xml (0 = off)
        "stale_warn_days":         7,        # listed for review this many days before the move
        "stale_auto_archive":   True,        # move automatically once the notice period is over
    },
}


def load_config(path: str | Path | None = None) -> dict:
    """Load site_config.json, falling back to DEFAULT_CONFIG for missing keys.
    Never fails — returns defaults if the file is missing/corrupt."""
    if path is None:
        path = Path.cwd() / "site_config.json"
    else:
        path = Path(path)
    if not path.exists():
        return _deep_merge(DEFAULT_CONFIG, {})
    try:
        user = json.loads(path.read_text(encoding='utf-8'))
        return _deep_merge(DEFAULT_CONFIG, user)
    except Exception as e:
        print(f"[!] Could not parse {path}: {e} — using defaults")
        return _deep_merge(DEFAULT_CONFIG, {})


def _deep_merge(base: dict, override: dict) -> dict:
    """Recursively merge override into base without mutating either."""
    out = {}
    for k, v in base.items():
        if isinstance(v, dict) and isinstance(override.get(k), dict):
            out[k] = _deep_merge(v, override[k])
        elif k in override:
            out[k] = override[k]
        else:
            out[k] = v
    for k, v in override.items():
        if k not in out:
            out[k] = v
    return out


# ─── Helpers ────────────────────────────────────────────────────────────

def _now() -> str:
    return datetime.utcnow().isoformat() + "Z"

def _sub(parent: ET.Element, tag: str, text: str) -> ET.Element:
    el = ET.SubElement(parent, tag)
    el.text = text or ""
    return el

def _child(parent: ET.Element, tag: str) -> ET.Element:
    """The existing <tag> child, or a new one.
    (Not `parent.find(tag) or ET.SubElement(...)`: an element without children
    of its own is falsy, so that form added a second <tag> on every scan.)"""
    el = parent.find(tag)
    return el if el is not None else ET.SubElement(parent, tag)

# Tags that must appear once per device. Earlier versions could leave several
# copies behind (see _child); _dedupe_tags folds them back into one.
_SINGLE_TAGS = ("last-scanned", "last-online", "xml_change_status", "previous-mac")
_LIST_TAGS   = ("last-ip", "last-vlan", "history")     # comma-separated, newest first

def _dedupe_tags(dev_el: ET.Element) -> bool:
    changed = False
    for tag in _SINGLE_TAGS + _LIST_TAGS:
        found = dev_el.findall(tag)
        if len(found) < 2:
            continue
        if tag in _LIST_TAGS:
            items = []
            for e in reversed(found):                  # later copies are newer
                for part in (e.text or "").split(","):
                    part = part.strip()
                    if part and part not in items:
                        items.append(part)
            value = ",".join(items)
        else:
            value = next(((e.text or "").strip() for e in reversed(found)
                          if (e.text or "").strip()), "")
        found[0].text = value
        for e in found[1:]:
            dev_el.remove(e)
        changed = True
    return changed

def _set_or_create(parent: ET.Element, tag: str, value: str):
    el = parent.find(tag)
    if el is None:
        el = ET.SubElement(parent, tag)
    el.text = value

def _update_field(el: ET.Element, tag: str, new_val: str) -> bool:
    if not new_val or new_val.strip() in ("", "unknown", "0", "None"):
        return False
    child = el.find(tag)
    if child is None:
        ET.SubElement(el, tag).text = new_val
        return True
    if child.text != new_val:
        child.text = new_val
        return True
    return False

def resolve_type(vlan: str, vlan_type_map: dict) -> str:
    lookup = {}
    for dtype, vlans in (vlan_type_map or {}).items():
        if isinstance(vlans, str): vlans = vlans.split(",")
        for vid in vlans or []:
            lookup[str(vid).strip()] = dtype
    return lookup.get(vlan.strip(), "")

def ping(ip: str, timeout: int = 1) -> bool:
    """One ICMP ping; `timeout` is in seconds.
    Windows takes -w in MILLISECONDS (Linux -W in seconds), and Windows exits 0
    for "Destination host unreachable" too — so there a reply only counts when
    the output has "TTL=", which only a real echo reply carries."""
    win = os.name == "nt"
    cmd = (["ping", "-n", "1", "-w", str(int(timeout * 1000)), ip] if win
           else ["ping", "-c", "1", "-W", str(timeout), ip])
    try:
        r = subprocess.run(cmd, capture_output=True, timeout=timeout + 3)
        if r.returncode != 0:
            return False
        return (b"TTL=" in (r.stdout or b"").upper()) if win else True
    except Exception:
        return False


# ─── Scan mode ──────────────────────────────────────────────────────────

class ScanMode(Enum):
    FULL   = "full"
    NEW    = "new"
    FIELDS = "fields"


# ─── Data model ─────────────────────────────────────────────────────────

@dataclass
class RawDevice:
    ip:          str
    mac:         str
    vlan:        str
    switch:      str  = ""
    port:        str  = ""
    name:        str  = ""
    rack:        str  = ""
    online:      bool = True
    serial:      str  = ""
    second_ip:   str  = ""
    designation: str  = ""
    model:       str  = ""
    type:        str  = field(default="", init=False)
    # Fields your WinRM script adds itself (a line like "OS:Windows 11" →
    # <os>Windows 11</os>). Key = XML tag, lower-case.
    extra:       dict = field(default_factory=dict, init=False)

    def resolve_type_from_cfg(self, cfg: dict):
        self.type = resolve_type(self.vlan, cfg.get("vlan_type_map", {}))
        # A device whose IP is in the configured switch list is a switch,
        # whatever VLAN it sits in (plants use different management VLANs).
        sw_ips = {str(x).strip() for x in cfg.get("switches", {}).get("ips", []) or []}
        if self.ip.strip() in sw_ips and self.type not in ("switch", "router"):
            self.type = "switch"


# ─── SSH collection ─────────────────────────────────────────────────────

def _ssh_shell(host: str, username: str, password: str, port: int):
    if paramiko is None:
        raise RuntimeError("paramiko not installed — install with: pip install paramiko")
    client = paramiko.SSHClient()
    client.set_missing_host_key_policy(paramiko.AutoAddPolicy())
    client.connect(host, port, username, password)
    shell = client.invoke_shell()
    time.sleep(2)
    shell.recv(100_000)
    return shell, client


def _recv_all(shell, quiet: float = 1.2, max_wait: float = 45.0) -> str:
    """Read everything the device has sent, not just the first buffer-full.

    A single recv(N) returns at most N bytes of whatever has arrived so far,
    so a long MAC or ARP table was silently cut off and the devices past the
    cut ended up with switch/port "unknown". This keeps reading until the
    device has been silent for `quiet` seconds (or `max_wait` in total)."""
    chunks = []
    start = last_data = time.time()
    while True:
        if shell.recv_ready():
            data = shell.recv(65536)
            if not data:
                break                      # channel closed
            chunks.append(data)
            last_data = time.time()
            continue
        now = time.time()
        if now - last_data >= quiet or now - start >= max_wait:
            break
        time.sleep(0.1)
    return b"".join(chunks).decode(errors='replace')


def collect_firewall(cfg: dict, username: str, password: str, port: int) -> list[RawDevice]:
    """SSH into firewall, run configured command sequence, extract with configured regex."""
    devices: list[RawDevice] = []
    host = cfg["firewall"]["host"]
    if not host:
        print("[!] No firewall host configured — skipping firewall collection")
        return devices
    client = None
    try:
        shell, client = _ssh_shell(host, username, password, port)
        for cmd in cfg["firewall"]["arp_command_sequence"]:
            shell.send(cmd + "\n")
            time.sleep(2)
        time.sleep(2.5)
        output = _recv_all(shell)
        pattern = cfg["firewall"]["arp_regex"]
        for ip, mac, vlan in re.findall(pattern, output):
            devices.append(RawDevice(ip=ip, mac=mac.upper(), vlan=vlan))
    except Exception as e:
        print(f"[!] Firewall error ({host}): {e}")
    finally:
        if client:
            client.close()
    return devices


def collect_switch(cfg: dict, host: str, devices: list[RawDevice],
                   username: str, password: str, port: int) -> None:
    """SSH into switch, cross-reference MACs, fill switch + port + rack."""
    client = None
    try:
        shell, client = _ssh_shell(host, username, password, port)
        for cmd in cfg["switches"]["command_sequence"]:
            shell.send((cmd or "") + "\n")
            time.sleep(1)
        time.sleep(1.5)
        output = _recv_all(shell)
        pattern = cfg["switches"]["mac_port_regex"]

        seen: set[str] = set()
        mac_port: list[tuple[str, str]] = []
        for m in re.findall(pattern, output):
            if not isinstance(m, tuple) or len(m) < 2: continue
            mac_u = m[0].upper().strip()
            port_str = m[1]
            if mac_u not in seen:
                mac_port.append((mac_u, port_str))
                seen.add(mac_u)

        rack = cfg.get("rack_mapping", {}).get(host, "")
        for device in devices:
            for mac, port_str in mac_port:
                if device.mac == mac:
                    device.switch = host
                    device.port   = port_str
                    # End devices inherit the rack of the switch they hang off.
                    # A switch seen on another switch's port does not — its own
                    # rack is wherever it is physically mounted.
                    if rack and device.type not in ("switch", "router"):
                        device.rack = rack
                    break
    except Exception as e:
        print(f"[!] Switch error ({host}): {e}")
    finally:
        if client:
            client.close()


def resolve_name(device: RawDevice, timeout: int = 1) -> None:
    if not ping(device.ip, timeout=timeout):
        device.online = False
        device.name = device.ip
        return
    try:
        device.name = socket.gethostbyaddr(device.ip.strip())[0]
    except Exception:
        device.name = device.ip


def strip_from_name(name: str, patterns: list, case_insensitive: bool = True) -> str:
    """Remove every occurrence of each pattern from a device name.
    Silently returns the name unchanged if no patterns match. Case-insensitive
    by default so ".Corp.Local" strips the same as ".corp.local"."""
    if not name or not patterns: return name
    result = name
    for p in patterns:
        p = str(p or "").strip()
        if not p: continue
        if case_insensitive:
            import re as _re
            result = _re.compile(_re.escape(p), _re.IGNORECASE).sub("", result)
        else:
            result = result.replace(p, "")
    return result.strip()


def windows_pc_rule(cfg: dict):
    """The Windows PCs: Settings → Mapping → "Windows PC VLANs" + "Windows PC name prefixes"
    (the same lists the PC tools use). Blanks ignored — an empty prefix would match every name."""
    at = ((cfg.get("netmap") or {}).get("admin_tools") or {})
    vlans = set(str(v).strip() for v in (at.get("pc_vlans") or []) if str(v).strip())
    prefixes = tuple(str(p).strip() for p in (at.get("pc_name_prefixes") or []) if str(p).strip())
    return vlans, prefixes


def collect_serial_and_second_nic(cfg: dict, device: RawDevice) -> None:
    """WinRM collector (serial, second IP, designation, your own fields).
    Runs ONLY on Windows PCs: VLAN in "Windows PC VLANs" AND name starting with one of the
    "Windows PC name prefixes" (both required) AND answering a ping. Everything else is skipped."""
    winrm = cfg.get("winrm", {})
    vlan_wl, prefixes = windows_pc_rule(cfg)
    location_map = cfg.get("location_tag_map", {})
    ping_timeout = int(cfg.get("timeouts", {}).get("ping", 1))
    winrm_timeout = int(cfg.get("timeouts", {}).get("winrm", 30))

    # Skip if collector disabled
    if not vlan_wl or not prefixes:
        return
    if str(device.vlan).strip() not in vlan_wl:
        return
    if not device.name or device.name == device.ip:
        return
    if not any(device.name.upper().startswith(p.upper()) for p in prefixes):
        return
    if not ping(device.ip, timeout=ping_timeout):
        device.online = False
        return

    # Build folder checks from LOCATION_TAG_MAP (one line each)
    folder_checks = "\n".join([
        f"if (Test-Path '{path}') {{ $designations += '{val}' }}"
        for path, val in location_map.items()
    ])
    ps_script = winrm.get("ps_script") or DEFAULT_PS_SCRIPT
    ps_script = ps_script.replace("{{FOLDER_CHECKS}}", folder_checks)
    # Sent as -EncodedCommand: line breaks, quotes and # comments reach the
    # PC exactly as written (a one-line -Command string mangles them).
    outer = (f"Invoke-Command -ComputerName '{device.name.replace(chr(39), '')}' "
             f"-ScriptBlock {{\n{ps_script}\n}}")
    encoded = base64.b64encode(outer.encode("utf-16-le")).decode("ascii")

    try:
        result = subprocess.run(
            ["powershell", "-NoProfile", "-NonInteractive", "-EncodedCommand", encoded],
            capture_output=True, timeout=winrm_timeout
        )
        output = result.stdout.decode(errors='replace')
        for line in output.splitlines():
            line = line.strip()
            if line.startswith("SERIAL:"):
                v = line[7:].strip()
                if v: device.serial = v
            elif line.startswith("IPS:"):
                ips = [i.strip() for i in line[4:].split(",") if i.strip()]
                other = [i for i in ips if i != device.ip]
                if other: device.second_ip = other[0]
            elif line.startswith("DESIGNATION:"):
                v = line[12:].strip()
                if v: device.designation = v
            else:
                # Any other "NAME:value" line with the name in capitals is a
                # field of your own: OS:Windows 11 → <os>, LAST_USER:… → <last-user>
                key, v = _extra_field(line)
                if key: device.extra[key] = v
    except subprocess.TimeoutExpired:
        device.online = False
    except Exception as e:
        print(f"[!] WinRM failed for {device.ip}: {e}")
        device.online = False


# Tags NetMap manages itself — a script line can never overwrite these.
_RESERVED_TAGS = {
    "ip", "mac", "vlan", "last-vlan", "switch", "port", "switch-port", "name", "rack", "type",
    "serial", "second-ip", "last-ip", "ips", "designation", "model", "previous-mac", "first-seen",
    "history", "last-scanned", "last-online", "xml_change_status", "restored-at", "id", "removed",
    # PowerShell's own message prefixes
    "warning", "error", "verbose", "debug", "information", "exception", "at",
    "categoryinfo", "fullyqualifiederrorid", "pscomputername", "runspaceid",
}
_EXTRA_RE = re.compile(r"^([A-Z][A-Z0-9_]{0,30})\s*:\s*(.*)$")

def _extra_field(line: str):
    """'OS:Windows 11' → ('os', 'Windows 11'); anything else → (None, None)."""
    m = _EXTRA_RE.match(line)
    if not m:
        return None, None
    key = m.group(1).lower().replace("_", "-")
    val = m.group(2).strip()
    if key in _RESERVED_TAGS or not val:
        return None, None
    return key, val[:500]


# ─── Field collector (printer model, extensible) ────────────────────────

class TagCollector:
    def __init__(self, cfg: dict, printer: bool = True):
        self.cfg = cfg
        # Build the list of collectors to run based on config
        # (`printer=False` lets a custom scan leave the printer step out)
        self.enabled = []
        if printer and cfg.get("printer", {}).get("vlan_whitelist") and \
           cfg.get("printer", {}).get("model_map"):
            self.enabled.append(self.collect_printer_model)

    def collect_all(self, dev: RawDevice) -> None:
        for collector in self.enabled:
            try: collector(dev)
            except Exception as e:
                print(f"[!] {collector.__name__} failed for {dev.ip}: {e}")

    def collect_printer_model(self, dev: RawDevice) -> None:
        if requests is None:
            return
        printer = self.cfg["printer"]
        vlan_wl = set(str(v) for v in printer.get("vlan_whitelist", []))
        model_map = printer.get("model_map", {})
        if dev.vlan not in vlan_wl:
            return
        try:
            response = requests.get(f"http://{dev.ip}", verify=False, timeout=5)
            content = response.text
            matched = [val for pat, val in model_map.items()
                       if pat.lower() in content.lower()]
            if matched:
                dev.model = ",".join(matched)
        except Exception as e:
            print(f"[!] Printer check failed for {dev.ip}: {e}")
            dev.online = False


# ─── Collection pipeline ────────────────────────────────────────────────

# Optional steps of a scan. The firewall ARP dump is not listed: it is where
# the device list comes from, so every network scan runs it.
#   switches  switch + port (+ rack from Settings → Switch → Rack)
#   names     ping each device, then reverse-DNS its hostname
#   strip     remove the configured substrings from hostnames
#   winrm     serial, second IP, designation from Windows PCs
#   printer   printer model from the device's web page
#   new_only  only process MACs that are not in the XML yet
SCAN_STEPS = ("switches", "names", "strip", "winrm", "printer", "new_only")

def normalize_steps(steps) -> dict:
    """Full set of step flags from a partial/untrusted dict. None = a normal
    full scan (everything on, all devices). Dependencies are enforced here so
    the result is always runnable: WinRM connects by hostname and stripping
    edits hostnames, so both need the names step."""
    if steps is None:
        out = {k: True for k in SCAN_STEPS}
        out["new_only"] = False
        return out
    out = {k: bool(steps.get(k, False)) for k in SCAN_STEPS}
    if out["winrm"]:
        out["names"] = True
    if not out["names"]:
        out["strip"] = False
    return out

def run_collection(cfg: dict, username: str, password: str, port: int,
                   known_macs: set[str] | None = None,
                   progress_cb=None, steps: dict | None = None) -> list[RawDevice]:
    steps = normalize_steps(steps)
    def _p(msg):
        print(msg)
        if progress_cb:
            try: progress_cb(msg)
            except: pass

    def _pool(label, fn, items, workers):
        """Run fn over items in a thread pool, reporting "label done/total"
        to progress_cb as items finish (live counter in the scan window)."""
        total = len(items)
        done = 0
        lock = threading.Lock()
        def _one(item):
            nonlocal done
            try:
                fn(item)
            finally:
                with lock:
                    done += 1
                    n = done
                if progress_cb:
                    try: progress_cb(label, n, total)
                    except Exception: pass
        if progress_cb:
            try: progress_cb(label, 0, total)
            except Exception: pass
        with ThreadPoolExecutor(max_workers=workers) as pool:
            list(pool.map(_one, items))

    _p("[→] Firewall ARP dump...")
    devices = collect_firewall(cfg, username, password, port)
    _p(f"    {len(devices)} devices found")

    if not devices:
        _p("[!] No devices from firewall — check firewall config")
        return []

    # Resolve type for each device now that we have vlan
    for d in devices:
        d.resolve_type_from_cfg(cfg)

    switch_ips = cfg.get("switches", {}).get("ips", [])
    if not steps["switches"]:
        _p("    (switch cross-reference not selected — skipping)")
        switch_ips = []
    else:
        _p("[→] Switch port cross-reference...")
    if switch_ips:
        _pool("Switches", lambda h: collect_switch(cfg, h, devices, username, password, port),
              switch_ips, cfg["workers"]["switch"])
        _p(f"    {sum(1 for d in devices if d.switch)} of {len(devices)} devices matched to a port")
    elif steps["switches"]:
        _p("    (no switches configured — skipping)")

    for d in devices:
        if not d.switch:
            d.switch = "unknown"
            d.port   = "unknown"

    if known_macs:
        new_devices = [d for d in devices if d.mac.upper() not in known_macs]
        _p(f"    {len(devices)-len(new_devices)} known skipped, {len(new_devices)} new")
    else:
        new_devices = devices

    ping_to = int(cfg.get("timeouts", {}).get("ping", 1))
    if steps["names"]:
        _p("[→] Name resolution...")
        _pool("Hostnames", lambda d: resolve_name(d, timeout=ping_to),
              new_devices, cfg["workers"]["general"])
        _p(f"    {sum(1 for d in new_devices if d.online)} of {len(new_devices)} answered ping")
    else:
        # Names stay empty: the merge keeps the name already in the XML and
        # gives brand-new devices their IP as a placeholder.
        _p("    (online check + hostnames not selected — skipping)")

    # Apply name-stripping — configurable list of substrings to remove
    # from every discovered hostname before writing to XML. Typical use:
    # strip domain suffixes like ".corp.local" that hostname resolution
    # appends but users don't want cluttering the map.
    strip_list = cfg.get("netmap", {}).get("strip_from_names", []) or []
    if strip_list and steps["strip"]:
        strip_ci = bool(cfg.get("netmap", {}).get("strip_case_insensitive", True))
        stripped_count = 0
        for d in new_devices:
            if not d.name: continue
            new_name = strip_from_name(d.name, strip_list, case_insensitive=strip_ci)
            if new_name != d.name:
                d.name = new_name
                stripped_count += 1
        if stripped_count:
            _p(f"[✂] Stripped substrings from {stripped_count} name(s)")

    _pc_vlans, _pc_prefixes = windows_pc_rule(cfg)
    if not steps["winrm"]:
        _p("    (WinRM collector not selected — skipping)")
    elif _pc_vlans and _pc_prefixes:
        _p("[→] WinRM serial/second-NIC/designation...")
        _pool("WinRM", lambda d: collect_serial_and_second_nic(cfg, d),
              new_devices, cfg["workers"]["general"])
    else:
        _p("    (WinRM skipped — set Windows PC VLANs and name prefixes in Settings → Mapping)")

    _p(f"[✓] Collection complete — {len(devices)} total, {len(new_devices)} processed")
    return devices


# ─── XML Inventory Manager ──────────────────────────────────────────────

class XMLInventoryManager:
    """Stdlib-only version of the XML merger."""
    def __init__(self, path: str, collector: TagCollector, cfg: dict):
        self.path = Path(path)
        self.collector = collector
        self.cfg = cfg
        # False when the scan did not ping devices (fields-only, or a custom
        # scan without the online check): <last-online> means "confirmed
        # online", so it must not be stamped on an unverified device.
        self.stamp_online = True
        self._archive_tree = None      # old_data.xml, opened on first use
        self._archive_dirty = False
        self._load_or_create()

    # ── old_data.xml (devices NetMap moved out for inactivity) ──
    ARCHIVE_NAME = "old_data.xml"
    _ARCHIVE_TAGS = ("archived-at", "archived-by", "archived-reason", "restored-at")

    def _take_from_archive(self, mac: str):
        """If this MAC sits in old_data.xml, pull its element out and return it."""
        if self._archive_tree is None:
            ap = self.path.with_name(self.ARCHIVE_NAME)
            if not ap.exists():
                self._archive_tree = False
            else:
                try:
                    self._archive_tree = ET.parse(str(ap))
                except Exception as e:
                    print(f"[!] Could not read {ap.name}: {e} — archived devices will not be restored")
                    self._archive_tree = False
        if not self._archive_tree:
            return None
        aroot = self._archive_tree.getroot()
        for el in aroot.findall("device"):
            if (el.findtext("mac") or "").strip().upper() == mac:
                aroot.remove(el)
                self._archive_dirty = True
                return el
        return None

    def _new_element(self, dev: RawDevice, stats: dict) -> ET.Element:
        """Element for a MAC that is not in the inventory. A device that was
        archived for inactivity and is back on the network returns with its
        old record (serial, history, first-seen…) instead of a blank one."""
        el = self._take_from_archive(dev.mac.upper())
        if el is None:
            return self._build(dev)
        for tag in self._ARCHIVE_TAGS:
            for old in el.findall(tag):
                el.remove(old)
        _dedupe_tags(el)
        _sub(el, "restored-at", _now())       # restarts its inactivity counter
        self._update(el, dev)
        stats["restored"] = stats.get("restored", 0) + 1
        print(f"[i] {dev.mac} is back — restored from {self.ARCHIVE_NAME}")
        return el

    def _load_or_create(self):
        if self.path.exists():
            self.tree = ET.parse(str(self.path))
            self.root = self.tree.getroot()
            fixed = sum(1 for el in self.root.findall("device") if _dedupe_tags(el))
            if fixed:
                print(f"[i] Cleaned up duplicate tags on {fixed} device(s)")
        else:
            self.root = ET.Element("network")
            self.root.set("schema-version", "1.0")
            self.root.set("generated", _now())
            ET.SubElement(self.root, "meta")
            self.tree = ET.ElementTree(self.root)

    def merge(self, devices: list[RawDevice], mode: ScanMode = ScanMode.FULL,
              progress_cb=None) -> dict:
        wifi_vlans = set(str(v) for v in self.cfg.get("wifi_vlans", []))
        _total = len(devices)

        mac_index = {el.findtext("mac", "").upper(): el
                     for el in self.root.findall("device")}
        # switch:port → the wired device on it. Wi-Fi devices are left out: many of them
        # show up on the access point's port, so they must not "own" that port —
        # otherwise a new AP on that port would replace a Wi-Fi client instead of the old AP.
        port_index = {}
        for el in self.root.findall("device"):
            sw = el.findtext("switch", "")
            pt = el.findtext("port", "")
            if (sw not in ("", "unknown") and pt not in ("", "unknown")
                    and el.findtext("vlan", "").strip() not in wifi_vlans):
                port_index[f"{sw}:{pt}"] = el

        stats = {"added": 0, "updated": 0, "unchanged": 0, "skipped": 0}
        for _i, dev in enumerate(devices):
            if progress_cb and (_i % 10 == 0 or _i == _total - 1):
                try: progress_cb("Writing devices", _i + 1, _total)
                except Exception: pass
            mac = dev.mac.upper()
            port_key = f"{dev.switch}:{dev.port}"

            if mac in mac_index:
                if mode == ScanMode.NEW:
                    stats["skipped"] += 1; continue
                self.collector.collect_all(dev)
                changed = self._update(mac_index[mac], dev)
                stats["updated" if changed else "unchanged"] += 1
            elif (port_key in port_index
                  and dev.switch not in ("", "unknown")
                  and dev.port not in ("", "unknown")
                  and dev.vlan not in wifi_vlans):
                # Device replaced on same port
                old_el = port_index[port_key]
                old_mac = old_el.findtext("mac", "")
                print(f"[!] Replaced on {dev.switch} port {dev.port}: {old_mac} → {dev.mac}")
                self.collector.collect_all(dev)
                new_el = self._new_element(dev, stats)
                self._record_replaced_mac(new_el, old_mac, old_el)
                self.root.remove(old_el)
                self.root.append(new_el)
                mac_index[mac] = new_el
                port_index[port_key] = new_el
                stats["added"] += 1
            else:
                self.collector.collect_all(dev)
                new_el = self._new_element(dev, stats)
                self.root.append(new_el)
                mac_index[mac] = new_el
                if (dev.switch not in ("", "unknown") and dev.port not in ("", "unknown")
                        and dev.vlan not in wifi_vlans):
                    port_index[port_key] = new_el
                stats["added"] += 1

        self._update_meta(stats, len(self.root.findall("device")))
        self._save()
        if self._archive_dirty:
            # inventory is saved first: a failure here leaves a restored device
            # in both files (harmless) rather than in neither
            try: ET.indent(self._archive_tree, space="  ")
            except AttributeError: pass
            self._archive_tree.write(str(self.path.with_name(self.ARCHIVE_NAME)),
                                     xml_declaration=True, encoding="UTF-8")
            self._archive_dirty = False
        return stats

    def _build(self, dev: RawDevice) -> ET.Element:
        el = ET.Element("device")
        el.set("id", str(uuid.uuid4())[:8])
        now_str = _now()
        for tag, val in [
            ("ip", dev.ip), ("mac", dev.mac), ("vlan", dev.vlan),
            ("last-vlan", ""), ("switch", dev.switch), ("port", dev.port),
            ("name", dev.name or dev.ip), ("rack", dev.rack), ("type", dev.type),
            ("serial", dev.serial), ("second-ip", dev.second_ip),
            ("last-ip", ""), ("designation", dev.designation),
            ("model", dev.model), ("previous-mac", ""),
            ("first-seen", now_str), ("history", ""),
            # Freshness markers:
            #   last-scanned = when the scanner last checked this device (online or not)
            #   last-online  = when the scanner last confirmed it as online (empty if never)
            ("last-scanned", now_str),
            ("last-online", now_str if (dev.online and self.stamp_online) else ""),
            ("xml_change_status", f"added:{now_str}"),
        ]:
            _sub(el, tag, val)
        for tag, val in (dev.extra or {}).items():     # fields from your WinRM script
            _sub(el, tag, val)
        return el

    def _update(self, el: ET.Element, dev: RawDevice) -> bool:
        now_str = _now()
        # Freshness markers — updated on EVERY scan attempt, regardless of
        # whether the device is online or any field actually changed.
        # This lets users distinguish "silence = network down" from
        # "silence = we haven't looked in weeks".
        scanned_el = _child(el, "last-scanned")
        scanned_el.text = now_str
        if dev.online and self.stamp_online:
            online_el = _child(el, "last-online")
            online_el.text = now_str
        # Offline devices: still record we tried, but don't process field updates
        # (we don't have fresh values to write anyway).
        if not dev.online:
            return False
        changed = False
        current_ip = el.findtext("ip", "").strip()
        if current_ip and current_ip != dev.ip.strip():
            last_ip_el = _child(el, "last-ip")
            existing = [v.strip() for v in (last_ip_el.text or "").split(",") if v.strip()]
            # newest first; an IP seen again moves back to the front
            existing = [current_ip] + [v for v in existing if v != current_ip and v != dev.ip.strip()]
            # DHCP devices change IP often: keep only the last N (Settings, default 5)
            nm = self.cfg.get("netmap", {}) if isinstance(self.cfg, dict) else {}
            dhcp = {str(v).strip() for v in (nm.get("dhcp_vlans") or [])}
            if str(dev.vlan).strip() in dhcp or str(el.findtext("vlan", "")).strip() in dhcp:
                try: keep = max(1, int(nm.get("dhcp_ip_history", 5) or 5))
                except Exception: keep = 5
                existing = existing[:keep]
            last_ip_el.text = ",".join(existing)
            changed = True
        current_vlan = el.findtext("vlan", "").strip()
        if current_vlan and current_vlan != dev.vlan.strip():
            last_vlan_el = _child(el, "last-vlan")
            existing = [v.strip() for v in (last_vlan_el.text or "").split(",") if v.strip()]
            if current_vlan not in existing:
                existing.insert(0, current_vlan)
            last_vlan_el.text = ",".join(existing)
            changed = True

        fields = {
            "ip": dev.ip, "mac": dev.mac, "vlan": dev.vlan,
            "switch": dev.switch, "port": dev.port, "name": dev.name,
            "rack": dev.rack, "type": dev.type, "serial": dev.serial,
            "second-ip": dev.second_ip, "designation": dev.designation,
            "model": dev.model,
        }
        fields.update(dev.extra or {})                  # fields from your WinRM script
        history_fields = {"designation", "model", "type", "rack"}
        history_el = _child(el, "history")
        for tag, new_val in fields.items():
            if not new_val or new_val.strip() in ("", "unknown", "0", "None"):
                continue
            child = el.find(tag)
            if child is not None and child.text and child.text.strip() != new_val.strip():
                if tag in history_fields:
                    entry = f"{tag}:{child.text}"
                    existing = [h.strip() for h in (history_el.text or "").split(",") if h.strip()]
                    if entry not in existing:
                        existing.insert(0, entry)
                        history_el.text = ",".join(existing)
            changed |= _update_field(el, tag, new_val)

        if changed:
            status = _child(el, "xml_change_status")
            status.text = f"modified:{_now()}"
        return changed

    def _record_replaced_mac(self, new_el, old_mac, old_el):
        prev = _child(new_el, "previous-mac")
        prev.text = old_mac
        history = _child(new_el, "history")
        old_name = old_el.findtext("name", "")
        old_type = old_el.findtext("type", "")
        for tag, src in (("previous-name", "name"), ("previous-ip", "ip"), ("previous-vlan", "vlan")):
            v = old_el.findtext(src, "")
            if v:
                _child(new_el, tag).text = v
        entry = f"replaced:{old_mac}:{old_name}:{old_type}:{_now()}"
        existing = [h.strip() for h in (history.text or "").split(",") if h.strip()]
        if entry not in existing:
            existing.insert(0, entry)
        history.text = ",".join(existing)

    def _update_meta(self, stats, total):
        # An inventory created empty by NetMap has no <meta> block yet
        meta = _child(self.root, "meta")
        _set_or_create(meta, "total-devices", str(total))
        _set_or_create(meta, "last-scan", _now())
        _set_or_create(meta, "last-scan-added", str(stats["added"]))
        _set_or_create(meta, "last-scan-updated", str(stats["updated"]))

    def devices_from_xml(self) -> list[RawDevice]:
        devices = []
        for el in self.root.findall("device"):
            devices.append(RawDevice(
                ip=el.findtext("ip", ""), mac=el.findtext("mac", ""),
                vlan=el.findtext("vlan", ""), switch=el.findtext("switch", ""),
                port=el.findtext("port", ""), name=el.findtext("name", ""),
                rack=el.findtext("rack", ""), serial=el.findtext("serial", ""),
                second_ip=el.findtext("second-ip", ""),
                designation=el.findtext("designation", ""),
                model=el.findtext("model", ""),
            ))
        return devices

    def _save(self):
        # Pretty-print with stdlib (Python 3.9+ has ET.indent)
        try: ET.indent(self.tree, space="  ")
        except AttributeError: pass
        self.tree.write(str(self.path), xml_declaration=True, encoding="UTF-8")


# ─── High-level entry points (called from NetMap) ───────────────────────

def run_full_scan(cfg: dict, username: str, password: str, port: int = 22,
                  mode: str = "full", known_macs: set[str] | None = None,
                  xml_path: str | None = None, progress_cb=None,
                  steps: dict | None = None) -> dict:
    """Full scan pipeline. Called from NetMap's ➕ button.
    Returns dict {added, updated, unchanged, skipped, total}.

    mode "custom" runs the firewall dump plus only the steps switched on in
    `steps` (see SCAN_STEPS); the other modes ignore `steps`."""
    custom = (mode == "custom")
    steps = normalize_steps(steps if custom else None)
    if custom:
        scan_mode = ScanMode.NEW if steps["new_only"] else ScanMode.FULL
    else:
        scan_mode = {"full": ScanMode.FULL, "new": ScanMode.NEW,
                     "fields": ScanMode.FIELDS}.get(mode, ScanMode.FULL)

    if xml_path is None:
        xml_path = cfg["output"]["xml_file"]

    collector = TagCollector(cfg, printer=steps["printer"])
    manager = XMLInventoryManager(xml_path, collector, cfg)

    if scan_mode == ScanMode.FIELDS:
        devices = manager.devices_from_xml()
        manager.stamp_online = False          # nothing was pinged
    elif scan_mode == ScanMode.NEW:
        known = {el.findtext("mac", "").upper() for el in manager.root.findall("device")}
        devices = run_collection(cfg, username, password, port, known, progress_cb,
                                 steps=steps if custom else None)
    else:
        devices = run_collection(cfg, username, password, port, None, progress_cb,
                                 steps=steps if custom else None)
    if custom and not steps["names"]:
        manager.stamp_online = False          # online check was left out

    def _say(msg):
        print(msg)
        if progress_cb:
            try: progress_cb(msg)
            except Exception: pass
    _say("[→] Updating the XML" +
         (" (includes printer model lookups)..." if collector.enabled else "..."))
    stats = manager.merge(devices, mode=scan_mode, progress_cb=progress_cb)
    stats["total"] = len(manager.root.findall("device"))
    _say(f"[✓] XML saved — {stats['added']} added, {stats['updated']} updated")
    if custom:
        stats["steps"] = steps
    return stats


# ─── Switch port status (how long a port has been up / down) ────────────
# Independent from the inventory scan: it only logs in to the switches, runs the
# commands from Settings → Commands → "Switch port status" and reads the
# "show interfaces ... state" table.  Nothing in the XML is changed.
DEFAULT_PORTSTATE_CMDS = [
    "enable",
    "config terminal",
    "terminal more disable",
    "show interfaces gigabitEthernet state",
    "terminal more enable",
]
_PS_ROW = re.compile(
    r"^\s*(\d+(?:/\d+)+)\s+(up|down)\s+(up|down)\s+(\S+)\s+"
    r"(\d{1,2})/(\d{1,2})/(\d{2,4})\s+(\d{1,2}):(\d{2}):(\d{2})\s*(\S*)",
    re.I | re.M)


def parse_port_states(text: str, date_order: str = "mdy") -> dict:
    """{ "1/3": {admin, state, reason, since (ISO, the switch's own clock), uni} }

    portstate "up"   → since = when the port came up (device became online)
    portstate "down" → since = when the port was last up (device last online)"""
    ports = {}
    for m in _PS_ROW.finditer(text or ""):
        port, admin, state, reason, a, b, y, hh, mm, ss, uni = m.groups()
        a, b, y = int(a), int(b), int(y)
        if y < 100: y += 2000
        mo, dd = (b, a) if (date_order == "dmy" or a > 12) else (a, b)
        if not (1 <= mo <= 12 and 1 <= dd <= 31):
            mo, dd = dd, mo
        try:
            iso = datetime(y, mo, dd, int(hh), int(mm), int(ss)).strftime("%Y-%m-%dT%H:%M:%S")
        except ValueError:
            iso = ""
        ports[port] = {"admin": admin.lower(), "state": state.lower(),
                       "reason": "" if reason in ("--", "-") else reason,
                       "since": iso, "uni": uni}
    return ports


def collect_port_states(cfg: dict, host: str, username: str, password: str, port: int = 22) -> dict:
    nm = cfg.get("netmap", {}) or {}
    cmds = nm.get("portstate_cmds")
    if not isinstance(cmds, list) or not [c for c in cmds if str(c).strip()]:
        cmds = DEFAULT_PORTSTATE_CMDS
    try: wait = max(0.2, float(nm.get("portstate_wait", 1)))
    except (TypeError, ValueError): wait = 1.0
    order = "dmy" if str(nm.get("portstate_date_order", "mdy")).lower() == "dmy" else "mdy"
    client = None
    try:
        shell, client = _ssh_shell(host, username, password, port)
        for cmd in cmds:
            shell.send((cmd or "") + "\n")
            time.sleep(wait)
        time.sleep(1.5)
        output = _recv_all(shell)
        ports = parse_port_states(output, order)
        if not ports:
            return {"ok": False, "ports": {}, "error": "no port lines found in the output — check the commands in Settings"}
        return {"ok": True, "ports": ports, "error": ""}
    except Exception as e:
        return {"ok": False, "ports": {}, "error": str(e)[:200]}
    finally:
        if client:
            try: client.close()
            except Exception: pass


def run_portstate_scan(cfg: dict, username: str, password: str, port: int = 22, hosts: list | None = None) -> dict:
    """{switch_ip: {ok, ports, error}} for every switch in Settings (or the given ones)."""
    hosts = [h for h in (hosts or cfg.get("switches", {}).get("ips", []) or []) if str(h).strip()]
    workers = max(1, min(int((cfg.get("workers", {}) or {}).get("switch", 30) or 30), len(hosts) or 1))
    out = {}
    with ThreadPoolExecutor(max_workers=workers) as pool:
        futs = {h: pool.submit(collect_port_states, cfg, str(h).strip(), username, password, port) for h in hosts}
        for h, f in futs.items():
            try: out[str(h).strip()] = f.result()
            except Exception as e: out[str(h).strip()] = {"ok": False, "ports": {}, "error": str(e)[:200]}
    return out


def firewall_warmup(cfg: dict, username: str, password: str, port: int = 22) -> dict:
    """Quick firewall-only dump — pulls current ARP table without full scan.
    Used by NetMap's ➕ button to refresh device list quickly."""
    devices = collect_firewall(cfg, username, password, port)
    for d in devices:
        d.resolve_type_from_cfg(cfg)
    return {
        "count": len(devices),
        "devices": [{
            "ip": d.ip, "mac": d.mac, "vlan": d.vlan, "type": d.type
        } for d in devices],
    }


def manual_add_device(cfg: dict, xml_path: str, mac: str, ip: str = "",
                      name: str = "", vlan: str = "", switch: str = "",
                      port: str = "", **extras) -> dict:
    """Add a single device to the XML. All fields optional except MAC."""
    mac = (mac or "").upper().strip()
    if not mac:
        return {"ok": False, "error": "MAC required"}
    collector = TagCollector(cfg)
    manager = XMLInventoryManager(xml_path, collector, cfg)
    dev = RawDevice(ip=ip, mac=mac, vlan=vlan, switch=switch, port=port, name=name)
    dev.resolve_type_from_cfg(cfg)
    for k, v in extras.items():
        if hasattr(dev, k) and v:
            setattr(dev, k, v)
    stats = manager.merge([dev], mode=ScanMode.FULL)
    return {"ok": True, "stats": stats, "mac": mac}


# ─── Legacy CLI entry point ─────────────────────────────────────────────

def _cli_prompt_mode() -> ScanMode:
    print("\nScan mode:")
    print("  [1] Full — update all devices + fields")
    print("  [2] New only — process only new MACs")
    print("  [3] Fields only — refresh fields on existing")
    return {"1": ScanMode.FULL, "2": ScanMode.NEW,
            "3": ScanMode.FIELDS}.get(input("Select [1/2/3]: ").strip(), ScanMode.FULL)


if __name__ == "__main__":
    ap = argparse.ArgumentParser()
    ap.add_argument("--config", default="site_config.json")
    ap.add_argument("--xml", default=None)
    ap.add_argument("--mode", default=None, choices=["full", "new", "fields"])
    args = ap.parse_args()

    cfg = load_config(args.config)
    if not cfg["firewall"]["host"]:
        print("[!] No firewall configured in", args.config)
        sys.exit(1)

    username = input("Username: ")
    password = getpass.getpass("Password: ")
    mode = args.mode or _cli_prompt_mode().value
    xml_path = args.xml or cfg["output"]["xml_file"]

    stats = run_full_scan(cfg, username, password, mode=mode, xml_path=xml_path)
    print(f"\n[✓] Done — {stats}")
