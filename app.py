import ipaddress
import os
import re
import socket
import subprocess
import threading
import time
import uuid
import webbrowser
import xml.etree.ElementTree as ET
from urllib.parse import urlsplit
from urllib.request import Request, urlopen

from flask import Flask, jsonify, render_template, request

app = Flask(__name__)

# Long scans (all ports + version detection) can take a while.
SCAN_TIMEOUT = int(os.environ.get("NMAP_TIMEOUT", "300"))
ALLOW_DEMO = os.environ.get("ALLOW_DEMO", "1") == "1"

# Public-IP lookup behaviour
PUBLIC_IP_LOOKUP = os.environ.get("PUBLIC_IP_LOOKUP", "1") == "1"
PUBLIC_IP_TIMEOUT = float(os.environ.get("PUBLIC_IP_TIMEOUT", "3"))
PUBLIC_IP_TTL = int(os.environ.get("PUBLIC_IP_TTL", "60"))

# DNS lookup behaviour
DNS_TIMEOUT = float(os.environ.get("DNS_TIMEOUT", "8"))
DNS_MAX_REVERSE = int(os.environ.get("DNS_MAX_REVERSE", "5"))

HOSTNAME_RE = re.compile(
    r"^(?=.{1,253}$)([A-Za-z0-9]([A-Za-z0-9-]{0,61}[A-Za-z0-9])?\.)*"
    r"[A-Za-z0-9]([A-Za-z0-9-]{0,61}[A-Za-z0-9])?$"
)

# ---------------------------------------------------------------------------
# Scan option whitelists
#
# The browser only ever sends option *names*, never raw flags. Each name maps
# to a fixed flag list below, so a crafted request can never smuggle arbitrary
# nmap arguments.
# ---------------------------------------------------------------------------

TECHNIQUES = {
    "default": [],       # let nmap choose (SYN if root, connect otherwise)
    "syn":     ["-sS"],
    "connect": ["-sT"],
    "udp":     ["-sU"],
    "ack":     ["-sA"],
    "fin":     ["-sF"],
    "null":    ["-sN"],
    "xmas":    ["-sX"],
    "ping":    ["-sn"],
}

PORT_SPECS = {
    "default": [],               # top 1000
    "fast":    ["-F"],           # top 100
    "top100":  ["--top-ports", "100"],
    "all":     ["-p-"],          # all 65535
}

TIMING = {
    "T0": ["-T0"],
    "T1": ["-T1"],
    "T2": ["-T2"],
    "T3": ["-T3"],
    "T4": ["-T4"],
    "T5": ["-T5"],
}
DEFAULT_TIMING = "T4"

BOOL_FLAGS = {
    "service":         ["-sV"],
    "version_intense": ["-sV", "--version-intensity", "9"],
    "os":              ["-O"],
    "osscan_guess":    ["--osscan-guess"],
    "default_scripts": ["-sC"],
    "safe_scripts":    ["--script", "safe"],
    "vuln_scripts":    ["--script", "vuln"],
    "aggressive":      ["-A"],
    "no_ping":         ["-Pn"],
    "open_only":       ["--open"],
    "no_dns":          ["-n"],
    "verbose":         ["-v"],
    "traceroute":      ["--traceroute"],
    "ipv6":            ["-6"],
}

DEMO_HOSTS = [
    {"ip": "192.168.1.1", "hostname": "Gateway-Router", "ports": ["80/tcp (http)", "443/tcp (https)"]},
    {"ip": "192.168.1.12", "hostname": "Mobile-Device", "ports": ["62078/tcp (iphone-sync)"]},
    {"ip": "192.168.1.18", "hostname": "Workstation-01", "ports": ["22/tcp (ssh)", "3389/tcp (rdp)"]},
    {"ip": "192.168.1.24", "hostname": "Media-Server", "ports": ["8096/tcp (http)", "445/tcp (smb)"]},
]

# scan_id -> {"proc": Popen, "cancelled": bool}
_active_scans = {}
_scans_lock = threading.Lock()

# tiny cache for the outbound public-IP probe
_public_ip_cache = {"at": 0.0, "ip": None}
_public_ip_lock = threading.Lock()


class ScanCancelled(Exception):
    """Raised when a running scan has been aborted by the user."""


# ---------------------------------------------------------------------------
# Target validation (used by the scan endpoint)
# ---------------------------------------------------------------------------

def validate_target(raw):
    """Only allow IPs, CIDR ranges and hostnames - never nmap flags."""
    target = (raw or "").strip()
    if not target or len(target) > 253 or target.startswith("-"):
        raise ValueError("Target must be an IP address, CIDR range or hostname.")
    try:
        ipaddress.ip_network(target, strict=False)
        return target
    except ValueError:
        pass
    if HOSTNAME_RE.match(target):
        return target
    raise ValueError("Target must be an IP address, CIDR range or hostname.")


def parse_scan_options(args):
    """Validate the option names coming from the browser."""
    opts = {}

    technique = (args.get("technique") or "default").strip().lower()
    if technique not in TECHNIQUES:
        raise ValueError("Unknown scan technique.")
    opts["technique"] = technique

    ports = (args.get("ports") or "default").strip().lower()
    if ports not in PORT_SPECS:
        raise ValueError("Unknown port specification.")
    opts["ports"] = ports

    timing = (args.get("timing") or DEFAULT_TIMING).strip().upper()
    if timing not in TIMING:
        raise ValueError("Unknown timing template.")
    opts["timing"] = timing

    for key in BOOL_FLAGS:
        opts[key] = args.get(key) == "1"

    return opts


def build_scan_command(target, opts):
    """Translate validated options into an nmap argument list."""
    cmd = ["nmap"]
    cmd.extend(TECHNIQUES[opts["technique"]])
    cmd.extend(PORT_SPECS[opts["ports"]])
    cmd.extend(TIMING[opts["timing"]])

    for key, flags in BOOL_FLAGS.items():
        if opts.get(key):
            cmd.extend(flags)

    # Auto-enable IPv6 for IPv6 literal targets unless the user already did.
    try:
        if ipaddress.ip_network(target, strict=False).version == 6 and "-6" not in cmd:
            cmd.append("-6")
    except ValueError:
        pass

    cmd.extend(["--max-retries", "1", "-oX", "-", target])
    return cmd


def _fallback(message):
    if not ALLOW_DEMO:
        raise RuntimeError(message)
    return {"hosts": DEMO_HOSTS, "demo": True, "message": message}


def _terminate(proc):
    """Stop an nmap process, escalating from SIGTERM to SIGKILL."""
    if proc.poll() is not None:
        return
    try:
        proc.terminate()
        proc.wait(timeout=3)
    except subprocess.TimeoutExpired:
        proc.kill()
        try:
            proc.wait(timeout=3)
        except subprocess.TimeoutExpired:
            pass
    except OSError:
        pass


def run_nmap(target, opts, scan_id):
    cmd = build_scan_command(target, opts)

    try:
        proc = subprocess.Popen(
            cmd, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True
        )
    except FileNotFoundError:
        return _fallback("Nmap is not installed - showing demo data.")
    except OSError as exc:
        return _fallback(f"Could not start Nmap ({exc}) - showing demo data.")

    entry = {"proc": proc, "cancelled": False}
    with _scans_lock:
        _active_scans[scan_id] = entry

    timed_out = False
    try:
        try:
            stdout, stderr = proc.communicate(timeout=SCAN_TIMEOUT)
        except subprocess.TimeoutExpired:
            timed_out = True
            _terminate(proc)
            stdout, stderr = proc.communicate()
    finally:
        with _scans_lock:
            _active_scans.pop(scan_id, None)

    # Cancellation is checked first so a partial XML document from a killed
    # process is never reported as a parse failure.
    if entry["cancelled"]:
        raise ScanCancelled()

    if timed_out:
        return _fallback(f"Scan timed out after {SCAN_TIMEOUT}s - showing demo data.")

    try:
        hosts = parse_nmap_xml(stdout)
    except ET.ParseError:
        err = (stderr or "").strip()
        if err:
            lines = [l for l in err.splitlines() if l.strip()]
            detail = lines[-1] if lines else err
            return _fallback(f"Nmap error: {detail}")
        return _fallback("Could not parse Nmap output - showing demo data.")

    message = None if hosts else "No hosts found. Try a wider range or check permissions."
    return {"hosts": hosts, "demo": False, "message": message}


def parse_nmap_xml(xml_data):
    hosts = []
    if not xml_data.strip():
        raise ET.ParseError("empty output")

    root = ET.fromstring(xml_data)
    for host in root.findall("host"):
        status = host.find("status")
        if status is not None and status.get("state") != "up":
            continue

        addr_el = host.find("address[@addrtype='ipv4']")
        if addr_el is None:
            addr_el = host.find("address[@addrtype='ipv6']")
        ip = addr_el.get("addr") if addr_el is not None else "Unknown"

        hostname_el = host.find("hostnames/hostname")
        hostname = hostname_el.get("name") if hostname_el is not None else "Host"

        ports = []
        for port in host.findall("ports/port"):
            state = port.find("state")
            if state is not None and state.get("state") == "open":
                service_el = port.find("service")
                service = service_el.get("name") if service_el is not None else "unknown"
                ports.append(f"{port.get('portid')}/{port.get('protocol')} ({service})")

        hosts.append({"ip": ip, "hostname": hostname, "ports": ports})
    return hosts


# ---------------------------------------------------------------------------
# My IP helpers
# ---------------------------------------------------------------------------

def get_local_ip():
    """Best-effort LAN IP for the machine running this app.

    Connects a UDP socket to a public address (no packets actually leave the
    box for UDP) and reads back the local interface address - this picks the
    outgoing interface, which is usually what the user thinks of as "my IP".
    """
    try:
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        try:
            s.connect(("8.8.8.8", 80))
            return s.getsockname()[0]
        finally:
            s.close()
    except OSError:
        pass

    try:
        return socket.gethostbyname(socket.gethostname())
    except OSError:
        return None


def _fetch_public_ip(url, timeout):
    req = Request(url, headers={"User-Agent": "NetMapper/1.0"})
    with urlopen(req, timeout=timeout) as resp:
        body = resp.read(128).decode("utf-8", errors="replace").strip()
    # Only accept responses that parse as an IP.
    ipaddress.ip_address(body)
    return body


def get_public_ip(force=False):
    """Return the machine's public IP, or None if lookup is disabled/failed."""
    if not PUBLIC_IP_LOOKUP:
        return None

    now = time.time()
    with _public_ip_lock:
        if (not force) and _public_ip_cache["ip"] \
                and (now - _public_ip_cache["at"] < PUBLIC_IP_TTL):
            return _public_ip_cache["ip"]

    providers = [
        "https://api.ipify.org",
        "https://ifconfig.me/ip",
        "https://icanhazip.com",
    ]
    ip = None
    for url in providers:
        try:
            ip = _fetch_public_ip(url, PUBLIC_IP_TIMEOUT)
            break
        except Exception:
            continue

    if ip:
        with _public_ip_lock:
            _public_ip_cache["ip"] = ip
            _public_ip_cache["at"] = now
    return ip


# ---------------------------------------------------------------------------
# DNS lookup helpers
# ---------------------------------------------------------------------------

def normalize_host(raw):
    """Turn a URL / hostname / IP / host:port string into a bare hostname."""
    s = (raw or "").strip()
    if not s:
        raise ValueError("Enter a hostname or URL.")
    if len(s) > 2048:
        raise ValueError("Input is too long.")

    # Fast path: the input is already a bare IP (including unbracketed IPv6).
    candidate = s[1:-1] if (s.startswith("[") and s.endswith("]")) else s
    try:
        ipaddress.ip_address(candidate)
        return candidate
    except ValueError:
        pass

    # Otherwise treat it as a URL / hostname and let urlsplit do the work.
    parsed_input = s if "://" in s else "//" + s
    try:
        parts = urlsplit(parsed_input)
        host = parts.hostname
    except ValueError:
        raise ValueError("That doesn't look like a valid URL or hostname.")

    if not host:
        raise ValueError("Could not extract a hostname from that input.")

    host = host.strip().rstrip(".").lower()

    # The extracted host could still be a literal IP (e.g. "//1.2.3.4:80").
    try:
        ipaddress.ip_address(host)
        return host
    except ValueError:
        pass

    if not HOSTNAME_RE.match(host):
        raise ValueError("That doesn't look like a valid hostname or IP address.")
    return host


def _getaddrinfo_with_timeout(host, timeout):
    """socket.getaddrinfo with a hard wall-clock timeout."""
    box = {}

    def worker():
        try:
            box["infos"] = socket.getaddrinfo(
                host, None, socket.AF_UNSPEC, socket.SOCK_STREAM
            )
        except Exception as exc:  # noqa: BLE001 - we surface it below
            box["error"] = exc

    t = threading.Thread(target=worker, daemon=True)
    t.start()
    t.join(timeout)

    if t.is_alive():
        raise RuntimeError(f"DNS lookup timed out after {timeout:.0f}s.")
    if "error" in box:
        exc = box["error"]
        raise RuntimeError(f"DNS lookup failed: {exc}")
    return box.get("infos") or []


def dns_lookup(host):
    """Resolve a hostname into A/AAAA records, aliases and reverse DNS."""
    a_records = []
    aaaa_records = []
    aliases = []

    infos = _getaddrinfo_with_timeout(host, DNS_TIMEOUT)
    if not infos:
        raise RuntimeError("No DNS records found for that hostname.")

    for family, _type, _proto, canonname, sockaddr in infos:
        ip = sockaddr[0]
        if family == socket.AF_INET:
            if ip not in a_records:
                a_records.append(ip)
        elif family == socket.AF_INET6:
            ip = ip.split("%", 1)[0]  # drop the scope id, e.g. ::1%eth0
            if ip not in aaaa_records:
                aaaa_records.append(ip)

        if canonname:
            clean = canonname.rstrip(".").lower()
            if clean and clean != host.lower() and canonname not in aliases:
                aliases.append(canonname)

    # getfqdn gives a stable canonical name when the system has one.
    canonical = None
    try:
        fqdn = socket.getfqdn(host).rstrip(".")
    except OSError:
        fqdn = ""

    if fqdn and fqdn.lower() != host.lower():
        canonical = fqdn
        aliases = [a for a in aliases if a.rstrip(".").lower() != canonical.lower()]

    # Reverse DNS - capped, since PTR lookups are slow and best-effort.
    all_ips = a_records + aaaa_records
    reverse = []
    note = None

    if len(all_ips) > DNS_MAX_REVERSE:
        note = (f"Reverse DNS checked for the first {DNS_MAX_REVERSE} "
                f"of {len(all_ips)} addresses.")

    for ip in all_ips[:DNS_MAX_REVERSE]:
        name = None
        try:
            name, _aliases, _addrs = socket.gethostbyaddr(ip)
        except (socket.herror, socket.gaierror, OSError):
            name = None
        reverse.append({"ip": ip, "name": (name or "").rstrip(".") or None})

    if not a_records and not aaaa_records:
        raise RuntimeError("No A or AAAA records found for that hostname.")

    return {
        "query": host,
        "canonical": canonical,
        "aliases": aliases,
        "a": a_records,
        "aaaa": aaaa_records,
        "reverse": reverse,
        "note": note,
    }


# ---------------------------------------------------------------------------
# Routes
# ---------------------------------------------------------------------------

@app.route("/")
def index():
    return render_template("index.html")


@app.route("/scan")
def scan():
    try:
        target = validate_target(request.args.get("target"))
        opts = parse_scan_options(request.args)
    except ValueError as exc:
        return jsonify({"error": str(exc), "hosts": []}), 400

    scan_id = (request.args.get("scan_id") or "").strip()[:64]
    if not re.fullmatch(r"[A-Za-z0-9_-]{1,64}", scan_id):
        scan_id = uuid.uuid4().hex

    try:
        result = run_nmap(target, opts, scan_id)
    except ScanCancelled:
        return jsonify({
            "cancelled": True,
            "target": target,
            "scan_id": scan_id,
            "hosts": [],
            "message": "Scan cancelled.",
        })
    except RuntimeError as exc:
        return jsonify({"error": str(exc), "hosts": []}), 502

    return jsonify({
        "cancelled": False,
        "target": target,
        "scan_id": scan_id,
        **result,
    })


@app.route("/scan/cancel", methods=["POST"])
def cancel_scan():
    scan_id = (request.args.get("scan_id") or "").strip()[:64]
    if not scan_id:
        return jsonify({"cancelled": False, "message": "Missing scan_id."}), 400

    with _scans_lock:
        entry = _active_scans.get(scan_id)
        if entry is not None:
            entry["cancelled"] = True
            proc = entry["proc"]

    if entry is None:
        return jsonify({
            "cancelled": False,
            "message": "No active scan with that id.",
        }), 404

    _terminate(proc)
    return jsonify({"cancelled": True, "scan_id": scan_id})


@app.route("/api/myip")
def api_myip():
    """Return the caller IP, the server's LAN IP and its public IP."""
    force = request.args.get("refresh") == "1"

    # X-Forwarded-For is only trustworthy behind a proxy we control, but it's
    # useful here so a reverse-proxied install still reports the right client.
    forwarded = request.headers.get("X-Forwarded-For", "")
    client_ip = (forwarded.split(",")[0].strip()
                 or request.remote_addr
                 or None)

    return jsonify({
        "client_ip": client_ip,
        "local_ip": get_local_ip(),
        "public_ip": get_public_ip(force=force),
        "public_ip_enabled": PUBLIC_IP_LOOKUP,
        "server_hostname": socket.gethostname(),
    })


@app.route("/api/dns")
def api_dns():
    raw = request.args.get("host", "")
    try:
        host = normalize_host(raw)
    except ValueError as exc:
        return jsonify({"error": str(exc)}), 400

    try:
        result = dns_lookup(host)
    except RuntimeError as exc:
        return jsonify({"error": str(exc)}), 502
    except Exception as exc:  # noqa: BLE001 - last-ditch safety net
        return jsonify({"error": f"Lookup failed: {exc}"}), 500

    return jsonify(result)


def open_browser(port):
    webbrowser.open(f"http://127.0.0.1:{port}")


if __name__ == "__main__":
    host = os.environ.get("HOST", "127.0.0.1")   # localhost by default
    port = int(os.environ.get("PORT", "5000"))

    if os.environ.get("OPEN_BROWSER", "1") == "1":
        threading.Timer(1.0, open_browser, args=(port,)).start()

    app.run(host=host, port=port, threaded=True)