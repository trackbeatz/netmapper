# NetMapper

NetMapper is a mobile-first, lightweight web interface for **Nmap** built with Python (Flask) and `vis-network`. It allows you to visually map local or remote networks, inspect open ports, perform DNS lookups, and check your network identity from a clean, responsive dashboard.

---

## Features

- **Interactive Network Topology Graph:** Visualizes discovered hosts and open ports in real time using `vis-network`, complete with a mobile-friendly bottom sheet and desktop sidebar for host details.
- **Safe Nmap Integration:** Uses strict server-side whitelisting for scan techniques, port ranges, timing templates (`T0`–`T5`), and NSE scripts—preventing arbitrary CLI flag injection.
- **Live Scan Cancellation:** Abort running Nmap processes directly from the UI (`SIGTERM` escalating to `SIGKILL`).
- **Demo Mode Fallback:** Automatically falls back to realistic sample host data if Nmap is not installed or lacks permissions (configurable via environment variables).
- **Network Identity Dashboard:** Displays your Public IP, Local/LAN IP, and Client IP with one-tap copy buttons.
- **Built-in DNS Lookup Tool:** Resolves URLs, hostnames, or IPs into IPv4 (`A`), IPv6 (`AAAA`), canonical names (`CNAME`/`FQDN`), and reverse DNS (`PTR`) records.

---

## Prerequisites

- **Python 3.8+**
- **Flask** (`pip install flask`)
- **Nmap** (Optional for UI testing due to Demo Mode, required for live scanning)
  - **Linux (Debian/Ubuntu):** `sudo apt install nmap`
  - **macOS (Homebrew):** `brew install nmap`
  - **Windows:** Download from [nmap.org](https://nmap.org/download.html) and ensure `nmap` is added to your system `PATH`.

> **Note on Privileges:** Certain Nmap scan types—such as TCP SYN (`-sS`), OS detection (`-O`), and UDP scans (`-sU`)—require root/administrator privileges (`sudo python app.py`). Standard TCP Connect scans (`-sT`) and Ping sweeps (`-sn`) work without elevated permissions.

---

## Installation & Quick Start

1. **Clone the repository:**
   ```bash
   git clone https://github.com/trackbeatz/netmapper.git
   cd netmapper
   ```

2. **Create a virtual environment and install dependencies:**
   ```bash
   python3 -m venv venv
   source venv/bin/activate  # On Windows: venv\Scripts\activate
   pip install flask
   ```

3. **Ensure the directory structure matches Flask's template layout:**
   ```text
   netmapper/
   ├── app.py
   └── templates/
       └── index.html
   ```

4. **Run the application:**
   ```bash
   python app.py
   ```
   By default, NetMapper starts on `http://127.0.0.1:5000` and automatically opens your default web browser.

---

## Configuration (Environment Variables)

You can customize server behavior, timeouts, and security defaults using environment variables:

| Variable | Default | Description |
| :--- | :--- | :--- |
| `HOST` | `127.0.0.1` | Interface to bind the Flask server to (use `0.0.0.0` to expose on your LAN). |
| `PORT` | `5000` | Port the web server listens on. |
| `OPEN_BROWSER` | `1` | Set to `0` to prevent auto-opening the browser on startup. |
| `NMAP_TIMEOUT` | `300` | Maximum duration (in seconds) before a running Nmap scan is terminated. |
| `ALLOW_DEMO` | `1` | Set to `0` to return an error instead of falling back to demo data when Nmap is missing/fails. |
| `PUBLIC_IP_LOOKUP` | `1` | Set to `0` to disable outbound requests to check the host's public IP. |
| `PUBLIC_IP_TIMEOUT` | `3` | Timeout (in seconds) for public IP lookup requests. |
| `PUBLIC_IP_TTL` | `60` | Cache duration (in seconds) for the public IP result. |
| `DNS_TIMEOUT` | `8` | Hard wall-clock timeout (in seconds) for DNS resolution queries. |
| `DNS_MAX_REVERSE` | `5` | Maximum number of resolved IPs to perform reverse DNS (`PTR`) lookups on. |

**Example (exposing on LAN without auto-launching a browser):**
```bash
HOST=0.0.0.0 PORT=8080 OPEN_BROWSER=0 python app.py
```

---

## API Endpoints

NetMapper exposes a simple JSON API consumed by the frontend:

- `GET /` — Serves the web interface (`templates/index.html`).
- `GET /scan?target=<target>&...` — Runs a validated Nmap scan and returns discovered hosts and open ports.
- `POST /scan/cancel?scan_id=<id>` — Terminates an active scan process.
- `GET /api/myip?refresh=1` — Returns `client_ip`, `local_ip`, `public_ip`, and `server_hostname`.
- `GET /api/dns?host=<hostname_or_url>` — Resolves `A`, `AAAA`, aliases, and `PTR` records for the given host.

---

## Legal Disclaimer

**Use responsibly.** Only scan networks, hosts, and IP ranges that you own or have explicit written authorization to test. Unauthorized port scanning or network probing may violate local laws and network acceptable-use policies.
