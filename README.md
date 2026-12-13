# Cloud-Exposed Cowrie Honeypot & Security Analytics Platform

A research/learning project that exposes a **Cowrie SSH/Telnet honeypot** to the internet through a reverse tunnel (Pinggy), records attacker activity, and visualises it in a custom **Flask-based SIEM dashboard** with GeoIP and VirusTotal integration.

> **Defensive research only.** Test traffic was generated against my own honeypot. See [SECURITY_AND_ETHICS.md](SECURITY_AND_ETHICS.md).

## Architecture

```
Attacker / Test client
   (optionally via Tor + proxychains4)
          |
          v
   Pinggy public TCP endpoint
          |   (outbound SSH tunnel, PROXY protocol: x:haproxy)
          v
   Cowrie honeypot  -->  var/log/cowrie/cowrie.json
                                |
                                v
                 cowrie-dashboard (Flask app, app.py)
                 - Overview & event histogram
                 - GeoIP attack map
                 - Sessions & shell logs
                 - Malware & VirusTotal lookups
```

## Features

- Medium-interaction SSH/Telnet honeypot (Cowrie)
- Real attacker IP preserved through the tunnel using the HAProxy PROXY protocol
- Captures login attempts, commands, session metadata and uploaded files
- Flask dashboard (`cowrie-dashboard/`) with top usernames/passwords, commands, SSH clients, countries and source IPs
- VirusTotal SHA-256 lookups for captured samples
- Tor + proxychains4 workflow for generating test traffic from varying exit nodes

## Repository layout

```
.
├── README.md
├── SECURITY_AND_ETHICS.md
├── LICENSE
├── .gitignore
├── config/
│   ├── cowrie.cfg               # Cowrie's own config (sanitize before committing, or .gitignore it)
│   ├── proxychains4.conf.example
│   └── userdb.example
├── cowrie-dashboard/
│   ├── app.py                   # Flask dashboard application
│   └── templates/
│       └── index.html           # Dashboard front-end
└── scripts/
    ├── setup_cowrie.sh          # installs and configures Cowrie
    ├── setup_proxychains.sh     # installs/configures Tor + proxychains4
    ├── start_tunnel.sh          # opens the Pinggy reverse tunnel
    └── view_logs.sh             # tails cowrie.json
```

## Quick start

### 1. Set up the honeypot

```bash
./scripts/setup_cowrie.sh
```

Then copy `config/cowrie.cfg` into `~/cowrie/etc/cowrie.cfg` on the honeypot host (adjust `listen_endpoints` for your setup) and `config/userdb.example` into `~/cowrie/etc/userdb.txt`.

Start Cowrie:

```bash
sudo su - cowrie
cd cowrie && source cowrie-env/bin/activate
cowrie start
```

### 2. Expose it to the internet

```bash
./scripts/start_tunnel.sh
```

This opens a Pinggy tunnel with the PROXY protocol enabled, so Cowrie logs the real attacker IP instead of `127.0.0.1`. Note the public `tcp://...` address it prints.

### 3. (Optional) Generate test traffic through Tor

```bash
sudo ./scripts/setup_proxychains.sh
proxychains4 ssh -p <port> <username>@<your-honeypot-ip>
```

Only target your own honeypot.

### 4. View raw logs

```bash
./scripts/view_logs.sh
```

### 5. Run the dashboard

```bash
cd cowrie-dashboard
pip install -r requirements.txt   # add one if not already present
python app.py
```

Open `http://127.0.0.1:5000` to see the SIEM dashboard (overview, GeoIP map, sessions, malware/VirusTotal tabs).

## Tech stack

Cowrie, Python 3 / venv, Pinggy, HAProxy PROXY protocol, Tor, proxychains4, Flask, Leaflet + OpenStreetMap, VirusTotal API.

## Before you push to GitHub

- **Don't commit** `cowrie.json` logs, `.env`/API keys, real `userdb.txt`, or any downloaded samples — add them to `.gitignore`.
- Sanitize `config/cowrie.cfg` if it contains anything environment-specific you don't want public (ports are usually fine; internal IPs/hostnames are not).
- Redact real IPs, hostnames and tunnel URLs from any screenshots before adding them to the repo.
- If `app.py` reads a VirusTotal API key, make sure it comes from an environment variable or `.env` file, not a hardcoded string.

## Lessons learned

- Behind a tunnel, Cowrie logs `127.0.0.1` unless the PROXY protocol is enabled on both the tunnel and Cowrie.
- Free tunnels expire (60 minutes on Pinggy free), so they're suitable for short experiments only.
- Honeypot data contains third-party IPs and credentials, so sanitize before sharing.

## License

MIT, see [LICENSE](LICENSE).
