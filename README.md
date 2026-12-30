# polymon

A small, self-hosted monitor for Raspberry Pis, cloud servers and the home network. Once a day every machine sends an
inventory to a central collector. The collector shows in your browser how everything is doing, what has changed and
what you should take care of.

- **No agents, no open ports on the hosts.** One Bash script, one cron entry, one HTTPS POST.
- **Lightweight.** Python standard library and SQLite. One package (`anthropic`), only for the optional Claude analysis.
- **One folder.** Code, settings and data live in the cloned repo, the collector runs under pm2.

The dashboard itself and the installation guide are currently in German.

## What it looks like

All pictures show made-up data.

![Overview with overall status, Claude analysis and key figures](docs/images/uebersicht.png)

### Network map
Internet, cloud servers, router, UniFi switches and access points, and the hosts. Dashed lines are wireless, the dots
show the state.

![Network map from left to right](docs/images/netzkarte.png)

### Hosts
Disk, RAM, load and temperature, plus the apps (Docker, Podman, pm2) and all notes.

![One card per host](docs/images/hosts.png)

### Websites and SSL
All domains from nginx with the certificate's expiry date, the most urgent first.

![List of websites with SSL expiry dates](docs/images/websites.png)

### Vulnerabilities and history
The pm2 projects are checked with `npm audit`.

![Vulnerabilities per app and changes per day](docs/images/verlauf.png)

![Page with all vulnerable packages](docs/images/schwachstellen.png)

## Architecture

```mermaid
flowchart LR
    subgraph local["Home network"]
        pi1["Raspberry Pi 1"]
        pi2["Raspberry Pi 2"]
        pi3["Raspberry Pi 3"]
    end
    subgraph internet["Internet"]
        s1["wal-demo.de"]
        s2["fuchs-demo.com"]
        s3["kauz-demo.dev"]
    end
    subgraph collector["Collector (on a server with a domain)"]
        nginx["nginx<br>HTTPS, password"] --> app["polymon (pm2)<br>127.0.0.1:8420"]
        app --> db[("SQLite<br>data/polymon.db")]
    end
    local == "Inventory via HTTPS + token" ==> nginx
    internet == "Inventory via HTTPS + token" ==> nginx
    browser["Browser"] -- "password" --> nginx
    app -. "only at the push of a button" .-> claude["Claude API"]
```

Every machine, whether at home or on the internet, runs `netinventory.sh` via cron (root, daily at 6:17) and sends the
result to the collector itself. Nothing in the home network has to be reachable from outside. For `npm audit`, package
names and versions go to the npm registry.

The collector is also a host and sends its own inventory to itself locally.

### The pusher: `netinventory.sh`

It only reads and changes nothing on the machine. The output is a Markdown document with these sections:

| Area | Content |
|---|---|
| System, network | Model, OS, kernel, RAM, disk, temperature, IP addresses, neighbors |
| Apps | Docker, Podman / UniFi OS Server, pm2 of all users |
| Security | `npm audit` / `pnpm audit` of the pm2 projects, open ports, updates, fail2ban, SSH settings, recent logins |
| Services | systemd services and timers, cron |
| Web | nginx sites, certbot certificates |
| Home network | UniFi devices and clients (only with `UNIFI_API_KEY`) |

Before sending, it masks passwords and tokens in cron lines and commands. This is a pattern-based filter and not a
guarantee. You can also use the script without a collector:

    sudo bash netinventory.sh | less

It sends when `PUSH_URL` and `PUSH_TOKEN` are set. `deploy/inventory.sh` loads them from `netinventory.env`.

### The collector: `polymon/`

| File | Job |
|---|---|
| `web.py` | HTTP server: accepts inventories and renders the pages without JavaScript |
| `inventory.py` | Parses the Markdown, compares it with the last state, derives warnings and websites |
| `store.py` | SQLite: state per host, changes, the last 90 raw inventories |
| `graphics.py`, `style.css` | Network map, rings, bars and icons as inline SVG |
| `analysis.py` | One sentence per topic from Claude on the situation |

For every inventory: check the token, identify the machine (by an ID or the public IP if hostnames are identical),
compare with the last state, save the changes.

**What counts as a change:** Uptimes, RAM and random ports are not reported. Wi-Fi clients may roam and sleep. If
something cannot be read, the last state is kept with its date.

**When it warns:** disk at 85 % or more (critical from 95 %), temperature from 75 °C, crashed apps and services,
certificates with less than 21 days left (critical below 7), critical and high vulnerabilities, a required reboot, no
inventory for 26 hours.

### URLs

| URL | Content |
|---|---|
| `/` | Overview |
| `/schwachstellen`, `/netz` | Vulnerabilities, network with all clients |
| `/host?NAME`, `/roh?NAME` | Details and latest raw data of a host |
| `/api/status` | Warnings of all hosts as JSON |
| `POST /api/inventory` | Accept an inventory (token) |

## Installation

You need a server with a domain, Python 3.10 or newer, pm2 and nginx. In short:

```bash
# on the collector
git clone https://github.com/jzakotnik/polymon ~/polymon && cd ~/polymon
install -m 600 deploy/polymon.env.example polymon.env
sed -i "s/=TOKEN/=$(openssl rand -hex 32)/" polymon.env
pm2 start deploy/start.sh --name polymon && pm2 save
# then put nginx with a password and HTTPS in front (see the guide)

# on every host
git clone https://github.com/jzakotnik/polymon ~/polymon && cd ~/polymon
install -m 600 deploy/netinventory.env.example netinventory.env   # PUSH_URL, PUSH_TOKEN
sudo deploy/inventory.sh                                          # test
(sudo crontab -l 2>/dev/null | grep -v 'polymon/deploy/inventory.sh'; echo "17 6 * * * $HOME/polymon/deploy/inventory.sh 2>&1 | logger -t netinventory") | sudo crontab -
```

**The full guide** with nginx, certbot, pm2 autostart and troubleshooting is in
[docs/installation.md](docs/installation.md) (German).

Updating: `git pull`, then `pm2 restart polymon` on the collector.

## Settings

Collector, in `polymon.env`:

| Variable | Default | Meaning |
|---|---|---|
| `POLYMON_TOKEN` | – | Required, at least 16 characters |
| `ANTHROPIC_API_KEY` | – | Enables the Claude analysis |
| `POLYMON_DB` | `data/polymon.db` | SQLite file |
| `POLYMON_BIND`, `POLYMON_PORT` | `127.0.0.1`, `8420` | Listen address |
| `POLYMON_MAX_AGE_H` | `26` | After how many hours a host counts as overdue |
| `POLYMON_KEEP` | `90` | Raw inventories kept per host |

Hosts, in `netinventory.env`:

| Variable | Meaning |
|---|---|
| `PUSH_URL`, `PUSH_TOKEN` | The collector's address and token |
| `INVENTORY_NAME` | Name in the dashboard instead of the hostname, e.g. the domain |
| `UNIFI_API_KEY`, `UNIFI_URL` | UniFi data, only on the host running UniFi OS Server |
| `AUDIT=0` | Turn off `npm audit` |

## Security and privacy

- The inventories describe your network in great detail. Run the dashboard **only with HTTPS and a password**; the app
  itself has no login and therefore listens only on `127.0.0.1`.
- The token allows sending. It is stored in files with mode `600` that are not committed.
- The cron job runs a script from your home directory as root. Whoever takes over your user can therefore also become
  root.
- What leaves your machines, besides the inventory sent to your own collector: package names and versions go to the npm
  registry (can be turned off), and, only when you click "Neu analysieren" (analyze again), the complete state including
  IP addresses and device names goes to the Claude API.
- Real inventories don't belong in the repo. All test and picture data is made up.

## Development

    POLYMON_TOKEN=$(openssl rand -hex 32) python3 -m polymon serve     # http://127.0.0.1:8420
    python3 -m polymon import ~/inventory-*.md                          # read existing files
    python3 -m polymon remove HOST                                      # delete a host and its history
    python3 -m unittest                                                 # tests

To run `import` or `remove` against the collector's database, put `--db data/polymon.db` in front of them.

## License

[MIT](LICENSE)
