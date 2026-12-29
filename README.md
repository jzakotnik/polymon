# polymon

Sammelt die Inventuren von `netinventory.sh` und zeigt im Browser den Stand jedes Hosts, Warnungen,
Änderungen, Schwachstellen der pm2-Projekte und eine Netzkarte. Auf Knopfdruck sagt Claude in zwei Sätzen,
worauf zu achten ist. Braucht Python ab 3.10; das Paket `anthropic` nur für die Analyse.

Inventuren enthalten private Netzwerkdetails und gehören nicht ins Repo. Die Testdaten sind erfunden.

## Ausprobieren

    POLYMON_TOKEN=$(openssl rand -hex 32) python3 -m polymon serve     # http://127.0.0.1:8420
    python3 -m polymon import ~/inventory-*.md                          # vorhandene Dateien einlesen
    python3 -m unittest                                                 # Tests

## Sammler installieren

    sudo useradd --system --home /var/lib/polymon --shell /usr/sbin/nologin polymon
    sudo mkdir -p /opt/polymon && sudo cp -r polymon /opt/polymon/
    echo "POLYMON_TOKEN=$(openssl rand -hex 32)" | sudo install -m 600 /dev/stdin /etc/polymon.env
    sudo python3 -m venv /opt/polymon/venv
    sudo /opt/polymon/venv/bin/pip install anthropic                    # nur für die Analyse
    sudo cp deploy/polymon.service /etc/systemd/system/
    sudo systemctl daemon-reload && sudo systemctl enable --now polymon
    sudo htpasswd -c /etc/nginx/polymon.htpasswd admin                  # Paket apache2-utils

Dann `deploy/nginx.conf` in den server-Block übernehmen, `sudo nginx -t`, nginx neu laden.
Der Dienst lauscht nur auf 127.0.0.1. Ohne Basic-Auth in nginx wäre das Dashboard öffentlich.

## Claude-Analyse

`ANTHROPIC_API_KEY=...` in `/etc/polymon.env` eintragen (Schlüssel aus https://platform.claude.com) und den Dienst
neu starten. Die Analyse läuft nur beim Klick auf „Neu analysieren“, nie von selbst. Dabei geht der komplette Stand
aller Hosts an die Claude API, auch IP-Adressen und Gerätenamen. Modell: `claude-opus-5-6` (setzt 30 Tage
Datenaufbewahrung bei Anthropic voraus); lehnt es eine Anfrage ab, springt automatisch ein Ersatzmodell ein.

## Hosts anbinden

`netinventory.sh` nach `/usr/local/bin` kopieren (ausführbar) und `/etc/netinventory.env` mit Rechten 600 anlegen:

    PUSH_URL=https://DOMAIN/api/inventory
    PUSH_TOKEN=...
    # nur auf dem Host mit UniFi: UNIFI_API_KEY=...

Root-Cron, z. B. in `/etc/cron.d/netinventory`:

    17 6 * * * root set -a; . /etc/netinventory.env; /usr/local/bin/netinventory.sh >/dev/null

## Einstellungen des Sammlers

| Variable | Standard | Bedeutung |
|---|---|---|
| `POLYMON_TOKEN` | – | Pflicht, mindestens 16 Zeichen |
| `ANTHROPIC_API_KEY` | – | schaltet die Claude-Analyse frei |
| `POLYMON_DB` | `polymon.db` | SQLite-Datei |
| `POLYMON_BIND`, `POLYMON_PORT` | `127.0.0.1`, `8420` | Adresse |
| `POLYMON_MAX_AGE_H` | `26` | ab wann ein Host als überfällig gilt |
| `POLYMON_KEEP` | `90` | aufbewahrte Rohdaten pro Host |

`python3 -m polymon remove HOST` löscht einen Host samt Verlauf.

## Was als Änderung zählt

- Laufzeiten, RAM und zufällige Ports werden nicht gemeldet. WLAN-Clients dürfen wandern und schlafen;
  gemeldet werden nur bisher unbekannte Geräte und Änderungen an verkabelten.
- Kann etwas nicht gelesen werden (keine Rechte, Dienst nicht erreichbar), bleibt der letzte Stand mit Datum stehen.
- Schwachstellen kommen aus `npm audit` bzw. `pnpm audit` ohne devDependencies. Dabei gehen Paketnamen und
  Versionen an die Registry; `AUDIT=0` schaltet es ab. yarn wird nicht unterstützt.
