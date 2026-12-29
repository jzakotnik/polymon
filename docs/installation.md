# polymon installieren

Es gibt zwei Rollen: **Der Sammler** läuft einmal auf einem Server mit öffentlicher Domain und zeigt das Dashboard.
**Die Hosts** sind alle Rechner, die überwacht werden, auch der Sammler selbst. Sie schicken einmal am Tag ihre
Inventur per HTTPS. An den Hosts muss dafür kein Port offen sein.

Ersetze überall `DOMAIN` durch deine Adresse, z. B. `polymon.example.com`. Die Befehle gelten für Debian, Ubuntu und
Raspberry Pi OS.

## Teil 1: Sammler

### 1. Vorbereiten

Lege im DNS für `DOMAIN` einen A-Eintrag (und AAAA, falls der Server IPv6 hat) auf den Server an. Dann:

```bash
sudo apt update && sudo apt install git python3-venv nginx apache2-utils certbot python3-certbot-nginx
python3 --version        # 3.10 oder neuer
sudo ss -tlnp | grep 8420    # keine Ausgabe = Port ist frei
```

### 2. App und Token

```bash
sudo git clone https://github.com/jzakotnik/polymon /opt/polymon
sudo useradd --system --home-dir /var/lib/polymon --shell /usr/sbin/nologin polymon
sudo python3 -m venv /opt/polymon/venv
sudo /opt/polymon/venv/bin/pip install anthropic      # nur für die Claude-Analyse nötig

echo "POLYMON_TOKEN=$(openssl rand -hex 32)" | sudo install -m 600 /dev/stdin /etc/polymon.env
sudo cat /etc/polymon.env                             # Token für Teil 2 notieren
```

Das Token ist das gemeinsame Geheimnis: Nur wer es kennt, darf Inventuren schicken. Alle Hosts benutzen dasselbe.

### 3. Dienst starten

```bash
sudo cp /opt/polymon/deploy/polymon.service /etc/systemd/system/
sudo systemctl daemon-reload
sudo systemctl enable --now polymon
curl http://127.0.0.1:8420/healthz                    # antwortet: ok
```

### 4. nginx, Passwort und HTTPS

Das Dashboard hat keine eigene Anmeldung. Das Passwort in nginx ist der einzige Schutz, lass es nicht weg.

```bash
sudo htpasswd -c /etc/nginx/polymon.htpasswd admin    # Passwort für das Dashboard festlegen
sudo sed 's/DOMAIN/polymon.example.com/' /opt/polymon/deploy/nginx.conf | sudo tee /etc/nginx/sites-available/polymon
sudo ln -s /etc/nginx/sites-available/polymon /etc/nginx/sites-enabled/
sudo nginx -t && sudo systemctl reload nginx
sudo certbot --nginx --redirect -d DOMAIN
```

In der `sed`-Zeile steht `polymon.example.com` für deine Domain.

Prüfen:

```bash
curl -s -o /dev/null -w '%{http_code}\n' https://DOMAIN/                       # 401: Passwort wird verlangt
curl -s -o /dev/null -w '%{http_code}\n' -X POST https://DOMAIN/api/inventory  # 401: Token wird verlangt
```

`https://DOMAIN` im Browser zeigt nach der Anmeldung „Noch keine Inventur“.

### 5. Claude-Analyse (optional)

Schlüssel auf <https://platform.claude.com> anlegen und eintragen:

```bash
sudo nano /etc/polymon.env             # Zeile ergänzen: ANTHROPIC_API_KEY=sk-ant-...
sudo systemctl restart polymon
```

Danach gibt es im Dashboard den Knopf „Neu analysieren“. Nur beim Klick geht der komplette Stand aller Hosts an die
Claude API, auch IP-Adressen und Gerätenamen.

## Teil 2: Jeder Host

### 1. Skript und Zugangsdaten

```bash
sudo apt install curl python3
curl -fsSL https://raw.githubusercontent.com/jzakotnik/polymon/main/netinventory.sh | sudo install -m 755 /dev/stdin /usr/local/bin/netinventory.sh
curl -fsSL https://raw.githubusercontent.com/jzakotnik/polymon/main/deploy/netinventory.env.example | sudo install -m 600 /dev/stdin /etc/netinventory.env
sudo nano /etc/netinventory.env        # DOMAIN und TOKEN eintragen
```

Auf dem Host mit UniFi OS Server zusätzlich `UNIFI_API_KEY` setzen. Den Schlüssel legst du in UniFi Network unter
Settings > Control Plane > Integrations an. Ohne ihn fehlen Access Points und Switches in der Netzkarte.

### 2. Einmal von Hand testen

```bash
sudo bash -c 'set -a; . /etc/netinventory.env; bash /usr/local/bin/netinventory.sh' >/dev/null
```

Erwartet wird `-> an Sammler gesendet`. Der Host steht danach im Dashboard.

### 3. Cron-Job

```bash
curl -fsSL https://raw.githubusercontent.com/jzakotnik/polymon/main/deploy/netinventory.cron | sudo install -m 644 /dev/stdin /etc/cron.d/netinventory
```

Der Host meldet sich dann täglich um 6:17 Uhr. Kontrolle am nächsten Tag: `journalctl -t netinventory`.
Kommt 26 Stunden lang keine Inventur, warnt das Dashboard.

Gibt es schon einen älteren Cron-Eintrag für `netinventory.sh`, entferne ihn (`crontab -l`, `sudo crontab -l`),
sobald der Test geklappt hat.

## Wenn etwas nicht geht

| Meldung | Ursache |
|---|---|
| `Senden an den Sammler fehlgeschlagen`, davor `error: 401` | Token auf Host und Sammler verschieden |
| `error: 404` | `PUSH_URL` muss auf `/api/inventory` enden |
| `error: 502` | Dienst läuft nicht: `sudo journalctl -u polymon -n 50` |
| keine Ausgabe zum Senden | `PUSH_URL` oder `PUSH_TOKEN` fehlt in `/etc/netinventory.env` |
| pm2 eines Benutzers fehlt | Cron muss als root laufen. Gefunden wird `.pm2` im Home jedes Benutzers, ein eigenes `PM2_HOME` nicht |
| pm2-Projekt „nicht geprüft“ | Grund steht auf der Seite Schwachstellen, meist fehlt die Lock-Datei |
| Analyse schlägt fehl | Schlüssel und Guthaben prüfen, Details: `sudo journalctl -u polymon` |

## Betrieb

```bash
# Sammler aktualisieren
sudo git -C /opt/polymon pull && sudo systemctl restart polymon

# Host aus dem Dashboard löschen
cd /opt/polymon && sudo -u polymon venv/bin/python -m polymon --db /var/lib/polymon/polymon.db remove HOSTNAME
```

- **Skript aktualisieren:** auf jedem Host die Zeile mit `netinventory.sh` aus Teil 2 noch einmal ausführen.
- **Token wechseln:** `/etc/polymon.env` ändern, Dienst neu starten, dann `/etc/netinventory.env` auf allen Hosts.
- **Sicherung:** Alles liegt in `/var/lib/polymon/polymon.db`.
