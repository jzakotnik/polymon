# polymon installieren

Alles liegt im geklonten Ordner `~/polymon`. Der Sammler läuft unter pm2, das Push-Skript per Crontab. Code, Einstellungen, Datenbank und die
Python-Umgebung bleiben dort. Außerhalb liegen nur die nginx-Konfiguration samt Passwortdatei und der Autostart von
pm2 auf dem Sammler sowie der Crontab-Eintrag von root auf jedem Host.

Es gibt zwei Rollen: **Der Sammler** läuft einmal auf einem Server mit öffentlicher Domain und zeigt das Dashboard.
**Die Hosts** sind alle Rechner, die überwacht werden, auch der Sammler selbst. Sie schicken einmal am Tag ihre
Inventur per HTTPS. An den Hosts muss dafür kein Port offen sein.

Ersetze überall `DOMAIN` durch deine Adresse, z. B. `polymon.example.com`. Arbeite als dein normaler Benutzer, `sudo`
steht nur dort, wo es nötig ist.

## Teil 1: Sammler

### 1. Vorbereiten

Lege im DNS für `DOMAIN` einen A-Eintrag (und AAAA, falls der Server IPv6 hat) auf den Server an. Node und pm2
müssen vorhanden sein.

```bash
sudo apt update && sudo apt install git curl python3-venv nginx apache2-utils certbot python3-certbot-nginx
python3 --version                  # 3.10 oder neuer
pm2 --version                      # sonst: npm install -g pm2
sudo ss -tlnp | grep 8420          # keine Ausgabe = Port ist frei
```

### 2. App und Token

```bash
git clone https://github.com/jzakotnik/polymon ~/polymon
cd ~/polymon
python3 -m venv venv
venv/bin/pip install anthropic     # nur für die Claude-Analyse nötig
install -m 600 deploy/polymon.env.example polymon.env
sed -i "s/=TOKEN/=$(openssl rand -hex 32)/" polymon.env
cat polymon.env                    # Token für die Hosts notieren
```

Das Token ist das gemeinsame Geheimnis: Nur wer es kennt, darf Inventuren schicken. Alle Hosts benutzen dasselbe.

### 3. Mit pm2 starten

```bash
pm2 start deploy/start.sh --name polymon
curl http://127.0.0.1:8420/healthz   # antwortet: ok
pm2 save
pm2 startup                          # Autostart: den ausgegebenen sudo-Befehl einmal ausführen
```

### 4. nginx, Passwort und HTTPS

Das Dashboard hat keine eigene Anmeldung. Das Passwort in nginx ist der einzige Schutz, lass es nicht weg.

```bash
sudo htpasswd -c /etc/nginx/polymon.htpasswd admin    # Passwort für das Dashboard festlegen
sed 's/DOMAIN/polymon.example.com/' deploy/nginx.conf | sudo tee /etc/nginx/sites-available/polymon
sudo ln -s /etc/nginx/sites-available/polymon /etc/nginx/sites-enabled/
sudo nginx -t && sudo systemctl reload nginx
sudo certbot --nginx --redirect -d DOMAIN
```

In der `sed`-Zeile steht `polymon.example.com` für deine Domain.

```bash
curl -s -o /dev/null -w '%{http_code}\n' https://DOMAIN/                       # 401: Passwort wird verlangt
curl -s -o /dev/null -w '%{http_code}\n' -X POST https://DOMAIN/api/inventory  # 401: Token wird verlangt
```

### 5. Claude-Analyse (optional)

Schlüssel auf <https://platform.claude.com> anlegen, dann:

```bash
nano ~/polymon/polymon.env         # Zeile ergänzen: ANTHROPIC_API_KEY=sk-ant-...
pm2 restart polymon
```

Danach gibt es im Dashboard den Knopf „Neu analysieren“. Nur beim Klick geht der komplette Stand aller Hosts an die
Claude API, auch IP-Adressen und Gerätenamen.

## Teil 2: Jeder Host

### 1. Ordner und Zugangsdaten

Auf dem Sammler gibt es den Ordner schon, dort entfällt die erste Zeile.

```bash
git clone https://github.com/jzakotnik/polymon ~/polymon
cd ~/polymon
install -m 600 deploy/netinventory.env.example netinventory.env
nano netinventory.env              # PUSH_URL und PUSH_TOKEN eintragen
```

Auf dem Sammler selbst ist `PUSH_URL=http://127.0.0.1:8420/api/inventory`. Auf dem Host mit UniFi OS Server
zusätzlich `UNIFI_API_KEY` setzen (UniFi Network > Settings > Control Plane > Integrations). Ohne ihn fehlen
Access Points und Switches in der Netzkarte.

### 2. Testen

```bash
sudo ~/polymon/deploy/inventory.sh             # erwartet: -> an Sammler gesendet
```

### 3. Täglich per Crontab von root

Das Push-Skript läuft immer als root, damit es auch die Apps anderer Benutzer sieht, z. B. eines eigenen
opencode-Benutzers. Diese Zeile trägt es ein (und ersetzt einen früheren Eintrag), ausgeführt als dein normaler Benutzer:

```bash
(sudo crontab -l 2>/dev/null | grep -v 'polymon/deploy/inventory.sh'; echo "17 6 * * * $HOME/polymon/deploy/inventory.sh 2>&1 | logger -t netinventory") | sudo crontab -
sudo crontab -l | grep inventory               # zur Kontrolle
```

Der Host meldet sich dann täglich um 6:17 Uhr. Kontrolle am nächsten Tag: `journalctl -t netinventory`.
Dabei läuft ein Skript aus deinem Home als root: Wer deinen Benutzer übernimmt, kann damit auch root werden.

Lief die Inventur bisher unter pm2, entferne sie dort: `pm2 delete netinventory && pm2 save`.

### Ein Rechner taucht doppelt auf

Meldet sich ein Rechner unter einem neuen Namen (meist nach dem Setzen von `INVENTORY_NAME`), legt der Sammler den
alten Eintrag samt Verlauf mit dem neuen zusammen. Er erkennt ihn am Hostnamen und dazu an der Maschinen-Kennung oder
der öffentlichen IP. Zwei verschiedene selbst vergebene Namen bleiben getrennt; dann den alten Eintrag auf dem Sammler
löschen: `python3 -m polymon --db data/polymon.db remove NAME`.

### Zwei Rechner mit gleichem Namen

Der Sammler hält sie an der öffentlichen IP oder an einer Kennung auseinander (ein Hash der machine-id) und hängt die
IP an den Namen, z. B. `ubuntu-203.0.113.7`. Soll im Dashboard die Domain stehen, ergänze eine Zeile `INVENTORY_NAME=example.com` in
`netinventory.env`. Den alten Eintrag unter dem vorigen Namen löschst du wie unter „Betrieb“ beschrieben.

## Wenn etwas nicht geht

| Meldung | Ursache |
|---|---|
| `Senden an den Sammler fehlgeschlagen`, davor `error: 401` | Token auf Host und Sammler verschieden |
| `error: 404` | `PUSH_URL` muss auf `/api/inventory` enden |
| `error: 502` | Sammler läuft nicht: `pm2 logs polymon` |
| keine Meldung zum Senden | `PUSH_URL` oder `PUSH_TOKEN` fehlt in `netinventory.env` |
| pm2 eines Benutzers fehlt | Cron-Zeile muss in der Crontab von root stehen. Ein eigenes `PM2_HOME` (anders als `.pm2`) wird nicht gefunden |
| pm2-Projekt „nicht geprüft“ | Grund steht auf der Seite Schwachstellen, meist fehlt die Lock-Datei |
| Analyse schlägt fehl | Schlüssel und Guthaben prüfen, Details: `pm2 logs polymon` |

## Betrieb

```bash
# Aktualisieren (Sammler und Hosts)
cd ~/polymon && git pull
pm2 restart polymon                # nur auf dem Sammler

# Host aus dem Dashboard löschen
cd ~/polymon && venv/bin/python -m polymon --db data/polymon.db remove HOSTNAME
```

- **Token wechseln:** `polymon.env` ändern, `pm2 restart polymon`, dann `netinventory.env` auf allen Hosts.
- **Sicherung:** `~/polymon/data` und die beiden `.env`-Dateien.

## Umzug von der alten Anleitung (`/opt` und systemd)

Nur nötig, wenn du schon so installiert hattest. Nach Teil 1, Schritt 2 und vor Schritt 3:

```bash
sudo systemctl disable --now polymon
mkdir -p ~/polymon/data
sudo install -m 600 -o "$USER" /var/lib/polymon/polymon.db ~/polymon/data/polymon.db
sudo cat /etc/polymon.env          # Token und Schlüssel nach ~/polymon/polymon.env übernehmen
```

Danach auf jedem Host den alten Cron-Eintrag entfernen: `sudo rm -f /etc/cron.d/netinventory`.
