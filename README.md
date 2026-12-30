# polymon

Ein kleines, selbst gehostetes Monitoring für Raspberry Pis, Cloud-Server und das Heimnetz. Jeder Rechner schickt
einmal am Tag eine Inventur an einen zentralen Sammler. Der zeigt im Browser, wie es allen geht, was sich geändert hat
und worum du dich kümmern solltest.

- **Keine Agenten, keine offenen Ports auf den Hosts.** Ein Bash-Skript, ein Cron-Eintrag, ein HTTPS-POST.
- **Schlank.** Python-Standardbibliothek und SQLite. Ein Paket (`anthropic`) nur für die optionale Claude-Analyse.
- **Ein Ordner.** Code, Einstellungen und Daten liegen im geklonten Repo, der Sammler läuft unter pm2.

## So sieht es aus

Alle Bilder zeigen erfundene Daten.

![Übersicht mit Gesamtstatus, Claude-Analyse und Kennzahlen](docs/images/uebersicht.png)

### Netzkarte
Internet, Cloud-Server, Router, UniFi-Switches und Access Points und die Hosts. Gestrichelt ist Funk, die Punkte zeigen
den Zustand.

![Netzkarte von links nach rechts](docs/images/netzkarte.png)

### Hosts
Platte, RAM, Last und Temperatur, dazu die Apps (Docker, Podman, pm2) und alle Hinweise.

![Karten pro Host](docs/images/hosts.png)

### Websites und SSL
Alle Domains aus nginx mit dem Ablaufdatum des Zertifikats, die dringendsten zuerst.

![Liste der Websites mit SSL-Ablaufdatum](docs/images/websites.png)

### Schwachstellen und Verlauf
Die pm2-Projekte werden mit `npm audit` geprüft.

![Schwachstellen je App und Änderungen pro Tag](docs/images/verlauf.png)

![Seite mit allen verwundbaren Paketen](docs/images/schwachstellen.png)

## Architektur

```mermaid
flowchart LR
    subgraph lokal["Heimnetz"]
        pi1["Raspberry Pi 1"]
        pi2["Raspberry Pi 2"]
        pi3["Raspberry Pi 3"]
    end
    subgraph internet["Internet"]
        s1["Cloud-Server 1"]
        s2["Cloud-Server 2"]
        s3["Cloud-Server 3"]
    end
    subgraph sammler["Sammler (auf einem Server mit Domain)"]
        nginx["nginx<br>HTTPS, Passwort"] --> app["polymon (pm2)<br>127.0.0.1:8420"]
        app --> db[("SQLite<br>data/polymon.db")]
    end
    lokal == "Inventur per HTTPS + Token" ==> nginx
    internet == "Inventur per HTTPS + Token" ==> nginx
    browser["Browser"] -- "Passwort" --> nginx
    app -. "nur auf Knopfdruck" .-> claude["Claude API"]
```

Jeder Rechner, ob zu Hause oder im Internet, führt per Cron (root, täglich 6:17) `netinventory.sh` aus und schickt das
Ergebnis selbst an den Sammler. Im Heimnetz muss dafür nichts von außen erreichbar sein. Für `npm audit` gehen dabei
Paketnamen und Versionen an die npm-Registry.

Der Sammler ist gleichzeitig auch ein Host und schickt seine eigene Inventur lokal an sich selbst.

### Der Pusher: `netinventory.sh`

Er liest nur und ändert nichts am Rechner. Heraus kommt ein Markdown-Dokument mit diesen Abschnitten:

| Bereich | Inhalt |
|---|---|
| System, Netzwerk | Modell, OS, Kernel, RAM, Platte, Temperatur, IP-Adressen, Nachbarn |
| Apps | Docker, Podman / UniFi OS Server, pm2 aller Benutzer |
| Sicherheit | `npm audit` / `pnpm audit` der pm2-Projekte, offene Ports, Updates, fail2ban, SSH-Einstellungen, letzte Logins |
| Dienste | systemd-Dienste und Timer, Cron |
| Web | nginx-Sites, certbot-Zertifikate |
| Heimnetz | UniFi-Geräte und -Clients (nur mit `UNIFI_API_KEY`) |

Vor dem Senden macht er Passwörter und Tokens in Cron-Zeilen und Befehlen unkenntlich. Das ist ein Filter nach Mustern
und keine Garantie. Du kannst das Skript auch ohne Sammler benutzen:

    sudo bash netinventory.sh | less

Er sendet, wenn `PUSH_URL` und `PUSH_TOKEN` gesetzt sind. `deploy/inventory.sh` lädt sie aus `netinventory.env`.

### Der Sammler: `polymon/`

| Datei | Aufgabe |
|---|---|
| `web.py` | HTTP-Server: nimmt Inventuren an und rendert die Seiten ohne JavaScript |
| `inventory.py` | Markdown einlesen, mit dem letzten Stand vergleichen, Warnungen und Websites ableiten |
| `store.py` | SQLite: Stand je Host, Änderungen, die letzten 90 Rohdaten |
| `graphics.py`, `style.css` | Netzkarte, Ringe, Balken und Icons als Inline-SVG |
| `analysis.py` | Zwei Sätze von Claude zur Lage |

Ablauf bei jeder Inventur: Token prüfen, Rechner erkennen (bei gleichem Hostnamen über eine Kennung oder die
öffentliche IP), mit dem letzten Stand vergleichen, Änderungen speichern.

**Was als Änderung zählt:** Laufzeiten, RAM und zufällige Ports werden nicht gemeldet. WLAN-Clients dürfen wandern und
schlafen. Kann etwas nicht gelesen werden, bleibt der letzte Stand mit Datum stehen.

**Wann gewarnt wird:** Platte ab 85 % (kritisch ab 95 %), Temperatur ab 75 °C, abgestürzte Apps und Dienste, Zertifikate
unter 21 Tagen (kritisch unter 7), kritische und hohe Schwachstellen, nötiger Neustart, keine Inventur seit 26 Stunden.

### Adressen

| Adresse | Inhalt |
|---|---|
| `/` | Übersicht |
| `/schwachstellen`, `/netz` | Schwachstellen, Netzwerk mit allen Clients |
| `/host?NAME`, `/roh?NAME` | Details und letzte Rohdaten eines Hosts |
| `/api/status` | Warnungen aller Hosts als JSON |
| `POST /api/inventory` | Inventur annehmen (Token) |

## Installieren

Du brauchst einen Server mit Domain, Python ab 3.10, pm2 und nginx. Kurz gefasst:

```bash
# auf dem Sammler
git clone https://github.com/jzakotnik/polymon ~/polymon && cd ~/polymon
install -m 600 deploy/polymon.env.example polymon.env
sed -i "s/=TOKEN/=$(openssl rand -hex 32)/" polymon.env
pm2 start deploy/start.sh --name polymon && pm2 save
# dann nginx mit Passwort und HTTPS davor (siehe Anleitung)

# auf jedem Host
git clone https://github.com/jzakotnik/polymon ~/polymon && cd ~/polymon
install -m 600 deploy/netinventory.env.example netinventory.env   # PUSH_URL, PUSH_TOKEN
sudo deploy/inventory.sh                                          # Test
(sudo crontab -l 2>/dev/null | grep -v 'polymon/deploy/inventory.sh'; echo "17 6 * * * $HOME/polymon/deploy/inventory.sh 2>&1 | logger -t netinventory") | sudo crontab -
```

**Die vollständige Anleitung** mit nginx, certbot, pm2-Autostart und Fehlersuche steht in
[docs/installation.md](docs/installation.md).

Aktualisieren: `git pull`, auf dem Sammler danach `pm2 restart polymon`.

## Einstellungen

Sammler, in `polymon.env`:

| Variable | Standard | Bedeutung |
|---|---|---|
| `POLYMON_TOKEN` | – | Pflicht, mindestens 16 Zeichen |
| `ANTHROPIC_API_KEY` | – | schaltet die Claude-Analyse frei |
| `POLYMON_DB` | `data/polymon.db` | SQLite-Datei |
| `POLYMON_BIND`, `POLYMON_PORT` | `127.0.0.1`, `8420` | Adresse |
| `POLYMON_MAX_AGE_H` | `26` | ab wann ein Host als überfällig gilt |
| `POLYMON_KEEP` | `90` | aufbewahrte Rohdaten pro Host |

Hosts, in `netinventory.env`:

| Variable | Bedeutung |
|---|---|
| `PUSH_URL`, `PUSH_TOKEN` | Ziel und Token des Sammlers |
| `INVENTORY_NAME` | Name im Dashboard statt des Hostnamens, z. B. die Domain |
| `UNIFI_API_KEY`, `UNIFI_URL` | UniFi-Daten, nur auf dem Host mit UniFi OS Server |
| `AUDIT=0` | `npm audit` abschalten |

## Sicherheit und Datenschutz

- Die Inventuren beschreiben dein Netz sehr genau. Betreibe das Dashboard **nur mit HTTPS und Passwort**; die App
  selbst hat keine Anmeldung und lauscht deshalb nur auf `127.0.0.1`.
- Das Token berechtigt zum Senden. Es liegt in Dateien mit Rechten `600`, die nicht eingecheckt werden.
- Der Cron-Job führt ein Skript aus deinem Home als root aus. Wer deinen Benutzer übernimmt, kann damit auch root werden.
- Nach außen gehen: Paketnamen und Versionen an die npm-Registry (abschaltbar) und, nur beim Klick auf „Neu
  analysieren“, der komplette Stand samt IP-Adressen und Gerätenamen an die Claude API.
- Echte Inventuren gehören nicht ins Repo. Alle Test- und Bilddaten sind erfunden.

## Entwickeln

    POLYMON_TOKEN=$(openssl rand -hex 32) python3 -m polymon serve     # http://127.0.0.1:8420
    python3 -m polymon import ~/inventory-*.md                          # vorhandene Dateien einlesen
    python3 -m polymon remove HOST                                      # Host samt Verlauf löschen
    python3 -m unittest                                                 # Tests

Für die Befehle mit der Datenbank des Sammlers `--db data/polymon.db` vor `import` oder `remove` setzen.

## Lizenz

[MIT](LICENSE)
