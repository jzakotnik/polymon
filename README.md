# polymon

Sammelt die Inventuren von `netinventory.sh` und zeigt im Browser den Stand jedes Hosts, Warnungen,
Änderungen, Schwachstellen der pm2-Projekte und eine Netzkarte. Auf Knopfdruck sagt Claude in zwei Sätzen,
worauf zu achten ist. Braucht Python ab 3.10; das Paket `anthropic` nur für die Analyse.

Inventuren enthalten private Netzwerkdetails und gehören nicht ins Repo. Die Testdaten sind erfunden.

## Ausprobieren

    POLYMON_TOKEN=$(openssl rand -hex 32) python3 -m polymon serve     # http://127.0.0.1:8420
    python3 -m polymon import ~/inventory-*.md                          # vorhandene Dateien einlesen
    python3 -m unittest                                                 # Tests

## Installieren

Alles im geklonten Ordner, Sammler mit pm2, Push-Skript per Crontab: [docs/installation.md](docs/installation.md)

## Claude-Analyse

`ANTHROPIC_API_KEY=...` in `polymon.env` im Projektordner eintragen (Schlüssel aus https://platform.claude.com) und
`pm2 restart polymon` ausführen. Die Analyse läuft nur beim Klick auf „Neu analysieren“, nie von selbst. Dabei geht der komplette Stand
aller Hosts an die Claude API, auch IP-Adressen und Gerätenamen. Modell: `claude-opus-5-6` (setzt 30 Tage
Datenaufbewahrung bei Anthropic voraus); lehnt es eine Anfrage ab, springt automatisch ein Ersatzmodell ein.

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
