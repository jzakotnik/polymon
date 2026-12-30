"""SQLite-Ablage: Rohdaten, aktueller Stand und Änderungen pro Host."""
import json
import os
import re
import sqlite3
import threading
from contextlib import closing

from . import inventory

# Solche Namen sagen nichts aus: sie bekommen gleich die IP dazu.
GENERIC = {"ubuntu", "debian", "localhost", "raspberrypi", "vm", "server"}

SCHEMA = """
CREATE TABLE IF NOT EXISTS hosts(name TEXT PRIMARY KEY, last_seen REAL NOT NULL, state TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS snapshots(id INTEGER PRIMARY KEY, host TEXT NOT NULL, ts REAL NOT NULL, raw TEXT NOT NULL);
CREATE INDEX IF NOT EXISTS snap_host ON snapshots(host, ts);
CREATE TABLE IF NOT EXISTS changes(id INTEGER PRIMARY KEY, host TEXT NOT NULL, ts REAL NOT NULL,
  kategorie TEXT NOT NULL, art TEXT NOT NULL, was TEXT NOT NULL, alt TEXT NOT NULL, neu TEXT NOT NULL);
CREATE INDEX IF NOT EXISTS change_ts ON changes(ts);
CREATE TABLE IF NOT EXISTS ident(name TEXT PRIMARY KEY, reported TEXT NOT NULL, mid TEXT);
CREATE TABLE IF NOT EXISTS meta(name TEXT PRIMARY KEY, wert TEXT NOT NULL);
"""


class Outdated(ValueError):
    pass


def _os_name(system):
    """Der Hostname laut System-Abschnitt, so geschrieben wie ein gemeldeter Name."""
    words = ((system or {}).get("Host") or {}).get("Wert", "").split()
    return re.sub(r"[^A-Za-z0-9._-]", "-", words[0]) if words else ""


class Store:
    def __init__(self, path, keep=90):
        self.path, self.keep, self.lock = path, keep, threading.Lock()
        os.close(os.open(path, os.O_CREAT | os.O_RDWR, 0o600))
        with closing(self._db()) as db:
            db.executescript(SCHEMA)

    def _db(self):
        db = sqlite3.connect(self.path, timeout=15)
        db.row_factory = sqlite3.Row
        return db

    def _resolve(self, db, reported, mid, parsed):
        """Unter welchem Namen läuft dieser Rechner? Zwei Rechner mit gleichem Hostnamen
        werden an der Kennung oder an ihren öffentlichen IPs unterschieden."""
        ips = inventory.public_ips(parsed["netz"])
        known = {r["name"]: r for r in db.execute("SELECT * FROM ident")}
        taken, matches = set(), []
        for row in db.execute("SELECT name, state FROM hosts"):
            name = row["name"]
            taken.add(name)
            ident = known.get(name)
            if (ident["reported"] if ident else name) != reported:
                continue
            old_mid = ident["mid"] if ident else None
            old_ips = inventory.public_ips((json.loads(row["state"]).get("netz") or {}).get("data"))
            if (mid and old_mid and mid != old_mid) or (ips and old_ips and not ips & old_ips):
                continue
            matches.append((not (mid and mid == old_mid), not ips & old_ips, name != reported, name))
        if matches:
            return min(matches)[-1]
        if reported not in taken and reported.lower() not in GENERIC:
            return reported
        all_ips = [a.split("/")[0] for v in (parsed["netz"] or {}).values() for a in v["Adresse"].split(", ")]
        ip = min(ips) if ips else next(iter(all_ips), "")
        base = f"{reported}-{ip}" if ip else reported
        name, n = base, 2
        while name in taken:
            name, n = f"{base}-{n}", n + 1
        return name

    def _twins(self, db, host, reported, mid, parsed):
        """Andere Einträge, die derselbe Rechner sind, z. B. von vor dem Setzen von INVENTORY_NAME.
        Gleich sein muss der Hostname, dazu die Kennung oder eine öffentliche IP, und nichts davon darf
        widersprechen. Zwei verschiedene selbst vergebene Namen bleiben immer getrennt.
        Gibt (Name, ist selbst vergeben) zurück, die neuesten zuerst."""
        mine, ips = _os_name(parsed["system"]), inventory.public_ips(parsed["netz"])
        known = {r["name"]: r for r in db.execute("SELECT * FROM ident")}
        out = []
        for row in db.execute("SELECT name, state FROM hosts WHERE name<>? ORDER BY last_seen DESC", (host,)):
            state, ident = json.loads(row["state"]), known.get(row["name"])
            if not mine or _os_name((state.get("system") or {}).get("data")) != mine:
                continue
            old_mid = ident["mid"] if ident else None
            old_ips = inventory.public_ips((state.get("netz") or {}).get("data"))
            if (mid and old_mid and mid != old_mid) or (ips and old_ips and not ips & old_ips):
                continue
            if not (mid and mid == old_mid) and not ips & old_ips:
                continue
            custom = (ident["reported"] if ident else row["name"]) != mine
            if not (custom and reported != mine):
                out.append((row["name"], custom))
        return out

    def add(self, reported, text, ts):
        parsed = inventory.parse(text)
        root = "root-Rechte: ja" in text[:500]
        mid = inventory.machine_id(text)
        with self.lock, closing(self._db()) as db, db:
            host = self._resolve(db, reported, mid, parsed)
            twins = self._twins(db, host, reported, mid, parsed)
            custom = [name for name, c in twins if c]
            if custom and reported == _os_name(parsed["system"]):
                # Ein selbst vergebener Name gewinnt gegen den Hostnamen, sonst springt der Eintrag hin und her.
                old = [host] + [name for name, _ in twins if name != custom[0]]
                host = custom[0]
            else:
                old = [name for name, _ in twins]
            get = lambda name: db.execute("SELECT * FROM hosts WHERE name=?", (name,)).fetchone()
            old = [r for r in map(get, old) if r]
            row = get(host) or max(old, key=lambda r: r["last_seen"], default=None)
            if row and ts <= row["last_seen"]:
                raise Outdated(f"{host}: es gibt schon eine neuere Inventur")
            state, changes = inventory.merge(json.loads(row["state"]) if row else {}, parsed, ts, root)
            if not row:
                changes = [{"kategorie": "system", "art": "neu", "was": f"Host {host}", "alt": "",
                            "neu": "erste Inventur"}]
            for r in old:  # Verlauf mitnehmen, alten Eintrag entfernen
                db.execute("UPDATE changes SET host=? WHERE host=?", (host, r["name"]))
                db.execute("UPDATE snapshots SET host=? WHERE host=?", (host, r["name"]))
                db.execute("DELETE FROM hosts WHERE name=?", (r["name"],))
                db.execute("DELETE FROM ident WHERE name=?", (r["name"],))
                changes.append({"kategorie": "system", "art": "geändert", "was": "Doppelten Eintrag zusammengelegt",
                                "alt": r["name"], "neu": host})
            db.execute("INSERT OR REPLACE INTO hosts VALUES(?,?,?)", (host, ts, json.dumps(state)))
            db.execute("INSERT INTO ident VALUES(?,?,?) ON CONFLICT(name) DO UPDATE SET mid=COALESCE(excluded.mid, mid)",
                       (host, reported, mid))
            db.execute("INSERT INTO snapshots(host,ts,raw) VALUES(?,?,?)", (host, ts, text))
            db.execute("DELETE FROM snapshots WHERE host=? AND id NOT IN "
                       "(SELECT id FROM snapshots WHERE host=? ORDER BY ts DESC LIMIT ?)", (host, host, self.keep))
            db.executemany("INSERT INTO changes(host,ts,kategorie,art,was,alt,neu) VALUES(?,?,?,?,?,?,?)",
                           [(host, ts, c["kategorie"], c["art"], c["was"], c["alt"], c["neu"]) for c in changes])
        return host, changes

    def hosts(self):
        with closing(self._db()) as db:
            return [{"name": r["name"], "last_seen": r["last_seen"], "state": json.loads(r["state"])}
                    for r in db.execute("SELECT * FROM hosts ORDER BY name COLLATE NOCASE")]

    def changes(self, host=None, limit=50):
        with closing(self._db()) as db:
            q, a = ("WHERE host=?", [host]) if host else ("", [])
            return [dict(r) for r in db.execute(
                f"SELECT * FROM changes {q} ORDER BY ts DESC, id LIMIT ?", (*a, limit))]

    def change_times(self, since):
        with closing(self._db()) as db:
            return [r[0] for r in db.execute("SELECT ts FROM changes WHERE ts>=?", (since,))]

    def get_meta(self, name):
        with closing(self._db()) as db:
            r = db.execute("SELECT wert FROM meta WHERE name=?", (name,)).fetchone()
            return json.loads(r[0]) if r else None

    def set_meta(self, name, value):
        with self.lock, closing(self._db()) as db, db:
            db.execute("INSERT OR REPLACE INTO meta VALUES(?,?)", (name, json.dumps(value)))

    def raw(self, host):
        with closing(self._db()) as db:
            r = db.execute("SELECT raw FROM snapshots WHERE host=? ORDER BY ts DESC LIMIT 1", (host,)).fetchone()
            return r["raw"] if r else None

    def remove(self, host):
        with self.lock, closing(self._db()) as db, db:
            n = db.execute("DELETE FROM hosts WHERE name=?", (host,)).rowcount
            db.execute("DELETE FROM snapshots WHERE host=?", (host,))
            db.execute("DELETE FROM ident WHERE name=?", (host,))
            db.execute("DELETE FROM changes WHERE host=?", (host,))
        return bool(n)
