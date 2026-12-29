"""SQLite-Ablage: Rohdaten, aktueller Stand und Änderungen pro Host."""
import json
import os
import sqlite3
import threading
from contextlib import closing

from . import inventory

SCHEMA = """
CREATE TABLE IF NOT EXISTS hosts(name TEXT PRIMARY KEY, last_seen REAL NOT NULL, state TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS snapshots(id INTEGER PRIMARY KEY, host TEXT NOT NULL, ts REAL NOT NULL, raw TEXT NOT NULL);
CREATE INDEX IF NOT EXISTS snap_host ON snapshots(host, ts);
CREATE TABLE IF NOT EXISTS changes(id INTEGER PRIMARY KEY, host TEXT NOT NULL, ts REAL NOT NULL,
  kategorie TEXT NOT NULL, art TEXT NOT NULL, was TEXT NOT NULL, alt TEXT NOT NULL, neu TEXT NOT NULL);
CREATE INDEX IF NOT EXISTS change_ts ON changes(ts);
CREATE TABLE IF NOT EXISTS meta(name TEXT PRIMARY KEY, wert TEXT NOT NULL);
"""


class Outdated(ValueError):
    pass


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

    def add(self, host, text, ts):
        parsed = inventory.parse(text)
        root = "root-Rechte: ja" in text[:500]
        with self.lock, closing(self._db()) as db, db:
            row = db.execute("SELECT * FROM hosts WHERE name=?", (host,)).fetchone()
            if row and ts <= row["last_seen"]:
                raise Outdated(f"{host}: es gibt schon eine neuere Inventur")
            state, changes = inventory.merge(json.loads(row["state"]) if row else {}, parsed, ts, root)
            if not row:
                changes = [{"kategorie": "system", "art": "neu", "was": f"Host {host}", "alt": "",
                            "neu": "erste Inventur"}]
            db.execute("INSERT OR REPLACE INTO hosts VALUES(?,?,?)", (host, ts, json.dumps(state)))
            db.execute("INSERT INTO snapshots(host,ts,raw) VALUES(?,?,?)", (host, ts, text))
            db.execute("DELETE FROM snapshots WHERE host=? AND id NOT IN "
                       "(SELECT id FROM snapshots WHERE host=? ORDER BY ts DESC LIMIT ?)", (host, host, self.keep))
            db.executemany("INSERT INTO changes(host,ts,kategorie,art,was,alt,neu) VALUES(?,?,?,?,?,?,?)",
                           [(host, ts, c["kategorie"], c["art"], c["was"], c["alt"], c["neu"]) for c in changes])
        return changes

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
            db.execute("DELETE FROM changes WHERE host=?", (host,))
        return bool(n)
