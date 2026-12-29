import argparse
import os
import sys
import time
from pathlib import Path

from . import inventory
from .store import Outdated, Store
from .web import HOST, TZ, App, make_server


def main():
    env = os.environ.get
    ap = argparse.ArgumentParser(prog="polymon")
    ap.add_argument("--db", default=env("POLYMON_DB", "polymon.db"))
    sub = ap.add_subparsers(dest="cmd", required=True)
    s = sub.add_parser("serve", help="Sammler und Dashboard starten")
    s.add_argument("--bind", default=env("POLYMON_BIND", "127.0.0.1"))
    s.add_argument("--port", type=int, default=int(env("POLYMON_PORT", "8420")))
    i = sub.add_parser("import", help="Inventur-Dateien einlesen")
    i.add_argument("files", nargs="+", type=Path)
    r = sub.add_parser("remove", help="Host samt Verlauf löschen")
    r.add_argument("host")
    a = ap.parse_args()
    if a.cmd == "serve" and len(env("POLYMON_TOKEN", "")) < 16:
        sys.exit("POLYMON_TOKEN fehlt oder ist kürzer als 16 Zeichen (z. B. openssl rand -hex 32)")
    store = Store(a.db, int(env("POLYMON_KEEP", "90")))

    if a.cmd == "serve":
        max_age = float(env("POLYMON_MAX_AGE_H", "26"))
        analyst = None
        if env("ANTHROPIC_API_KEY"):
            try:
                import anthropic
            except ImportError:
                sys.exit("ANTHROPIC_API_KEY ist gesetzt, aber das Paket fehlt: pip install anthropic")
            from .analysis import Analyst
            analyst = Analyst(store, anthropic.Anthropic(timeout=180), max_age)
        app = App(store, env("POLYMON_TOKEN"), max_age, analyst)
        srv = make_server(app, a.bind, a.port)
        print(f"polymon läuft auf http://{a.bind}:{a.port}", flush=True)
        try:
            srv.serve_forever()
        except KeyboardInterrupt:
            pass
    elif a.cmd == "import":
        docs, failed = [], False
        for f in a.files:
            text = f.read_text(errors="replace").replace("\r\n", "\n")
            host, made = inventory.hostname(text), inventory.created(text)
            if not host or not HOST.fullmatch(host) or not made:
                print(f"{f}: keine Inventur, übersprungen", file=sys.stderr)
                failed = True
                continue
            docs.append((min(made.replace(tzinfo=TZ).timestamp(), time.time()), host, text))
        for ts, host, text in sorted(docs):
            try:
                name, changes = store.add(host, text, ts)
                print(f"{name}: {len(changes)} Änderungen")
            except Outdated as e:
                print(e, file=sys.stderr)
                failed = True
        sys.exit(failed)
    elif not store.remove(a.host):
        sys.exit(f"Host {a.host} ist nicht bekannt")


main()
