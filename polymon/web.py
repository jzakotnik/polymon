"""HTTP-Server: nimmt Inventuren an und rendert das Dashboard."""
import datetime as dt
import hmac
import json
import re
import time
from html import escape
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import quote, unquote, urlsplit
from zoneinfo import ZoneInfo

from .analysis import TOPICS
from . import inventory
from .graphics import (CAT_ICON, SEVERITIES, day_bars, host_icon, host_ips, icon, network_map, ring,
                       severity_bar, severity_legend)
from .inventory import LABELS

HOST = re.compile(r"[A-Za-z0-9][A-Za-z0-9._-]{0,62}")
MAX_BODY = 2 * 1024 * 1024
TZ = ZoneInfo("Europe/Berlin")

CSS = (Path(__file__).parent / "style.css").read_text()
SIZES = {"B": 1, "K": 1 << 10, "M": 1 << 20, "G": 1 << 30, "T": 1 << 40}


def when(ts):
    return dt.datetime.fromtimestamp(ts, TZ).strftime("%d.%m.%Y %H:%M")


def ago(ts, now):
    m = max(0, int((now - ts) / 60))
    if m < 60:
        return f"vor {m} Min."
    return f"vor {m // 60} Std." if m < 2880 else f"vor {m // 1440} Tagen"


def data(h, cat):
    return (h["state"].get(cat) or {}).get("data") or {}


def cell(col, text):
    if re.fullmatch(r"https://[\w./-]+", text):
        return f"<a href='{escape(text)}' rel=noreferrer>{escape(text.rsplit('/', 1)[-1])}</a>"
    if col == "Schwere" and text in ("kritisch", "hoch", "mittel", "niedrig"):
        return f"<span class=tag><i class={text}></i>{text}</span>"
    return escape(text)


def table(head, rows):
    if not rows:
        return "<p class=muted>Keine Einträge.</p>"
    h = "".join(f"<th>{escape(x)}</th>" for x in head)
    b = "".join("<tr>" + "".join(f"<td>{cell(k, str(c))}</td>" for k, c in zip(head, r)) + "</tr>" for r in rows)
    return f"<div class=tab><table><tr>{h}</tr>{b}</table></div>"


def heading(ico, text, note=""):
    return f"<h2>{icon(ico)}{escape(text)}{f' <span class=muted>{escape(note)}</span>' if note else ''}</h2>"


def warn_list(warns):
    rows = [(lvl, "shield" if "Schwachstelle" in t else "clock" if t.startswith("Seit") else "alert", t)
            for lvl, t in warns] or [("good", "check", "Alles in Ordnung")]
    return "<ul class=w>" + "".join(
        f"<li class={lvl} title='{lvl}'>{icon(ico, 18)}<span>{escape(t)}</span></li>" for lvl, ico, t in rows) + "</ul>"


def timeline(changes, with_host=True):
    if not changes:
        return "<p class=muted>Noch keine Änderungen.</p>"
    out = ""
    for c in changes:
        delta = " → ".join(x for x in (c["alt"], c["neu"]) if x)
        host = f"<a href='host?{quote(c['host'])}'>{escape(c['host'])}</a> · " if with_host else ""
        out += (f"<li><span class=ev>{icon(CAT_ICON[c['kategorie']])}</span><div><strong>{escape(c['was'])}</strong> "
                f"{escape(c['art'])}<div class=muted>{host}{escape(LABELS[c['kategorie']])}"
                f"{' · ' + escape(delta) if delta else ''}</div></div><time>{when(c['ts'])}</time></li>")
    return f"<ol class=tl>{out}</ol>"


def _bytes(s):
    m = re.fullmatch(r"([\d.]+)([BKMGT])i?", s)
    return float(m[1]) * SIZES[m[2]] if m else None


def gauges(h):
    sy = {k: v["Wert"] for k, v in data(h, "system").items()}
    out = ""
    level = lambda p, w, c: "kritisch" if p >= c else "warnung" if p >= w else ""
    m = re.search(r"(\d+)% belegt", sy.get("Disk /", ""))
    if m:
        out += ring(int(m[1]), "Platte", level=level(int(m[1]), 85, 95))
    m = re.match(r"(\S+) gesamt, (\S+) belegt", sy.get("RAM", ""))
    if m and _bytes(m[1]) and _bytes(m[2]) is not None:
        out += ring(100 * _bytes(m[2]) / _bytes(m[1]), "RAM")
    m = re.match(r"(\d+) Kerne, Load \S+ (\S+)", sy.get("CPU", ""))
    if m:
        out += ring(100 * float(m[2]) / int(m[1]), "Last")
    m = re.match(r"([\d.]+)", sy.get("Temp", ""))
    if m:
        out += ring(float(m[1]), "Temperatur", text=f"{float(m[1]):.0f}°", level=level(float(m[1]), 75, 85))
    return f"<div class=rings>{out}</div>" if out else ""


def app_pills(h):
    out = ""
    for cat in ("docker", "podman", "pm2"):
        for k, v in data(h, cat).items():
            bad = v["Zustand"] not in ("läuft", "beendet", "angelegt", "pausiert")
            out += (f"<span class='pill{' bad' if bad else ''}' title='{escape(LABELS[cat])}: {escape(v['Zustand'], True)}'>"
                    f"{icon(CAT_ICON[cat], 15)}{escape(k.split('/')[-1])}"
                    f"{'' if v['Zustand'] == 'läuft' else ' · ' + escape(v['Zustand'])}</span>")
    return f"<div class=pills>{out}</div>" if out else ""


def vuln_bars(hosts):
    rows = [(h["name"], a, v) for h in hosts for a, v in data(h, "audit").items()
            if v["Ergebnis"] == "geprüft" or v.get("zuletzt")]
    if not rows:
        return "<p class=muted>Noch kein pm2-Projekt geprüft.</p>"
    total = lambda v: sum(v[k] for k, _ in SEVERITIES)
    rows.sort(key=lambda r: [-r[2][k] for k, _ in SEVERITIES])
    top = max([total(r[2]) for r in rows] + [1])
    return "<div class=bars>" + "".join(
        f"<div>{escape(a)}<div class=muted>{escape(n)}</div></div>{severity_bar(v, top)}" for n, a, v in rows
    ) + "</div>" + severity_legend()


def website_table(hosts, now):
    today = dt.datetime.fromtimestamp(now, TZ).date()
    rows = []
    for h in hosts:
        for domain, site in inventory.websites(h["state"]).items():
            days, until = None, "–"
            try:
                end = dt.date.fromisoformat(site["ablauf"])
                days, until = (end - today).days, end.strftime("%d.%m.%Y")
            except ValueError:
                pass
            if not site["https"]:
                level, ico, text, order = "warnung", "alert", "kein HTTPS", -1
            elif days is None:
                level, ico, text, order = "unbekannt", "lock", "Ablauf unbekannt", 10 ** 6
            else:
                level = "kritisch" if days < 7 else "warnung" if days < 21 else "good"
                ico, order = ("lock" if level == "good" else "alert"), days
                text = "abgelaufen" if days < 0 else f"noch {days} {'Tag' if days == 1 else 'Tage'}"
            rows.append((order, domain, h["name"], until, level, ico, text, site["https"]))
    if not rows:
        return "<p class=muted>Noch keine nginx-Sites gemeldet.</p>"
    body = "".join(
        f"<tr><td><a href='{'https' if https else 'http'}://{escape(d)}' rel=noreferrer>{escape(d)}</a></td>"
        f"<td><a href='host?{quote(host)}'>{escape(host)}</a></td><td>{until}</td>"
        f"<td><span class='ssl {level}'>{icon(ico, 16)}{text}</span></td></tr>"
        for _, d, host, until, level, ico, text, https in sorted(rows))
    return f"<div class=tab><table><tr><th>Website</th><th>Host</th><th>SSL gültig bis</th><th>Status</th></tr>{body}</table></div>"


class App:
    def __init__(self, store, token, max_age_h=26, analyst=None):
        self.store, self.token, self.max_age_h, self.analyst = store, token, max_age_h, analyst

    def page(self, title, body, here="", refresh=300):
        nav = "".join(f"<a href='{u}'{' class=on' if u == here else ''}>{icon(i, 18)}{t}</a>" for u, i, t in (
            ("./", "server", "Übersicht"), ("schwachstellen", "shield", "Schwachstellen"), ("netz", "wifi", "Netzwerk")))
        return (f"<!doctype html><html lang=de><meta charset=utf-8><meta name=robots content='noindex,nofollow,noarchive,nosnippet'><meta name=viewport content='width=device-width'>"
                f"<meta http-equiv=refresh content={refresh}><title>{escape(title)} · polymon</title><style>{CSS}</style>"
                f"<header><b>{icon('pm2', 26)}polymon</b>{nav}</header><main>{body}</main></html>")

    def warns(self, h, now):
        return inventory.warnings(h["state"], now, h["last_seen"], self.max_age_h)

    def levels(self, hosts, now):
        out = {}
        for h in hosts:
            w = self.warns(h, now)
            out[h["name"]] = w[0][0] if w else ""  # kritische stehen vorn
        return out

    def analysis(self, now):
        a = self.store.get_meta("analyse") or {}
        note = f"Claude, {ago(a['ts'], now)}" if a.get("ts") else ""
        if a.get("themen"):
            body = "<dl>" + "".join(
                f"<div><dt>{icon(ic, 16)}{label}</dt><dd>{escape(a['themen'][key])}</dd></div>"
                for key, label, ic, _ in TOPICS if a["themen"].get(key)) + "</dl>"
        else:
            if a.get("text"):  # Analyse aus einer älteren Version
                text = a["text"]
            elif self.analyst:
                text = "Noch keine Analyse. Beim Klick geht der Stand aller Hosts an die Claude API."
            else:
                text = "Für die Analyse muss ANTHROPIC_API_KEY gesetzt sein."
            body = f"<p>{escape(text)}</p>"
        if self.analyst and self.analyst.running:
            button = f"<p class=pill>{icon('clock', 15)}Claude schaut sich alles an …</p>"
        else:
            button = (f"<form method=post action=analyse><button>{icon('spark', 17)}Neu analysieren</button></form>"
                      if self.analyst else "")
        if a.get("fehler"):
            note += f"{' · ' if note else ''}letzter Versuch fehlgeschlagen: {a['fehler']}"
        return (f"<div class='card ai'>{icon('spark', 30)}<div><h3>Worauf du achten solltest</h3>"
                f"{body}<span class=muted>{escape(note)}</span>{button}</div></div>")

    def host_card(self, h, w, now):
        sy = data(h, "system")
        sub = " · ".join(x for x in (", ".join(host_ips(h)), sy.get("Modell", {}).get("Wert", "")) if x and x != "?")
        upd = data(h, "updates").get("Updates offen", {}).get("Wert", "")
        upd = f"<span class=pill>{icon('update', 15)}{escape(upd)} Updates</span>" if upd not in ("", "0") else ""
        return (f"<div class=card><div class=top><span class=badge>{icon(host_icon(h), 24)}</span><div>"
                f"<h3><a href='host?{quote(h['name'])}'>{escape(h['name'])}</a></h3><div class=muted>{escape(sub)}</div></div>"
                f"</div>"
                f"{gauges(h)}{app_pills(h)}{warn_list(w)}{'<p></p>' + upd if upd else ''}"
                f"<div class='muted seen'>{icon('clock', 14)}Letzte Inventur: {when(h['last_seen'])} · {ago(h['last_seen'], now)}</div></div>")

    def overview(self):
        now, hosts = time.time(), self.store.hosts()
        if not hosts:
            return self.page("Übersicht", "<h1>Noch keine Inventur</h1><p>Sobald ein Host netinventory.sh "
                             "mit PUSH_URL und PUSH_TOKEN ausführt, erscheint er hier.</p>", "./")
        items = [(h, self.warns(h, now)) for h in hosts]
        items.sort(key=lambda x: (not any(w[0] == "kritisch" for w in x[1]), not x[1]))
        fine = sum(not w for _, w in items)
        crit = sum(l == "kritisch" for _, w in items for l, _ in w)
        warn = sum(len(w) for _, w in items) - crit
        apps = sum(v["Zustand"] == "läuft" for h in hosts for c in ("docker", "podman", "pm2") for v in data(h, c).values())
        sev = [v["Schwere"] for h in hosts for v in data(h, "schwachstellen").values()]
        upd = sum(int(u) for h in hosts if (u := data(h, "updates").get("Updates offen", {}).get("Wert", "")).isdigit())
        title = "Alles läuft rund" if fine == len(hosts) else (
            f"{len(hosts) - fine} von {len(hosts)} Hosts {'braucht' if len(hosts) - fine == 1 else 'brauchen'} Aufmerksamkeit")
        hero = (f"<div class=hero><div class=card>"
                f"{ring(100 * fine / len(hosts), 'ohne Hinweise', 118, f'{fine}/{len(hosts)}', 'kritisch' if crit else 'good' if fine == len(hosts) else 'warnung')}"
                f"<div><h1>{title}</h1><p class=muted>{crit} kritisch, {warn} {'Warnung' if warn == 1 else 'Warnungen'}</p></div></div>"
                f"{self.analysis(now)}</div>")
        tiles = "".join(f"<div class='card tile'><span class=badge>{icon(i, 24)}</span><div><strong>{n}</strong>"
                        f"<span class=muted>{t}</span></div></div>" for i, n, t in (
                            ("server", len(hosts), "Hosts"), ("docker", apps, "Apps laufen"),
                            ("shield", sev.count("kritisch") + sev.count("hoch"), "kritische und hohe Schwachstellen"),
                            ("update", upd, "Updates offen")))
        today = dt.datetime.fromtimestamp(now, TZ).date()
        days = [today - dt.timedelta(days=i) for i in range(13, -1, -1)]
        seen = [dt.datetime.fromtimestamp(t, TZ).date() for t in self.store.change_times(now - 15 * 86400)]
        bars = day_bars([(d.strftime("%d.%m."), seen.count(d)) for d in days])
        return self.page("Übersicht", (
            f"{hero}<div class=tiles>{tiles}</div>{heading('globe', 'Netzkarte')}<div class=card>"
            f"{network_map(hosts, self.levels(hosts, now))}</div>{heading('server', 'Hosts')}<div class=grid>"
            f"{''.join(self.host_card(h, w, now) for h, w in items)}</div>"
            f"{heading('lock', 'Websites')}{website_table(hosts, now)}<p></p><div class=two>"
            f"<div class=card>{heading('shield', 'Schwachstellen je App')}{vuln_bars(hosts)}</div>"
            f"<div class=card>{heading('move', 'Änderungen pro Tag')}{bars}</div></div>"
            f"{heading('clock', 'Letzte Änderungen')}<div class=card>{timeline(self.store.changes(limit=25))}</div>"), "./",
            3 if self.analyst and self.analyst.running else 300)

    def host(self, name):
        h = next((x for x in self.store.hosts() if x["name"] == name), None)
        if not h:
            return None
        now = time.time()
        body = (f"<div class=two style='margin-top:8px'><div class=card><div class=top><span class=badge>{icon(host_icon(h), 26)}</span>"
                f"<div><h1>{escape(name)}</h1><span class=muted>{when(h['last_seen'])} · <a href='roh?{quote(name)}'>Rohdaten</a>"
                f"</span></div></div>{gauges(h)}{app_pills(h)}</div><div class=card><h3>Hinweise</h3>{warn_list(self.warns(h, now))}</div></div>"
                f"{heading('clock', 'Änderungen')}<div class=card>{timeline(self.store.changes(name, 15), False)}</div>")
        for cat, label in LABELS.items():
            st = h["state"].get(cat)
            if not st or not st["data"] or cat.startswith("unifi"):  # eigene Seite
                continue
            title = {"dienste": "Laufende Dienste", "fehler": "Fehlgeschlagene Dienste", "ports": "Offene Ports",
                     "netz": "IP-Adressen", "zertifikate": "Zertifikate",
                     "schwachstellen": "Schwachstellen", "audit": "Prüfung mit npm audit"}.get(cat, label)
            body += heading(CAT_ICON[cat], title, "" if st["ts"] == h["last_seen"] else f"Stand {when(st['ts'])}")
            if cat in ("dienste", "fehler"):
                bad = " bad" if cat == "fehler" else ""
                body += "<div class='card pills'>" + "".join(
                    f"<span class='pill{bad}'>{icon(CAT_ICON[cat], 15)}{escape(x)}</span>" for x in sorted(st["data"])) + "</div>"
            else:
                cols = [k for k in next(iter(st["data"].values())) if k not in ("Status", "App", "zuletzt")]
                body += table(["Name"] + cols, [[k] + [v.get(c, "") for c in cols] for k, v in st["data"].items()])
        return self.page(name, body)

    def vulnerabilities(self):
        order, hosts = list(inventory.SEVERITY.values()), self.store.hosts()
        rows, skipped = [], []
        for h in hosts:
            for a, v in data(h, "audit").items():
                if v["Ergebnis"] != "geprüft":
                    skipped.append([h["name"], a, v["Ergebnis"], v["Ordner"]])
            for k, v in data(h, "schwachstellen").items():
                rows.append([v["Schwere"], h["name"], v["App"], k[len(v["App"]) + 2:], v["Hinweis"], v["Behebung"], v["Link"]])
        rows.sort(key=lambda r: (order.index(r[0]) if r[0] in order else 9, r[1:4]))
        body = (f"<h1>{len(rows)} verwundbare Pakete</h1><p class=muted>pm2-Projekte laut npm audit, ohne devDependencies.</p>"
                f"<div class=card>{vuln_bars(hosts)}</div>{heading('shield', 'Pakete')}"
                + table(["Schwere", "Host", "App", "Paket", "Hinweis", "Behebung", "Details"], rows))
        if skipped:
            body += heading("alert", "Nicht geprüft") + table(["Host", "App", "Grund", "Ordner"], skipped)
        return self.page("Schwachstellen", body, "schwachstellen")

    def network(self):
        now, hosts = time.time(), self.store.hosts()
        body = "<h1>Netzwerk</h1><p class=muted>Gestrichelt ist Funk, durchgezogen Kabel.</p>"
        if hosts:
            body += f"<div class=card>{network_map(hosts, self.levels(hosts, now))}</div>"
        found = False
        for h in hosts:
            dev, cli = h["state"].get("unifi_geraete"), h["state"].get("unifi_clients")
            if not dev and not cli:
                continue
            found = True
            cols = ["Name", "Modell", "IP", "Zustand", "Uplink", "Clients"]
            body += heading("router", "UniFi-Geräte", f"von {h['name']}, Stand {when((dev or cli)['ts'])}")
            body += table(cols, [[v[c] for c in cols] for v in dev["data"].values()] if dev else [])
            groups = {}
            for v in (cli["data"].values() if cli else []):
                if v["online"]:
                    groups.setdefault(re.sub(r":Port.*", "", v["an"]), []).append(v)
            for ap, vs in sorted(groups.items()):
                body += heading("wifi", f"An {ap}", str(len(vs))) + table(
                    ["Name", "IP", "Hersteller", "Anschluss"],
                    [[v["Name"], v["IP"], v["Hersteller"],
                      (v["an"].split(":")[-1] + " (Kabel)") if v["Kabel"] else v["Funk"]]
                     for v in sorted(vs, key=lambda v: v["Name"].lower())])
        if not found:
            body += "<p>Noch keine UniFi-Daten. Auf einem Host muss UNIFI_API_KEY für netinventory.sh gesetzt sein.</p>"
        return self.page("Netzwerk", body, "netz")

    def status(self):
        now = time.time()
        return [{"host": h["name"], "letzte_inventur": when(h["last_seen"]),
                 "warnungen": [{"stufe": a, "text": b} for a, b in self.warns(h, now)]} for h in self.store.hosts()]


def make_server(app, bind, port):
    class Handler(BaseHTTPRequestHandler):
        server_version, sys_version, timeout = "polymon", "", 30

        def send(self, code, body, ctype="text/html"):
            data = body.encode()
            self.send_response(code)
            for k, v in (("Content-Type", ctype + "; charset=utf-8"), ("Content-Length", str(len(data))),
                         ("Cache-Control", "no-store"), ("X-Content-Type-Options", "nosniff"),
                         ("Referrer-Policy", "no-referrer"), ("X-Robots-Tag", "noindex, nofollow, noarchive, nosnippet"),
                         ("Content-Security-Policy", "default-src 'none'; style-src 'unsafe-inline'; form-action 'self'; frame-ancestors 'none'")):
                self.send_header(k, v)
            self.end_headers()
            if self.command != "HEAD":
                self.wfile.write(data)

        def do_GET(self):
            u = urlsplit(self.path)
            q = unquote(u.query)
            if u.path == "/":
                return self.send(200, app.overview())
            if u.path == "/netz":
                return self.send(200, app.network())
            if u.path == "/schwachstellen":
                return self.send(200, app.vulnerabilities())
            if u.path == "/healthz":
                return self.send(200, "ok\n", "text/plain")
            if u.path == "/api/status":
                return self.send(200, json.dumps(app.status(), ensure_ascii=False), "application/json")
            body = app.host(q) if u.path == "/host" else None
            if body:
                return self.send(200, body)
            raw = app.store.raw(q) if u.path == "/roh" else None
            if raw:
                return self.send(200, raw, "text/plain")
            self.send(404, "Nicht gefunden\n", "text/plain")

        do_HEAD = do_GET

        def do_POST(self):
            self.close_connection = True
            no = lambda code, msg: self.send(code, msg + "\n", "text/plain")
            if urlsplit(self.path).path == "/analyse":
                # Nur der Knopf im Dashboard, keine fremde Seite: jeder Aufruf kostet Geld.
                if self.headers.get("Sec-Fetch-Site") != "same-origin":
                    return no(403, "Bitte den Knopf im Dashboard benutzen")
                if not app.analyst:
                    return no(404, "ANTHROPIC_API_KEY ist nicht gesetzt")
                app.analyst.start()
                self.send_response(303)
                self.send_header("Location", "./")
                self.send_header("Content-Length", "0")
                return self.end_headers()
            if urlsplit(self.path).path != "/api/inventory":
                return no(404, "Nicht gefunden")
            auth = self.headers.get("Authorization", "")
            if not hmac.compare_digest(auth.encode(), f"Bearer {app.token}".encode()):
                return no(401, "Token fehlt oder ist falsch")
            try:
                size = int(self.headers.get("Content-Length", ""))
            except ValueError:
                return no(411, "Content-Length fehlt")
            if not 0 < size <= MAX_BODY:
                return no(413, "Inventur leer oder zu groß")
            text = self.rfile.read(size).decode("utf-8", "replace").replace("\r\n", "\n")
            host = inventory.hostname(text)
            if not host or not HOST.fullmatch(host) or not inventory.sections(text).get("System"):
                return no(400, "Das ist keine Inventur von netinventory.sh")
            if self.headers.get("X-Host", host) != host:
                return no(400, "X-Host passt nicht zur Inventur")
            host, changes = app.store.add(host, text, time.time())
            self.send(200, json.dumps({"host": host, "aenderungen": len(changes)}) + "\n", "application/json")

    return ThreadingHTTPServer((bind, port), Handler)
