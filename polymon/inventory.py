"""Inventur-Markdown lesen, mit dem letzten Stand abgleichen, Warnungen ableiten.

Jede Kategorie ist ein dict {Schlüssel: {Feld: Wert}} oder None. None heißt
"konnte nicht gelesen werden": dann bleibt der letzte bekannte Stand stehen,
damit fehlende Rechte nicht wie verschwundene Dienste aussehen.
"""
import datetime as dt
import ipaddress
import re

SECTION = re.compile(r"^## (.+?)\n\n```\n(.*?)^```$", re.M | re.S)
MAC = re.compile(r"^[0-9a-f]{2}(:[0-9a-f]{2}){5}$", re.I)

LABELS = {
    "system": "System", "netz": "IP-Adresse", "docker": "Docker", "podman": "Podman",
    "pm2": "pm2", "audit": "npm audit", "schwachstellen": "Schwachstelle", "ports": "Port", "dienste": "Dienst", "fehler": "Fehlgeschlagener Dienst",
    "nginx": "nginx", "zertifikate": "Zertifikat", "updates": "Updates",
    "unifi_geraete": "UniFi-Gerät", "unifi_clients": "Netzwerk-Client",
}
# Nur diese Felder ergeben eine Änderung; alles andere (Laufzeit, RAM ...) schwankt ständig.
DIFF_FIELDS = {
    "system": ["Wert"], "netz": ["Adresse"], "docker": ["Image", "Zustand", "Ports"],
    "podman": ["Image", "Zustand", "Ports"], "pm2": ["Zustand", "Ports", "Ordner"],
    "schwachstellen": ["Schwere", "Hinweis"], "ports": ["Reichweite", "Prozess"], "dienste": [], "fehler": [],
    "nginx": ["Zertifikat", "Ziele"], "zertifikate": ["Domains"],
    "unifi_geraete": ["Name", "IP", "Zustand", "Uplink"],
}
SYSTEM_DIFF = ("Modell", "OS", "Kernel")
# Ohne root sind diese Kategorien nur teilweise sichtbar.
NEEDS_ROOT = ("podman", "pm2", "audit", "schwachstellen")
SEVERITY = {"critical": "kritisch", "high": "hoch", "moderate": "mittel", "low": "niedrig", "info": "Info"}
# Dienste, die nur kurz oder pro Anmeldung laufen.
TRANSIENT = re.compile(r"^(user@|getty@|serial-getty@|session-|packagekit$|fwupd|apt-|man-db$|"
                       r"systemd-(hostnamed|timedated|localed)$|motd-news$|certbot$|"
                       r"unattended-upgrades-|NetworkManager-dispatcher$|dpkg-db-backup$|logrotate$)")
VIRTUAL_IF = re.compile(r"^(docker|br-|veth|virbr|podman|cni|tun|flannel)")
MEDIA_SUFFIX = re.compile(r"@.*$")


def hostname(text):
    m = re.match(r"\s*# (\S+)\s*$", text.split("\n", 1)[0])
    return m.group(1) if m else None


def machine_id(text):
    m = re.search(r"^Erstellt: .*Kennung: ([0-9a-f]{8,64})\b", text, re.M)
    return m.group(1) if m else None


def public_ips(netz):
    """Öffentliche Adressen aus der Kategorie netz; private wechseln per DHCP."""
    ips = (a.split("/")[0] for v in (netz or {}).values() for a in v["Adresse"].split(", "))
    return {i for i in ips if ipaddress.ip_address(i).is_global}


def created(text):
    m = re.search(r"^Erstellt: (\d{4}-\d\d-\d\d \d\d:\d\d)", text, re.M)
    return dt.datetime.strptime(m.group(1), "%Y-%m-%d %H:%M") if m else None


def sections(text):
    out = {}
    for title, body in SECTION.findall(text):
        out[re.split(r"\s+[-(/]", title)[0].strip()] = body.strip("\n").splitlines()
    return out


def _csv(s):
    return [x.strip() for x in s.split(",") if x.strip()]


def _container_state(status):
    if status.startswith("Up"):
        return "ungesund" if "(unhealthy)" in status else "läuft"
    if re.match(r"Exited \(0\)", status):
        return "beendet"
    return {"Exited": "abgestürzt", "Restarting": "startet neu", "Created": "angelegt",
            "Paused": "pausiert", "Dead": "abgestürzt"}.get(status.split(" ")[0], status or "?")


def _containers(lines, denied):
    if lines is None or any(l.startswith(denied) for l in lines):
        return None
    out, owner = {}, ""
    for l in lines:
        m = re.match(r"\[Podman von (.+)\]$", l)
        if m:
            owner = m.group(1) + "/"
            continue
        p = [x.strip() for x in l.split(" | ")]
        if len(p) < 3:
            m = re.match(r"(uosserver\S*)\.service: (\w+)", l)
            if m:
                out[m.group(1)] = {"Image": "systemd-Dienst", "Status": m.group(2), "Ports": "",
                                   "Zustand": "läuft" if m.group(2) == "active" else m.group(2)}
            continue
        out[owner + p[0]] = {"Image": p[1], "Status": p[2], "Zustand": _container_state(p[2]),
                             "Ports": p[3].rstrip("| ") if len(p) > 3 else ""}
    return out


def _pm2(lines):
    if lines is None:
        return None
    out, owner = {}, "?"
    for l in lines:
        m = re.match(r"\[pm2 von (.+)\]$", l)
        if m:
            owner = m.group(1)
            continue
        if l.startswith("(pm2 nicht lesbar") or "(nur gespeichert" in l:
            return None
        m = re.match(r"(.{20,}?) (\S.*?)\s+up=(\S+)\s+(\d+MB)\s+restarts=(\S+)\s+ports=(\S+)\s+cwd=(.*)$", l)
        if m:
            name, state, up, mem, restarts, ports, cwd = m.groups()
            key = base = f"{owner}/{name.strip()}"
            n = 2
            while key in out:  # Cluster-Modus: mehrere Prozesse mit gleichem Namen
                key, n = f"{base} #{n}", n + 1
            if state == "stopped" and name.strip() == "netinventory":
                state = "beendet"  # läuft nur kurz nach Zeitplan
            out[key] = {"Zustand": "läuft" if state == "online" else state, "Laufzeit": up, "RAM": mem,
                        "Neustarts": restarts, "Ports": "" if ports == "-" else ports, "Ordner": cwd}
    return out


def _audit(lines):
    if lines is None:
        return None, None
    projects, vulns, app, path = {}, {}, None, None
    for l in lines:
        p = [x.strip() for x in l.split(" | ")]
        if l.startswith("[") and l.endswith("]") and len(p) == 3:
            app, path = p[0][1:], p[1]
            if app in projects:  # gleicher Name bei zwei Benutzern
                app = f"{app} ({path})"
            projects[app] = {"Ergebnis": p[2][:-1], "Ordner": path,
                             **{s: 0 for s in SEVERITY.values() if s != "Info"}}
        elif app and len(p) == 5:
            sev = SEVERITY.get(p[1], p[1])
            vulns[f"{app}: {p[0]}"] = {"Schwere": sev, "Hinweis": p[2], "Behebung": p[3],
                                      "Link": p[4], "App": app}
            if sev in projects[app]:
                projects[app][sev] += 1
    return projects, vulns


def _ports(lines):
    if not lines or any(l.startswith("(ss fehlt") for l in lines):
        return None
    out = {}
    for l in lines:
        m = re.match(r"(tcp|udp)\s+(LAN/ALLE|lokal)\s+(\d+)\s*(.*)$", l)
        if not m:
            continue
        proto, scope, port, proc = m.groups()
        if 32768 <= int(port) <= 60999 and (proto == "udp" or scope == "lokal"):
            continue  # vom Kernel zufällig vergeben
        e = out.setdefault(f"{proto}/{port}", {"Reichweite": scope, "Prozess": ""})
        if scope == "LAN/ALLE":
            e["Reichweite"] = scope
        e["Prozess"] = ", ".join(sorted(set(_csv(e["Prozess"])) | ({proc.strip()} - {""})))
    return out


def _nginx(lines):
    if not lines or any(l.startswith("(keine server") for l in lines):
        return None
    out, cur = {}, None
    for l in lines:
        m = re.match(r"(\S.*?)  \[(.*?)\]  cert=(\S+)  \((.*?)\)(?:  (.*))?$", l)
        if m:
            names, ports, cert, file, flags = m.groups()
            key = base = f"{names} [{ports}]"
            n = 2
            while key in out:
                key, n = f"{base} #{n}", n + 1
            cur = out[key] = {"Zertifikat": "" if cert == "-" else cert, "Ziele": "",
                              "Datei": file, "Hinweise": flags or ""}
        elif cur is not None and " -> " in l:
            t = re.sub(r"\s+", " ", l.strip())
            cur["Ziele"] += ("; " if cur["Ziele"] else "") + t
    return out


def _certs(lines):
    if lines is None or any("braucht root" in l for l in lines):
        return None
    out, cur = {}, None
    for l in lines:
        k, _, v = l.partition(": ")
        if k == "Certificate Name":
            cur = out[v.strip()] = {"Domains": "", "Ablauf": ""}
        elif cur is not None and k == "Domains":
            cur["Domains"] = " ".join(sorted(v.split()))
        elif cur is not None and k == "Expiry Date":
            cur["Ablauf"] = v[:10]
    return out


def _unifi(lines):
    devices, clients, mode = {}, {}, None
    for l in lines or []:
        if l.startswith("# "):
            mode = ("dev" if l.startswith("# Geräte") else "off" if "offline" in l
                    else "cli" if l.startswith("# Clients") else None)
            legacy = "Hersteller" in l or "Uplink" in l
            continue
        p = [x.strip() for x in l.split(" | ")]
        i = next((n for n, x in enumerate(p) if MAC.match(x)), None)
        if i is None or not mode:
            continue
        mac = p[i].lower()
        if mode == "dev":
            state = p[i + 1] if len(p) > i + 1 else "?"
            devices[mac] = {"Name": p[0], "Modell": p[1], "IP": p[2],
                            "Zustand": "online" if state.lower() == "online" else state,
                            "Uplink": p[i + 2] if len(p) > i + 2 else "",
                            "Clients": p[i + 3] if len(p) > i + 3 else ""}
        elif mode == "off":
            clients[mac] = {"Name": " | ".join(p[:i]), "online": False,
                            "zuletzt": p[i + 1] if len(p) > i + 1 else ""}
        elif legacy:
            p += [""] * (i + 5 - len(p))
            clients[mac] = {"Name": " | ".join(p[:i - 1]), "IP": p[i - 1], "Hersteller": p[i + 1],
                            "an": p[i + 2], "Funk": p[i + 3], "Kabel": p[i + 3] == "Kabel", "online": True}
        else:
            clients[mac] = {"Name": p[0], "IP": p[2], "Hersteller": "",
                            "an": p[i + 1] if len(p) > i + 1 else "?", "Funk": "",
                            "Kabel": p[1].upper() == "WIRED", "online": True}
    if not devices and not clients:
        return None, None
    return devices or None, clients or None


def parse(text):
    s = sections(text)
    res = dict.fromkeys(LABELS)
    if s.get("System"):
        res["system"] = {}
        for l in s["System"]:
            k, _, v = l.partition(":")
            if not v:
                continue
            key = f"Disk {v.split()[0]}" if k == "Disk" and v.split() else k
            res["system"][key] = {"Wert": re.sub(r"\s+", " ", v).strip()}
    if s.get("Netzwerk"):
        nets = {}
        for l in s["Netzwerk"]:
            if l.startswith(("Gateway", "---")):
                gw = re.match(r"Gateway:\s+(\S+ via \S+)", l)
                if gw and res["system"] is not None:
                    res["system"]["Gateway"] = {"Wert": gw.group(1)}
                break
            p = l.split()
            v4 = [x for x in p[2:] if re.match(r"\d+(\.\d+){3}/\d+$", x)]
            name = MEDIA_SUFFIX.sub("", p[0]) if p else ""
            if v4 and not VIRTUAL_IF.match(name):
                nets[name] = {"Adresse": ", ".join(v4)}
        res["netz"] = nets or None
    res["docker"] = _containers(s.get("Docker"), "(Docker installiert")
    res["podman"] = _containers(s.get("Podman"), "\0")
    res["pm2"] = _pm2(s.get("pm2"))
    res["audit"], res["schwachstellen"] = _audit(s.get("Schwachstellen"))
    res["ports"] = _ports(s.get("Offene Ports"))
    svc = dict(l.split(":", 1) for l in s.get("Dienste", []) if ":" in l)
    if svc.get("laufend", "").strip():
        res["dienste"] = {x: {} for x in _csv(svc["laufend"]) if not TRANSIENT.match(x)}
        res["fehler"] = {x: {} for x in _csv(svc.get("fehlgeschlagen", ""))}
    res["nginx"] = _nginx(s.get("nginx"))
    res["zertifikate"] = _certs(s.get("Zertifikate"))
    upd = {}
    for l in s.get("Updates und Sicherheit", []):
        if l.startswith("---"):
            break
        k, _, v = l.partition(":")
        if v:
            upd[k.strip()] = {"Wert": re.sub(r"\s+", " ", v).strip()}
    res["updates"] = upd or None
    res["unifi_geraete"], res["unifi_clients"] = _unifi(s.get("UniFi"))
    return res


def _change(cat, art, key, old="", new=""):
    return {"kategorie": cat, "art": art, "was": key, "alt": old, "neu": new}


def _diff_clients(old, new):
    """Funk-Clients wandern und schlafen ständig; gemeldet werden nur unbekannte
    Geräte und Änderungen an verkabelten."""
    out = []
    for mac, n in new.items():
        name = f"{n['Name']} ({mac})"
        o = old.get(mac)
        if o is None:
            out.append(_change("unifi_clients", "neu", name, "", n.get("an", "offline")))
        elif o.get("Kabel") and o["online"] and not n["online"]:
            out.append(_change("unifi_clients", "weg", name, o.get("an", ""), "offline"))
        elif n.get("Kabel") and not o["online"] and o.get("Kabel"):
            out.append(_change("unifi_clients", "neu", name, "offline", n["an"]))
        elif n.get("Kabel") and o.get("an") and o["an"] != n["an"]:
            out.append(_change("unifi_clients", "verschoben", name, o["an"], n["an"]))
    return out


DOMAIN = re.compile(r"(?=.*[a-z])[a-z0-9-]+(\.[a-z0-9-]+)+")


def websites(state):
    """Domains aus den nginx-Blöcken mit HTTPS-Status und Ablaufdatum des Zertifikats (ISO, sonst "")."""
    data = lambda c: (state.get(c) or {}).get("data") or {}
    certs, sites = data("zertifikate"), {}
    for key, v in data("nginx").items():
        m = re.match(r"(.*) \[(.*)\]( #\d+)?$", key)
        if not m:
            continue
        ssl = "(ssl)" in m[2]
        for name in m[1].lower().split():
            if not DOMAIN.fullmatch(name):  # _, localhost, IP-Adressen, Muster
                continue
            site = sites.setdefault(name, {"https": False, "cert": ""})
            if ssl:
                site["https"] = True
                site["cert"] = v.get("Zertifikat") or site["cert"]
    for name, site in sites.items():
        cert = certs.get(site["cert"])
        if not cert:
            wild = "*." + name.partition(".")[2]
            cert = next((c for c in certs.values() if {name, wild} & set(c["Domains"].split())), None)
        site["ablauf"] = cert["Ablauf"] if cert and site["https"] else ""
    for name in [n for n in sites if n.startswith("www.")]:
        if sites.get(name[4:]) == sites[name]:  # www.x und x zeigen dasselbe
            del sites[name]
    return sites


def merge(state, parsed, ts, root):
    """Neuen Stand in state übernehmen, Änderungen zurückgeben."""
    state, changes = dict(state), []
    for cat, new in parsed.items():
        prev = state.get(cat)
        if new is None or (cat in NEEDS_ROOT and prev and prev["root"] and not root):
            continue
        old = prev["data"] if prev else None
        if cat == "unifi_clients" and old is not None:
            full = {}
            for mac, n in new.items():
                full[mac] = {**old.get(mac, {}), **n}
            for mac, o in old.items():
                full.setdefault(mac, {**o, "online": False})
            changes += _diff_clients(old, full)
            new = full
        elif cat == "schwachstellen":
            # Nicht geprüfte Projekte behalten ihre Befunde, neue starten ohne Änderungsflut.
            failed = {a for a, v in parsed["audit"].items() if v["Ergebnis"] != "geprüft"}
            new = {**{k: v for k, v in (old or {}).items() if v["App"] in failed}, **new}
            if old is not None:
                fresh = parsed["audit"].keys() - known_apps
                old = {**old, **{k: v for k, v in new.items() if v["App"] in fresh}}
        elif cat == "audit":
            known_apps = {a for a, v in (old or {}).items() if v["Ergebnis"] == "geprüft" or v.get("zuletzt")}
            for a, v in new.items():
                if v["Ergebnis"] != "geprüft" and a in known_apps:
                    for f in ("kritisch", "hoch", "mittel", "niedrig"):
                        v[f] = old[a][f]
                    v["zuletzt"] = True
        elif cat == "ports" and old is not None:
            for k, n in new.items():  # ohne root fehlen Prozessnamen
                if not n["Prozess"] and k in old:
                    n["Prozess"] = old[k]["Prozess"]
        if old is not None and cat in DIFF_FIELDS:
            for k in new.keys() | old.keys():
                if cat == "system" and k not in SYSTEM_DIFF:
                    continue
                shown = k
                if cat == "unifi_geraete":
                    shown = f"{(new.get(k) or old.get(k))['Name']} ({k})"
                if k not in old:
                    changes.append(_change(cat, "neu", shown, "", _summary(cat, new[k])))
                elif k not in new:
                    changes.append(_change(cat, "weg", shown, _summary(cat, old[k]), ""))
                else:
                    for f in DIFF_FIELDS[cat]:
                        a, b = old[k].get(f, ""), new[k].get(f, "")
                        if a == b or (cat == "ports" and f == "Prozess" and not a) \
                                or (cat == "pm2" and f == "Ports" and not (a and b)):
                            continue
                        art = "verschoben" if f == "Uplink" else "geändert"
                        label = shown if f == "Wert" else f"{shown}: {f}"
                        changes.append(_change(cat, art, label, a, b))
        state[cat] = {"data": new, "ts": ts, "root": root}
    order = list(LABELS)
    changes.sort(key=lambda c: (order.index(c["kategorie"]), c["was"]))
    return state, changes


def _summary(cat, item):
    return " · ".join(str(item[f]) for f in DIFF_FIELDS.get(cat, []) if item.get(f))


def warnings(state, now, last_seen, max_age_h):
    """Liste (Stufe, Text); Stufe ist 'kritisch' oder 'warnung'."""
    out = []
    data = lambda c: (state.get(c) or {}).get("data") or {}
    age = (now - last_seen) / 3600
    if age > max_age_h:
        out.append(("kritisch", f"Seit {age / 24:.0f} Tagen keine Inventur" if age >= 48
                    else f"Seit {age:.0f} Stunden keine Inventur"))
    for k, v in data("system").items():
        m = re.search(r"(\d+)% belegt", v["Wert"])
        if k.startswith("Disk") and m and int(m.group(1)) >= 85:
            out.append(("kritisch" if int(m.group(1)) >= 95 else "warnung",
                        f"{k[5:]} ist zu {m.group(1)} % voll"))
        if k == "Temp":
            m = re.match(r"([\d.]+)", v["Wert"])
            if m and float(m.group(1)) >= 75:
                out.append(("warnung", f"Temperatur {m.group(1)} °C"))
            m = re.search(r"throttled=(0x[0-9a-fA-F]+)", v["Wert"])
            if m and int(m.group(1), 16):
                now_bits = int(m.group(1), 16) & 0xF
                out.append(("warnung", f"Pi {'drosselt gerade' if now_bits else 'wurde seit dem Start gedrosselt'}"
                            f" oder hatte Unterspannung ({m.group(1)})"))
    for cat in ("docker", "podman", "pm2"):
        for k, v in data(cat).items():
            if v["Zustand"] not in ("läuft", "beendet", "angelegt", "pausiert"):
                out.append(("kritisch", f"{LABELS[cat]} {k}: {v['Zustand']}"))
    for k, v in data("audit").items():
        parts = [f"{v[s]} {w}" for s, w in (("kritisch", "kritische"), ("hoch", "hohe")) if v[s]]
        if parts:
            out.append(("kritisch" if v["kritisch"] else "warnung", f"{k}: {', '.join(parts)} {'Schwachstelle' if v['kritisch'] + v['hoch'] == 1 else 'Schwachstellen'}"))
    for k in data("fehler"):
        out.append(("kritisch", f"Dienst {k} ist fehlgeschlagen"))
    today = dt.datetime.fromtimestamp(now, dt.timezone.utc).date()
    for k, v in data("zertifikate").items():
        try:
            days = (dt.date.fromisoformat(v["Ablauf"]) - today).days
        except ValueError:
            continue
        if days < 0:
            out.append(("kritisch", f"Zertifikat {k} ist abgelaufen"))
        elif days < 21:
            out.append(("kritisch" if days < 7 else "warnung", f"Zertifikat {k} läuft in {days} Tagen ab"))
    if data("updates").get("Neustart nötig", {}).get("Wert") == "ja":
        out.append(("warnung", "Neustart nötig"))
    for v in data("unifi_geraete").values():
        if v["Zustand"] != "online":
            out.append(("kritisch", f"UniFi-Gerät {v['Name']} ist nicht online"))
    return sorted(out, key=lambda w: w[0] != "kritisch")
