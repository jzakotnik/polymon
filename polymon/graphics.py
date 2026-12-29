"""Icons und Grafiken als Inline-SVG, ohne JavaScript und ohne externe Dateien."""
import ipaddress
import math
import re
from html import escape
from urllib.parse import quote

ICONS = {  # 24er-Raster, nur Konturen
    "globe": "M12 3a9 9 0 1 0 0 18 9 9 0 0 0 0-18M3 12h18M12 3c3 3 3.5 6 3.5 9s-.5 6-3.5 9c-3-3-3.5-6-3.5-9S9 6 12 3",
    "cloud": "M7 18a4 4 0 0 1-.5-8A6 6 0 0 1 18 9.5a4.3 4.3 0 0 1-.5 8.5z",
    "server": "M4 4h16v6H4zM4 14h16v6H4zM8 7h.01M8 17h.01M12 7h4M12 17h4",
    "chip": "M7 7h10v10H7zM10 10h4v4h-4zM9 3v4M15 3v4M9 17v4M15 17v4M3 9h4M3 15h4M17 9h4M17 15h4",
    "router": "M3 14h18v6H3zM7 17h.01M11 17h.01M17 14V9M13.5 6.5a5 5 0 0 1 7 0",
    "wifi": "M2 9a15 15 0 0 1 20 0M5 12.5a10.5 10.5 0 0 1 14 0M8.5 16a5.5 5.5 0 0 1 7 0M12 19.5h.01",
    "switch": "M2 8h20v8H2zM6 12h.01M10 12h.01M14 12h.01M18 12h.01",
    "docker": "M3 8l9-5 9 5v8l-9 5-9-5zM3 8l9 5 9-5M12 13v8",
    "pm2": "M12 3l8 4.5v9L12 21l-8-4.5v-9zM9 15V9l6 6V9",
    "shield": "M12 3l8 3v6c0 5-3.5 8-8 9-4.5-1-8-4-8-9V6zM12 8v4M12 15.5h.01",
    "alert": "M12 4l9 16H3zM12 10v4M12 17h.01",
    "check": "M5 12.5l4.5 4.5L19 7.5",
    "plus": "M12 5v14M5 12h14", "minus": "M5 12h14",
    "move": "M4 8h14M14 4l4 4-4 4M20 16H6M10 12l-4 4 4 4",
    "edit": "M4 20l1-4L16 5l3 3L8 19z",
    "spark": "M12 3l1.8 5.7L19.5 10.5l-5.7 1.8L12 18l-1.8-5.7L4.5 10.5l5.7-1.8zM19 16v4M17 18h4",
    "update": "M12 4v11M7.5 10.5L12 15l4.5-4.5M4 20h16",
    "lock": "M5 11h14v9H5zM8 11V8a4 4 0 0 1 8 0v3",
    "gear": "M12 8.5a3.5 3.5 0 1 0 0 7 3.5 3.5 0 0 0 0-7M12 2.5v3M12 18.5v3M2.5 12h3M18.5 12h3M5.3 5.3l2.1 2.1M16.6 16.6l2.1 2.1M18.7 5.3l-2.1 2.1M7.4 16.6l-2.1 2.1",
    "plug": "M9 3v5M15 3v5M6 8h12v3a6 6 0 0 1-12 0zM12 17v4",
    "temp": "M10 13.5V5a2 2 0 0 1 4 0v8.5a4 4 0 1 1-4 0",
    "phone": "M7 3h10v18H7zM11 18h2", "clock": "M12 3a9 9 0 1 0 0 18 9 9 0 0 0 0-18M12 7v5l3 2",
}
CAT_ICON = {"system": "server", "netz": "globe", "docker": "docker", "podman": "docker", "pm2": "pm2",
            "audit": "shield", "schwachstellen": "shield", "ports": "plug", "dienste": "gear", "fehler": "alert",
            "nginx": "globe", "zertifikate": "lock", "updates": "update", "unifi_geraete": "wifi",
            "unifi_clients": "phone"}
SEVERITIES = (("kritisch", "kritisch"), ("hoch", "hoch"), ("mittel", "mittel"), ("niedrig", "niedrig"))


def icon(name, size=20, extra=""):
    return (f"<svg class='i' {extra} width='{size}' height='{size}' viewBox='0 0 24 24' "
            f"aria-hidden='true'><path d='{ICONS[name]}'/></svg>")


def ring(pct, label, size=64, text=None, level=""):
    """Kreisanzeige 0-100 %; die Zahl steht immer in der Mitte."""
    r, p = 26, max(0, min(100, pct))
    c = 2 * math.pi * r
    return (f"<div class=ring><svg width='{size}' height='{size}' viewBox='0 0 64 64' role='img' "
            f"aria-label='{escape(label, True)} {escape(text or f'{pct:.0f} %', True)}'>"
            f"<circle class=bg cx=32 cy=32 r={r} /><circle class='fg {level}' cx=32 cy=32 r={r} "
            f"stroke-dasharray='{c * p / 100:.1f} {c:.1f}' transform='rotate(-90 32 32)'/>"
            f"<text x=32 y=37 text-anchor=middle>{escape(text or f'{pct:.0f}%')}</text></svg>"
            f"<span>{escape(label)}</span></div>")


def severity_bar(counts, scale):
    """Gestapelter Balken; scale ist die größte Summe aller Balken."""
    total = sum(counts.get(k, 0) for k, _ in SEVERITIES)
    if not total:
        return f"<div class=sev><span class=ok>{icon('check', 16)} keine bekannt</span></div>"
    parts = "".join(f"<i class='{k}' style='flex:{counts[k]}' title='{counts[k]} {n}'>{counts[k]}</i>"
                    for k, n in SEVERITIES if counts.get(k))
    return f"<div class=sev><div style='width:{max(12, 100 * total / scale):.0f}%'>{parts}</div></div>"


def severity_legend():
    return "<div class=legend>" + "".join(f"<span><i class='{k}'></i>{n}</span>" for k, n in SEVERITIES) + "</div>"


def day_bars(days):
    """Änderungen pro Tag: Liste (Beschriftung, Anzahl), älteste zuerst."""
    top, w, h = max([n for _, n in days] + [1]), 24, 84
    out = []
    for i, (label, n) in enumerate(days):
        x, bh = i * w, (max(3, n / top * h) if n else 0)
        out.append(f"<g><title>{escape(label)}: {n} Änderungen</title><rect x={x} y=0 width={w} height={h + 14} fill='transparent' />")
        if n:
            rad = min(4, bh)
            out.append(f"<path class=bar d='M{x + 4} {h + 14}v{-(bh - rad):.1f}q0 {-rad} {rad} {-rad}h{w - 8 - 2 * rad}"
                       f"q{rad} 0 {rad} {rad}v{bh - rad:.1f}z'/>")
            if n == top:
                out.append(f"<text x={x + w / 2} y={h + 14 - bh - 4:.1f} text-anchor=middle>{n}</text>")
        out.append("</g>")
    width = len(days) * w
    return (f"<svg class=days viewBox='0 -4 {width} {h + 36}' role=img aria-label='Änderungen pro Tag'>{''.join(out)}"
            f"<path class=axis d='M0 {h + 14.5}H{width}'/><text x=0 y={h + 30}>{escape(days[0][0])}</text>"
            f"<text x={width} y={h + 30} text-anchor=end>heute</text></svg>")


# ---------------------------------------------------------------- Netzkarte
def _private(ip):
    try:
        return ipaddress.ip_address(ip).is_private
    except ValueError:
        return True


def _data(h, cat):
    return (h["state"].get(cat) or {}).get("data") or {}


def host_ips(h):
    return [a.split("/")[0] for v in _data(h, "netz").values() for a in v["Adresse"].split(", ")]


def is_cloud(h):
    ips = host_ips(h)
    return bool(ips) and not any(_private(i) for i in ips)


def host_icon(h):
    model = _data(h, "system").get("Modell", {}).get("Wert", "")
    return "chip" if "Raspberry" in model else "cloud" if is_cloud(h) else "server"


def network_map(hosts, levels):
    """Baum von links nach rechts: Internet, Cloud-Server und Router, UniFi-Geräte und Hosts.
    Blätter stehen untereinander, so bleibt die Karte auch bei vielen Geräten schmal und lesbar.
    levels: {Hostname: 'kritisch' | 'warnung' | ''}"""
    nodes = {"net": dict(name="Internet", sub="", icon="globe", kids=[], level="", href="", dash=False)}

    def add(key, parent, **kw):
        nodes[key] = dict(kids=[], level="", href="", dash=False, **kw) if "level" not in kw else {
            "kids": [], "href": "", "dash": False, **kw}
        nodes[parent]["kids"].append(key)

    home = [h for h in hosts if not is_cloud(h)]
    for h in hosts:
        if is_cloud(h):
            add("h:" + h["name"], "net", name=h["name"], sub=host_ips(h)[0], icon="cloud",
                level=levels.get(h["name"], ""), href="host?" + quote(h["name"]))
    devices, clients = {}, {}
    for h in hosts:
        devices.update(_data(h, "unifi_geraete"))
        clients.update(_data(h, "unifi_clients"))
    if home or devices:
        gw = next((_data(h, "system")["Gateway"]["Wert"].split(" ")[0] for h in home
                   if "Gateway" in _data(h, "system")), "")
        add("gw", "net", name="Router", sub=gw, icon="router")
    by_name = {v["Name"]: m for m, v in devices.items()}
    count = {}
    for c in clients.values():
        if c["online"]:
            n = re.sub(r":Port.*", "", c.get("an", ""))
            count[n] = count.get(n, 0) + 1
    todo, placed = dict(devices), {None}
    while todo:
        ready = [m for m, v in todo.items()
                 if by_name.get(re.sub(r"(:\S+)? \(.*\)$", "", v["Uplink"])) in placed]
        for m in ready or list(todo):  # Rest ohne erkennbaren Uplink direkt an den Router
            v = todo.pop(m)
            up = by_name.get(re.sub(r"(:\S+)? \(.*\)$", "", v["Uplink"])) if ready else None
            n = count.get(v["Name"], 0)
            wired = v["Modell"].upper().startswith(("USW", "USF", "US"))
            add("d:" + m, "d:" + up if up else "gw", name=v["Name"], icon="switch" if wired else "wifi",
                sub=f"{n} {'Client' if n == 1 else 'Clients'}", dash="wireless" in v["Uplink"],
                level="" if v["Zustand"] == "online" else "kritisch")
            placed.add(m)
    for h in home:
        ips = set(host_ips(h))
        online = [c for c in clients.values() if c["online"]]
        c = next((c for c in online if c.get("IP") in ips), None) or next(
            (c for c in online if c["Name"].lower() == h["name"].lower()), None)  # UniFi kennt nicht jede IP
        mac = by_name.get(re.sub(r":Port.*", "", c["an"])) if c else None
        add("h:" + h["name"], "d:" + mac if mac else "gw", name=h["name"], icon=host_icon(h),
            sub=next(iter(ips), ""), level=levels.get(h["name"], ""), href="host?" + quote(h["name"]))
        nodes["h:" + h["name"]]["dash"] = bool(c and not c["Kabel"])

    W, H, GX, GY, cursor = 192, 52, 30, 10, 0

    def place(k, depth):
        nonlocal cursor
        n = nodes[k]
        n["x"] = depth * (W + GX)
        if n["kids"]:
            n["kids"].sort(key=lambda kid: not nodes[kid]["kids"])  # Zweige vor Einzelgeräten
            for kid in n["kids"]:
                place(kid, depth + 1)
            n["y"] = nodes[n["kids"][0]]["y"]
        else:
            n["y"] = cursor
            cursor += H + GY

    place("net", 0)
    width, height = max(n["x"] for n in nodes.values()) + W, max(cursor - GY, H)
    links = boxes = ""
    for n in nodes.values():
        for kid in n["kids"]:
            k = nodes[kid]
            x1, y1, x2, y2 = n["x"] + W, n["y"] + H / 2, k["x"], k["y"] + H / 2
            links += (f"<path class='link{' dash' if k['dash'] else ''}' "
                      f"d='M{x1:.0f} {y1:.0f}H{x1 + GX / 2:.0f}V{y2:.0f}H{x2:.0f}'/>")
        short = n["name"] if len(n["name"]) <= 18 else n["name"][:17] + "…"
        box = (f"<g class='node {n['level']}' transform='translate({n['x']:.0f} {n['y']})'>"
               f"<title>{escape(n['name'])} {escape(n['sub'])}</title><rect width={W} height={H} rx=12 />"
               f"<svg x=10 y=15 width=22 height=22 viewBox='0 0 24 24' class=i><path d='{ICONS[n['icon']]}'/></svg>"
               f"<text x=40 y={23 if n['sub'] else 31}>{escape(short)}</text>"
               f"<text class=sub x=40 y=41>{escape(n['sub'])}</text>"
               + (f"<circle class=dot cx={W - 11} cy=11 r=5 />" if n["href"] or n["level"] else "") + "</g>")
        boxes += f"<a href='{n['href']}'>{box}</a>" if n["href"] else box
    return (f"<div class=map><svg viewBox='-2 -2 {width + 4:.0f} {height + 4:.0f}' style='min-width:{width * .85:.0f}px;"
            f"max-width:{width + 4:.0f}px' role=img aria-label='Netzkarte'>{links}{boxes}</svg></div>")
