#!/usr/bin/env bash
# netinventory.sh  -  Inventur EINES Rechners (Raspberry Pi oder Server). Nur lesend:
# es wird nichts geändert. Gesendet wird nur, wenn PUSH_URL und PUSH_TOKEN gesetzt sind. Ausgabe: Markdown.
#
#   bash netinventory.sh | tee ~/inventory-$(hostname).md
#
# Mehr Details (Prozessnamen bei Ports, nginx, certbot, Cron von root, Podman anderer User)
# gibt es, wenn "sudo -n" ohne Passwort geht oder du als root startest:
#   sudo bash netinventory.sh | tee ~/inventory-$(hostname).md
#
# Optionale Umgebungsvariablen:
#   UNIFI_API_KEY=...            UniFi-Geräte und -Clients abfragen (nur auf dem Host mit UniFi nötig)
#   UNIFI_URL=https://127.0.0.1:11443   (Standard; bei UniFi OS Server)
#   LANSCAN=1                    zusätzlich das lokale Subnetz scannen (arp-scan oder nmap)
#   PUSH_URL=https://... PUSH_TOKEN=...   Ausgabe zusätzlich per HTTPS POST an einen Sammler schicken
#
#   AUDIT=0                      Schwachstellen-Prüfung der pm2-Projekte auslassen. Sonst schickt
#                                "npm audit" Paketnamen und Versionen an die npm-Registry.
#
# Beispiel mit UniFi:
#   UNIFI_API_KEY=xxxxxxxx bash netinventory.sh | tee ~/inventory-$(hostname).md

set -u
export LC_ALL=C
VERSION=2

have() { command -v "$1" >/dev/null 2>&1; }

# Unter Cron fehlt der Pfad von nvm: neueste installierte Node-Version ergänzen
NVMPATH='nb=$(ls -d "${HOME:-/root}"/.nvm/versions/node/*/bin 2>/dev/null | sort -V | tail -1)
[ -n "$nb" ] && PATH="$PATH:$nb"
'
eval "$NVMPATH"

SUDO=""; CAN_ROOT=0
if [ "$(id -u)" -eq 0 ]; then CAN_ROOT=1
elif have sudo && sudo -n true 2>/dev/null; then SUDO="sudo -n"; CAN_ROOT=1; fi

sec() { printf '\n## %s\n\n```\n' "$1"; }
endsec() { printf '```\n'; }

# Passwörter/Tokens in Cron-Zeilen, Befehlen usw. unkenntlich machen
mask() {
  sed -E -e 's/(authorization: *(bearer|basic) +)[^ ;"'"'"']+/\1***/Ig' \
         -e 's/((pass(word)?|passwd|pwd|token|secret|api[_-]?key|apikey)[A-Za-z0-9_]*[=:] *)("[^"]*"|'"'"'[^'"'"']*'"'"'|[^ ;"'"'"']+)/\1***/Ig' \
         -e 's/(--(pass(word)?|token|secret|api-?key) +)[^ ]+/\1***/Ig'
}

# Befehl als anderer Benutzer ausführen (braucht root oder sudo -n)
asuser() {
  local u=$1; shift
  local rt="/run/user/$(id -u "$u" 2>/dev/null)" home
  home=$(getent passwd "$u" | cut -d: -f6)
  # eigenes HOME (nvm, npm-Cache), aber keine Zugangsdaten weitergeben
  set -- env -u PUSH_TOKEN -u UNIFI_API_KEY HOME="$home" XDG_RUNTIME_DIR="$rt" "$@"
  if [ "$(id -u)" -eq 0 ]; then
    runuser -u "$u" -- "$@"
  elif [ -n "$SUDO" ]; then
    sudo -n -u "$u" "$@"
  else
    return 1
  fi
}

main() {
  echo "# $NAME"
  echo
  echo "Erstellt: $(date '+%Y-%m-%d %H:%M')  ·  netinventory v$VERSION  ·  Benutzer: $(id -un)  ·  root-Rechte: $([ $CAN_ROOT = 1 ] && echo ja || echo nein)${MID:+  ·  Kennung: $MID}"

  # ------------------------------------------------------------------ System
  sec "System"
  model=$(cat /proc/device-tree/model 2>/dev/null | tr -d '\0')
  [ -z "$model" ] && model=$(cat /sys/devices/virtual/dmi/id/product_name 2>/dev/null)
  [ -f /etc/os-release ] && . /etc/os-release
  echo "Host:    $(hostname)  ($(hostname -f 2>/dev/null))"
  echo "Modell:  ${model:-?}"
  echo "OS:      ${PRETTY_NAME:-?}"
  echo "Kernel:  $(uname -r) ($(uname -m))"
  echo "Uptime:  $(uptime -p 2>/dev/null)  (seit $(uptime -s 2>/dev/null))"
  echo "CPU:     $(nproc) Kerne, Load $(cut -d' ' -f1-3 /proc/loadavg)"
  free -h 2>/dev/null | awk 'NR==2{print "RAM:     "$2" gesamt, "$3" belegt, "$7" verfügbar"} NR==3{print "Swap:    "$2" gesamt, "$3" belegt"}'
  df -hP / /boot /boot/firmware 2>/dev/null | awk 'NR>1 && !seen[$6]++ {print "Disk:    "$6"  "$2" gesamt, "$5" belegt ("$3")"}'
  if have vcgencmd; then
    echo "Temp:    $(vcgencmd measure_temp 2>/dev/null | cut -d= -f2)   throttled=$(vcgencmd get_throttled 2>/dev/null | cut -d= -f2)  (0x0 = ok)"
  elif [ -r /sys/class/thermal/thermal_zone0/temp ]; then
    echo "Temp:    $(awk '{printf "%.1f C",$1/1000}' /sys/class/thermal/thermal_zone0/temp)"
  fi
  endsec

  # ------------------------------------------------------------------ Netzwerk
  sec "Netzwerk"
  ip -br -4 addr 2>/dev/null | awk '$1!="lo"'
  ip -br -6 addr 2>/dev/null | awk '$1!="lo" && $3 !~ /^fe80/' | head -4
  echo "Gateway: $(ip route 2>/dev/null | awk '/^default/{print $3" via "$5; exit}')"
  echo "DNS:     $(grep -h '^nameserver' /etc/resolv.conf 2>/dev/null | awk '{print $2}' | paste -sd' ')"
  for w in $(ls /sys/class/net 2>/dev/null | grep -E '^wl'); do
    echo "--- WLAN $w"
    iw dev "$w" link 2>/dev/null | grep -E 'Connected|SSID|freq|signal|bitrate' | sed 's/^\s*//'
  done
  echo "--- Nachbarn laut ARP (IP, MAC, Zustand)"
  ip -4 neigh 2>/dev/null | awk '$1 ~ /^(10|192\.168)\./ && $NF!="FAILED"{print $1, $5, $NF}' | sort -V | head -60
  endsec

  # ------------------------------------------------------------------ Docker
  sec "Docker"
  if have docker; then
    D="docker"; docker ps >/dev/null 2>&1 || D="$SUDO docker"
    if $D info >/dev/null 2>&1; then
      $D ps -a --format '{{.Names}} | {{.Image}} | {{.Status}} | {{.Ports}}' 2>&1 | head -60
      $D compose ls 2>/dev/null | head -10
    else
      echo "(Docker installiert, aber Daemon nicht erreichbar oder keine Rechte)"
    fi
  else
    echo "(kein Docker)"
  fi
  endsec

  # ------------------------------------------------------------------ Podman / UniFi OS Server
  sec "Podman / UniFi OS Server"
  found=0
  fmt='{{.Names}} | {{.Image}} | {{.Status}} | {{.Ports}}'
  if have podman; then
    me=$(id -un)
    for u in $(getent passwd | awk -F: '$3>=1000 && $3<60000{print $1}'); do
      [ "$u" = "$me" ] && continue
      out=$(cd / && asuser "$u" podman ps -a --format "$fmt" 2>/dev/null)
      [ -n "$out" ] && { echo "[Podman von $u]"; echo "$out"; found=1; }
    done
    out=$(podman ps -a --format "$fmt" 2>/dev/null)
    [ -n "$out" ] && { echo "[Podman von $me]"; echo "$out"; found=1; }
  fi
  for s in uosserver uosserver-updater; do
    if systemctl list-unit-files 2>/dev/null | grep -q "^$s\."; then
      echo "$s.service: $(systemctl is-active $s 2>/dev/null)"; found=1
    fi
  done
  have uosserver && { echo "UniFi OS Server Version: $(uosserver version 2>/dev/null | head -1)"; found=1; }
  [ $found = 0 ] && echo "(kein Podman / UniFi OS Server)"
  endsec

  # ------------------------------------------------------------------ pm2
  sec "pm2 (Node-Prozesse)"
  SSDATA=$($SUDO ss -H -tlnp 2>/dev/null)
  any=0
  AUDITLIST=$(mktemp)
  PM2PY=$(cat <<'PY'
import sys, os, json, re, time
raw = sys.stdin.read()
apps = None
i = raw.find('[')
if i >= 0:
    try: apps = json.loads(raw[i:])
    except Exception: apps = None
ports = {}
for line in os.environ.get('SSDATA', '').splitlines():
    p = line.split()
    if len(p) < 4: continue
    for m in re.finditer(r'pid=(\d+)', line):
        ports.setdefault(m.group(1), set()).add(p[3].replace('0.0.0.0', '*').replace('[::]', '*'))
def note(name, cwd):
    with open(os.environ['AUDITLIST'], 'a') as f:
        f.write(f"{os.environ['PMUSER']}\t{name}\t{cwd}\n")
if apps is not None:
    for a in apps:
        e = a.get('pm2_env', {})
        note(a.get('name', '?'), e.get('pm_cwd', ''))
        up = ''
        if e.get('pm_uptime') and e.get('status') == 'online':
            s = int(time.time() - e['pm_uptime'] / 1000)
            up = f"{s // 86400}d{(s % 86400) // 3600}h"
        mem = round(a.get('monit', {}).get('memory', 0) / 1048576)
        pt = ','.join(sorted(ports.get(str(a.get('pid')), []))) or '-'
        print(f"{a.get('name','?'):<20} {e.get('status','?'):<8} up={up or '-':<7} {mem}MB  restarts={e.get('restart_time','?')}  ports={pt}  cwd={e.get('pm_cwd','?')}")
else:
    d = os.path.join(sys.argv[1], 'dump.pm2')
    try:
        for a in json.load(open(d)):
            note(a.get('name', '?'), a.get('pm_cwd') or a.get('cwd', ''))
            print(f"{a.get('name','?'):<20} (nur gespeichert, Status unbekannt)  cwd={a.get('pm_cwd') or a.get('cwd','?')}")
    except Exception as ex:
        print(f"(pm2 nicht lesbar: {ex})")
PY
)
  # Homes aller Benutzer, auch ausserhalb von /home (z. B. eigene Dienst-Benutzer)
  for d in $({ getent passwd | awk -F: '$6!=""{print $6"/.pm2"}'; ls -d /home/*/.pm2 /root/.pm2; } 2>/dev/null | sed 's#//*#/#g' | sort -u); do
    [ -d "$d" ] || continue
    any=1
    u=$(stat -c %U "$d" 2>/dev/null)
    echo "[pm2 von $u]"
    json=""
    if [ "$u" = "$(id -un)" ] && have pm2; then
      json=$(PM2_HOME="$d" pm2 jlist 2>/dev/null)
    elif [ $CAN_ROOT = 1 ]; then
      json=$(cd / && asuser "$u" env PM2_HOME="$d" bash -lc "$NVMPATH pm2 jlist" 2>/dev/null)
    fi
    have python3 && AUDITLIST="$AUDITLIST" PMUSER="$u" SSDATA="$SSDATA" python3 -c "$PM2PY" "$d" <<<"$json"
  done
  [ $any = 0 ] && echo "(kein pm2)"
  endsec

  # ------------------------------------------------------------------ Schwachstellen
  if [ "${AUDIT:-1}" = 1 ] && [ -s "$AUDITLIST" ]; then
    sec "Schwachstellen (npm audit der pm2-Projekte, ohne devDependencies)"
    # Läuft als Besitzer des Projekts: Lockfile im Ordner oder darüber suchen, dann prüfen
    AUDITSH=$(cat <<'SH'
have() { command -v "$1" >/dev/null 2>&1; }
d=$1
while :; do
  for f in package-lock.json npm-shrinkwrap.json pnpm-lock.yaml yarn.lock; do
    [ -f "$d/$f" ] && break 2
  done
  f=""
  [ "$d" = / ] || [ "$d" = . ] || [ -z "$d" ] && break
  d=$(dirname "$d")
done
[ -n "$f" ] || d=$1
# Kein Node-Projekt (z. B. Python- oder Shell-Skript unter pm2): gar nicht erst auflisten
[ -z "$f" ] && [ -r "$1" ] && [ -x "$1" ] && [ ! -f "$1/package.json" ] && { echo skip; exit 0; }
printf '\n@@%s\t%s\n' "$d" "$f"
cd "$d" 2>/dev/null || exit 0
case $f in
  package-lock.json|npm-shrinkwrap.json) have npm && timeout 90 npm audit --json --omit=dev --package-lock-only 2>/dev/null </dev/null ;;
  pnpm-lock.yaml) have pnpm && timeout 90 pnpm audit --json --prod 2>/dev/null </dev/null ;;
esac
SH
)
    AUDITPY=$(cat <<'PY'
import json, sys
app, cwd, raw = sys.argv[1], sys.argv[2], sys.stdin.read()
head, _, body = raw.rpartition('\n@@')[2].partition('\n')
root, _, lock = head.partition('\t')
clean = lambda s: ' '.join(str(s).replace('|', '/').split())
def fail(msg):
    print(f"[{app} | {root or cwd} | nicht geprüft: {clean(msg)[:150]}]"); sys.exit()
if not raw: fail('keine Rechte')
if raw.strip() == 'skip': sys.exit()
if not lock: fail('keine Lock-Datei gefunden')
if lock == 'yarn.lock': fail('yarn wird nicht unterstützt')
try: d = json.loads(body[body.index('{'):])
except ValueError: fail('npm bzw. pnpm fehlt oder antwortet nicht')
rows = []
if isinstance(d.get('vulnerabilities'), dict):          # npm ab Version 7
    for name, v in d['vulnerabilities'].items():
        adv = [x for x in v.get('via', []) if isinstance(x, dict)]
        top = next((x for x in adv if x.get('severity') == v.get('severity')), adv[0] if adv else {})
        title = top.get('title') or 'über ' + ', '.join(x for x in v.get('via', []) if isinstance(x, str))
        if len(adv) > 1: title += f' (+{len(adv) - 1} weitere)'
        fix = v.get('fixAvailable')
        if isinstance(fix, dict):
            fix = f"{fix.get('name')} {fix.get('version')}" + (' (Major-Update)' if fix.get('isSemVerMajor') else '')
        else: fix = 'npm audit fix' if fix else 'noch keine'
        rows.append((name, v.get('severity', '?'), title, fix, top.get('url', '-')))
elif isinstance(d.get('advisories'), dict):              # pnpm und npm 6
    best = {}
    order = ['critical', 'high', 'moderate', 'low', 'info']
    rank = lambda a: order.index(a.get('severity')) if a.get('severity') in order else 9
    for a in sorted(d['advisories'].values(), key=rank):
        best.setdefault(a.get('module_name', '?'), []).append(a)
    for name, al in best.items():
        a, more = al[0], f' (+{len(al) - 1} weitere)' if len(al) > 1 else ''
        pv = a.get('patched_versions') or ''
        rows.append((name, a.get('severity', '?'), a.get('title', '?') + more,
                     'noch keine' if pv in ('', '<0.0.0') else pv, a.get('url', '-')))
else:
    e = d.get('error')
    fail((isinstance(e, dict) and (e.get('summary') or e.get('code') or e.get('detail'))) or d.get('message') or 'npm audit ohne Ergebnis, Registry erreichbar?')
print(f"[{app} | {root} | geprüft]")
for r in sorted(rows): print(' | '.join(clean(x) or '-' for x in r))
PY
)
    while IFS=$'\t' read -r u app cwd; do
      if [ "$u" = "$(id -un)" ]; then raw=$(bash -lc "$NVMPATH$AUDITSH" _ "$cwd" 2>/dev/null </dev/null)
      else raw=$(cd / && asuser "$u" bash -lc "$NVMPATH$AUDITSH" _ "$cwd" 2>/dev/null </dev/null); fi
      python3 -c "$AUDITPY" "$app" "$cwd" <<<"$raw"
    done < <(sort -u "$AUDITLIST")
    endsec
  fi
  rm -f "$AUDITLIST"

  # ------------------------------------------------------------------ Ports
  sec "Offene Ports (LISTEN)  -  LAN/ALLE = von aussen erreichbar, lokal = nur 127.0.0.1"
  if have ss; then
    $SUDO ss -H -tulnp 2>/dev/null | awk '{
      port=$5; sub(/.*:/,"",port); addr=$5; sub(/:[^:]*$/,"",addr);
      ex=(addr ~ /^(127\.|\[::1\])/) ? "lokal" : "LAN/ALLE";
      proc=""; if (match($0,/users:\(\("[^"]+"/)) proc=substr($0,RSTART+9,RLENGTH-10);
      printf "%-4s %-9s %-6s %s\n",$1,ex,port,proc }' | sort -u | sort -k3n
    [ $CAN_ROOT = 0 ] && echo "(ohne sudo fehlen oft die Prozessnamen)"
  else
    echo "(ss fehlt)"
  fi
  endsec

  # ------------------------------------------------------------------ Dienste
  sec "Dienste (systemd)"
  echo "laufend: $(systemctl list-units --type=service --state=running --no-legend --no-pager 2>/dev/null | awk '{print $1}' | sed 's/\.service$//' | paste -sd, )"
  echo "fehlgeschlagen: $(systemctl --failed --no-legend --no-pager 2>/dev/null | awk '{print $2}' | paste -sd, )"
  echo "Timer: $(systemctl list-timers --no-pager --no-legend 2>/dev/null | awk '{print $(NF-1)}' | sed 's/\.timer$//' | paste -sd, )"
  endsec

  # ------------------------------------------------------------------ Cron
  sec "Cron"
  echo "[crontab $(id -un)]"; crontab -l 2>/dev/null | grep -vE '^\s*(#|$)' || echo "(leer)"
  if [ -n "$SUDO" ]; then
    echo "[crontab root]"; $SUDO crontab -l -u root 2>/dev/null | grep -vE '^\s*(#|$)' || echo "(leer)"
  fi
  echo "[/etc/cron.d] $(ls /etc/cron.d 2>/dev/null | paste -sd,)"
  endsec

  # ------------------------------------------------------------------ nginx
  if have nginx || [ -d "${NGINX_DIR:-/etc/nginx}" ]; then
    sec "nginx (Sites: Namen, Ports, Ziele)"
    if have python3; then
      NGINX_DIR="${NGINX_DIR:-/etc/nginx}" python3 - <<'PY'
import glob, os, re
base = os.environ.get('NGINX_DIR', '/etc/nginx')
files = [base + '/nginx.conf'] + sorted(glob.glob(base + '/conf.d/*.conf')) + sorted(glob.glob(base + '/sites-enabled/*'))
tok = re.compile(r'"[^"]*"|\'[^\']*\'|[{};]|[^\s{};]+')
seen, servers = set(), []
for f in files:
    real = os.path.realpath(f)
    if real in seen or not os.path.isfile(real): continue
    seen.add(real)
    try: txt = open(real).read()
    except Exception as e:
        print(f"# {f}: {e}"); continue
    txt = re.sub(r'(?m)(^|\s)#.*$', '', txt)
    stack, cur, srv, loc = [], [], None, None
    for t in tok.findall(txt):
        if t == ';':
            if cur and srv is not None:
                tgt = loc if loc is not None else srv
                tgt['d'].setdefault(cur[0], []).append([x.strip('"\'') for x in cur[1:]])
            cur = []
        elif t == '{':
            name = cur[0] if cur else ''
            stack.append(name)
            if name == 'server':
                srv = {'file': os.path.basename(f), 'd': {}, 'locs': []}
            elif name == 'location' and srv is not None:
                loc = {'path': ' '.join(cur[1:]), 'd': {}}
                srv['locs'].append(loc)
            cur = []
        elif t == '}':
            n = stack.pop() if stack else ''
            if n == 'location': loc = None
            if n == 'server' and srv is not None:
                servers.append(srv); srv = None
            cur = []
        else:
            cur.append(t)

def flat(d, k): return [x for a in d.get(k, []) for x in a]
def first(d, k):
    v = d.get(k, [])
    return ' '.join(v[0]) if v else ''
def target(d):
    for k in ('proxy_pass', 'return', 'alias', 'root', 'fastcgi_pass'):
        if k in d: return ('static ' if k in ('root', 'alias') else k + ' ') + first(d, k)
    return ''

for s in sorted(servers, key=lambda s: ' '.join(flat(s['d'], 'server_name'))):
    d = s['d']
    names = ' '.join(flat(d, 'server_name')) or '_'
    ports, v6, flags = {}, set(), []
    for a in d.get('listen', []):
        port = a[0].rsplit(':', 1)[-1] if ':' in a[0] else a[0]
        fl = [w for w in a[1:] if w in ('ssl', 'default_server', 'http2')]
        ports[port] = ports.get(port, set()) | set(fl)
        if a[0].startswith('[::]'): v6.add(port)
        if 'default_server' in a and ('default_server:' + port) not in flags: flags.append('default_server:' + port)
    lst = ','.join(p + ('(ssl)' if 'ssl' in f else '') for p, f in sorted(ports.items()))
    cert = first(d, 'ssl_certificate')
    cert = os.path.basename(os.path.dirname(cert)) if cert else ''
    miss6 = [p for p in ports if p not in v6]
    if miss6: flags.append('IPv6 fehlt auf ' + ','.join(sorted(miss6)))
    if 'ssl_reject_handshake' in d: flags.append('ssl_reject_handshake')
    if 'client_max_body_size' in d: flags.append('max_body=' + first(d, 'client_max_body_size'))
    elif '443' in ports: flags.append('max_body=1m(Standard)')
    if any('auth_basic' in l['d'] for l in s['locs']) or 'auth_basic' in d: flags.append('basic-auth')
    print(f"{names}  [{lst}]  cert={cert or '-'}  ({s['file']})" + ('  ' + ' '.join(flags) if flags else ''))
    r = target(d)
    if r: print(f"     (server) -> {r}")
    for l in s['locs']:
        t = target(l['d'])
        if t or 'auth_basic' in l['d']:
            print(f"     {l['path']:<22} -> {t}{'  [basic-auth]' if 'auth_basic' in l['d'] else ''}")
if not servers: print('(keine server-Blöcke gefunden oder keine Leserechte)')
PY
    else
      grep -rhE '^\s*(server_name|listen|proxy_pass|root)\b' /etc/nginx/sites-enabled /etc/nginx/conf.d 2>/dev/null | head -80
    fi
    endsec

    sec "Zertifikate (certbot)"
    if have certbot; then
      out=$($SUDO certbot certificates 2>/dev/null | awk '/Certificate Name|Domains:|Expiry Date/' | sed 's/^\s*//')
      if [ -n "$out" ]; then echo "$out"
      else echo "(certbot certificates braucht root)  live: $(ls /etc/letsencrypt/live 2>/dev/null | grep -v README | paste -sd,)"; fi
    else
      echo "(kein certbot)"
    fi
    echo "certbot.timer: $(systemctl is-active certbot.timer 2>/dev/null)"
    endsec
  fi

  # ------------------------------------------------------------------ Projekte
  sec "Projekte (Ordner im Home und in /var/www)"
  for d in /home/*; do
    [ -d "$d" ] && echo "$(basename "$d"): $(ls -1 "$d" 2>/dev/null | head -40 | paste -sd' ')"
  done
  [ -d /var/www ] && echo "/var/www: $(ls -1 /var/www 2>/dev/null | paste -sd' ')"
  endsec

  # ------------------------------------------------------------------ Updates / Sicherheit
  sec "Updates und Sicherheit"
  have apt && echo "Updates offen: $(apt list --upgradable 2>/dev/null | grep -c upgradable)"
  [ -f /var/run/reboot-required ] && echo "Neustart nötig: ja"
  echo "unattended-upgrades: $(systemctl is-active unattended-upgrades 2>/dev/null)"
  echo "fail2ban: $(systemctl is-active fail2ban 2>/dev/null)   ufw: $($SUDO ufw status 2>/dev/null | head -1)"
  grep -hiE '^\s*(PasswordAuthentication|PermitRootLogin|Port)\s' /etc/ssh/sshd_config /etc/ssh/sshd_config.d/*.conf 2>/dev/null
  echo "--- letzte Logins"
  last -n 5 -w 2>/dev/null | head -6
  endsec

  # ------------------------------------------------------------------ UniFi
  if [ -n "${UNIFI_API_KEY:-}" ]; then
    sec "UniFi (Geräte und Clients per API)"
    if have python3; then
      UNIFI_URL="${UNIFI_URL:-https://127.0.0.1:11443}" python3 - <<'PY'
import json, os, ssl, sys, time, urllib.request, datetime
base = os.environ['UNIFI_URL'].rstrip('/')
key = os.environ['UNIFI_API_KEY']
ctx = ssl.create_default_context(); ctx.check_hostname = False; ctx.verify_mode = ssl.CERT_NONE
def get(path):
    rq = urllib.request.Request(base + path, headers={'X-API-KEY': key, 'Accept': 'application/json'})
    with urllib.request.urlopen(rq, timeout=20, context=ctx) as r:
        return json.load(r)
def age(ts):
    try: return datetime.datetime.fromtimestamp(int(ts)).strftime('%Y-%m-%d %H:%M')
    except Exception: return '-'

try:
    devs = get('/proxy/network/api/s/default/stat/device')['data']
    stas = get('/proxy/network/api/s/default/stat/sta')['data']
    mode = 'legacy'
except Exception as e1:
    mode = None
    err1 = e1

if mode == 'legacy':
    name_by_mac = {d.get('mac'): d.get('name') or d.get('model') for d in devs}
    print('# Geräte: Name | Modell | IP | MAC | Status | Uplink (Gerät:Port, Typ) | Clients')
    for d in sorted(devs, key=lambda x: x.get('name', '')):
        up = d.get('uplink') or {}
        upn = name_by_mac.get(up.get('uplink_mac'), up.get('uplink_mac', '-'))
        port = up.get('uplink_remote_port', '')
        print(f"{d.get('name','?')} | {d.get('model','?')} | {d.get('ip','-')} | {d.get('mac','-')} | "
              f"{'online' if d.get('state') == 1 else 'state=' + str(d.get('state'))} | "
              f"{upn}{(':' + str(port)) if port else ''} ({up.get('type','-')}) | {d.get('num_sta','-')}")
    print()
    print('# Clients online: Name | IP | MAC | Hersteller | verbunden mit | WLAN (SSID, Kanal, Signal) | Online seit')
    for c in sorted(stas, key=lambda x: (x.get('name') or x.get('hostname') or '~').lower()):
        nm = c.get('name') or c.get('hostname') or '(ohne Namen)'
        if c.get('is_wired'):
            via = f"{name_by_mac.get(c.get('sw_mac'), c.get('sw_mac','?'))}:Port{c.get('sw_port','?')}"
            wl = 'Kabel'
        else:
            via = name_by_mac.get(c.get('ap_mac'), c.get('ap_mac', '?'))
            wl = f"{c.get('essid','?')}, ch{c.get('channel','?')} ({c.get('radio','?')}), {c.get('signal', c.get('rssi','?'))} dBm"
        up = int(time.time()) - int(c.get('first_seen', time.time())) if False else c.get('uptime', 0)
        print(f"{nm} | {c.get('ip','-')} | {c.get('mac','-')} | {c.get('oui','-')} | {via} | {wl} | {up//86400}d{(up%86400)//3600}h")
    try:
        known = get('/proxy/network/api/s/default/rest/user')['data']
        online = {c.get('mac') for c in stas}
        off = [u for u in known if u.get('mac') not in online]
        print()
        print(f'# Bekannte Clients offline ({len(off)}): Name | MAC | zuletzt gesehen')
        for u in sorted(off, key=lambda x: -x.get('last_seen', 0))[:40]:
            print(f"{u.get('name') or u.get('hostname') or '(ohne Namen)'} | {u.get('mac','-')} | {age(u.get('last_seen'))}")
    except Exception:
        pass
else:
    try:
        sites = get('/proxy/network/integration/v1/sites')['data']
        sid = sites[0]['id']
        def paged(path):
            out, off = [], 0
            while True:
                r = get(f'{path}?limit=200&offset={off}')
                out += r.get('data', [])
                off += r.get('count', len(r.get('data', [])))
                if off >= r.get('totalCount', 0) or not r.get('data'): return out
        devs = paged(f'/proxy/network/integration/v1/sites/{sid}/devices')
        cls = paged(f'/proxy/network/integration/v1/sites/{sid}/clients')
        nid = {d['id']: d.get('name') for d in devs}
        print('# Geräte: Name | Modell | IP | MAC | Status')
        for d in devs:
            print(f"{d.get('name')} | {d.get('model')} | {d.get('ipAddress','-')} | {d.get('macAddress','-')} | {d.get('state')}")
        print()
        print('# Clients: Name | Typ | IP | MAC | verbunden mit | seit')
        for c in cls:
            print(f"{c.get('name') or '(ohne Namen)'} | {c.get('type')} | {c.get('ipAddress','-')} | {c.get('macAddress','-')} | "
                  f"{nid.get(c.get('uplinkDeviceId'), '?')} | {c.get('connectedAt','-')}")
        print('(Integration-API: ohne Signal/Kanal. Die ältere API war nicht erreichbar.)')
    except Exception as e2:
        print(f'UniFi-API nicht erreichbar: {err1} / {e2}')
        print('Prüfen: UNIFI_URL (UniFi OS Server meist https://127.0.0.1:11443) und API-Key.')
        print('Key anlegen: UniFi Network > Settings > Control Plane > Integrations > Create API Key.')
PY
    else
      echo "(python3 fehlt)"
    fi
    endsec
  fi

  # ------------------------------------------------------------------ LAN-Scan (optional)
  if [ "${LANSCAN:-0}" = 1 ]; then
    sec "LAN-Scan (IP, MAC, Hersteller)"
    net=$(ip -4 route 2>/dev/null | awk '/proto kernel/ && $1 ~ /^(192\.168|10\.)/ {print $1; exit}')
    if have arp-scan; then
      $SUDO arp-scan --localnet 2>/dev/null | awk -F'\t' 'NF>=3{print $1" | "$2" | "$3}' | sort -uV
    elif have nmap && [ -n "$net" ]; then
      $SUDO nmap -sn "$net" 2>/dev/null | awk '/Nmap scan report/{ip=$NF; gsub(/[()]/,"",ip)} /MAC Address/{print ip" | "$3" | "substr($0, index($0,$4))}'
    else
      echo "(weder arp-scan noch nmap installiert:  sudo apt install arp-scan)"
    fi
    endsec
  fi

  echo
  echo "_Ende der Inventur von $(hostname)._"
}

# Name im Dashboard und eine feste Kennung, falls zwei Rechner gleich heissen (nur ein Hash der machine-id)
NAME=$(printf '%s' "${INVENTORY_NAME:-$(hostname)}" | tr -c 'A-Za-z0-9._\n-' '-')
MID=""; [ -s /etc/machine-id ] && MID=$(sha256sum /etc/machine-id | cut -c1-16)

OUT=$(mktemp)
main 2>&1 | mask >"$OUT"
cat "$OUT"
if [ -n "${PUSH_URL:-}" ] && [ -n "${PUSH_TOKEN:-}" ]; then
  if curl -fsS --max-time 30 -X POST -H "Authorization: Bearer $PUSH_TOKEN" -H "Content-Type: text/markdown" \
       -H "X-Host: $NAME" --data-binary @"$OUT" "$PUSH_URL" >/dev/null; then
    echo "-> an Sammler gesendet" >&2
  else
    echo "-> Senden an den Sammler fehlgeschlagen" >&2
  fi
fi
rm -f "$OUT"
