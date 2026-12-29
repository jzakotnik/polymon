# testpi

Erstellt: 2026-12-29 12:00  ·  netinventory v2  ·  Benutzer: root  ·  root-Rechte: ja

## System

```
Host:    testpi  (testpi)
Modell:  Raspberry Pi 5 Model B Rev 1.0
OS:      Debian GNU/Linux 12 (bookworm)
Kernel:  6.6.31+rpt-rpi-2712 (aarch64)
Uptime:  up 3 days  (seit 2026-12-26 11:00:00)
CPU:     4 Kerne, Load 0.10 0.12 0.09
RAM:     7.9Gi gesamt, 812M belegt, 7.1Gi verfügbar
Disk:    /  58G gesamt, 91% belegt (50G)
Temp:    51.0'C   throttled=0x0  (0x0 = ok)
```

## Netzwerk

```
eth0             UP             192.0.2.10/24 
docker0          DOWN           172.17.0.1/16 
Gateway: 192.0.2.1 via eth0
DNS:     192.0.2.1
```

## Docker

```
kuma | louislam/uptime-kuma:1 | Up 3 days (healthy) | 0.0.0.0:3001->3001/tcp
alt | example/alt:1 | Exited (1) 2 weeks ago | 
```

## Podman / UniFi OS Server

```
uosserver.service: active
```

## pm2 (Node-Prozesse)

```
[pm2 von demo]
web                  online   up=3d4h    95MB  restarts=2  ports=*:3000  cwd=/home/demo/web
```

## Schwachstellen (npm audit der pm2-Projekte, ohne devDependencies)

```
[web | /home/demo/web | geprüft]
lodash | critical | Prototype Pollution in lodash | npm audit fix | https://github.com/advisories/GHSA-jf85-cpcp-j695
qs | high | qs vulnerable to Prototype Pollution | express 4.21.2 | https://github.com/advisories/GHSA-hrpp-h998-j3pp
```

## Offene Ports (LISTEN)  -  LAN/ALLE = von aussen erreichbar, lokal = nur 127.0.0.1

```
tcp  LAN/ALLE  22     sshd
tcp  LAN/ALLE  3000   next-server
tcp  lokal     8000   python3
udp  LAN/ALLE  45123  avahi-daemon
```

## Dienste (systemd)

```
laufend: cron,ssh
fehlgeschlagen: kaputt
Timer: certbot
```

## nginx (Sites: Namen, Ports, Ziele)

```
demo.example  [443(ssl)]  cert=demo.example  (demo)  IPv6 fehlt auf 443
     /                      -> proxy_pass http://127.0.0.1:3000
     /api                   -> proxy_pass http://127.0.0.1:8000
```

## Zertifikate (certbot)

```
Certificate Name: demo.example
Domains: demo.example
Expiry Date: 2027-01-10 10:00:00+00:00 (VALID: 12 days)
certbot.timer: active
```

## Updates und Sicherheit

```
Updates offen: 7
Neustart nötig: ja
unattended-upgrades: active
--- letzte Logins
```

## UniFi (Geräte und Clients per API)

```
# Geräte: Name | Modell | IP | MAC | Status | Uplink (Gerät:Port, Typ) | Clients
Switch | USWFLEX | 192.0.2.2 | 02:00:00:00:00:01 | online | - (-) | 1
AP Flur | U7LITE | 192.0.2.3 | 02:00:00:00:00:02 | online | Switch:1 (wire) | 1

# Clients online: Name | IP | MAC | Hersteller | verbunden mit | WLAN (SSID, Kanal, Signal) | Online seit
Drucker | 192.0.2.51 | 02:00:00:00:00:11 | X | Switch:Port3 | Kabel | 0d5h
Handy | 192.0.2.52 | 02:00:00:00:00:12 | X | AP Flur | WLAN, ch36 (na), -60 dBm | 0d5h

# Bekannte Clients offline (1): Name | MAC | zuletzt gesehen
Tablet | 02:00:00:00:00:13 | 2026-12-01 10:00
```

_Ende der Inventur von testpi._
