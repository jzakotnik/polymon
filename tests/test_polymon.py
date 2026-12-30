"""Alle Hosts, Adressen und Projekte hier sind erfunden."""
import http.client
import http.server
import json
import tempfile
import threading
import unittest
from contextlib import closing
from pathlib import Path

from polymon import inventory
from polymon.analysis import Analyst
from polymon.store import Outdated, Store
from polymon.web import App, make_server

SAMPLE = (Path(__file__).parent / "beispiel.md").read_text()
TOKEN = "test-token-0123456789"


class Base(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.store = Store(self.tmp.name + "/t.db", keep=3)

    def diff(self, *edits, base=SAMPLE):
        """Zweite Inventur mit Ersetzungen; liefert (Art, Kategorie, Was)."""
        self.store.add("testpi", base, 1000)
        text = base
        for a, b in edits:
            self.assertIn(a, text)
            text = text.replace(a, b)
        return [(c["art"], c["kategorie"], c["was"]) for c in self.store.add("testpi", text, 2000)[1]]

    def data(self, cat):
        return self.store.hosts()[0]["state"][cat]["data"]


class Parse(unittest.TestCase):
    def test_every_category_is_read(self):
        p = inventory.parse(SAMPLE)
        self.assertEqual([k for k, v in p.items() if not v], [])
        self.assertEqual(p["netz"], {"eth0": {"Adresse": "192.0.2.10/24"}})
        self.assertEqual(p["docker"]["kuma"]["Zustand"], "läuft")
        self.assertEqual(p["docker"]["alt"]["Zustand"], "abgestürzt")
        self.assertEqual(p["pm2"]["demo/web"]["Ports"], "*:3000")
        self.assertEqual(p["ports"]["tcp/3000"], {"Reichweite": "LAN/ALLE", "Prozess": "next-server"})
        self.assertNotIn("udp/45123", p["ports"])
        self.assertIn("/api -> proxy_pass http://127.0.0.1:8000", p["nginx"]["demo.example [443(ssl)]"]["Ziele"])
        self.assertEqual(p["zertifikate"]["demo.example"]["Ablauf"], "2027-01-10")
        self.assertEqual(p["audit"]["web"]["hoch"], 1)
        self.assertEqual(p["schwachstellen"]["web: lodash"]["Schwere"], "kritisch")
        self.assertEqual(p["unifi_clients"]["02:00:00:00:00:11"]["an"], "Switch:Port3")
        self.assertFalse(p["unifi_clients"]["02:00:00:00:00:13"]["online"])

    def test_unreadable_is_unknown_not_empty(self):
        p = inventory.parse("# x\n\n## Docker\n\n```\n(Docker installiert, aber Daemon nicht erreichbar oder keine Rechte)\n```\n"
                            "\n## Dienste (systemd)\n\n```\nlaufend: \nfehlgeschlagen: \n```\n")
        self.assertIsNone(p["docker"])
        self.assertIsNone(p["dienste"])


class Diff(Base):
    def test_volatile_values_are_quiet(self):
        self.assertEqual(self.diff(("Up 3 days", "Up 4 days"), ("up=3d4h", "up=4d4h"), ("812M", "900M"),
                                   ("0d5h", "1d5h"), ("45123", "45999")), [])

    def test_changes(self):
        self.assertEqual(self.diff(("tcp  lokal     8000", "tcp  LAN/ALLE  8000"), ("kuma:1", "kuma:2"),
                                   ("Switch:Port3", "Switch:Port4"), ("cron,ssh", "cron")),
                         [("geändert", "docker", "kuma: Image"), ("geändert", "ports", "tcp/8000: Reichweite"),
                          ("weg", "dienste", "ssh"), ("verschoben", "unifi_clients", "Drucker (02:00:00:00:00:11)")])

    def test_wifi_roaming_is_quiet_new_client_is_not(self):
        line = "Handy | 192.0.2.52 | 02:00:00:00:00:12 | X | AP Flur"
        self.assertEqual(self.diff((line, line.replace("Flur", "Keller"))), [])
        self.assertIn("neu", [c["art"] for c in self.store.add(
            "testpi", SAMPLE.replace("Handy", "Fremd").replace("00:12 |", "00:99 |"), 3000)[1]])

    def test_lost_root_keeps_state(self):
        head, tail = SAMPLE.split("[pm2 von demo]", 1)
        text = (head + "(kein pm2)" + tail[tail.index("\n```"):]).replace("root-Rechte: ja", "root-Rechte: nein")
        self.store.add("testpi", SAMPLE, 1000)
        self.assertEqual(self.store.add("testpi", text, 2000)[1], [])
        self.assertIn("demo/web", self.data("pm2"))

    def test_vulnerability_fixed_and_failed_audit(self):
        line = next(l for l in SAMPLE.splitlines() if l.startswith("lodash |")) + "\n"
        self.assertEqual(self.diff((line, "")), [("weg", "schwachstellen", "web: lodash")])
        failed = SAMPLE.replace("web | /home/demo/web | geprüft", "web | /home/demo/web | nicht geprüft: offline")
        for l in SAMPLE.splitlines():
            if "| https://github.com/advisories" in l:
                failed = failed.replace(l + "\n", "")
        self.assertEqual(self.store.add("testpi", failed, 3000)[1], [])
        self.assertIn("web: qs", self.data("schwachstellen"))
        self.assertEqual(self.data("audit")["web"]["hoch"], 1)
        self.assertEqual(self.store.add("testpi", failed, 4000)[1], [])
        self.assertEqual([c["was"] for c in self.store.add("testpi", SAMPLE, 5000)[1]], ["web: lodash"])

    def test_new_project_does_not_flood(self):
        new = "[api | /home/demo/api | geprüft]\nqs | high | x | y | -\n[web |"
        self.assertEqual(self.diff(("[web |", new)), [])
        self.assertIn("api: qs", self.data("schwachstellen"))

    def test_old_inventory_rejected_and_retention(self):
        for t in range(1, 7):
            self.store.add("testpi", SAMPLE, t)
        with self.assertRaises(Outdated):
            self.store.add("testpi", SAMPLE, 2)
        db = self.store._db()
        self.assertEqual(db.execute("SELECT count(*) FROM snapshots").fetchone()[0], 3)
        db.close()


class Websites(unittest.TestCase):
    def test_domains_and_expiry(self):
        nginx = {"a.example www.a.example [443(ssl)]": {"Zertifikat": "a.example"},
                 "a.example www.a.example [80]": {"Zertifikat": ""},
                 "plain.example [80]": {"Zertifikat": ""}, "x.wild.example [443(ssl)] #2": {"Zertifikat": "other"},
                 "_ 10.0.0.1 localhost [80]": {"Zertifikat": ""}}
        certs = {"a.example": {"Domains": "a.example www.a.example", "Ablauf": "2027-01-10"},
                 "w": {"Domains": "*.wild.example", "Ablauf": "2027-02-01"}}
        got = inventory.websites({"nginx": {"data": nginx}, "zertifikate": {"data": certs}})
        self.assertEqual({k: (v["https"], v["ablauf"]) for k, v in got.items()},
                         {"a.example": (True, "2027-01-10"), "plain.example": (False, ""),
                          "x.wild.example": (True, "2027-02-01")})


class SameName(Base):
    def push(self, name, ip, ts, mid=None):
        text = SAMPLE.replace("# testpi", f"# {name}", 1).replace("192.0.2.10", ip)
        if mid:
            text = text.replace("root-Rechte: ja", f"root-Rechte: ja  ·  Kennung: {mid}")
        return self.store.add(name, text, ts)[0]

    def names(self):
        return [h["name"] for h in self.store.hosts()]

    def test_two_servers_with_same_hostname(self):
        self.assertEqual(self.push("ubuntu", "1.2.3.4", 1), "ubuntu-1.2.3.4")
        self.assertEqual(self.push("ubuntu", "5.6.7.8", 2), "ubuntu-5.6.7.8")
        self.assertEqual(self.push("ubuntu", "1.2.3.4", 3, "aaaaaaaaaaaaaaaa"), "ubuntu-1.2.3.4")
        # gleiche machine-id (geklontes Abbild): die öffentliche IP trennt trotzdem
        self.assertEqual(self.push("ubuntu", "5.6.7.8", 4, "aaaaaaaaaaaaaaaa"), "ubuntu-5.6.7.8")
        self.assertEqual(self.names(), ["ubuntu-1.2.3.4", "ubuntu-5.6.7.8"])

    def test_lan_hosts_by_id_not_by_dhcp_address(self):
        a, b = "a" * 16, "b" * 16
        self.assertEqual(self.push("pi", "192.168.1.5", 1, a), "pi")
        self.assertEqual(self.push("pi", "192.168.1.9", 2, a), "pi")
        self.assertEqual(self.push("pi", "192.168.1.6", 3, b), "pi-192.168.1.6")
        self.assertEqual(self.push("pi", "192.168.1.7", 4, b), "pi-192.168.1.6")

    def test_existing_entry_stays_with_its_server(self):
        self.push("web", "1.2.3.4", 1)
        with closing(self.store._db()) as db, db:  # Stand aus der Version ohne diese Unterscheidung
            db.execute("DELETE FROM ident")
        self.assertEqual(self.push("web", "5.6.7.8", 2), "web-5.6.7.8")
        self.assertEqual(self.push("web", "1.2.3.4", 3), "web")
        self.assertTrue(self.store.remove("web"))
        self.assertEqual(self.names(), ["web-5.6.7.8"])


class SamePlace(Base):
    """Derselbe Rechner unter zwei Namen wird zu einem Eintrag."""

    def inv(self, ip="8.8.4.4", mid="abcdef0123456789"):
        text = SAMPLE.replace("192.0.2.10/24", f"{ip}/24")
        return text.replace("root-Rechte: ja", f"root-Rechte: ja  ·  Kennung: {mid}") if mid else text

    def names(self):
        return [h["name"] for h in self.store.hosts()]

    def test_renamed_server_keeps_history_and_stays_one(self):
        self.store.add("testpi", self.inv(), 1000)
        self.assertEqual(self.store.add("example.com", self.inv(), 2000)[0], "example.com")
        self.assertEqual(self.names(), ["example.com"])
        self.assertIn("erste Inventur", [c["neu"] for c in self.store.changes("example.com")])
        # ein zweiter Job ohne INVENTORY_NAME landet beim selben Eintrag
        self.assertEqual(self.store.add("testpi", self.inv(), 3000)[0], "example.com")
        self.assertEqual(self.names(), ["example.com"])

    def test_old_entry_without_id_is_matched_by_public_ip(self):
        self.store.add("testpi", self.inv(mid=None), 1000)
        self.store.add("example.com", self.inv(), 2000)
        self.assertEqual(self.names(), ["example.com"])

    def test_stays_separate(self):
        self.store.add("eins.example", self.inv(), 1000)
        self.store.add("zwei.example", self.inv(), 2000)  # zwei selbst vergebene Namen
        self.store.add("drei.example", self.inv(ip="9.9.9.9", mid="1111111111111111"), 3000)
        self.assertEqual(self.names(), ["drei.example", "eins.example", "zwei.example"])


class Warn(Base):
    def test_warnings(self):
        now = 1798550000  # 29.12.2026
        self.store.add("testpi", SAMPLE, now)
        h = self.store.hosts()[0]
        w = [t for _, t in inventory.warnings(h["state"], now, now, 26)]
        for part in ("/ ist zu 91 % voll", "Docker alt: abgestürzt", "Dienst kaputt ist", "läuft in 12 Tagen ab",
                     "Neustart nötig", "web: 1 kritische, 1 hohe Schwachstellen"):
            self.assertTrue(any(part in x for x in w), (part, w))
        self.assertIn("Seit 3 Tagen", inventory.warnings(h["state"], now + 3 * 86400, now, 26)[0][1])


class Web(Base):
    def setUp(self):
        super().setUp()
        self.app = App(self.store, TOKEN)
        self.srv = make_server(self.app, "127.0.0.1", 0)
        threading.Thread(target=self.srv.serve_forever, daemon=True).start()
        self.addCleanup(self.srv.server_close)
        self.addCleanup(self.srv.shutdown)

    def req(self, method, path, body=None, token=TOKEN, **headers):
        c = http.client.HTTPConnection("127.0.0.1", self.srv.server_port, timeout=5)
        if method == "POST":
            headers["Authorization"] = f"Bearer {token}"
        c.request(method, path, body, headers)
        r = c.getresponse()
        out = r.status, r.read().decode()
        c.close()
        return out

    def test_push_and_pages(self):
        code, body = self.req("POST", "/api/inventory", SAMPLE.encode(), **{"X-Host": "testpi"})
        self.assertEqual((code, json.loads(body)["host"]), (200, "testpi"))
        for path, text in (("/", "https://demo.example"), ("/host?testpi", "Offene Ports"), ("/netz", "Drucker"),
                           ("/schwachstellen", "lodash"), ("/roh?testpi", "# testpi"), ("/api/status", "warnungen")):
            code, body = self.req("GET", path)
            self.assertEqual(code, 200, path)
            self.assertIn(text, body)

    def test_rejects(self):
        self.assertEqual(self.req("POST", "/api/inventory", SAMPLE.encode(), token="falsch")[0], 401)
        self.assertEqual(self.req("POST", "/api/inventory", b"hallo")[0], 400)
        self.assertEqual(self.req("POST", "/api/inventory", SAMPLE.encode(), **{"X-Host": "anderer"})[0], 400)
        self.assertEqual(self.req("GET", "/host?unbekannt")[0], 404)
        self.assertEqual(self.store.hosts(), [])

    def test_analysis_only_on_button(self):
        try:
            import anthropic
        except ImportError:
            self.skipTest("anthropic fehlt")
        calls = []

        class Api(http.server.BaseHTTPRequestHandler):
            def do_POST(self):
                calls.append(json.loads(self.rfile.read(int(self.headers["Content-Length"]))))
                bad = len(calls) > 1
                out = json.dumps({"type": "error", "error": {"type": "authentication_error", "message": "x"}} if bad else {
                    "id": "m", "type": "message", "role": "assistant", "model": "m", "stop_sequence": None,
                    "stop_reason": "end_turn", "content": [{"type": "text", "text": json.dumps({"ssl": "Satz <eins>.", "docker": "Satz zwei."})}],
                    "usage": {"input_tokens": 1, "output_tokens": 1}}).encode()
                self.send_response(401 if bad else 200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(out)))
                self.end_headers()
                self.wfile.write(out)

            def log_message(self, *a):
                pass

        api = http.server.HTTPServer(("127.0.0.1", 0), Api)
        threading.Thread(target=api.serve_forever, daemon=True).start()
        self.addCleanup(api.server_close)
        self.addCleanup(api.shutdown)
        client = anthropic.Anthropic(api_key="x", base_url=f"http://127.0.0.1:{api.server_port}")
        self.app.analyst = Analyst(self.store, client, 26)
        self.req("POST", "/api/inventory", SAMPLE.encode())
        self.assertIn("Neu analysieren", self.req("GET", "/")[1])
        self.assertIn("Letzte Inventur: ", self.req("GET", "/")[1])
        self.assertIn("<meta name=robots content='noindex,nofollow", self.req("GET", "/")[1])
        self.assertEqual(self.req("POST", "/analyse")[0], 403)
        self.assertEqual(self.req("POST", "/analyse", **{"Sec-Fetch-Site": "cross-site"})[0], 403)
        self.assertEqual(calls, [])

        def click():
            self.assertEqual(self.req("POST", "/analyse", **{"Sec-Fetch-Site": "same-origin"})[0], 303)
            with self.app.analyst.busy:  # wartet auf das Ende
                pass
            return self.req("GET", "/")[1]

        page = click()
        self.assertIn("SSL</dt><dd>Satz &lt;eins&gt;.</dd>", page)
        self.assertIn("Docker</dt><dd>Satz zwei.</dd>", page)
        self.assertEqual(calls[0]["output_config"]["format"]["type"], "json_schema")
        self.assertEqual((calls[0]["model"], calls[0]["fallbacks"]), ("claude-sonnet-5-6", "default"))
        self.assertIn("192.0.2.10", calls[0]["messages"][0]["content"])
        page = click()
        self.assertIn("Satz zwei", page)
        self.assertIn("API-Schlüssel ungültig", page)

    def test_html_is_escaped(self):
        self.req("POST", "/api/inventory", SAMPLE.replace("Drucker", "<script>x").replace("kuma", "<img src=x>").encode())
        for path in ("/", "/netz", "/host?testpi"):
            body = self.req("GET", path)[1]
            self.assertNotIn("<script", body)
            self.assertNotIn("<img", body)


if __name__ == "__main__":
    unittest.main()
