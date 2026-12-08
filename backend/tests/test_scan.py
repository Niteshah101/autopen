import asyncio
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from backend import chat, hexstrike, report, scan, store

HOST = '<host{extra}><status state="{state}"/><address addr="10.0.0.1" addrtype="ipv4"/>{body}</host>'
PORTS = """<ports><port portid="80"><state state="open"/><service name="http" product="{product}" version="1.0"/>{scripts}</port>
<port portid="81"><state state="closed"/></port></ports>"""
VULNERS = """<script id="vulners" output="x"><table key="cpe:/a:python:python:3.14"><table><elem key="id">CVE-2020-1111</elem><elem key="cvss">9.8</elem>
<elem key="type">cve</elem></table><table><elem key="id">EDB-1</elem><elem key="cvss">10</elem><elem key="type">exploitdb</elem></table></table></script>"""
CHECK = '<script id="http-x" output="VULNERABLE: bad  IDs: CVE:CVE-2021-2222  Risk factor: High"/><script id="http-y" output="NOT VULNERABLE"/>'


def xml(body="", state="up", extra="", total=1):
    host = HOST.format(body=body, state=state, extra=extra) if total else ""
    return f'<?xml version="1.0"?><nmaprun>{host}<runstats><hosts up="1" total="{total}"/></runstats></nmaprun>\nstderr text'


class ScanTest(unittest.TestCase):
    """HexStrike and Claude are replaced; the steps, scope guard and report are real."""

    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name)
        self.commands = []
        self.product = "&lt;script&gt;alert(1)&lt;/script&gt;"
        self.outputs = {}
        for target, name, value in [
            (store, "HISTORY_DIR", self.root), (store, "_ACTIVE_FILE", self.root / "active.json"),
            (hexstrike, "_execute", self.execute), (chat, "ask_json", self.ask),
        ]:
            patcher = patch.object(target, name, value)
            patcher.start()
            self.addCleanup(patcher.stop)
        store.load()
        self.scope = store.create("Lab", ["10.0.0.0/24", "lab.test"])

    async def execute(self, run, _):
        command = run["command"]
        self.commands.append(command)
        kind = next(k for k in ("-sn", "--top-ports", "vulners", "safe") if k in command)
        scripts = {"vulners": VULNERS, "safe": CHECK}.get(kind, "")
        normal = xml("" if kind == "-sn" else PORTS.format(product=self.product, scripts=scripts))
        run.update(status="done", output=self.outputs.get(kind, normal), return_code=0, duration=0.1)

    async def ask(self, system, text, schema):
        return {"overview": "Fix CVE-2020-1111, not CVE-1999-9999.", "findings": [
            {"id": "f1", "title": "Old server", "meaning": "See CVE-1999-9999.", "severity": "info", "fix": ["Update it"]},
            {"id": "nope", "title": "", "meaning": "", "severity": "high", "fix": []}]}

    def scan(self, target="10.0.0.1"):
        async def run():
            started = scan.start(self.scope, target)
            self.assertGreater(scan.public(started)["remaining"], 0)
            await scan._tasks[started["id"]]
            return started
        return asyncio.run(run())

    def test_full_scan_writes_a_safe_report(self):
        result = self.scan()
        self.assertEqual((result["status"], result["error"]), ("done", ""))
        self.assertTrue(all(s["status"] == "done" for s in result["steps"]))
        finding = result["findings"][0]
        self.assertEqual((finding["severity"], finding["confirmed"]), ("critical", True))
        self.assertEqual([c["id"] for c in finding["cves"]], ["CVE-2020-1111", "CVE-2021-2222"])
        self.assertEqual(finding["cves"][0]["software"], "python 3.14")
        path = store.report_path(result)
        self.assertEqual(path.parent, self.root / "Lab" / "scans")
        self.assertTrue(path.name.startswith("10.0.0.1_"))
        html = path.read_text()
        self.assertNotIn("<script", html)
        self.assertNotIn("CVE-1999-9999", html)
        self.assertIn("&lt;script&gt;", html)

    def test_deleting_a_report_keeps_the_scan(self):
        result = self.scan()
        path = store.report_path(result)
        self.assertTrue(path.is_file() and result["has_report"])
        store.delete_scan_report(result)
        self.assertFalse(path.is_file())
        self.assertFalse(result["has_report"])
        self.assertIn(result, self.scope["scans"])  # the scan record itself remains

    def test_report_without_claude(self):
        async def fail(*_):
            raise chat.ClaudeError("No key.")
        with patch.object(chat, "ask_json", fail):
            result = self.scan()
        self.assertEqual(result["status"], "done")
        self.assertIn("general advice only", store.report_path(result).read_text())

    def test_no_open_ports(self):
        self.outputs["--top-ports"] = xml("<ports></ports>")
        result = self.scan()
        self.assertEqual(result["status"], "done")
        self.assertEqual(len(self.commands), 2)
        self.assertIn("No open ports were found", store.report_path(result).read_text())

    def test_unfinished_checks_are_reported_not_hidden(self):
        self.outputs["safe"] = xml(extra=' timedout="true"')
        result = self.scan()
        self.assertIn("could not be checked. It took too long.", store.report_path(result).read_text())

    def test_failures_end_the_scan_with_a_reason(self):
        self.outputs["-sn"] = xml(total=0)
        self.assertIn("could not be found", self.scan("lab.test")["error"])
        self.outputs["-sn"] = "Cannot reach HexStrike"
        result = self.scan()
        self.assertEqual((result["status"], result["error"]), ("failed", "Cannot reach HexStrike"))
        self.assertIsNone(scan.running())

    def test_targets(self):
        for text, target in [("http://lab.test:80/x", "lab.test"), ("10.0.0.7/24", "10.0.0.0/24"), (" 10.0.0.1 ", "10.0.0.1")]:
            self.assertEqual(scan.clean_target(text), target)
        for text in ["", "-iL", "a b", "10.0.0.1 -sU", "10.0.0.0/16", "::1", "x;id", "10.0.0", "$(id)", "--script=x"]:
            with self.subTest(text), self.assertRaises(ValueError):
                scan.start(self.scope, text)
        with self.assertRaises(PermissionError):
            scan.start(self.scope, "8.8.8.8")
        self.assertEqual(self.commands, [])

    def test_stop(self):
        async def slow(run, _):
            await asyncio.sleep(0.2)
            run["status"] = "stopped"

        async def play():
            with patch.object(hexstrike, "_execute", slow), patch.object(hexstrike, "stop_run") as stop_run:
                started = scan.start(self.scope, "10.0.0.1")
                await asyncio.sleep(0.05)
                await scan.stop(started)
                stop_run.assert_awaited_once()
                await asyncio.sleep(0.3)
                return started
        result = asyncio.run(play())
        self.assertEqual((result["status"], result["steps"][0]["status"]), ("stopped", "stopped"))
        self.assertFalse(result["has_report"])

    def test_time_left_adapts(self):
        clock = scan.Clock({"target": "10.0.0.1", "hosts": [], "findings": []})
        before = clock.estimate("ports")
        clock.speed["ports"] = [3.0]
        self.assertEqual(clock.estimate("ports"), before * 3)
        clock.scan["hosts"] = [{"ports": [], "ports_checked": True}]
        idle = clock.remaining()
        clock.scan["hosts"] = [{"ports": [{}] * 10, "ports_checked": True}]
        self.assertGreater(clock.remaining(), idle)

    def test_saved_scans_survive_a_restart(self):
        result = self.scan()
        result["status"] = "running"
        store.save_scan(self.scope, result)
        store.load()
        self.assertEqual(store.find_scan(result["id"])["status"], "interrupted")

    def test_severity_levels(self):
        self.assertEqual([report.severity_of(x) for x in (9, 7, 4, 0.1, 0)], ["critical", "high", "medium", "low", "info"])


if __name__ == "__main__":
    unittest.main()
