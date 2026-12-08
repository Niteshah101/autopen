import asyncio
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from backend import chat, hexstrike, report, store


def run(awaitable):
    return asyncio.run(awaitable)


def drain(events):
    async def collect():
        return [event async for event in events]
    return asyncio.run(collect())


class WebTestConfigTest(unittest.TestCase):
    """The scope guard that clean_webtest relies on is real."""

    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        root = Path(temporary.name)
        for target, name, value in [(store, "HISTORY_DIR", root), (store, "_ACTIVE_FILE", root / "active.json")]:
            patcher = patch.object(target, name, value)
            patcher.start()
            self.addCleanup(patcher.stop)
        store.load()
        self.scope = store.create("Lab", ["192.168.56.0/24"])

    def test_accepts_an_in_scope_url_with_a_path(self):
        config = chat.clean_webtest(self.scope, {
            "target": "http://192.168.56.101/dvwa/", "checks": ["sqli", "xss"], "custom": "",
            "cookie": "PHPSESSID=abc; security=low", "basic_auth": "admin:password",
        })
        self.assertEqual(config["target"], "http://192.168.56.101/dvwa/")
        self.assertEqual(config["checks"], ["sqli", "xss"])

    def test_rejects_an_out_of_scope_target(self):
        with self.assertRaises(PermissionError):
            chat.clean_webtest(self.scope, {"target": "http://example.com/", "checks": ["sqli"]})

    def test_rejects_an_empty_target(self):
        with self.assertRaises(ValueError):
            chat.clean_webtest(self.scope, {"target": "", "checks": ["sqli"]})

    def test_needs_a_check_or_a_custom_request(self):
        with self.assertRaises(ValueError):
            chat.clean_webtest(self.scope, {"target": "192.168.56.101", "checks": [], "custom": ""})

    def test_unknown_check_ids_are_dropped(self):
        config = chat.clean_webtest(self.scope, {"target": "192.168.56.101", "checks": ["sqli", "nonsense"]})
        self.assertEqual(config["checks"], ["sqli"])

    def test_credentials_are_collapsed_to_one_safe_line(self):
        config = chat.clean_webtest(self.scope, {
            "target": "192.168.56.101", "checks": ["sqli"], "cookie": "a=1\nb=2  c=3"})
        self.assertEqual(config["cookie"], "a=1 b=2 c=3")


class WebTestEngineTest(unittest.TestCase):
    """Claude and HexStrike are replaced; the approval loop, scope guard and report are real."""

    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        root = Path(temporary.name)
        self.ran = []
        self.plan = []
        for target, name, value in [
            (store, "HISTORY_DIR", root), (store, "_ACTIVE_FILE", root / "active.json"),
            (chat, "_reply", self.reply), (hexstrike, "_execute", self.execute),
            (hexstrike, "tools", self.tools), (chat, "ask_json", self.ask), (chat, "auto_approve", True),
        ]:
            patcher = patch.object(target, name, value)
            patcher.start()
            self.addCleanup(patcher.stop)
        store.load()
        self.scope = store.create("Lab", ["192.168.56.0/24"])

    async def tools(self, refresh=False):
        return {"installed": [], "missing": [], "categories": {}, "checked_at": 0}

    async def reply(self, conversation):
        yield {"type": "delta", "text": "."}
        if not self.plan:
            conversation["items"].append({"type": "assistant", "text": "Done. You can save the report."})
            return
        call = f"t{len(conversation['items'])}"
        conversation["messages"].append({"role": "assistant", "content": [{"type": "tool_use", "id": call}]})
        conversation["items"].append({
            "type": "command", "tool_use_id": call, "command": self.plan.pop(0),
            "reason": "check it", "state": "pending"})

    async def execute(self, run, scope):
        self.ran.append(run["command"])
        run.update(status="done", return_code=0, duration=0.1,
                   output="found SQL error, matches CVE-2017-1000000")

    async def ask(self, system, text, schema):
        return {"overview": "One real issue (CVE-2017-1000000), one invented (CVE-1999-0001).", "findings": [
            {"title": "SQL injection in id", "category": "SQL injection", "location": "/dvwa/?id=1",
             "severity": "critical", "confirmed": True, "meaning": "An attacker can read the database.",
             "evidence": "SQL error in response", "fix": ["Use parameterised queries"],
             "cves": ["CVE-2017-1000000", "CVE-1999-0001"]}]}

    def make(self, checks=("sqli",)):
        config = chat.clean_webtest(self.scope, {"target": "http://192.168.56.101/dvwa/", "checks": list(checks),
                                                 "cookie": "security=low", "basic_auth": ""})
        return run(chat.create_webtest(self.scope, config))

    def test_the_test_is_a_webtest_chat_hidden_from_the_assistant_list(self):
        conversation = self.make()
        self.assertEqual(conversation["kind"], "webtest")
        self.assertIn("SQL injection", conversation["system"])
        self.assertIn("security=low", conversation["system"])  # the credential reached the prompt
        self.assertEqual(conversation["title"], "Web test of http://192.168.56.101/dvwa/"[:60])

    def test_claude_driven_commands_run_through_the_scope_guard(self):
        conversation = self.make()
        self.plan = ["nikto -h http://192.168.56.101/dvwa/", "sqlmap -u http://8.8.8.8/ --batch"]
        drain(chat.send(conversation, chat.WEBTEST_KICKOFF))
        # The in-scope command ran; the out-of-scope one was refused by the guard, not run.
        self.assertEqual(self.ran, ["nikto -h http://192.168.56.101/dvwa/"])
        self.assertTrue(conversation["title"].startswith("Web test of"))  # kickoff did not overwrite it

    def test_report_drops_invented_cves_and_saves_a_file(self):
        conversation = self.make()
        self.plan = ["nikto -h http://192.168.56.101/dvwa/"]
        drain(chat.send(conversation, chat.WEBTEST_KICKOFF))
        doc = run(chat.summarize_findings(conversation))
        cves = doc["findings"][0]["cves"]
        self.assertIn("CVE-2017-1000000", cves)  # present in the output
        self.assertNotIn("CVE-1999-0001", cves)  # invented, removed
        self.assertNotIn("CVE-1999-0001", doc["overview"])
        html = report.render_web(conversation, doc, self.scope["name"])
        path = store.save_web_report(self.scope, conversation, html)
        self.assertTrue(path.is_file())
        self.assertIn("SQL injection in id", path.read_text())
        self.assertIn("&lt;", report.render_web(conversation, {"overview": "<b>x</b>", "findings": []}, "s"))

    def _command(self, phase, tool):
        return {"type": "command", "tool_use_id": phase, "command": f"{tool} http://192.168.56.101/",
                "reason": f"[{phase}] checking", "state": "approved",
                "run": {"id": phase, "command": tool, "status": "done", "return_code": 0,
                        "duration": 1.0, "output": "ok", "started_at": 1000.0}}

    def test_progress_tracks_the_plan_by_phase(self):
        conversation = self.make(checks=("sqli", "xss"))
        plan_ids = [s["id"] for s in chat.webtest_progress(conversation)["plan"]]
        self.assertEqual(plan_ids, ["recon", "sqli", "xss", "report"])  # recon first, report last

        conversation["items"].append(self._command("recon", "whatweb"))
        conversation["items"].append(self._command("sqli", "sqlmap"))
        conversation["busy"] = True
        progress = chat.webtest_progress(conversation)
        status = {s["id"]: s["status"] for s in progress["plan"]}
        self.assertEqual(status, {"recon": "done", "sqli": "running", "xss": "waiting", "report": "waiting"})
        self.assertIsNotNone(progress["remaining"])  # a time estimate appears while busy
        self.assertTrue(0 < progress["percent"] < 100)

        conversation["busy"] = False
        self.assertIsNone(chat.webtest_progress(conversation)["remaining"])  # no countdown when idle

    def test_progress_detects_phase_from_the_tool_when_untagged(self):
        conversation = self.make(checks=("sqli",))
        item = self._command("sqli", "sqlmap")
        item["reason"] = "no tag here"  # falls back to the tool name
        self.assertEqual(chat._command_phase(item), "sqli")

    def test_deleting_only_the_report_keeps_the_web_test(self):
        conversation = self.make()
        conversation["report"] = {"created_at": 1.0, "file": "x.html", "overview": "", "severities": {}}
        path = store.save_web_report(self.scope, conversation, "<html></html>")
        self.assertTrue(path.is_file())
        store.delete_web_report(conversation)
        self.assertFalse(path.is_file())
        self.assertIsNone(conversation["report"])
        self.assertIn(conversation["id"], self.scope["chats"])  # the test (chat) itself remains

    def test_deleting_the_chat_removes_its_report_file(self):
        conversation = self.make()
        path = store.save_web_report(self.scope, conversation, "<html></html>")
        self.assertTrue(path.is_file())
        store.delete_chat(self.scope, conversation)
        self.assertFalse(path.is_file())


if __name__ == "__main__":
    unittest.main()
