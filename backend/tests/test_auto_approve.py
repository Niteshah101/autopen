import asyncio
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

from backend import chat, hexstrike, store


class AutoApproveTest(unittest.TestCase):
    """Claude and HexStrike are replaced; the approval loop and scope guard are real."""

    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        root = Path(temporary.name)
        self.ran = []
        self.after_run = lambda: None
        for target, name, value in [
            (store, "HISTORY_DIR", root), (store, "_ACTIVE_FILE", root / "active.json"),
            (chat, "_reply", self.reply), (hexstrike, "_execute", self.execute), (chat, "auto_approve", False),
        ]:
            patcher = patch.object(target, name, value)
            patcher.start()
            self.addCleanup(patcher.stop)
        store.load()
        scope = store.create("Lab", ["10.0.0.1"])
        self.chat = {
            "id": "c", "scope_id": scope["id"], "title": "", "created_at": 1.0, "busy": False,
            "told_rules": scope["rules"], "system": "", "messages": [], "items": [],
        }
        scope["chats"]["c"] = self.chat

    async def reply(self, conversation):
        """Propose the next planned command, or answer when there are none left."""
        yield {"type": "delta", "text": "."}
        if not self.plan:
            conversation["items"].append({"type": "assistant", "text": "Finished"})
            return
        call = f"t{len(conversation['items'])}"
        conversation["messages"].append({"role": "assistant", "content": [{"type": "tool_use", "id": call}]})
        conversation["items"].append({
            "type": "command", "tool_use_id": call, "command": self.plan.pop(0), "reason": "", "state": "pending"})

    async def execute(self, run, scope):
        self.ran.append(run["command"])
        run.update(status="done", return_code=0, duration=0.1, output="ok")
        self.after_run()

    def play(self, events):
        async def collect():
            return [event async for event in events]
        return asyncio.run(collect())

    def results(self):
        return [m for m in self.chat["messages"] if m["role"] == "user" and isinstance(m["content"], list)]

    def test_a_lookup_is_answered_without_approval(self):
        self.plan = ["nmap 10.0.0.1"]
        self.play(chat.send(self.chat, "go"))
        self.play(chat.decide(self.chat, True, "nmap 10.0.0.1", ""))
        run = self.chat["items"][1]["run"]
        run["output"] = "first\nsecret=1\nlast"
        call = SimpleNamespace(id="x", input={"output_id": run["id"], "find": ["SECRET"], "from_line": 1})
        chat._look_up(self.chat, call)
        self.assertEqual(self.chat["messages"][-1]["content"][0]["content"], "2: secret=1")
        call.input["output_id"] = "another-chat"
        chat._look_up(self.chat, call)
        self.assertTrue(self.chat["messages"][-1]["content"][0]["is_error"])

    def test_an_error_after_a_lookup_does_not_loop(self):
        replies = iter(["lookup", "error"])

        async def reply(conversation):
            if next(replies) == "lookup":
                conversation["items"].append({"type": "lookup", "command": "", "find": []})
            yield {"type": "delta", "text": ""}

        with patch.object(chat, "_reply", reply):
            self.play(chat.send(self.chat, "go"))
        self.assertIsNone(next(replies, None))

    def test_a_repeated_result_is_sent_once(self):
        runs = [{"id": i, "command": "curl x", "status": "done", "return_code": 0, "duration": 1,
                 "output": "\n".join(map(str, range(200)))} for i in ("a", "b")]
        self.chat["items"] = [{"type": "command", "state": "approved", "run": r} for r in runs]
        self.assertIn("same as output a", chat._result_text(self.chat, runs[1], False)[0])

    def test_old_chats_lose_reasoning_that_no_longer_fits(self):
        self.chat["messages"] = [{"role": "assistant", "content": [{"type": "thinking"}, {"type": "text", "text": "x"}]}]
        request = chat._request(self.chat)
        self.assertEqual([b["type"] for b in request["messages"][0]["content"]], ["text"])
        self.assertEqual(request["tools"], chat.TOOLS)

    def test_off_waits_for_the_operator(self):
        self.plan = ["nmap 10.0.0.1"]
        self.play(chat.send(self.chat, "go"))
        self.assertEqual(self.ran, [])
        self.play(chat.decide(self.chat, True, "nmap 10.0.0.1", ""))
        self.assertEqual(self.ran, ["nmap 10.0.0.1"])
        self.assertFalse(self.chat["items"][1]["auto"])

    def test_on_runs_every_command_until_claude_is_done(self):
        chat.auto_approve = True
        self.plan = ["nmap 10.0.0.1", "nikto -h 10.0.0.1"]
        self.play(chat.send(self.chat, "go"))
        self.assertEqual(self.ran, ["nmap 10.0.0.1", "nikto -h 10.0.0.1"])
        self.assertEqual(len(self.results()), 2)
        self.assertTrue(self.chat["items"][1]["auto"])
        self.assertFalse(self.chat["busy"])

    def test_refused_commands_still_wait(self):
        for command in ["nmap 8.8.8.8", "nmap 10.0.0.1 | sh", "bash -c id"]:
            with self.subTest(command):
                self.chat.update(items=[], messages=[])
                chat.auto_approve = True
                self.plan = [command]
                self.play(chat.send(self.chat, "go"))
                self.assertEqual(self.ran, [])
                self.assertIsNotNone(chat.pending(self.chat))

    def test_turning_it_off_stops_after_the_running_command(self):
        chat.auto_approve = True
        self.after_run = lambda: setattr(chat, "auto_approve", False)
        self.plan = ["nmap 10.0.0.1", "nikto -h 10.0.0.1"]
        self.play(chat.send(self.chat, "go"))
        self.assertEqual(self.ran, ["nmap 10.0.0.1"])
        self.assertEqual(chat.pending(self.chat)["command"], "nikto -h 10.0.0.1")

    def test_closing_the_request_ends_the_loop_with_a_result_recorded(self):
        chat.auto_approve = True
        self.plan = ["nmap 10.0.0.1", "nikto -h 10.0.0.1"]

        async def close_early():
            events = chat.send(self.chat, "go")
            async for event in events:
                if event["type"] == "state" and self.chat["items"][-1].get("run"):
                    break
            await events.aclose()

        asyncio.run(close_early())
        self.assertEqual(len(self.results()), 1)
        self.assertEqual(self.plan, ["nikto -h 10.0.0.1"])
        self.assertFalse(self.chat["busy"])


if __name__ == "__main__":
    unittest.main()
