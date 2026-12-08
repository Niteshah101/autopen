import json
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from backend import store


class StoreTest(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name) / "history"
        for name, value in {"HISTORY_DIR": self.root, "_ACTIVE_FILE": self.root / "active.json"}.items():
            patcher = patch.object(store, name, value)
            patcher.start()
            self.addCleanup(patcher.stop)
        store.load()

    def add_run(self, scope, run_id, status="done"):
        run = {"id": run_id, "command": "nmap 10.0.0.1", "started_at": 1.0, "status": status, "output": "x"}
        scope["runs"].insert(0, run)
        store.save_run(scope, run)
        return run

    def test_each_scope_keeps_its_own_history(self):
        a, b = store.create("Lab A", ["10.0.0.1"]), store.create("Lab B", ["10.0.0.2"])
        self.add_run(a, "aaa")
        store.activate(b)
        store.load()
        self.assertEqual([r["id"] for r in store.scopes[a["id"]]["runs"]], ["aaa"])
        self.assertEqual(store.scopes[b["id"]]["runs"], [])
        self.assertEqual(store.active()["name"], "Lab B")
        self.assertEqual(len(list((self.root / "Lab A" / "commands").iterdir())), 1)

    def test_rename_moves_the_folder_with_its_history(self):
        scope = store.create("Old", ["10.0.0.1"])
        self.add_run(scope, "aaa")
        store.update(scope, "New", ["10.0.0.3"])
        self.assertFalse((self.root / "Old").exists())
        store.load()
        self.assertEqual(store.scopes[scope["id"]]["rules"], ["10.0.0.3"])
        self.assertEqual(len(store.scopes[scope["id"]]["runs"]), 1)

    def test_names_stay_inside_the_history_folder(self):
        self.assertEqual(store.create("../../etc/x", ["10.0.0.1"])["folder"], "-..-etc-x")
        for name in ["", "..", "///", "default LAB"]:
            with self.subTest(name), self.assertRaises(ValueError):
                store.create(name, ["10.0.0.1"])

    def test_interrupted_work_is_repaired(self):
        scope = store.create("Lab", ["10.0.0.1"])
        run = self.add_run(scope, "aaa", status="running")
        scope["chats"]["c"] = chat = {
            "id": "c", "created_at": 1.0, "busy": True,
            "items": [{"type": "command", "state": "approved", "run": run}],
            "messages": [{"role": "assistant", "content": [{"type": "tool_use", "id": "t"}]}],
        }
        store.save_chat(scope, chat)
        store.load()
        chat = store.find_chat("c")
        self.assertFalse(chat["busy"])
        self.assertEqual(chat["items"][0]["run"]["status"], "interrupted")
        self.assertEqual(chat["messages"][-1]["content"][0]["tool_use_id"], "t")

    def test_results_add_up_to_the_total(self):
        scope = store.create("Lab", ["10.0.0.1"])
        for i, status in enumerate(["done", "done", "failed", "timed out", "stopped", "interrupted", "running"]):
            self.add_run(scope, f"r{i}", status)
        shown = store.public(scope)
        self.assertEqual(shown["results"], {"successful": 2, "unsuccessful": 4, "running": 1})
        self.assertEqual(sum(shown["results"].values()), shown["commands"])

    def test_token_count_survives_a_restart(self):
        store.add_tokens("key1", {"input": 10, "output": 5, "cache_read": 100, "cache_write": 0})
        store.add_tokens("key1", {"input": 1, "output": 2, "cache_read": 0, "cache_write": 7})
        store.add_tokens("key2", {"input": 3, "output": 0, "cache_read": 0, "cache_write": 0})
        store.load()
        self.assertEqual(store.tokens_for("key1"), {"input": 11, "output": 7, "cache_read": 100, "cache_write": 7})
        self.assertEqual(sum(store.tokens_for("key2").values()), 3)
        (self.root / "usage.json").write_text("{")
        with self.assertLogs("uvicorn.error", "WARNING"):
            store.load()
        self.assertEqual(sum(store.tokens_for("key1").values()), 0)

    def test_damaged_files_are_skipped(self):
        scope = store.create("Lab", ["10.0.0.1"])
        self.add_run(scope, "aaa")
        (self.root / "Lab" / "commands" / "bad.json").write_text("{")
        (self.root / "Broad").mkdir()
        (self.root / "Broad" / "scope.json").write_text(
            json.dumps({"id": "z", "name": "Broad", "rules": ["0.0.0.0/0"], "created_at": 1}))
        with self.assertLogs("uvicorn.error", "WARNING"):
            store.load()
        self.assertEqual(len(store.scopes[scope["id"]]["runs"]), 1)
        self.assertNotIn("z", store.scopes)


if __name__ == "__main__":
    unittest.main()
