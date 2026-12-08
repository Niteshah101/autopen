import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from backend import keys, settings


class SettingsTest(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name)
        for name, value in [("HISTORY_DIR", self.root), ("_FILE", self.root / "settings.json")]:
            patcher = patch.object(settings, name, value)
            patcher.start()
            self.addCleanup(patcher.stop)
        settings.load()

    def test_defaults_to_the_env_model_until_changed(self):
        self.assertEqual(settings.model(), settings.CLAUDE_MODEL)
        self.assertIn(settings.CLAUDE_MODEL, settings.model_ids())

    def test_update_persists_and_reloads(self):
        settings.update(new_model="claude-haiku-5-5", new_effort="low")
        self.assertEqual((settings.model(), settings.effort()), ("claude-haiku-5-5", "low"))
        settings._state["model"] = settings._state["effort"] = None  # forget, then reload from disk
        settings.load()
        self.assertEqual((settings.model(), settings.effort()), ("claude-haiku-5-5", "low"))

    def test_public_lists_known_models_and_the_default(self):
        pub = settings.public()
        self.assertIn("claude-opus-5-5", {m["id"] for m in pub["models"]})
        self.assertEqual(pub["default_model"], settings.CLAUDE_MODEL)
        self.assertEqual(pub["efforts"], ["low", "medium", "high"])


class AddKeyTest(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.file = Path(temporary.name) / ".secret_key.md"
        patcher = patch.object(keys, "KEY_FILE", self.file)
        patcher.start()
        self.addCleanup(patcher.stop)

    def test_adds_a_named_key_and_reads_it_back(self):
        key = keys.add_key("My lab key", "sk-ant-" + "a" * 40)
        self.assertEqual(key.provider, "Anthropic")
        self.assertEqual(key.name, "My lab key")
        self.assertIn("My lab key:", self.file.read_text())
        self.assertEqual(len(keys.load_keys()), 1)

    def test_rejects_non_key_text_and_does_not_write(self):
        with self.assertRaises(ValueError):
            keys.add_key("", "not a key")
        self.assertFalse(self.file.exists())

    def test_a_duplicate_is_not_written_twice(self):
        secret = "sk-ant-" + "b" * 40
        keys.add_key("one", secret)
        keys.add_key("two", secret)
        self.assertEqual(len(keys.load_keys()), 1)

    def test_appends_without_clobbering_an_existing_key(self):
        self.file.write_text("sk-ant-" + "c" * 40)  # no trailing newline
        keys.add_key("second", "sk-ant-" + "d" * 40)
        self.assertEqual(len(keys.load_keys()), 2)


if __name__ == "__main__":
    unittest.main()
