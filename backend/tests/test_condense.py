import unittest

from backend.condense import LOOKUP_CHARS, condense, lookup, shorten
from backend.config import MAX_TOOL_OUTPUT_CHARS


class CondenseTest(unittest.TestCase):
    def test_pages_keep_what_a_tester_needs(self):
        page = """HTTP/2 200
Date: today
Set-Cookie: session=abc

<!DOCTYPE html><html><head><style>.a{}</style></head><body><div class="x">
<svg><path d="M0"></path></svg><!-- TODO remove /admin -->
<a class=b href="/item?id=1">Item</a><img src="/a/b.png"><img src="/image?file=1.png">
<form action="/login" method=POST><input type=hidden name=csrf value=tok1></form>
<script>let key = "k1"</script><p>&lt;script&gt;</p><img src=x onerror=alert(1)>
<svg onload=alert(2)></svg><xss>hi</xss></div></body></html>"""
        short = condense(page)
        for kept in ["HTTP/2 200", "session=abc", "/admin", "/item?id=1", "/image?file=1.png", "/login",
                     "value=tok1", 'key = "k1"', "&lt;script&gt;", "onerror=alert(1)", "onload=alert(2)", "<xss>"]:
            self.assertIn(kept, short)
        for dropped in ["Date:", ".a{}", "M0", "class=", "b.png"]:
            self.assertNotIn(dropped, short)

    def test_an_unclosed_tag_cannot_hide_the_rest(self):
        self.assertIn("secret", condense("<html><body><svg><p>secret</p></body></html>"))

    def test_plain_output_keeps_every_finding(self):
        scan = "Starting Nmap 7.98 ( x )\n80/tcp open http\n81/tcp open http\n\n\n\nsame\nsame\nsame\nProgress: 5 / 10 (50%)"
        self.assertEqual(condense(scan),
                         "80/tcp open http\n81/tcp open http\n\nsame\n[previous line repeated 2 more times]")
        self.assertEqual(condense("root:x:0:0\n<b>not a page</b>"), "root:x:0:0\n<b>not a page</b>")

    def test_long_output_keeps_start_and_end(self):
        text = shorten("START" + "x" * 50_000 + "END")
        self.assertTrue(text.startswith("START") and text.endswith("END"))
        self.assertLess(len(text), MAX_TOOL_OUTPUT_CHARS + 100)

    def test_lookup_finds_text_and_stays_small(self):
        output = "\n".join(f"line {i}" for i in range(1, 5000)) + "\n" + "y" * 90_000 + "Needle" + "y" * 90_000
        self.assertEqual(lookup(output, ["LINE 4321"], 1), "4321: line 4321")
        self.assertIn("Needle", lookup(output, ["needle"], 1))
        self.assertTrue(lookup(output, [], 100).startswith("100: line 100"))
        for found in (lookup(output, [], 1), lookup(output, ["line"], 1), lookup(output, [], 5000)):
            self.assertLess(len(found), LOOKUP_CHARS + 200)
        self.assertIn("No match", lookup(output, ["absent"], 1))


if __name__ == "__main__":
    unittest.main()
