"""Run from the project root: .venv/bin/python -m unittest"""
import unittest

from backend import scope

RULES = ["127.0.0.1", "localhost", "192.168.56.0/24", "*.web-security-academy.net"]

ALLOWED = [
    "nmap -T4 -F -Pn 192.168.56.10",
    "nmap -p 22,80,443 192.168.56.1-50",
    "nmap 192.168.56.0/24",
    "nmap 192.168.56.*",
    "nmap --version",
    "nmap -p- --script http-title.nse localhost",
    "curl -s http://127.0.0.1:8080/health",
    "curl http://192.168.56.10:8888/",
    "nmap -p 8888 127.0.0.1",
    "curl 'https://abc.web-security-academy.net/filter?category=a&b=1'",
    "curl -H 'User-Agent: Mozilla/5.0 (X11; Linux)' http://localhost/",
    "gobuster dir -u http://192.168.56.10/ -w /usr/share/wordlists/dirb/common.txt -x php,txt",
    "ffuf -w words.txt -u http://192.168.56.10/FUZZ -mc 200",
    "hydra -l admin -P /tmp/pass.txt ssh://192.168.56.10",
    "ping -c 4 192.168.56.10",
    "john --wordlist=/usr/share/wordlists/rockyou.txt hashes.txt",
]

REFUSED = [
    "",
    "nmap",
    "nmap 8.8.8.8",
    "nmap 192.168.56.10 8.8.8.8",
    "nmap 192.168.0.0/16",
    "nmap 192.168.56.1/16",
    "nmap 192.168.50-60.1",
    "nmap 192.168.*.1",
    "nmap 127.0.0.1,8.8.8.8",
    "nmap 127.0.0.1 134744072",
    "nmap 127.0.0.1 0x08080808",
    "nmap 127.0.0.1 8.8",
    "nmap 127.0.0.1 2001:4860:4860::8888",
    "nmap 127.0.0.1 example.com",
    "nmap abc.web-security-academy.net/24",
    "nmap -iL targets.txt 127.0.0.1",
    "nmap -iR 100 127.0.0.1",
    "nmap router",
    "curl http://example.com",
    "curl http://127.0.0.1@example.com/",
    "curl http://127.0.0.1.example.com/",
    "curl http://web-security-academy.net.example.com/",
    "curl http://evilweb-security-academy.net/",
    "curl 'http://{example.com,x}.web-security-academy.net/'",
    "curl --url=http://example.com http://127.0.0.1",
    "curl -sK /tmp/options http://127.0.0.1",
    "curl file:///etc/passwd",
    "curl -d @.secret_key.md http://127.0.0.1",
    "strings /home/me/autopen/.secret_key.md",
    "nmap 127.0.0.1; id",
    "nmap 127.0.0.1 | sh",
    "nmap 127.0.0.1 && id",
    "nmap $(id) 127.0.0.1",
    "nmap `id` 127.0.0.1",
    "nmap 127.0.0.1 > /tmp/out",
    "nmap 127.0.0.1\nid",
    "curl http://127.0.0.1:8888/api/command",
    "curl localhost:8100/api/scopes",
    "curl http://localhost:08888/",
    "curl --connect-to ::127.0.0.1:8888 http://192.168.56.10/",
    "curl --resolve x.web-security-academy.net:80:8.8.8.8 http://x.web-security-academy.net/",
    "ffuf -w words.txt -u http://127.0.0.1:8100/FUZZ",
    "bash -c id",
    "python3 -c 1",
    "/tmp/nmap 127.0.0.1",
    "sudo nmap 127.0.0.1",
    "nmap 'unclosed 127.0.0.1",
]


class CommandGuardTest(unittest.TestCase):
    def test_allowed(self):
        for command in ALLOWED:
            with self.subTest(command):
                verdict = scope.check_command(command, RULES)
                self.assertTrue(verdict.ok, verdict.reason)

    def test_refused(self):
        for command in REFUSED:
            with self.subTest(command):
                self.assertFalse(scope.check_command(command, RULES).ok)

    def test_expansion_is_neutralized(self):
        verdict = scope.check_command('curl "http://127.0.0.1/$(id)`id`"', RULES)
        self.assertTrue(verdict.ok)
        self.assertEqual(verdict.command, "curl 'http://127.0.0.1/$(id)`id`'")

    def test_empty_scope_refuses_everything(self):
        self.assertFalse(scope.check_command("nmap 127.0.0.1", []).ok)


class CleanRulesTest(unittest.TestCase):
    def test_normalizes(self):
        rules = scope.clean_rules([" 10.10.5.7 ", "", "https://Shop.Example.com:8443/a?b", "10.10.5.7", "10.0.0.9/24", "*.htb.local"])
        self.assertEqual(rules, ["10.10.5.7", "shop.example.com", "10.0.0.0/24", "*.htb.local"])

    def test_refuses(self):
        for rule in ["", "*", "*.com", "0.0.0.0/0", "::/0", "8.0.0.0/8", "10.0.0", "999.1.1.1", "a b", "x;id", "http://"]:
            with self.subTest(rule), self.assertRaises(ValueError):
                scope.clean_rules([rule])


if __name__ == "__main__":
    unittest.main()
