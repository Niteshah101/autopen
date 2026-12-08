"""Command guard (SAFETY). Every command passes through check_command() right
before it runs, whether Claude proposed it or the operator typed it.

1. One plain tool invocation: no pipes, chaining, redirects or substitution.
   The command is re-quoted, so the shell HexStrike uses cannot expand anything.
2. The program must be a known security tool, never a shell or interpreter.
3. Every host found in the arguments must match the rules of the scope the command
   belongs to, and network tools need at least one.
4. Tools may not talk to AutoPen or HexStrike themselves, which could change the
   scope or run commands without this check.

Host detection works on text, so it is a guardrail and not a sandbox. The
operator's approval is the other half of the control, and with auto-approve on this
guard is the only one. When unsure, it refuses.
"""
import ipaddress
import re
import shlex
import socket
from dataclasses import dataclass

from .config import CONTROL_PORTS, KEY_FILE

NETWORK_TOOLS = frozenset(
    """nmap masscan rustscan gobuster ffuf feroxbuster dirb dirsearch nikto nuclei sqlmap
    wpscan whatweb wafw00f httpx katana curl hydra enum4linux enum4linux-ng smbmap
    smbclient rpcclient nbtscan nxc dig nslookup host ping traceroute sslscan dnsenum
    dnsrecon fierce arjun dalfox wfuzz gau""".split()
)
LOCAL_TOOLS = frozenset(
    "john hashcat binwalk exiftool strings file searchsploit hashid objdump checksec xxd".split()
)
INFO_FLAGS = {"--version", "-version", "-V", "--help", "-help", "-h"}

# Options that read targets or options from somewhere the guard cannot see.
HIDDEN_TARGET_FLAGS = {
    "nmap": r"-iL.*|-iR.*|--resume.*",
    "masscan": r"-iL.*|-c|--conf.*|--includefile.*|--include-file.*|--resume.*",
    "curl": r"-[a-zA-Z#0-9]*K.*|--conf.*|--connect-to.*|--reso.*",
    "nuclei": r"--?(l|list|config|resume|uncover|uq|uncover-query)(=.*)?",
    "httpx": r"--?(l|list|config|rr|request|resume)(=.*)?",
    "katana": r"--?(list|config|resume)(=.*)?",
    "sqlmap": r"-[mrlcg].*|--(?:conf|bulk|eval|os-|shell|wizard).*",
    "hydra": r"-M.*|-R",
    "dirsearch": r"-l.*|--(urls-file|url-file|urls|stdin|raw|config|cidr).*",
    "whatweb": r"-i.*|--input-file.*",
    "dig": r"-f.*",
    "ffuf": r"--?(request|config|input-cmd)(=.*)?",
    "feroxbuster": r"--(stdin|resume-from).*",
    "nbtscan": r"-f.*",
    "arjun": r"-i.*",
    "dalfox": r"file|pipe|server",
}

# Last labels that mean "file", not "domain". Extensions that are also real
# top-level domains (.py, .sh, .zip, .md ...) are left out on purpose.
FILE_EXTENSIONS = frozenset(
    """txt nse xml json html htm php js css lst log csv conf cfg yaml yml gnmap rule dict
    pcap hash bin exe jpg jpeg png gif pdf sql bak asp aspx jsp""".split()
)

_URL = re.compile(r"([a-z][a-z0-9+.\-]*)://([^/\s?#'\"]*)", re.I)
_OCTET = r"(?:\*|\d{1,3}(?:-\d{0,3})?(?:,\d{1,3}(?:-\d{0,3})?)*)"
_IPV4 = re.compile(rf"({_OCTET}(?:\.{_OCTET}){{3}})(/\d{{1,2}})?(?::\d+)?(?:/.*)?")
_DOMAIN = re.compile(r"(?:[a-z0-9_](?:[a-z0-9_-]*[a-z0-9_])?\.)+[a-z](?:[a-z0-9-]*[a-z0-9])", re.I)


@dataclass(frozen=True)
class Verdict:
    ok: bool
    reason: str
    command: str = ""  # safely quoted form, set only when ok

    def public(self) -> dict:
        return {"ok": self.ok, "reason": self.reason}


class Refused(Exception):
    pass


def _networks(rules):
    for rule in rules:
        try:
            yield ipaddress.ip_network(rule, strict=False)
        except ValueError:
            pass


def _range_in_scope(first, last, rules) -> bool:
    return any(net.version == first.version and first in net and last in net for net in _networks(rules))


def _name_in_scope(name: str, rules) -> bool:
    name = name.lower().rstrip(".")
    if not re.fullmatch(r"[a-z0-9._-]+", name):
        return False  # e.g. curl's {a,b} globbing
    for rule in rules:
        if rule.startswith("*."):
            if name == rule[2:] or name.endswith(rule[1:]):
                return True
        elif name == rule:
            return True
    return False


def _check_ipv4(text: str, cidr: str | None, rules) -> bool:
    """Handles plain IPs, CIDR, and nmap ranges such as 10.0.0-3.1,5 or 10.0.0.*"""
    low, high = [], []
    # Commas and dots never nest, so each dot-separated part is one octet.
    for octet in text.split("."):
        if octet == "*":
            low.append(0)
            high.append(255)
            continue
        numbers = []
        for part in octet.split(","):
            start, dash, end = part.partition("-")
            numbers += [int(start), int(end or 255) if dash else int(start)]
        low.append(min(numbers))
        high.append(max(numbers))
    if max(high) > 255:
        raise Refused(f"{text} is not a valid address")
    first = ipaddress.ip_address(".".join(map(str, low)))
    last = ipaddress.ip_address(".".join(map(str, high)))
    if cidr:
        if int(cidr[1:]) > 32:
            raise Refused(f"{text}{cidr} is not a valid network")
        first = ipaddress.ip_network(f"{first}{cidr}", strict=False)[0]
        last = ipaddress.ip_network(f"{last}{cidr}", strict=False)[-1]
    return _range_in_scope(first, last, rules)


def _require(ok: bool, host: str) -> str:
    if not ok:
        raise Refused(f"{host} is outside the authorized scope")
    return host


def _check_url_host(scheme: str, netloc: str, rules) -> str:
    if scheme.lower().endswith("file"):
        raise Refused("file:// URLs are not allowed")
    host = netloc.rsplit("@", 1)[-1]
    if host.startswith("["):
        host = host[1:].split("]")[0]
    else:
        host = re.sub(r":\d*$", "", host)
    try:
        address = ipaddress.ip_address(host)
        return _require(_range_in_scope(address, address, rules), host)
    except ValueError:
        return _require(_name_in_scope(host, rules), host or "A URL without a host")


def _check_piece(piece: str, rules) -> list[str]:
    match = _IPV4.fullmatch(piece)
    if match:
        shown = match[1] + (match[2] or "")
        return [_require(_check_ipv4(match[1], match[2], rules), shown)]
    if piece.startswith(("/", "./", "../", "~")):
        return []  # local path
    hosts = []
    for part in piece.split(","):
        if part.count(":") >= 2:
            try:
                net = ipaddress.ip_network(part.strip("[]"), strict=False)
            except ValueError:
                pass
            else:
                hosts.append(_require(_range_in_scope(net[0], net[-1], rules), part))
                continue
        match = _IPV4.fullmatch(part)
        if match:
            hosts.append(_require(_check_ipv4(match[1], match[2], rules), match[1] + (match[2] or "")))
            continue
        name, slash, path = part.partition("/")
        name = re.sub(r":\d+$", "", name).rstrip(".")
        is_domain = _DOMAIN.fullmatch(name) and name.rsplit(".", 1)[-1].lower() not in FILE_EXTENSIONS
        if is_domain or _name_in_scope(name, rules):
            if slash and re.fullmatch(r"\d{1,2}", path):
                raise Refused(f"{part} would scan the hosts around {name}; use an explicit IP range")
            hosts.append(_require(_name_in_scope(name, rules), name))
    return hosts


def _find_hosts(args: list[str], rules) -> list[str]:
    hosts = []
    for i, arg in enumerate(args):
        # 134744072, 0x08080808 and 8.8 are all ways to write an IP address.
        after_flag = i > 0 and args[i - 1].startswith("-")
        if re.fullmatch(r"0x[0-9a-f]+", arg, re.I) or (arg.isdigit() and int(arg) >= 2**24):
            raise Refused(f"{arg} could be an encoded address; write IPs in dotted form")
        if not after_flag and re.fullmatch(r"\d+(\.\d+){0,2}", arg):
            raise Refused(f"{arg} could be a shortened address; write IPs in dotted form")
        hosts += [_check_url_host(m[1], m[2], rules) for m in _URL.finditer(arg)]
        rest = re.sub(r"[a-z][a-z0-9+.\-]*://\S*", " ", arg, flags=re.I)
        for piece in re.split(r"[\s=@;\"'()<>|{}\\]+", rest):
            hosts += _check_piece(piece, rules)
    return hosts


def _is_this_machine(host: str) -> bool:
    if host.lower().rstrip(".").endswith("localhost"):
        return True
    try:
        address = ipaddress.ip_address(host)
    except ValueError:
        return False
    if address.is_loopback or address.is_unspecified:
        return True
    # Only addresses of this machine can be bound.
    family = socket.AF_INET6 if address.version == 6 else socket.AF_INET
    with socket.socket(family, socket.SOCK_DGRAM) as probe:
        try:
            probe.bind((host, 0))
            return True
        except OSError:
            return False


def clean_rules(lines: list[str]) -> list[str]:
    """Validate the targets of a scope. Raises ValueError with a message for the operator."""
    rules = []
    for line in lines:
        rule = line.strip().lower()
        if not rule:
            continue
        if "://" in rule:  # a pasted URL means its host
            rule = re.sub(r":\d*$", "", _URL.search(rule)[2].rsplit("@", 1)[-1]) if _URL.search(rule) else rule
        try:
            net = ipaddress.ip_network(rule, strict=False)
        except ValueError:
            net = None
        if net:
            smallest = 64 if net.version == 6 else 8 if net.is_private else 24
            if net.prefixlen < smallest:
                raise ValueError(f"{rule} is too broad. Use /{smallest} or smaller for this kind of range.")
            rule = str(net) if "/" in rule else str(net.network_address)
        elif rule.startswith("*."):
            if not _DOMAIN.fullmatch(rule[2:]):
                raise ValueError(f"{rule} is not valid. A wildcard needs a full domain, like *.example.com.")
        elif re.fullmatch(r"[\d./]+", rule) or not re.fullmatch(r"[a-z0-9]([a-z0-9_.-]*[a-z0-9])?", rule):
            raise ValueError(f"{rule} is not an IP address, range or hostname.")
        rules.append(rule)
    if not rules:
        raise ValueError("Add at least one target.")
    return list(dict.fromkeys(rules))


def _reject_shell_syntax(command: str) -> None:
    quote = None
    escaped = False
    for char in command:
        if escaped:
            escaped = False
        elif char == "\\" and quote != "'":
            escaped = True
        elif quote:
            if char == quote:
                quote = None
        elif char in "'\"":
            quote = char
        elif char in ";|&<>`$":
            raise Refused(
                f"Shell operator {char} is not allowed. Run one tool at a time, "
                "and put quotes around URLs or values that contain it"
            )


def check_command(command: str, rules: list[str]) -> Verdict:
    try:
        return _check(command.strip(), rules)
    except Refused as refusal:
        return Verdict(False, f"{refusal}.")


def _check(command: str, rules) -> Verdict:
    if not command:
        raise Refused("The command is empty")
    if not command.isascii() or not command.isprintable():
        raise Refused("Only single-line commands in plain ASCII are allowed")
    _reject_shell_syntax(command)
    try:
        argv = shlex.split(command)
    except ValueError as error:
        raise Refused(f"The command could not be parsed ({error})") from None

    tool, args = argv[0], argv[1:]
    if tool not in NETWORK_TOOLS | LOCAL_TOOLS:
        raise Refused(f"{tool or 'An empty program name'} is not on the list of allowed tools")
    if any(KEY_FILE.name in arg or re.search(r"(^|[/@=])\.env\b", arg) for arg in args):
        raise Refused("Commands may not touch AutoPen's key or settings files")
    hidden = HIDDEN_TARGET_FLAGS.get(tool)
    for arg in args:
        if hidden and re.fullmatch(hidden, arg):
            raise Refused(f"{tool} {arg} can load targets that the scope check cannot see")

    safe = shlex.join(argv)
    if tool in LOCAL_TOOLS:
        return Verdict(True, "Local tool, no network target.", safe)
    if len(args) == 1 and args[0] in INFO_FLAGS:
        return Verdict(True, "Prints tool information only.", safe)
    hosts = list(dict.fromkeys(_find_hosts(args, rules)))
    if not hosts:
        raise Refused("No target was recognized. Use a full IP address, hostname or URL")
    if tool not in ("nmap", "masscan") and any(map(_is_this_machine, hosts)):
        for arg in args:
            if any(int(port) in CONTROL_PORTS for port in re.findall(r":0*(\d{1,5})(?!\d)", arg)):
                raise Refused("Tools may not connect to AutoPen or HexStrike themselves")
    return Verdict(True, f"In scope: {', '.join(hosts)}", safe)
