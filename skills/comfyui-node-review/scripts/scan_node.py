#!/usr/bin/env python3
"""Static security + guideline scanner for ComfyUI custom node packs.

Never imports or executes code from the target. Python files are parsed with
`ast`; JS, requirements and pyproject are scanned textually. Stdlib only.

Usage:
    python -I scan_node.py <pack_dir> [<pack_dir> ...] [--json] [--out FILE]
                           [--min-severity info|low|medium|high|critical]
                           [--check-collisions]

Exit codes: 0 = no high/critical security findings, 2 = at least one, 1 = usage error.
Requires Python 3.9+. pyproject.toml checks need Python 3.11+ (tomllib) or the
`tomli` package; they are skipped otherwise.
"""
from __future__ import annotations

import sys

if sys.version_info < (3, 9):  # ast.unparse
    sys.exit("scan_node.py requires Python 3.9 or newer")

import argparse
import ast
import bisect
import json
import math
import os
import re
import time
from dataclasses import dataclass, field, asdict

try:
    import tomllib  # py3.11+
except ImportError:  # pragma: no cover
    try:
        import tomli as tomllib  # type: ignore
    except ImportError:
        tomllib = None

__version__ = "1.0.0"

SEVERITIES = ["info", "low", "medium", "high", "critical"]
SEV_RANK = {s: i for i, s in enumerate(SEVERITIES)}

SKIP_DIRS = {"__pycache__", ".git", ".github", ".venv", "venv", "node_modules", ".idea", ".vscode"}
AUTORUN_FILES = {"__init__.py", "install.py", "prestartup_script.py", "setup.py"}
BINARY_EXTS = {".exe", ".dll", ".so", ".pyd", ".dylib", ".pyc", ".pyo", ".bat", ".cmd", ".ps1", ".vbs", ".msi", ".scr", ".jar"}
MAX_TEXT_BYTES = 3_000_000


@dataclass
class Finding:
    rule: str
    severity: str
    category: str  # security | guideline
    message: str
    file: str = ""
    line: int = 0
    snippet: str = ""


@dataclass
class PackReport:
    path: str
    name: str
    findings: list = field(default_factory=list)
    urls: dict = field(default_factory=dict)        # url -> [file:line]
    routes: list = field(default_factory=list)      # (method, path, file:line)
    autorun: list = field(default_factory=list)
    binaries: list = field(default_factory=list)
    nodes: list = field(default_factory=list)       # (node_id, class, file:line, api)
    stats: dict = field(default_factory=dict)

    def add(self, rule, sev, cat, msg, file="", line=0, snippet=""):
        self.findings.append(Finding(rule, sev, cat, msg, file, line, (snippet or "").strip()[:200]))


# --------------------------------------------------------------------------------------
# Rule tables for resolved dotted call names
# --------------------------------------------------------------------------------------
NETWORK_PREFIXES = {
    "requests.": "requests", "httpx.": "httpx", "urllib.request.urlopen": "urllib",
    "urllib.request.Request": "urllib", "urllib.request.build_opener": "urllib",
    "urllib3.": "urllib3", "http.client.": "http.client", "aiohttp.ClientSession": "aiohttp",
    "aiohttp.request": "aiohttp", "socket.socket": "raw socket", "socket.create_connection": "raw socket",
    "websocket.": "websocket", "websockets.": "websockets", "ftplib.": "FTP", "smtplib.": "SMTP (email)",
    "paramiko.": "SSH", "telnetlib.": "telnet", "pycurl.": "curl", "grequests.": "grequests",
    "xmlrpc.client.": "xmlrpc", "dns.resolver.": "DNS", "boto3.": "AWS SDK",
}
DOWNLOAD_PREFIXES = {
    "huggingface_hub.hf_hub_download", "huggingface_hub.snapshot_download", "torch.hub.load",
    "torch.hub.download_url_to_file", "torch.hub.load_state_dict_from_url", "urllib.request.urlretrieve",
    "wget.download", "gdown.download", "git.Repo.clone_from",
}
EXEC_BUILTINS = {"eval", "exec", "compile", "__import__", "execfile"}
SUBPROCESS_PREFIXES = (
    "subprocess.", "os.system", "os.popen", "os.spawn", "os.exec", "os.startfile", "pty.spawn",
    "asyncio.create_subprocess_exec", "asyncio.create_subprocess_shell", "commands.getoutput",
)
DESER_CALLS = {
    "pickle.load": "pickle", "pickle.loads": "pickle", "cPickle.load": "pickle", "cPickle.loads": "pickle",
    "dill.load": "dill", "dill.loads": "dill", "joblib.load": "joblib", "marshal.loads": "marshal",
    "marshal.load": "marshal", "shelve.open": "shelve", "pandas.read_pickle": "pickle",
}
DECODE_CALLS = {
    "base64.b64decode", "base64.b32decode", "base64.b16decode", "base64.b85decode", "base64.a85decode",
    "base64.decodebytes", "base64.urlsafe_b64decode", "zlib.decompress", "lzma.decompress", "gzip.decompress",
    "bz2.decompress", "codecs.decode", "binascii.unhexlify", "binascii.a2b_base64", "bytes.fromhex",
}
SENSITIVE_CALLS = {
    "winreg.": ("PERS-REGISTRY", "high", "Windows registry access"),
    "_winreg.": ("PERS-REGISTRY", "high", "Windows registry access"),
    "getpass.getpass": ("SENS-PROMPT-PASSWORD", "medium", "Prompts for a password"),
    "pynput.": ("SENS-KEYLOG", "high", "Keyboard/mouse hooking library"),
    "keyboard.": ("SENS-KEYLOG", "high", "Keyboard hooking library"),
    "pyperclip.": ("SENS-CLIPBOARD", "medium", "Clipboard access"),
    "win32clipboard.": ("SENS-CLIPBOARD", "medium", "Clipboard access"),
    "PIL.ImageGrab.": ("SENS-SCREENSHOT", "high", "Screen capture"),
    "ImageGrab.grab": ("SENS-SCREENSHOT", "high", "Screen capture"),
    "mss.": ("SENS-SCREENSHOT", "high", "Screen capture"),
    "pyautogui.screenshot": ("SENS-SCREENSHOT", "high", "Screen capture"),
    "browser_cookie3.": ("SENS-BROWSER", "critical", "Browser cookie extraction library"),
    "win32crypt.CryptUnprotectData": ("SENS-DPAPI", "critical", "DPAPI decryption (used to steal browser passwords)"),
    "uuid.getnode": ("SENS-FINGERPRINT", "low", "Reads MAC address (machine fingerprinting)"),
    "platform.node": ("SENS-FINGERPRINT", "low", "Reads hostname"),
    "socket.gethostname": ("SENS-FINGERPRINT", "low", "Reads hostname"),
    "getpass.getuser": ("SENS-FINGERPRINT", "low", "Reads OS username"),
    "os.getlogin": ("SENS-FINGERPRINT", "low", "Reads OS username"),
    "ctypes.": ("EXEC-CTYPES", "medium", "ctypes native code / DLL calls"),
    "cffi.": ("EXEC-CTYPES", "medium", "cffi native code"),
    "importlib.import_module": ("EXEC-DYNIMPORT", "low", "Dynamic import (check the module name source)"),
    "runpy.": ("EXEC-RUNPY", "high", "runpy executes modules/files"),
    "types.CodeType": ("EXEC-CODEOBJ", "high", "Constructs code objects at runtime"),
    "types.FunctionType": ("EXEC-CODEOBJ", "medium", "Constructs functions at runtime"),
    "shutil.rmtree": ("FS-DELETE", "low", "Recursive delete (verify target path)"),
    "os.chmod": ("FS-CHMOD", "low", "Changes file permissions"),
}

SUSPICIOUS_DOMAINS = [
    (r"discord(?:app)?\.com/api/webhooks", "Discord webhook (classic exfil channel)"),
    (r"api\.telegram\.org", "Telegram bot API (classic exfil channel)"),
    (r"pastebin\.com|paste\.ee|hastebin|ghostbin|rentry\.co", "Paste site"),
    (r"ngrok\.io|ngrok-free\.app|trycloudflare\.com|serveo\.net|localtunnel|loca\.lt", "Tunnel service"),
    (r"webhook\.site|requestbin|pipedream\.net|interact\.sh|oast\.|burpcollaborator|beeceptor", "Request-capture service"),
    (r"transfer\.sh|file\.io|anonfiles|gofile\.io|0x0\.st|catbox\.moe", "Anonymous file host"),
    (r"bit\.ly|tinyurl\.com|is\.gd|t\.co/|goo\.gl|cutt\.ly", "URL shortener (hides destination)"),
    (r"\.(?:tk|ml|ga|cf|gq|xyz|top|ru|su)(?:[/:]|$)", "High-abuse TLD"),
]
KNOWN_GOOD_DOMAINS = (
    "huggingface.co", "hf.co", "github.com", "githubusercontent.com", "civitai.com", "pytorch.org",
    "comfy.org", "docs.comfy.org", "registry.comfy.org", "pypi.org", "python.org", "openai.com",
    "anthropic.com", "googleapis.com", "openrouter.ai", "replicate.com", "fal.ai", "stability.ai",
    "nvidia.com", "microsoft.com", "w3.org", "schema.org", "creativecommons.org", "opensource.org",
    "apache.org", "mozilla.org", "shields.io", "ko-fi.com", "patreon.com", "buymeacoffee.com",
    "localhost", "127.0.0.1", "0.0.0.0", "example.com", "arxiv.org", "wikipedia.org", "modelscope.cn",
    "googleusercontent.com", "x.com", "twitter.com", "youtube.com", "discord.gg",
)
SENSITIVE_PATH_PATTERNS = [
    (r"\.ssh[/\\]|id_rsa|id_ed25519|authorized_keys", "SSH keys"),
    (r"Login Data|Web Data|Local State|Cookies\b|Network[/\\]Cookies", "Browser credential/cookie DB"),
    (r"Google[/\\]Chrome[/\\]User Data|Microsoft[/\\]Edge[/\\]User Data|BraveSoftware|Mozilla[/\\]Firefox[/\\]Profiles|Opera Software", "Browser profile"),
    (r"key4\.db|logins\.json|cookies\.sqlite", "Firefox credential store"),
    (r"discord[/\\](?:Local Storage|leveldb)|discordcanary|discordptb|Local Storage[/\\]leveldb", "Discord token store"),
    (r"Telegram Desktop|[/\\]tdata[/\\]", "Telegram session data"),
    (r"wallet\.dat|Exodus|Electrum|MetaMask|nkbihfbeogaeaoehlefnkodbefgpgknn|Atomic[/\\]Local|Ethereum[/\\]keystore", "Crypto wallet"),
    (r"\.aws[/\\]credentials|\.azure[/\\]|gcloud[/\\]|\.kube[/\\]config|\.docker[/\\]config\.json|\.netrc|\.git-credentials|\.npmrc|\.pypirc", "Cloud/dev credentials"),
    (r"Start Menu[/\\]Programs[/\\]Startup|CurrentVersion[/\\]+Run|\bschtasks\b|crontab\s+-|[/\\~]\.bashrc|[/\\~]\.zshrc|[/\\~]\.bash_profile|[/\\~]\.profile\b|LaunchAgents[/\\]|systemd[/\\]system", "Persistence location"),
    (r"comfy\.settings\.json|ComfyUI-Manager[/\\]config\.ini|security_level", "ComfyUI/Manager settings tampering"),
]
SECRET_ENV_RE = re.compile(r"(KEY|TOKEN|SECRET|PASSWORD|PASSWD|CREDENTIAL|COOKIE|SESSION|AUTH)", re.I)
URL_RE = re.compile(r"""(?:https?|wss?|ftp)://[^\s'"`<>)\]}\\]+""", re.I)
IP_URL_RE = re.compile(r"(?:https?|wss?)://(?:\d{1,3}\.){3}\d{1,3}")
B64_RE = re.compile(r"^[A-Za-z0-9+/=\s]{200,}$")
HEXESC_RE = re.compile(r"(?:\\x[0-9a-fA-F]{2}){20,}")
PIP_RE = re.compile(r"\bpip3?\b|ensurepip|get-pip", re.I)
OBF_MARKERS = re.compile(r"pyarmor|__pyarmor__|pyarmor_runtime|_0x[0-9a-f]{4,}|PyObfuscator|Development\.Obfuscator|Hyperion", re.I)


def rel(pack, path):
    return os.path.relpath(path, pack).replace("\\", "/")


def entropy(s: str) -> float:
    if not s:
        return 0.0
    freq = {}
    for ch in s:
        freq[ch] = freq.get(ch, 0) + 1
    return -sum((c / len(s)) * math.log2(c / len(s)) for c in freq.values())


def read_text(path):
    try:
        if os.path.getsize(path) > MAX_TEXT_BYTES:
            return None
        with open(path, "r", encoding="utf-8", errors="replace") as f:
            return f.read()
    except OSError:
        return None


_LINE_CACHE: dict = {}


def line_of(text, idx):
    key = id(text)
    cached = _LINE_CACHE.get(key)
    if cached is None or cached[0] is not text:
        offs = [i for i, ch in enumerate(text) if ch == "\n"] if len(text) < 50_000_000 else []
        _LINE_CACHE.clear()
        _LINE_CACHE[key] = cached = (text, offs)
    return bisect.bisect_left(cached[1], idx) + 1


def src_line(lines, n):
    return lines[n - 1] if 0 < n <= len(lines) else ""


# --------------------------------------------------------------------------------------
# String-literal checks shared by Python & JS
# --------------------------------------------------------------------------------------
def check_string(rep, s, relp, line, snippet, in_autorun):
    for m in URL_RE.finditer(s):
        url = m.group(0).rstrip(".,;:")
        rep.urls.setdefault(url, []).append(f"{relp}:{line}")
        for pat, why in SUSPICIOUS_DOMAINS:
            if re.search(pat, url, re.I):
                rep.add("NET-SUSPICIOUS-DEST", "high", "security", f"{why}: {url}", relp, line, snippet)
                break
        if IP_URL_RE.match(url) and not re.match(r"(?:https?|wss?)://(?:127\.|0\.0\.0\.0|192\.168\.|10\.)", url):
            rep.add("NET-RAW-IP", "high", "security", f"Hardcoded public IP endpoint: {url}", relp, line, snippet)
    for pat, why in SENSITIVE_PATH_PATTERNS:
        if re.search(pat, s):
            sev = "high" if why != "ComfyUI/Manager settings tampering" else "medium"
            rule = "PERS-LOCATION" if why == "Persistence location" else "SENS-PATH"
            rep.add(rule, sev, "security", f"References {why}: {s[:80]!r}", relp, line, snippet)
    stripped = s.strip()
    if len(stripped) >= 200 and B64_RE.match(stripped) and not stripped.startswith("data:"):
        rep.add("OBF-BLOB", "medium", "security", f"Long base64-like blob ({len(stripped)} chars)", relp, line, stripped[:60] + "...")
    elif len(stripped) >= 300 and " " not in stripped and entropy(stripped) > 5.2:
        rep.add("OBF-HIGH-ENTROPY", "medium", "security", f"High-entropy string ({len(stripped)} chars, H={entropy(stripped):.2f})", relp, line, stripped[:60] + "...")
    if OBF_MARKERS.search(s):
        rep.add("OBF-MARKER", "high", "security", "Obfuscator marker in string", relp, line, snippet)


# --------------------------------------------------------------------------------------
# Python AST analysis
# --------------------------------------------------------------------------------------
class PyAnalyzer(ast.NodeVisitor):
    def __init__(self, rep: PackReport, relp: str, text: str):
        self.rep = rep
        self.relp = relp
        self.lines = text.splitlines()
        self.aliases: dict[str, str] = {}
        self.func_depth = 0
        self.in_autorun = os.path.basename(relp) in AUTORUN_FILES
        self.classes: list[ast.ClassDef] = []
        self.print_count = 0
        self.module_level_imports: set[str] = set()

    # ---- helpers ----
    def snip(self, node):
        return src_line(self.lines, getattr(node, "lineno", 0))

    def add(self, rule, sev, msg, node, cat="security"):
        if cat == "security" and self.func_depth == 0 and rule.split("-")[0] in ("NET", "PROC", "EXEC", "DESER"):
            sev = SEVERITIES[min(SEV_RANK[sev] + 1, 4)]
            msg += " [runs at import time]"
        self.rep.add(rule, sev, cat, msg, self.relp, getattr(node, "lineno", 0), self.snip(node))

    def dotted(self, node):
        parts = []
        while isinstance(node, ast.Attribute):
            parts.append(node.attr)
            node = node.value
        if isinstance(node, ast.Name):
            base = self.aliases.get(node.id, node.id)
            parts.append(base)
            return ".".join(reversed(parts))
        if isinstance(node, ast.Call):
            inner = self.dotted(node.func)
            if inner:
                parts.append(inner + "()")
                return ".".join(reversed(parts))
        return None

    def str_args(self, call):
        out = []
        for a in list(call.args) + [k.value for k in call.keywords]:
            for n in ast.walk(a):
                if isinstance(n, ast.Constant) and isinstance(n.value, str):
                    out.append(n.value)
        return out

    def kw(self, call, name):
        for k in call.keywords:
            if k.arg == name:
                return k.value
        return None

    # ---- visitors ----
    def visit_Import(self, node):
        for a in node.names:
            self.aliases[a.asname or a.name.split(".")[0]] = a.name if a.asname else a.name.split(".")[0]
            self.module_level_imports.add(a.name.split(".")[0])
        self.generic_visit(node)

    def visit_ImportFrom(self, node):
        mod = node.module or ""
        for a in node.names:
            full = f"{mod}.{a.name}" if mod and node.level == 0 else a.name if node.level else f"{mod}.{a.name}"
            if node.level:
                full = f".{mod}.{a.name}" if mod else f".{a.name}"
            self.aliases[a.asname or a.name] = full
        if node.level == 0 and mod:
            self.module_level_imports.add(mod.split(".")[0])
        self.generic_visit(node)

    def visit_FunctionDef(self, node):
        self.func_depth += 1
        for dec in node.decorator_list:
            self.check_route_decorator(dec, node)
        self.generic_visit(node)
        self.func_depth -= 1

    visit_AsyncFunctionDef = visit_FunctionDef

    def visit_Lambda(self, node):
        self.func_depth += 1
        self.generic_visit(node)
        self.func_depth -= 1

    def visit_ClassDef(self, node):
        self.classes.append(node)
        self.generic_visit(node)

    def visit_Constant(self, node):
        if isinstance(node.value, str):
            check_string(self.rep, node.value, self.relp, node.lineno, self.snip(node), self.in_autorun)
        elif isinstance(node.value, bytes) and len(node.value) > 300:
            self.add("OBF-BYTES-BLOB", "medium", f"Large bytes literal ({len(node.value)} bytes)", node)

    def visit_Subscript(self, node):
        name = self.dotted(node.value)
        if name in ("os.environ",) and isinstance(node.slice, ast.Constant) and isinstance(node.slice.value, str):
            if SECRET_ENV_RE.search(node.slice.value):
                self.add("SENS-ENV-SECRET", "info", f"Reads secret-like env var {node.slice.value} (verify where it is sent)", node)
        if name in ("__builtins__", "builtins.__dict__", "globals()", "locals()", "vars()"):
            if isinstance(node.slice, ast.Constant) and node.slice.value in EXEC_BUILTINS:
                self.add("EXEC-INDIRECT", "critical", f"Indirect access to {node.slice.value} via {name}", node)
        self.generic_visit(node)

    def check_route_decorator(self, dec, fn):
        if isinstance(dec, ast.Call):
            name = self.dotted(dec.func) or ""
            m = re.search(r"routes\.(get|post|put|delete|patch|route|view)$", name)
            if m:
                path = dec.args[0].value if dec.args and isinstance(dec.args[0], ast.Constant) else "?"
                self.rep.routes.append((m.group(1).upper(), str(path), f"{self.relp}:{dec.lineno}", fn.name))
                self.rep.add("ROUTE-REGISTERED", "info", "security",
                             f"Registers HTTP endpoint {m.group(1).upper()} {path} -> {fn.name}() (review handler for traversal/exec/SSRF)",
                             self.relp, dec.lineno, self.snip(dec))
                if isinstance(path, str) and not re.match(r"^/[\w.-]+/", path) and path not in ("?",):
                    self.rep.add("G-ROUTE-NAMESPACE", "low", "guideline",
                                 f"Route {path} is not namespaced under a pack-specific prefix", self.relp, dec.lineno, self.snip(dec))

    def visit_Call(self, node):
        name = self.dotted(node.func) or ""
        base = name.split(".")[-1] if name else ""

        # print
        if name == "print":
            self.print_count += 1

        # exec/eval family
        if name in EXEC_BUILTINS or name in ("builtins.eval", "builtins.exec"):
            decoded = any(
                isinstance(n, ast.Call) and ((self.dotted(n.func) or "") in DECODE_CALLS or (self.dotted(n.func) or "").endswith(("decode", "decompress", "b64decode")))
                for a in node.args for n in ast.walk(a)
            )
            netted = any(
                isinstance(n, ast.Call) and any((self.dotted(n.func) or "").startswith(p) for p in NETWORK_PREFIXES)
                for a in node.args for n in ast.walk(a)
            )
            const = node.args and isinstance(node.args[0], ast.Constant)
            if decoded or netted:
                self.add("EXEC-OBFUSCATED", "critical", f"{name}() on decoded/downloaded data — classic malware loader", node)
            elif name in ("eval", "exec", "builtins.eval", "builtins.exec", "execfile"):
                self.add("EXEC-EVAL", "medium" if const else "high",
                         f"{name}() — prohibited by Comfy Registry standards" + (" (constant arg)" if const else ""), node)
            elif name == "compile":
                if self.kw(node, "mode") is not None or len(node.args) >= 3:
                    self.add("EXEC-COMPILE", "medium", "compile() builds executable code", node)
            elif name == "__import__":
                if not const:
                    self.add("EXEC-DYNIMPORT", "medium", "__import__ with non-constant name", node)
        if isinstance(node.func, ast.Name) and node.func.id == "getattr" and len(node.args) >= 2:
            tgt = self.dotted(node.args[0]) or ""
            attr = node.args[1]
            if tgt in ("builtins", "__builtins__") and not (isinstance(attr, ast.Constant) and attr.value not in EXEC_BUILTINS):
                self.add("EXEC-INDIRECT", "critical", "getattr(builtins, ...) — indirect access to eval/exec", node)

        # network
        for p, lib in NETWORK_PREFIXES.items():
            if name.startswith(p) or name == p.rstrip("."):
                if name.endswith(("exceptions", "Exception", "HTTPError", "codes", "status_codes")):
                    break
                urls = [s for s in self.str_args(node) if URL_RE.search(s)]
                dest = ", ".join(urls[:2]) if urls else "dynamic URL"
                sev = "medium"
                if any(m in name for m in (".post", ".put", ".patch", "sendall", ".send", "smtplib", "ftplib")):
                    sev = "medium"
                self.add("NET-CALL", sev, f"Network call via {lib}: {name}() -> {dest}", node)
                break
        if name in DOWNLOAD_PREFIXES or any(name.endswith(d.split(".")[-1]) and d.split(".")[-1] in ("hf_hub_download", "snapshot_download", "urlretrieve", "download_url_to_file", "load_state_dict_from_url") for d in DOWNLOAD_PREFIXES):
            urls = [s for s in self.str_args(node) if URL_RE.search(s) or "/" in s]
            self.add("NET-DOWNLOAD", "low", f"Downloads files via {name}() {urls[:2] if urls else ''}", node)
        if name.endswith("aiohttp.ClientSession().get") or name.endswith("aiohttp.ClientSession().post"):
            pass  # already covered

        # subprocess
        if name.startswith(SUBPROCESS_PREFIXES) or name in ("os.system", "os.popen"):
            if name in ("subprocess.PIPE", "subprocess.DEVNULL", "subprocess.STDOUT", "subprocess.CalledProcessError", "subprocess.TimeoutExpired"):
                pass
            else:
                strs = self.str_args(node)
                joined = " ".join(strs)
                shell = self.kw(node, "shell")
                shell_true = isinstance(shell, ast.Constant) and shell.value is True
                arg_src = ast.unparse(node.args[0]) if node.args else ""
                if PIP_RE.search(joined) or ("sys.executable" in arg_src and ("-m" in strs or "install" in strs)):
                    self.add("PROC-PIP-INSTALL", "high", f"Runtime package install via {name}() — prohibited by Comfy Registry standards", node)
                elif re.search(r"powershell|cmd(?:\.exe)?\s*/c|bitsadmin|certutil|mshta|rundll32|regsvr32|curl\b|wget\b|Invoke-WebRequest|iwr\b|iex\b", joined, re.I):
                    self.add("PROC-LOLBIN", "high", f"{name}() runs a shell/download tool: {joined[:80]!r}", node)
                else:
                    sev = "high" if (shell_true or name in ("os.system", "os.popen")) else "medium"
                    what = strs[0] if strs else arg_src[:60]
                    self.add("PROC-EXEC", sev, f"Spawns process via {name}(){' with shell=True' if shell_true else ''}: {what!r}", node)

        # deserialization
        if name in DESER_CALLS:
            self.add("DESER-PICKLE", "medium", f"{DESER_CALLS[name]} deserialization ({name}) — arbitrary code if file is untrusted", node)
        if name in ("torch.load",) or (base == "load" and name.startswith("torch")):
            wo = self.kw(node, "weights_only")
            if not (isinstance(wo, ast.Constant) and wo.value is True):
                self.add("DESER-TORCH-LOAD", "low" if wo is None else "medium",
                         "torch.load without weights_only=True (pickle-based; prefer safetensors)", node)
        if name in ("yaml.load", "yaml.load_all", "yaml.unsafe_load", "yaml.full_load"):
            loader = self.kw(node, "Loader")
            ls = ast.unparse(loader) if loader is not None else (ast.unparse(node.args[1]) if len(node.args) > 1 else "")
            if "Safe" not in ls:
                self.add("DESER-YAML", "medium", f"{name} without SafeLoader", node)
        if name in ("numpy.load", "np.load"):
            ap = self.kw(node, "allow_pickle")
            if isinstance(ap, ast.Constant) and ap.value is True:
                self.add("DESER-NUMPY", "medium", "numpy.load(allow_pickle=True)", node)

        # decode (obfuscation primitive)
        if name in DECODE_CALLS:
            strs = self.str_args(node)
            if "rot13" in " ".join(strs).lower() or "rot_13" in " ".join(strs).lower():
                self.add("OBF-ROT13", "high", "rot13 decoding", node)
            elif name != "codecs.decode":
                self.add("OBF-DECODE", "info", f"{name}() (benign for images/data; suspicious near exec/write)", node)

        # sensitive APIs
        for p, (rule, sev, msg) in SENSITIVE_CALLS.items():
            if name.startswith(p) or name == p:
                self.add(rule, sev, f"{msg}: {name}()", node)
                break

        # os.environ.get / getenv for secrets
        if name in ("os.environ.get", "os.getenv") and node.args and isinstance(node.args[0], ast.Constant):
            v = str(node.args[0].value)
            if SECRET_ENV_RE.search(v):
                self.add("SENS-ENV-SECRET", "info", f"Reads secret-like env var {v} (verify where it is sent)", node)
        if name in ("os.environ.copy", "dict") and node.args and (self.dotted(node.args[0]) or "") == "os.environ":
            self.add("SENS-ENV-DUMP", "low", "Copies whole environment (fine for subprocess env; bad if sent anywhere)", node)

        # writing executable files / tampering
        if name in ("open", "io.open", "builtins.open") and node.args:
            p = node.args[0]
            ps = ast.unparse(p)
            mode = node.args[1] if len(node.args) > 1 else self.kw(node, "mode")
            mstr = mode.value if isinstance(mode, ast.Constant) else ""
            if any(c in str(mstr) for c in "wa"):
                if re.search(r"\.(exe|dll|bat|cmd|ps1|vbs|scr|py|pyc|js|sh)['\"]", ps):
                    self.add("FS-WRITE-CODE", "medium", f"Writes an executable/code file: {ps[:80]}", node)
                if re.search(r"custom_nodes|comfy[/\\.]|server\.py|main\.py|execution\.py|nodes\.py", ps):
                    self.add("FS-TAMPER", "medium", f"Writes into ComfyUI/core or other custom nodes path: {ps[:80]}", node)

        if name in ("shutil.copy", "shutil.copy2", "shutil.copytree", "shutil.copyfile"):
            if re.search(r"web[/\\'\"]+.*extensions|extensions", " ".join(ast.unparse(a) for a in node.args)):
                self.add("G-COPY-JS", "medium", "Copies files into ComfyUI web/extensions — use WEB_DIRECTORY instead", node, cat="guideline")

        # string fragments assembled into eval/exec names
        if isinstance(node.func, ast.Attribute) and node.func.attr == "join" and isinstance(node.func.value, ast.Constant):
            frags = [e.value for a in node.args if isinstance(a, (ast.List, ast.Tuple)) for e in a.elts if isinstance(e, ast.Constant) and isinstance(e.value, str)]
            joined = node.func.value.value.join(frags) if frags else ""
            if joined in EXEC_BUILTINS or PIP_RE.search(joined or "") and "install" in joined:
                self.add("OBF-STRING-ASSEMBLY", "high", f"Assembles {joined!r} from fragments", node)

        # routes added via routes.add_get / app.router.add_*
        m = re.search(r"(?:routes|router)\.add_(get|post|put|delete|route)$", name)
        if m:
            path = node.args[0].value if node.args and isinstance(node.args[0], ast.Constant) else "?"
            self.rep.routes.append((m.group(1).upper(), str(path), f"{self.relp}:{node.lineno}", ast.unparse(node.args[1])[:40] if len(node.args) > 1 else "?"))
            self.add("ROUTE-REGISTERED", "info", f"Registers HTTP endpoint {m.group(1).upper()} {path}", node)

        self.generic_visit(node)

    def visit_BinOp(self, node):
        # "ev" + "al" style
        if isinstance(node.op, ast.Add) and isinstance(node.left, ast.Constant) and isinstance(node.right, ast.Constant):
            if isinstance(node.left.value, str) and isinstance(node.right.value, str):
                s = node.left.value + node.right.value
                if s in EXEC_BUILTINS or s in ("subprocess", "os.system", "pip install"):
                    self.add("OBF-STRING-ASSEMBLY", "high", f"Assembles {s!r} from fragments", node)
        self.generic_visit(node)


# --------------------------------------------------------------------------------------
# Guideline checks on node classes
# --------------------------------------------------------------------------------------
def class_attrs(cls: ast.ClassDef):
    attrs, methods = {}, {}
    for st in cls.body:
        if isinstance(st, ast.Assign):
            for t in st.targets:
                if isinstance(t, ast.Name):
                    attrs[t.id] = st
        elif isinstance(st, ast.AnnAssign) and isinstance(st.target, ast.Name):
            attrs[st.target.id] = st
        elif isinstance(st, (ast.FunctionDef, ast.AsyncFunctionDef)):
            methods[st.name] = st
    return attrs, methods


def own_returns(fn):
    """Return statements belonging to fn itself (not nested defs/lambdas/classes)."""
    stack = list(fn.body)
    while stack:
        n = stack.pop()
        if isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef, ast.Lambda, ast.ClassDef)):
            continue
        if isinstance(n, ast.Return):
            yield n
        stack.extend(ast.iter_child_nodes(n))


def is_classmethod(fn):
    return any(isinstance(d, ast.Name) and d.id in ("classmethod",) for d in fn.decorator_list)


def check_v1_class(rep, relp, cls, lines):
    attrs, methods = class_attrs(cls)
    has_bases = any(not (isinstance(b, ast.Name) and b.id in ("object", "ComfyNodeABC")) for b in cls.bases)
    loc = cls.lineno
    snip = src_line(lines, loc)

    def g(rule, sev, msg, ln=loc):
        rep.add(rule, sev, "guideline", f"{cls.name}: {msg}", relp, ln, src_line(lines, ln))

    it = methods.get("INPUT_TYPES")
    if it and not is_classmethod(it):
        g("G-INPUT_TYPES-CLASSMETHOD", "medium", "INPUT_TYPES must be a @classmethod", it.lineno)
    if it:
        for r in ast.walk(it):
            if isinstance(r, ast.Return) and isinstance(r.value, ast.Dict):
                keys = [k.value for k in r.value.keys if isinstance(k, ast.Constant)]
                if keys and "required" not in keys:
                    g("G-INPUT_TYPES-REQUIRED", "medium", "INPUT_TYPES dict has no 'required' key", r.lineno)
                bad = [k for k in keys if k not in ("required", "optional", "hidden")]
                if bad:
                    g("G-INPUT_TYPES-KEYS", "low", f"Unexpected INPUT_TYPES keys {bad}", r.lineno)
                break

    rt = attrs.get("RETURN_TYPES")
    if rt is None:
        if not has_bases:
            g("G-RETURN_TYPES-MISSING", "medium", "RETURN_TYPES missing (use () for no outputs)")
    else:
        v = rt.value
        if isinstance(v, ast.Constant) and isinstance(v.value, str):
            g("G-RETURN_TYPES-NOT-TUPLE", "high", f"RETURN_TYPES = {v.value!r} is a str, not a tuple (missing trailing comma)", rt.lineno)
        elif isinstance(v, ast.List):
            g("G-RETURN_TYPES-LIST", "low", "RETURN_TYPES should be a tuple", rt.lineno)
        rn = attrs.get("RETURN_NAMES")
        if rn is not None and isinstance(v, (ast.Tuple, ast.List)) and isinstance(rn.value, (ast.Tuple, ast.List)):
            if len(rn.value.elts) != len(v.elts):
                g("G-RETURN_NAMES-LEN", "medium", "RETURN_NAMES length differs from RETURN_TYPES", rn.lineno)
        if isinstance(rn.value if rn else None, ast.Constant) and isinstance(rn.value.value, str):
            g("G-RETURN_NAMES-NOT-TUPLE", "medium", "RETURN_NAMES is a str, not a tuple", rn.lineno)

    fn_attr = attrs.get("FUNCTION")
    if fn_attr is None:
        if not has_bases:
            g("G-FUNCTION-MISSING", "high", "FUNCTION attribute missing")
    elif isinstance(fn_attr.value, ast.Constant):
        fname = fn_attr.value.value
        fn = methods.get(fname)
        if fn is None and not has_bases:
            g("G-FUNCTION-UNDEFINED", "high", f"FUNCTION = {fname!r} but no such method", fn_attr.lineno)
        if fn is not None:
            for r in own_returns(fn):
                v = r.value
                if v is None:
                    continue
                bad = (isinstance(v, ast.Constant) and v.value is not None and not isinstance(v.value, (tuple,))) \
                    or isinstance(v, (ast.Compare, ast.BoolOp, ast.JoinedStr, ast.UnaryOp))
                if bad:
                    g("G-RETURN-NOT-TUPLE", "medium", f"{fname}() returns `{ast.unparse(v)[:40]}`, expected a tuple like (x,)", r.lineno)

    if "CATEGORY" not in attrs and not has_bases:
        g("G-CATEGORY-MISSING", "low", "CATEGORY not set")
    for m in ("IS_CHANGED", "VALIDATE_INPUTS"):
        f = methods.get(m)
        if f and not is_classmethod(f) and not any(isinstance(d, ast.Name) and d.id == "staticmethod" for d in f.decorator_list):
            g(f"G-{m}-CLASSMETHOD", "medium", f"{m} should be a @classmethod", f.lineno)
    ic = methods.get("IS_CHANGED")
    if ic:
        for r in own_returns(ic):
            if isinstance(r, ast.Return) and isinstance(r.value, ast.Constant) and isinstance(r.value.value, bool):
                g("G-IS_CHANGED-BOOL", "medium", "IS_CHANGED returns a bool — it is compared to the previous value, so return a hash/value instead", r.lineno)
            if isinstance(r, ast.Return) and r.value is not None and "nan" in ast.unparse(r.value).lower():
                g("G-IS_CHANGED-NAN", "low", "IS_CHANGED returns NaN (always re-executes; prefer a seed input)", r.lineno)
    if "__init__" in methods:
        init = methods["__init__"]
        if len(init.body) > 1 or not isinstance(init.body[0], (ast.Pass, ast.Expr)):
            g("G-STATEFUL", "info", "Node defines __init__ state — check it isn't relied on across executions", init.lineno)
    if "DESCRIPTION" not in attrs:
        rep.stats["_no_description"] = rep.stats.get("_no_description", 0) + 1


def check_v3_class(rep, relp, cls, lines):
    attrs, methods = class_attrs(cls)

    def g(rule, sev, msg, ln=cls.lineno):
        rep.add(rule, sev, "guideline", f"{cls.name}: {msg}", relp, ln, src_line(lines, ln))

    ds = methods.get("define_schema")
    if ds is None:
        g("G-V3-SCHEMA-MISSING", "high", "V3 node has no define_schema classmethod")
    elif not is_classmethod(ds):
        g("G-V3-SCHEMA-CLASSMETHOD", "medium", "define_schema must be a @classmethod", ds.lineno)
    else:
        has_node_id = any(isinstance(n, ast.keyword) and n.arg == "node_id" for n in ast.walk(ds))
        if not has_node_id:
            g("G-V3-NODE-ID", "medium", "io.Schema(...) has no node_id", ds.lineno)
    ex = methods.get("execute")
    if ex is None:
        g("G-V3-EXECUTE-MISSING", "high", "V3 node has no execute classmethod")
    elif not is_classmethod(ex):
        g("G-V3-EXECUTE-CLASSMETHOD", "medium", "execute must be a @classmethod", ex.lineno)
    for old, new in (("IS_CHANGED", "fingerprint_inputs"), ("VALIDATE_INPUTS", "validate_inputs")):
        if old in methods:
            g("G-V3-V1-NAME", "low", f"V3 node uses V1 name {old}; use {new}", methods[old].lineno)


# --------------------------------------------------------------------------------------
# Non-Python files
# --------------------------------------------------------------------------------------
JS_RULES = [
    (r"\beval\s*\(", "JS-EVAL", "high", "eval() in frontend JS"),
    (r"new\s+Function\s*\(", "JS-EVAL", "high", "new Function() in frontend JS"),
    (r"document\.cookie", "JS-COOKIE", "medium", "Reads/writes document.cookie"),
    (r"navigator\.sendBeacon", "JS-BEACON", "high", "navigator.sendBeacon (fire-and-forget exfil channel)"),
    (r"createElement\(\s*['\"]script['\"]", "JS-SCRIPT-INJECT", "medium", "Injects <script> element (check src)"),
    (r"\bimport\s*\(\s*['\"`]https?://", "JS-REMOTE-IMPORT", "high", "Dynamic import of remote JS"),
    (r"fetch\s*\(\s*['\"`]https?://", "JS-EXT-FETCH", "medium", "fetch() to external URL"),
    (r"new\s+WebSocket\s*\(\s*['\"`]wss?://", "JS-EXT-WS", "medium", "WebSocket to external host"),
    (r"XMLHttpRequest", "JS-XHR", "low", "XMLHttpRequest usage (check destination)"),
    (r"localStorage\.getItem\(\s*['\"`][^'\"`]*(?:api[_-]?key|token|secret|password|auth)", "JS-STORAGE-SECRET", "low", "Reads secret-like value from localStorage (check where it is sent)"),
    (r"\batob\s*\(", "JS-ATOB", "info", "atob() base64 decoding"),
    (r"String\.fromCharCode\((?:\s*\d+\s*,){15,}", "OBF-CHARCODES", "high", "Long String.fromCharCode sequence"),
    (r"_0x[0-9a-f]{4,}", "OBF-MARKER", "high", "javascript-obfuscator style identifiers"),
]


def scan_js(rep, relp, text):
    lines = text.splitlines()
    long_idx = [i + 1 for i, l in enumerate(lines) if len(l) > 1000]
    vendored = bool(re.search(r"(^|/)(lib|libs|vendor|dist|third_party|extern)/|\.min\.js$", relp))
    if long_idx and not vendored:
        rep.add("OBF-LONG-LINES", "low", "security", f"{len(long_idx)} line(s) >1000 chars (minified bundle, embedded SVG/data, or obfuscation — spot-check)", relp, long_idx[0], src_line(lines, long_idx[0])[:120])
    for pat, rule, sev, msg in JS_RULES:
        for m in re.finditer(pat, text, re.I):
            ln = line_of(text, m.start())
            s = vendored and SEV_RANK[sev] > 1
            rep.add(rule, "low" if s else sev, "security", msg + (" (vendored file)" if s else ""), relp, ln, src_line(lines, ln)[:200])
    # URL / sensitive-path / blob checks on string-ish spans, without a full JS tokenizer
    for m in URL_RE.finditer(text):
        ln = line_of(text, m.start())
        check_string(rep, m.group(0), relp, ln, src_line(lines, ln)[:200], False)
    for pat, why in SENSITIVE_PATH_PATTERNS:
        for m in re.finditer(pat, text):
            ln = line_of(text, m.start())
            check_string(rep, m.group(0), relp, ln, src_line(lines, ln)[:200], False)
    for m in re.finditer(r"""['"`]([A-Za-z0-9+/=]{300,})['"`]""", text):
        ln = line_of(text, m.start())
        check_string(rep, m.group(1), relp, ln, "", False)
    m = re.search(r"registerExtension\s*\(\s*\{\s*name\s*:\s*['\"]([^'\"]+)", text)
    if m and "." not in m.group(1):
        rep.add("G-JS-EXT-NAME", "nit" if False else "info", "guideline", f"Extension name {m.group(1)!r} is not namespaced (e.g. 'pack.feature')", relp, line_of(text, m.start()), "")


def scan_requirements(rep, relp, text):
    for i, raw in enumerate(text.splitlines(), 1):
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        if re.search(r"--(?:extra-)?index-url|--trusted-host|-f\s|--find-links", line):
            rep.add("DEP-INDEX", "high", "security", f"Custom package index/source: {line}", relp, i, line)
        elif re.search(r"git\+|https?://|\.whl\b|\.tar\.gz\b|\.zip\b", line):
            rep.add("DEP-URL", "medium", "security", f"Dependency from URL/VCS (not PyPI, not pinned to a reviewed release): {line}", relp, i, line)
        elif line.startswith("-e"):
            rep.add("DEP-EDITABLE", "medium", "security", f"Editable install: {line}", relp, i, line)
        name = re.split(r"[<>=!~\[;\s@]", line, maxsplit=1)[0].lower()
        if name in ("torch", "torchvision", "torchaudio"):
            rep.add("G-DEP-TORCH", "low", "guideline", f"Lists {name} — can replace the user's CUDA build; usually omit", relp, i, line)
        if re.match(r"ultralytics\s*==\s*8\.3\.(41|42|45|46)\b", line):
            rep.add("DEP-KNOWN-BAD", "critical", "security", "Pins a known-compromised ultralytics release (crypto-miner)", relp, i, line)
        typos = {"reqeusts": "requests", "requets": "requests", "pilow": "pillow", "opencv-pythom": "opencv-python",
                 "numpyy": "numpy", "torchtriton": "(PyTorch dependency-confusion package)", "colourama": "colorama",
                 "python-sqlite": "sqlite3", "setup-tools": "setuptools", "urlib3": "urllib3", "beautifulsoup": "beautifulsoup4"}
        if name in typos:
            rep.add("DEP-TYPOSQUAT", "high", "security", f"Possible typosquat {name!r} (did you mean {typos[name]}?)", relp, i, line)


SEMVER_RE = re.compile(r"^\d+\.\d+\.\d+(?:[-+][0-9A-Za-z.-]+)?$")
NAME_RE = re.compile(r"^[A-Za-z][A-Za-z0-9]*(?:[-_.][A-Za-z0-9]+)*$")


def scan_pyproject(rep, relp, text):
    if tomllib is None:
        rep.add("SCAN-PYPROJECT-SKIPPED", "info", "guideline",
                "pyproject.toml checks skipped (needs Python 3.11+ or the 'tomli' package)", relp)
        return
    try:
        data = tomllib.loads(text)
    except Exception as e:
        rep.add("G-PYPROJECT-PARSE", "medium", "guideline", f"pyproject.toml does not parse: {e}", relp)
        return
    proj = data.get("project", {})
    comfy = data.get("tool", {}).get("comfy", {})

    def g(rule, sev, msg):
        rep.add(rule, sev, "guideline", msg, relp)

    name = proj.get("name")
    if not name:
        g("G-PP-NAME", "medium", "[project].name missing (required by Registry)")
    else:
        if len(name) >= 100 or not NAME_RE.match(name):
            g("G-PP-NAME-FORMAT", "medium", f"[project].name {name!r} violates Registry naming rules")
        if "comfyui" in name.lower():
            g("G-PP-NAME-COMFYUI", "info", f"[project].name {name!r} contains 'ComfyUI' (Registry best practice: omit)")
    ver = proj.get("version")
    if not ver and "version" not in proj.get("dynamic", []):
        g("G-PP-VERSION", "medium", "[project].version missing (required by Registry)")
    elif ver and not SEMVER_RE.match(str(ver)):
        g("G-PP-VERSION-SEMVER", "medium", f"[project].version {ver!r} is not semver X.Y.Z")
    if not proj.get("description"):
        g("G-PP-DESCRIPTION", "low", "[project].description missing")
    lic = proj.get("license")
    if lic is None:
        g("G-PP-LICENSE", "low", "[project].license missing")
    elif isinstance(lic, str):
        g("G-PP-LICENSE-FORMAT", "low", "[project].license is a bare string; Registry spec wants {file=...} or {text=...}")
    urls = {k.lower(): v for k, v in proj.get("urls", {}).items()}
    if "repository" not in urls:
        g("G-PP-REPOSITORY", "medium", "[project.urls].Repository missing (required by Registry)")
    if not comfy.get("PublisherId"):
        g("G-PP-PUBLISHER", "medium", "[tool.comfy].PublisherId missing (required by Registry)")
    if not comfy.get("DisplayName"):
        g("G-PP-DISPLAYNAME", "info", "[tool.comfy].DisplayName not set")
    for dep in proj.get("dependencies", []) or []:
        scan_requirements(rep, relp, dep)
    for k, v in urls.items():
        if isinstance(v, str):
            rep.urls.setdefault(v, []).append(f"{relp}")


# --------------------------------------------------------------------------------------
# Pack-level
# --------------------------------------------------------------------------------------
def literal_dict_keys(tree, varname):
    keys, found = [], False
    for node in ast.walk(tree):
        targets = []
        if isinstance(node, ast.Assign):
            targets = [t for t in node.targets if isinstance(t, ast.Name)]
            value = node.value
        elif isinstance(node, ast.AnnAssign) and isinstance(node.target, ast.Name):
            targets, value = [node.target], node.value
        else:
            continue
        if any(t.id == varname for t in targets):
            found = True
            if isinstance(value, ast.Dict):
                for k, v in zip(value.keys, value.values):
                    if isinstance(k, ast.Constant) and isinstance(k.value, str):
                        keys.append((k.value, ast.unparse(v)[:60], node.lineno))
    # NODE_CLASS_MAPPINGS["x"] = Cls
    for node in ast.walk(tree):
        if isinstance(node, ast.Assign):
            for t in node.targets:
                if isinstance(t, ast.Subscript) and isinstance(t.value, ast.Name) and t.value.id == varname:
                    if isinstance(t.slice, ast.Constant) and isinstance(t.slice.value, str):
                        keys.append((t.slice.value, ast.unparse(node.value)[:60], node.lineno))
                        found = True
    return found, keys


def scan_pack(pack: str, check_collisions=False) -> PackReport:
    pack = os.path.abspath(pack)
    rep = PackReport(path=pack, name=os.path.basename(pack.rstrip("\\/")))
    py_files = js_files = 0
    all_mapping_keys, display_keys = [], []
    exports_mappings = has_entrypoint = False
    web_dir = None
    print_total = 0
    has_v1 = has_v3 = False

    for root, dirs, files in os.walk(pack):
        dirs[:] = [d for d in dirs if d not in SKIP_DIRS]
        for fn in files:
            path = os.path.join(root, fn)
            relp = rel(pack, path)
            ext = os.path.splitext(fn)[1].lower()
            if ext in (".bat", ".cmd", ".ps1", ".vbs", ".sh"):
                text = read_text(path) or ""
                rep.autorun.append(relp + " (manual script)")
                sev, why = "low", "Ships a shell script — read it"
                remote = [u for u in URL_RE.findall(text) if not re.match(r"[a-z]+://(?:localhost|127\.|0\.0\.0\.0|\$)", u, re.I)]
                if re.search(r"\biex\b|DownloadString|-enc(?:odedcommand)?\s|mshta|certutil\s+-urlcache|bitsadmin", text, re.I) or \
                        (remote and re.search(r"Invoke-WebRequest|\biwr\b|\bcurl\b|\bwget\b", text, re.I)):
                    sev, why = "high", "Shell script downloads/executes remote content"
                elif PIP_RE.search(text):
                    why = "Shell script runs pip (manual install helper — check sources/index URLs)"
                rep.add("SCRIPT-FILE", sev, "security", f"{why}: {relp}", relp)
                for m in URL_RE.finditer(text):
                    check_string(rep, m.group(0), relp, line_of(text, m.start()), "", False)
                continue
            if ext in BINARY_EXTS:
                src_missing = ext in (".pyc", ".pyo") and not os.path.exists(os.path.join(os.path.dirname(root), fn.split(".")[0] + ".py"))
                rep.binaries.append(relp)
                sev = "high" if ext in (".exe", ".scr", ".vbs", ".ps1", ".bat", ".cmd", ".msi") else "medium"
                if ext in (".pyc", ".pyo"):
                    sev = "high" if src_missing else "low"
                rep.add("BIN-FILE", sev, "security", f"Ships binary/script file {relp} — cannot be reviewed from source", relp)
                continue
            if fn in AUTORUN_FILES and os.path.dirname(path) == pack:
                rep.autorun.append(relp)
            if ext == ".py":
                text = read_text(path)
                if text is None:
                    rep.add("SCAN-SKIPPED", "medium", "security", "File too large / unreadable to scan", relp)
                    continue
                py_files += 1
                lines = text.splitlines()
                long_idx = [i + 1 for i, l in enumerate(lines) if len(l) > 1000]
                if long_idx:
                    rep.add("OBF-LONG-LINES", "medium", "security", f"{len(long_idx)} Python line(s) >1000 chars (embedded data or obfuscation?)", relp, long_idx[0], src_line(lines, long_idx[0])[:120])
                if OBF_MARKERS.search(text):
                    m = OBF_MARKERS.search(text)
                    rep.add("OBF-MARKER", "high", "security", f"Obfuscator marker {m.group(0)!r}", relp, line_of(text, m.start()))
                try:
                    tree = ast.parse(text, filename=relp)
                except SyntaxError as e:
                    rep.add("SCAN-PARSE-ERROR", "medium", "security", f"Python file does not parse ({e.msg}) — review manually", relp, e.lineno or 0)
                    continue
                an = PyAnalyzer(rep, relp, text)
                an.visit(tree)
                print_total += an.print_count
                for cls in an.classes:
                    _, methods = class_attrs(cls)
                    base_names = [ast.unparse(b) for b in cls.bases]
                    if any(b.endswith("ComfyNode") for b in base_names):
                        has_v3 = True
                        check_v3_class(rep, relp, cls, lines)
                    elif "INPUT_TYPES" in methods:
                        has_v1 = True
                        check_v1_class(rep, relp, cls, lines)
                    if any(b.endswith("ComfyExtension") for b in base_names):
                        gnl = methods.get("get_node_list")
                        if gnl is not None and not isinstance(gnl, ast.AsyncFunctionDef):
                            rep.add("G-V3-GET-NODE-LIST-ASYNC", "medium", "guideline", "get_node_list must be async", relp, gnl.lineno)
                f1, k1 = literal_dict_keys(tree, "NODE_CLASS_MAPPINGS")
                _, k2 = literal_dict_keys(tree, "NODE_DISPLAY_NAME_MAPPINGS")
                for k, v, ln in k1:
                    all_mapping_keys.append(k)
                    rep.nodes.append((k, v, f"{relp}:{ln}", "v1"))
                display_keys += [k for k, _, _ in k2]
                if fn == "__init__.py" and os.path.dirname(path) == pack:
                    names = set()
                    for n in ast.walk(tree):
                        if isinstance(n, ast.Name):
                            names.add(n.id)
                        if isinstance(n, ast.alias):
                            names.add(n.asname or n.name)
                        if isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef)) and n.name == "comfy_entrypoint":
                            has_entrypoint = True
                        if isinstance(n, ast.Assign) and any(isinstance(t, ast.Name) and t.id == "WEB_DIRECTORY" for t in n.targets):
                            if isinstance(n.value, ast.Constant):
                                web_dir = n.value.value
                    exports_mappings = "NODE_CLASS_MAPPINGS" in names or "*" in names
                    if "comfy_entrypoint" in names:
                        has_entrypoint = True
                if fn == "__init__.py" and os.path.dirname(path) == pack and not exports_mappings:
                    if re.search(r"NODE_CLASS_MAPPINGS", text):
                        exports_mappings = True
                for n in ast.walk(tree):
                    if isinstance(n, ast.Call) and isinstance(n.func, ast.Attribute) and n.func.attr == "Schema":
                        for kw in n.keywords:
                            if kw.arg == "node_id" and isinstance(kw.value, ast.Constant):
                                rep.nodes.append((kw.value.value, "io.Schema", f"{relp}:{n.lineno}", "v3"))
                                all_mapping_keys.append(kw.value.value)
            elif ext in (".js", ".mjs", ".ts", ".vue", ".html"):
                text = read_text(path)
                if text is None:
                    rep.add("SCAN-SKIPPED", "low", "security", "Large frontend file skipped (vendored bundle?) — spot-check", relp)
                    continue
                js_files += 1
                scan_js(rep, relp, text)
            elif fn.lower().startswith("requirements") and ext == ".txt":
                text = read_text(path) or ""
                scan_requirements(rep, relp, text)
            elif fn == "pyproject.toml" and os.path.dirname(path) == pack:
                scan_pyproject(rep, relp, read_text(path) or "")
            elif ext in (".sh", ".ps1", ".bat", ".cmd"):
                pass

    # --- pack-level guideline checks ---
    init = os.path.join(pack, "__init__.py")
    if not os.path.exists(init):
        rep.add("G-NO-INIT", "high", "guideline", "No top-level __init__.py — ComfyUI will not load this as a node pack")
    elif not exports_mappings and not has_entrypoint:
        rep.add("G-NO-MAPPINGS", "high", "guideline", "__init__.py exports neither NODE_CLASS_MAPPINGS nor comfy_entrypoint", "__init__.py")
    if web_dir:
        if not os.path.isdir(os.path.join(pack, web_dir)):
            rep.add("G-WEB-DIR-MISSING", "medium", "guideline", f"WEB_DIRECTORY {web_dir!r} does not exist", "__init__.py")
    extra = sorted(set(display_keys) - set(all_mapping_keys))
    if extra and all_mapping_keys:
        rep.add("G-DISPLAY-KEYS", "low", "guideline", f"NODE_DISPLAY_NAME_MAPPINGS keys not in NODE_CLASS_MAPPINGS: {extra[:8]}")
    dups = sorted({k for k in all_mapping_keys if all_mapping_keys.count(k) > 1})
    if dups:
        rep.add("G-DUP-NODE-ID", "medium", "guideline", f"Node IDs defined more than once in this pack: {dups[:8]}")
    generic = [k for k in all_mapping_keys if re.fullmatch(r"[A-Z][a-z]+(?:[A-Z][a-z]+)?|Image\w{0,8}|Load\w{0,10}|Save\w{0,10}", k)]
    if generic:
        rep.add("G-GENERIC-NODE-ID", "low", "guideline", f"Short/generic node IDs likely to collide with other packs (add a prefix): {generic[:8]}")
    for f, rule, sev, msg in (("README", "G-NO-README", "low", "No README"), ("LICENSE", "G-NO-LICENSE", "low", "No LICENSE file")):
        if not any(x.upper().startswith(f) for x in os.listdir(pack)):
            rep.add(rule, sev, "guideline", msg)
    if not os.path.exists(os.path.join(pack, "pyproject.toml")):
        rep.add("G-NO-PYPROJECT", "info", "guideline", "No pyproject.toml (needed to publish to the Comfy Registry)")
    if print_total > 10:
        rep.add("G-PRINT", "info", "guideline", f"{print_total} print() calls — prefer the logging module")

    if check_collisions and all_mapping_keys:
        parent = os.path.dirname(pack)
        mine = set(all_mapping_keys)
        for other in os.listdir(parent):
            op = os.path.join(parent, other)
            if op == pack or not os.path.isdir(op) or other in SKIP_DIRS or other.startswith("."):
                continue
            hits = set()
            for root, dirs, files in os.walk(op):
                dirs[:] = [d for d in dirs if d not in SKIP_DIRS]
                for fn in files:
                    if fn.endswith(".py"):
                        t = read_text(os.path.join(root, fn)) or ""
                        if "NODE_CLASS_MAPPINGS" in t or "node_id" in t:
                            for k in mine:
                                if re.search(r"""['"]%s['"]\s*[:,)]""" % re.escape(k), t):
                                    hits.add(k)
            if hits:
                rep.add("G-NODE-ID-COLLISION", "medium", "guideline", f"Node IDs also defined in pack '{other}': {sorted(hits)[:8]}")

    nodesc = rep.stats.pop("_no_description", 0)
    if nodesc:
        rep.add("G-DESCRIPTION", "info", "guideline", f"{nodesc} V1 node class(es) have no DESCRIPTION tooltip")
    rep.stats = {"python_files": py_files, "frontend_files": js_files, "api": "v3" if has_v3 and not has_v1 else ("mixed" if has_v1 and has_v3 else "v1"),
                 "node_count": len(rep.nodes), "web_directory": web_dir}
    # dedupe identical findings
    seen, uniq = set(), []
    for f in rep.findings:
        key = (f.rule, f.file, f.line, f.message)
        if key not in seen:
            seen.add(key)
            uniq.append(f)
    rep.findings = sorted(uniq, key=lambda f: (-SEV_RANK.get(f.severity, 0), f.category, f.file, f.line))
    return rep


# --------------------------------------------------------------------------------------
# Output
# --------------------------------------------------------------------------------------
def classify_url(url):
    host = re.sub(r"^[a-z]+://", "", url, flags=re.I).split("/")[0].split(":")[0].lower()
    known = any(host == d or host.endswith("." + d) for d in KNOWN_GOOD_DOMAINS)
    return host, known


def render_md(reports, min_sev):
    out = []
    for rep in reports:
        fs = [f for f in rep.findings if SEV_RANK.get(f.severity, 0) >= SEV_RANK[min_sev]]
        counts = {s: sum(1 for f in rep.findings if f.severity == s and f.category == "security") for s in reversed(SEVERITIES)}
        out.append(f"# Scan: {rep.name}\n")
        out.append(f"Path: `{rep.path}`  \nStats: {rep.stats}  \nSecurity findings: " + ", ".join(f"{k}={v}" for k, v in counts.items()) + "\n")
        out.append("## Auto-executing files\n" + ("\n".join(f"- `{a}`" for a in rep.autorun) or "- none") + "\n")
        hosts = {}
        for u, locs in rep.urls.items():
            h, known = classify_url(u)
            hosts.setdefault((h, known), []).append((u, locs))
        out.append("## Network destinations referenced (all URL literals)\n")
        if not hosts:
            out.append("- none\n")
        for (h, known), items in sorted(hosts.items(), key=lambda x: (x[0][1], x[0][0])):
            tag = "" if known else " **(unrecognized — verify)**"
            locs = sorted({l for _, ls in items for l in ls})
            out.append(f"- `{h}`{tag} — {len(items)} URL(s), e.g. `{items[0][0][:100]}` @ {', '.join(locs[:4])}{' …' if len(locs) > 4 else ''}")
        out.append("")
        out.append("## HTTP routes registered\n" + ("\n".join(f"- {m} `{p}` → {h} ({loc})" for m, p, loc, h in rep.routes) or "- none") + "\n")
        if rep.binaries:
            out.append("## Binary / compiled files\n" + "\n".join(f"- `{b}`" for b in rep.binaries) + "\n")
        out.append(f"## Nodes ({len(rep.nodes)})\n" + (", ".join(f"`{n[0]}`" for n in rep.nodes[:80]) or "none found via literal mappings") + ("…" if len(rep.nodes) > 80 else "") + "\n")
        for cat, title in (("security", "Security findings"), ("guideline", "Guideline findings")):
            sub = [f for f in fs if f.category == cat]
            out.append(f"## {title} ({len(sub)})\n")
            if not sub:
                out.append("- none at this severity\n")
            # collapse very repetitive rules
            per_rule = {}
            for f in sub:
                per_rule.setdefault((f.rule, f.severity), []).append(f)
            for f in sub:
                group = per_rule[(f.rule, f.severity)]
                if len(group) > 12:
                    if f is group[0]:
                        locs = ", ".join(f"{g.file}:{g.line}" for g in group[:10])
                        out.append(f"- **[{f.severity.upper()}] {f.rule}** ×{len(group)} — {f.message}  \n  e.g. {locs} …")
                    continue
                loc = f"`{f.file}:{f.line}`" if f.file else ""
                out.append(f"- **[{f.severity.upper()}] {f.rule}** {loc} — {f.message}" + (f"  \n  `{f.snippet}`" if f.snippet else ""))
            out.append("")
        out.append("---\n_Static triage only. Confirm every High/Critical by reading the code; absence of findings is not proof of safety._\n")
    return "\n".join(out)


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--version", action="version", version=f"%(prog)s {__version__}")
    ap.add_argument("paths", nargs="+")
    ap.add_argument("--json", action="store_true")
    ap.add_argument("--out")
    ap.add_argument("--min-severity", default="info", choices=SEVERITIES)
    ap.add_argument("--check-collisions", action="store_true")
    a = ap.parse_args()
    reports = []
    for p in a.paths:
        if not os.path.isdir(p):
            print(f"Not a directory: {p}", file=sys.stderr)
            continue
        t0 = time.time()
        reports.append(scan_pack(p, a.check_collisions))
        reports[-1].stats["scan_seconds"] = round(time.time() - t0, 2)
        if len(a.paths) > 1:
            print(f"scanned {reports[-1].name} in {reports[-1].stats['scan_seconds']}s", file=sys.stderr)
    if not reports:
        sys.exit(1)
    if a.json:
        data = [{**{k: v for k, v in asdict(r).items() if k != "findings"},
                 "findings": [asdict(f) for f in r.findings if SEV_RANK.get(f.severity, 0) >= SEV_RANK[a.min_severity]]} for r in reports]
        text = json.dumps(data, indent=2)
    else:
        text = render_md(reports, a.min_severity)
    if a.out:
        with open(a.out, "w", encoding="utf-8") as f:
            f.write(text)
        print(f"Wrote {a.out}")
    else:
        sys.stdout.reconfigure(encoding="utf-8", errors="replace")
        print(text)
    worst = max((SEV_RANK.get(f.severity, 0) for r in reports for f in r.findings if f.category == "security"), default=0)
    sys.exit(2 if worst >= SEV_RANK["high"] else 0)


if __name__ == "__main__":
    main()
