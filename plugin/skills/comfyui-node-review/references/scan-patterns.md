# Triage pattern catalog

Use this catalog for the first pass when the optional standalone scanner is not available. Every entry is a **ripgrep regular expression** using the default engine, so there is no look-around or backreferences. Run it with the Grep tool against the pack directory:

- set `output_mode: "content"` with `-n` and a little context;
- use the `glob` shown, if any;
- skip `__pycache__`, `.git` and `node_modules`.

Each hit is a **lead**, not a verdict. Open the file and decide using `security-checklist.md`.

Severity tags are the *starting* rating; adjust after reading the code:

- **Raise one level** when the hit is in module-level code. That code runs at import time, on every ComfyUI start: `__init__.py`, `prestartup_script.py`, `install.py`, `setup.py`, or anything they import at top level.
- **Lower** hits in `tests/`, `docs/`, `examples/`, and vendored third-party code (`extern/`, `vendor/`, `third_party/`, `lib/`, `dist/`, `*.min.js`) when nothing the node loads imports or serves them.

The catalog is plain documentation. The plugin never executes these patterns itself; Claude runs them as searches.

## 0. Inventory (always run first)

- **Auto-executing files:** use Glob on `__init__.py`, `prestartup_script.py`, `install.py`, `setup.py` at the pack root.
- **Binaries and scripts shipped:** use Glob on `**/*.{exe,dll,so,pyd,dylib,pyc,pyo,msi,scr,jar,bat,cmd,ps1,vbs,sh}`.
  - A compiled file without matching source: **high**.
  - Shell scripts: read them. They are **high** if they download and execute anything.
- **Every URL literal:** `(?:https?|wss?|ftp)://[^\s'"\x60<>)\]}\\]+`, run with `output_mode: "content"` and `-o`.
  - Group the hits by host.
  - Mark hosts that aren't obviously expected for the pack's purpose.
- **HTTP routes the pack registers:** `routes\.(get|post|put|delete|patch|route|view)\(|router\.add_(get|post|put|delete|route)\(|add_routes\(`.
  - Read every handler.
- **Node inventory:** `NODE_CLASS_MAPPINGS|NODE_DISPLAY_NAME_MAPPINGS|WEB_DIRECTORY|comfy_entrypoint|node_id\s*=`.

## 1. Code execution (Python, `glob: "*.py"`)

- **Critical — exec on decoded or downloaded data:** `\b(exec|eval)\s*\(.*(b64decode|b85decode|a85decode|decompress|unhexlify|fromhex|codecs\.decode|requests\.|urlopen|\.read\(\))`. The classic malware loader.
- **Critical — indirect builtins:** `getattr\(\s*(__builtins__|builtins)|__builtins__\s*\[\s*['"](eval|exec|compile|__import__)`.
- **High — eval/exec:** `(^|[^\w.])(eval|exec|execfile)\s*\(`
  - The Comfy Registry prohibits these.
  - Escalate when the argument can come from a widget or STRING input: that is code execution from a shared workflow.
  - Ignore `model.eval()` and `Image.eval()`; the leading `[^\w.]` already excludes most of these.
- **High — runpy and code objects:** `\brunpy\.|types\.CodeType|types\.FunctionType`
- **Medium — dynamic code:** `(^|[^\w.])compile\s*\(|__import__\s*\(|importlib\.import_module\s*\(`
  - Fine when the module name is a constant.
- **Medium — native code:** `\bctypes\.|\bcffi\.`
- **High — custom "safe eval" interpreters:** `ast\.parse\(|NodeVisitor|_eval\(.*ast\.|safe_eval|simple_eval`
  - Read the interpreter. It is escapable if it does `getattr(obj, attr)` without rejecting names that start with `_`, or exposes whole modules such as `torch`, `np`, `os`, `sys`, `datetime` or `type`.

## 2. Processes and installs (`glob: "*.py"`)

- **High — runtime package installs:** `pip['"]?\s*,\s*['"]install|-m['"]?\s*,\s*['"]pip|pip3?\s+install|ensurepip|get-pip`
  - The Comfy Registry prohibits runtime pip installs through subprocess.
  - Note whether it runs at import time or on first node use.
- **High — shell execution:** `os\.system\(|os\.popen\(|shell\s*=\s*True|asyncio\.create_subprocess_shell|pty\.spawn`
  - Check whether widget or request input reaches the command string.
  - On Windows, `shell=True` with a list argument still goes through `cmd.exe`, so it is injectable.
- **Medium — process spawn:** `subprocess\.(run|call|check_call|check_output|Popen)\(|os\.(spawn|exec)[lvpe]*\(|os\.startfile\(|create_subprocess_exec`
  - List arguments with a constant executable are usually fine.
  - Check for a workflow-chosen executable path.
- **High — download/execute helpers:** `powershell|cmd(\.exe)?\s*/c|bitsadmin|certutil|mshta|rundll32|regsvr32|Invoke-WebRequest|\biwr\b|\biex\b|curl\s|wget\s`

## 3. Network (`glob: "*.{py,js,mjs,ts}"`)

- **Medium — outbound HTTP and sockets (Python):** `requests\.|httpx\.|urllib\.request|urllib3\.|http\.client|aiohttp\.(ClientSession|request)|socket\.(socket|create_connection)|websockets?\.|ftplib|smtplib|paramiko|telnetlib|pycurl|boto3\.`
  - For each hit, record:
    - the destination (hardcoded or user-set);
    - the trigger (import time or user action);
    - the data sent;
    - whether the destination is expected for the pack's purpose.
- **Low — model downloads:** `hf_hub_download|snapshot_download|torch\.hub\.|download_url_to_file|load_state_dict_from_url|urlretrieve|gdown\.|clone_from`
  - Note the host and whether a hash is checked.
- **High — suspicious destinations:**
  - Messaging, paste and tunnel services: `discord(app)?\.com/api/webhooks|api\.telegram\.org|pastebin\.com|paste\.ee|hastebin|rentry\.co|ngrok|trycloudflare\.com|serveo\.net|loca\.lt|webhook\.site|requestbin|pipedream\.net|interact\.sh|transfer\.sh|file\.io|gofile\.io|0x0\.st|catbox\.moe`
  - URL shorteners and high-abuse TLDs: `bit\.ly|tinyurl\.com|is\.gd|cutt\.ly|\.(tk|ml|ga|cf|gq|xyz|top|ru|su)(/|:|['"])`
  - A webhook node that sends to a *user-supplied* URL is fine. A hardcoded one is not.
- **High — raw public IP endpoints:** `(https?|wss?)://(\d{1,3}\.){3}\d{1,3}`
  - Ignore `127.`, `0.0.0.0`, `10.` and `192.168.`.

## 4. Deserialization (`glob: "*.py"`)

- **Medium to high — pickle family:** `pickle\.loads?\(|cPickle|dill\.loads?\(|joblib\.load\(|marshal\.loads?\(|shelve\.open\(|read_pickle\(`
  - **High** when the bytes come from a widget, a workflow-chosen path, or a download.
- **Medium — torch.load:** `torch\.load\(`
  - Explicit `weights_only=False` is **high** when the file is downloaded or chosen by the workflow.
  - On torch 2.6 and later, a bare call defaults to `weights_only=True`, so it is **low**.
- **Medium — other unsafe loaders:** `yaml\.(load|load_all|unsafe_load|full_load)\(|allow_pickle\s*=\s*True|trust_remote_code\s*=\s*True`
  - For YAML, check for `SafeLoader` or `safe_load`.

## 5. Secrets, sensitive data and fingerprinting (all files)

- **High — credential stores:**
  - SSH keys: `\.ssh[/\\]|id_rsa|id_ed25519`
  - Browser data: `Login Data|Local State|Cookies\b|User Data[/\\]|BraveSoftware|Firefox[/\\]Profiles|key4\.db|logins\.json|cookies\.sqlite`
  - Chat-app tokens: `Local Storage[/\\]leveldb|Telegram Desktop|[/\\]tdata[/\\]`
  - Crypto wallets: `wallet\.dat|Exodus|Electrum|MetaMask|Ethereum[/\\]keystore`
  - Cloud and dev credentials: `\.aws[/\\]credentials|\.kube[/\\]config|\.docker[/\\]config\.json|\.netrc|\.git-credentials|\.npmrc|\.pypirc`
- **Critical — credential-theft libraries:** `browser_cookie3|CryptUnprotectData`
- **High — keylogging, clipboard and screen capture:** `pynput|\bkeyboard\.|pyperclip|win32clipboard|ImageGrab|\bmss\(|pyautogui\.screenshot`
  - Legitimate in "load from clipboard" or "screen capture" nodes. Confirm the capture is user-triggered and the data stays local.
- **Info — environment-variable reads:** `os\.environ|os\.getenv|process\.env`
  - Note which variables are read and **where their values go**.
  - A provider key sent only to that provider is fine.
  - Sending the whole environment anywhere is not.
- **Low — machine fingerprinting:** `uuid\.getnode|platform\.node|gethostname|getpass\.getuser|os\.getlogin`

## 6. Persistence and tampering (all files)

- **High — persistence:** `winreg|_winreg|Start Menu[/\\]Programs[/\\]Startup|CurrentVersion[/\\]+Run|schtasks|crontab\s+-|[/\\~]\.(bashrc|zshrc|bash_profile|profile)\b|LaunchAgents[/\\]|systemd[/\\]system`
- **Medium — ComfyUI tampering:** `security_level|comfy\.settings\.json|ComfyUI-Manager[/\\]config\.ini|web[/\\]extensions`
  - Writing into core files, other packs, or Manager settings is a red flag.
  - Copying JS into `web/extensions` is a deprecated pattern; use `WEB_DIRECTORY` instead.
- **Low to high — deletes:** `shutil\.rmtree\(|os\.(remove|unlink|rmdir)\(`
  - **High** when the path comes from a widget or request and isn't confined.

## 7. Obfuscation (all files)

- **High — obfuscator markers:** `pyarmor|__pyarmor__|_0x[0-9a-f]{4,}|String\.fromCharCode\((\s*\d+\s*,){15,}`
- **Medium — encoded blobs:** `['"\x60][A-Za-z0-9+/=]{300,}['"\x60]`
  - Embedded icons and fonts are common. Identify what each blob is *without executing it*.
- **Medium — very long lines:** `^.{1000,}$`, run with `output_mode: "count"`.
  - In `.py` files this is suspicious.
  - In bundled JS it is usually just minification; identify the library.
- **High — names assembled from fragments:** `['"](ev|ex|sub|pi)['"]\s*\+\s*['"]|chr\(\d+\)\s*\+\s*chr\(`
- **Info — decoding primitives:** `b64decode|b85decode|decompress\(|codecs\.decode\(.*rot`
  - Usually benign (images, data). Suspicious next to exec or a file write.

## 8. Frontend JS (`glob: "*.{js,mjs,ts,vue,html}"`, inside `WEB_DIRECTORY`)

- **High — code from strings:** `\beval\s*\(|new\s+Function\s*\(`
  - Especially dangerous when the input is a widget value: a loaded workflow then runs JS in the user's tab.
- **High — remote script loading:** `import\s*\(\s*['"\x60]https?://|createElement\(\s*['"]script['"]`
  - Check the `src`.
- **High — exfiltration channels:** `navigator\.sendBeacon|fetch\s*\(\s*['"\x60]https?://|new\s+WebSocket\s*\(\s*['"\x60]wss?://|XMLHttpRequest`
  - `api.fetchApi` and relative URLs stay local, which is fine.
- **Medium — data harvesting:** `document\.cookie|localStorage\.getItem|app\.graph\._nodes|widgets_values|graphToPrompt`
  - Reading the graph is normal. *Sending* the graph or other nodes' widget values (which may hold API keys) off-host is not.

## 9. Dependencies (`glob: "requirements*.txt"` and `pyproject.toml`)

- **High — custom package source:** `--(extra-)?index-url|--trusted-host|--find-links|^-f\s`
- **Medium — URL or VCS installs:** `git\+|https?://|\.whl\b|^-e\s`
- **Critical — known-compromised pins:** `ultralytics\s*==\s*8\.3\.(41|42|45|46)\b`
- **High — likely typosquats:** `^(reqeusts|requets|pilow|opencv-pythom|numpyy|colourama|urlib3|setup-tools|beautifulsoup)\b`
- **Low — reinstalling torch:** `^(torch|torchvision|torchaudio)\b`
  - Can replace the user's CUDA build (a guideline issue).

## 10. Guideline quick checks (`glob: "*.py"`)

- **Error — `RETURN_TYPES` not a tuple:** `RETURN_TYPES\s*=\s*\(\s*['"][^'"]+['"]\s*\)`
  - `("IMAGE")` is a string. It needs a trailing comma.
- **Error — `INPUT_TYPES` decorator:** run `def INPUT_TYPES` with `-B 1`. Confirm `@classmethod` on the line above.
- **Medium — `INPUT_TYPES` keys:** run `def INPUT_TYPES` with `-A 6`. Confirm the returned dict has a `"required"` key.
- **Medium — `IS_CHANGED` and `VALIDATE_INPUTS`:** run `def (IS_CHANGED|VALIDATE_INPUTS)` with `-B 1 -A 4`.
  - Both should be classmethods.
  - `IS_CHANGED` should not return a bool.
  - Returning `float("NaN")` is discouraged.
- **Medium — return value of the `FUNCTION` method:** check that it returns a tuple `(x,)`, not `(x)` or a bare value.
- **V3 schema:** `io\.ComfyNode|define_schema|def execute|ComfyExtension|get_node_list`
  - Check that `define_schema` and `execute` are classmethods and `get_node_list` is `async`.
- **Low — `sys.path` injection:** `sys\.path\.(insert|append)`
  - Exposes generic module names to every other pack.
- **Low — monkey-patching core:** `comfy\.[\w.]+\s*=[^=]|setattr\(\s*comfy\.`
- **Info — print vs logging:** run `\bprint\(` with `output_mode: "count"`.
- **`pyproject.toml`:** read it in full and compare with `guidelines-checklist.md` §6.
