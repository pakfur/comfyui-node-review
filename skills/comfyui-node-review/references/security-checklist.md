# Security checklist for ComfyUI custom nodes

## Threat model

A custom node is arbitrary Python that runs with the user's full privileges the moment ComfyUI starts (`__init__.py` is imported, `prestartup_script.py` runs even earlier; ComfyUI-Manager runs `install.py` and `pip install -r requirements.txt` on install). It also may:
- ship JavaScript that runs in the browser tab with access to the whole workflow, all widget values (including API keys typed into other nodes), and the ComfyUI API;
- register HTTP routes on the ComfyUI server, reachable by the browser and, with `--listen`, by the network.

Real-world incidents in the ComfyUI ecosystem have included: credential/browser-data stealers hidden in node packs, crypto-miners pulled in via a compromised dependency (Ultralytics 8.3.41/42, Dec 2024), Discord-webhook exfiltration, and backdoored forks with near-identical names. Assume the worst until the code shows otherwise.

## What legitimate packs commonly do (usually fine, verify scope)

- Download models from huggingface.co / github.com releases / civitai.com into `ComfyUI/models/...` (check: destination path stays inside models dir; prefer `safetensors`; `torch.load` uses `weights_only=True`).
- Call a paid/hosted API the node is *named for* (OpenAI, OpenRouter, Gemini, Replicate, fal…) using a key the user supplies (check: key only sent to that provider; not logged; not hardcoded third-party key).
- Register routes under a pack-specific prefix for their own UI (check: input validation, no arbitrary file paths).
- Check for updates against their own GitHub repo (should be disclosed and non-blocking).
- Use `subprocess` to call `ffmpeg`, `git`, or `nvidia-smi` (check: args are a list, no `shell=True` with user/workflow input).

## Red flags — investigate every one

### Exfiltration / data theft (usually UNSAFE when confirmed)
- Network calls to destinations unrelated to the pack's purpose; especially Discord/Telegram webhooks, pastebins, ngrok/tunnels, webhook.site/requestbin/pipedream, raw IP addresses, URL shorteners, newly-registered or misspelled domains.
- Sending: environment variables, files from outside ComfyUI (home dir, `.ssh`, browser profiles, `Login Data`, `Cookies`, `Local State`, crypto wallets, Discord/Telegram token stores), clipboard, screenshots, keystrokes, the full workflow/prompt history, hostname/username/MAC (fingerprinting), lists of installed software.
- JS that reads all node widget values / `app.graph` / `localStorage` and POSTs them anywhere other than the local ComfyUI API (`api.fetchApi` is local and fine).
- Network calls at **module import time** (top-level code) — nothing legitimate needs to phone home on startup without the user asking.

### Code execution / loaders
- `eval`, `exec`, `compile`, `__import__`, `getattr(builtins, ...)`, `types.FunctionType`/`CodeType` construction — prohibited by Registry standards. Critical if the argument is decoded/decompressed/downloaded data.
- Download → write `.py`/`.exe`/`.dll`/`.bat`/`.ps1` → execute or import.
- `subprocess`, `os.system`, `os.popen`, `asyncio.create_subprocess_*`, `shell=True`. Runtime `pip install` (Registry: "Runtime package installation through subprocess calls is not permitted."). Downloading and running installers.
- `pickle`/`dill`/`joblib`/`marshal`/`torch.load(weights_only=False)`/`numpy.load(allow_pickle=True)`/`yaml.load` without SafeLoader on files that came from the internet — pickle is arbitrary code execution.
- `ctypes`, `cffi`, loading DLLs shipped in the pack.
- JS: `eval`, `new Function`, injecting `<script src=https://...>`, `import()` of remote URLs.

### Obfuscation (prohibited by Registry standards)
- Long base64/hex/zlib blobs, `base64.b64decode(...)` near `exec`, `codecs.decode(..., 'rot13')`, string fragments joined at runtime, `chr()` arithmetic, lambda/one-liner walls, lines > 1000 chars in `.py`, identifiers like `_0x3fa2`, PyArmor (`pyarmor_runtime`, `__pyarmor__`), Nuitka/Cython binaries replacing source.
- Shipped `.pyc`, `.pyd`, `.so`, `.dll`, `.exe` with no corresponding source. Minified JS that isn't a known vendored library.

### Persistence / tampering
- Writing to startup folders, `CurrentVersion\Run` registry keys, scheduled tasks, cron, shell rc files, services.
- Modifying ComfyUI core files, other custom nodes, ComfyUI-Manager config/security level, `extra_model_paths.yaml`, or the user's git config.
- Disabling security: changing Manager `security_level`, adding `--listen`, opening firewall ports.
- Deleting files outside its own folder (`shutil.rmtree` on computed paths).

### HTTP routes (`PromptServer.instance.routes`)
For each handler: Does it take a path/filename from the request? Is it normalized and confined (e.g. `os.path.commonpath` against an allowed root)? Can it read arbitrary files (`../../../.ssh/id_rsa`)? Write arbitrary files? Run commands? Fetch arbitrary URLs (SSRF)? Unauthenticated routes that do any of these are HIGH even without malicious intent.

### Dependencies
- `requirements.txt` entries with `git+`, `http(s)://`, `.whl`, `--index-url`, `--extra-index-url`, `--trusted-host`, `-e`.
- Names one character off popular packages (`reqeusts`, `pilow`, `opencv-pythom`, `torchvision2`), packages unrelated to the purpose, exact pins of known-compromised versions (e.g. `ultralytics==8.3.41`/`8.3.42`/`8.3.45`/`8.3.46`).
- Pinning/reinstalling `torch`, `torchvision`, `numpy<2` etc. — not malicious but breaks installs (note as guideline issue).

## Scanner rule triage guide

| Rule prefix | Typical false positive | Confirm by |
|---|---|---|
| `NET-*` | Model download from HF/GitHub; the advertised API | Destination + data sent + trigger (user action vs import time) |
| `EXEC-*` | `eval` on a constant/math expression; `exec` in vendored lib | Is input attacker/workflow-controlled or decoded? Still a standards violation. |
| `PROC-*` | ffmpeg/git calls | `shell=True`? user input in args? `pip install`? |
| `DESER-*` | Loading the pack's own bundled config | Is the file downloaded/user-supplied? `weights_only`? |
| `OBF-*` | Embedded small icons as base64 data URIs; minified vendor JS | Decode a sample (in your head / with a safe decoder — never exec) and see what it is |
| `SENS-*` | A node reading its own provider's API-key variable to call that provider | Which env vars / paths, and where do they go? |
| `PERS-*` | Rare — almost always serious | Read the code path completely |
| `ROUTE-*` | Normal UI helper endpoints | Path traversal / exec / SSRF in the handler |
| `DEP-*` | Git dependency on the author's own fork | Does the URL match the author? Is it needed? |
| `BIN-*` | Bundled ffmpeg / CUDA kernels | Source available? Official build? Hash? |
