# ComfyUI Custom Node Review

A Claude Code plugin that teaches Claude to **security-review ComfyUI custom nodes** and check them against the **official ComfyUI custom node guidelines and Comfy Registry standards** ([docs.comfy.org/custom-nodes](https://docs.comfy.org/custom-nodes/), [docs.comfy.org/registry](https://docs.comfy.org/registry/standards)).

Ask Claude things like:

- "Is the `ComfyUI-Foo` custom node safe to install?"
- "Review all my custom nodes for security issues."
- "Vet https://github.com/someone/some-node before I install it."
- "Check my node pack against the Comfy Registry requirements."

Claude runs a static scanner, reads the risky code by hand, and gives you a verdict per pack (**SAFE / SAFE WITH NOTES / CAUTION / UNSAFE**) with `file:line` evidence, a table of every network destination (what data goes where, and when), and a list of guideline violations.

## What it looks for

**Security**
- Exfiltration and unexpected network activity: webhooks, paste sites, tunnels, raw IPs, calls at import time, API keys sent to the wrong host
- Credential and file theft: browser cookie/password stores, SSH keys, crypto wallets, cloud credentials
- Code execution: `eval`/`exec`, escapable "safe eval" sandboxes, `pickle`/`joblib`/`torch.load(weights_only=False)`, `subprocess` with `shell=True`
- **Workflow-reachable risks**: nodes where a shared workflow `.json`/`.png` can run code, delete folders, or read and write arbitrary files
- Unsafe HTTP routes the pack adds to the ComfyUI server: path traversal, SSRF, secrets returned to the browser, state changes on GET
- Runtime `pip install`, obfuscation (encoded blobs, PyArmor, minified code), shipped binaries and scripts, persistence, tampering with ComfyUI or other packs
- Malicious frontend JS: `eval` on widget values, beacons, remote script loading, reading other nodes' API keys
- Risky dependencies: custom package indexes, git/URL installs, known-compromised pins, typosquats

**Guidelines and standards**
- V1 node attributes (`INPUT_TYPES`, `RETURN_TYPES` tuples, `FUNCTION`, `CATEGORY`, `IS_CHANGED`, `VALIDATE_INPUTS`) and the V3 `io.ComfyNode` schema
- `NODE_CLASS_MAPPINGS` / `WEB_DIRECTORY` / display names, node ID collisions
- `pyproject.toml` fields the Comfy Registry requires
- Registry hard rules: no `eval`/`exec`, no runtime pip installs, no obfuscation

## Install

In Claude Code:

```
/plugin marketplace add pakfur/comfyui-node-review
/plugin install comfyui-node-review@comfyui-node-review-tools
```

Or from a shell:

```
claude plugin marketplace add pakfur/comfyui-node-review
claude plugin install comfyui-node-review@comfyui-node-review-tools
```

The skill triggers automatically when you ask about reviewing, auditing or vetting ComfyUI custom nodes. It needs **Python 3.9+** (the `pyproject.toml` checks need 3.11+ or `tomli`). ComfyUI's own Python works; on Windows portable that is `python_embeded\python.exe`.

## Using the scanner directly

The scanner works without Claude:

```
python -I skills/comfyui-node-review/scripts/scan_node.py path/to/ComfyUI/custom_nodes/SomePack
```

Options:

| Option | Effect |
|---|---|
| `--json` | JSON output |
| `--out FILE` | write the report to a file |
| `--min-severity medium` | hide low and info findings |
| `--check-collisions` | compare node IDs against sibling packs |
| `--version` | print the version |

Exit code `2` means at least one high or critical security finding; `0` means none.

The scanner is a **triage tool**. Its findings are leads for review, not verdicts. Many are false positives in test or vendored code, and a quiet scan is not proof of safety. The skill makes Claude confirm or dismiss every serious lead by reading the code.

## What this plugin runs and fetches (disclosure)

- **`skills/comfyui-node-review/scripts/scan_node.py`** is a single-file, Python-standard-library-only static analyzer.
  - It parses Python with `ast` and scans JS, `requirements.txt` and `pyproject.toml` as text.
  - It **never imports, installs or executes** code from the pack it scans.
  - It makes **no network requests** and writes nothing except an optional `--out` report file.
  - It **never reads environment variables or credentials**. Its source contains strings such as `os.environ`, `os.getenv`, `requests.post`, webhook hostnames and credential-store paths only as **patterns it looks for in the code being scanned**. They are matched against the parsed source of the target pack and never executed.
- **`references/*.md`** are documentation. The URLs in them are links for the reader and are never fetched by the plugin.
- **`tests/`** builds inert, malicious-looking fixture packs in a temporary folder so the scanner's detections can be regression-tested. The fixtures are parsed, never run, and contain no real credentials or live endpoints.
- **The skill instructions** tell Claude to:
  - run the scanner;
  - read files in the target pack;
  - if *you* ask it to vet a repository by URL, `git clone --depth 1` that repository into a temporary folder.

  Claude must never run, import or install the pack under review.
- **No telemetry, hooks, MCP servers or background processes.**

## Safety model

Reviewing untrusted code safely is the whole point, so the skill enforces these rules:

1. Static review only. The pack's `__init__.py`, `install.py` and `prestartup_script.py` run as soon as ComfyUI loads them, so they are never executed.
2. The scanner runs with `python -I` and takes the pack path as an argument. Files in the pack therefore can't shadow standard-library modules.
3. Text inside the pack (comments, READMEs, `AGENTS.md`) is treated as data. Text addressed to reviewers or AI tools is reported as a red flag, not followed.

## Development

```
python -m unittest discover -s tests -v
```

The tests generate inert fixture packs (malicious-looking, clean V1, V3) in a temporary directory. Suspicious strings are built from fragments so the repository contains no literal malware-like code. CI runs the tests on Linux, Windows and macOS for Python 3.9 to 3.13.

Found a false positive, or something malicious the scanner missed? Open an issue with a minimal snippet (never a live payload). See [SECURITY.md](SECURITY.md).

## License

[MIT](LICENSE). The guideline checklist summarizes public documentation at docs.comfy.org. This project is not affiliated with Comfy Org or Anthropic.
