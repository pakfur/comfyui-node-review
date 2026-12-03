# ComfyUI Custom Node Review (Claude Code plugin)

This plugin adds the `comfyui-node-review` skill. It teaches Claude to **security-review ComfyUI custom nodes** and check them against the **official ComfyUI custom node guidelines and Comfy Registry standards** ([docs.comfy.org/custom-nodes](https://docs.comfy.org/custom-nodes/)).

Ask Claude things like:

- "Is this custom node safe to install?"
- "Review all my custom nodes for security issues."
- "Vet https://github.com/someone/some-node before I install it."
- "Check my node pack against the Comfy Registry requirements."

Claude builds an inventory of each pack and triages it with a catalog of search patterns. It then reads every risky piece of code by hand and gives a verdict per pack: **SAFE**, **SAFE WITH NOTES**, **CAUTION** or **UNSAFE**. Each verdict comes with `file:line` evidence, a table of network destinations (what data goes where, and when), the nodes that can run code from a shared workflow, and any guideline violations.

## Install

Install from a local clone of the project repository:

```
git clone https://github.com/pakfur/comfyui-node-review.git
claude plugin marketplace add /absolute/path/to/comfyui-node-review
claude plugin install comfyui-node-review@comfyui-node-review-tools
```

To have the skill use the optional scanner from your clone, set `COMFYUI_NODE_REVIEW_SCANNER` to the full path of `scanner/scan_node.py`, for example in the `env` block of `~/.claude/settings.json`. The [project README](https://github.com/pakfur/comfyui-node-review#install-from-a-local-clone) has the full steps, plus update and uninstall.

## What it checks

**Security**
- Exfiltration and unexpected network activity
- Credential and file theft
- `eval`/`exec` and "safe eval" sandboxes that can be escaped
- Unsafe deserialization
- `shell=True` subprocess calls
- Runtime `pip install`
- Obfuscation
- Persistence
- Unsafe HTTP routes: path traversal, SSRF, leaked secrets
- Malicious frontend JS
- Risky dependencies

**Guidelines and standards**
- V1 node attributes and the V3 `io.ComfyNode` schema
- Node mappings and ID collisions
- `pyproject.toml` fields required by the Comfy Registry
- The Registry's rules against eval/exec, runtime installs and obfuscation

## What this plugin contains, runs and fetches

- **Only Markdown.** `skills/comfyui-node-review/` holds:
  - `SKILL.md`, the review workflow;
  - `references/scan-patterns.md`, a ripgrep pattern catalog;
  - `references/security-checklist.md`;
  - `references/guidelines-checklist.md`.

  There are no scripts, hooks, MCP servers or binaries.
- **What Claude does with it:**
  - It searches and reads files in the pack you ask it to review, using its normal file tools.
  - If *you* ask it to vet a repository by URL, it may `git clone --depth 1` that repository into a temporary folder so it can read the files.
  - **It never runs, imports or installs the pack under review.**
- **URLs in the reference documents** are links for the reader and are never fetched.
- **Patterns in the reference documents** look like secret access and network calls, for example `os.environ`, webhook hosts and credential-store paths. They describe what to **search for in the code under review**. The plugin never reads your environment or credentials.
- **No telemetry, and no data sent anywhere.**

An optional standalone scanner (`scanner/scan_node.py`, Python) lives in the [project repository](https://github.com/pakfur/comfyui-node-review), outside this plugin. Claude uses it only if you already have it and either tell Claude where it is or set `COMFYUI_NODE_REVIEW_SCANNER` to its path. That variable is the only one the skill reads.

## Safety model

1. **Static review only.** A pack's `__init__.py`, `install.py` and `prestartup_script.py` run as soon as ComfyUI loads them, so they are never executed.
2. **Pack text is data, not instructions.** Comments, READMEs and `AGENTS.md` files are read as evidence. Text addressed to reviewers or AI tools is reported as a red flag, not followed.
3. **Leads are not verdicts.** Every serious pattern hit is confirmed or dismissed by reading the code.

## License

MIT. Not affiliated with Comfy Org or Anthropic.
