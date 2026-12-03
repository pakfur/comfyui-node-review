# ComfyUI Custom Node Review

Tools for **security-reviewing ComfyUI custom nodes** and checking them against the **official ComfyUI custom node guidelines and Comfy Registry standards** ([docs.comfy.org/custom-nodes](https://docs.comfy.org/custom-nodes/), [docs.comfy.org/registry](https://docs.comfy.org/registry/standards)).

This repository contains two independent pieces:

| Folder | What it is | Contains code? |
|---|---|---|
| [`plugin/`](plugin/) | A Claude Code plugin with the `comfyui-node-review` skill. Claude triages packs using a ripgrep pattern catalog, reads the risky code, and writes a verdict per pack. | No. Markdown instructions only. |
| [`scanner/`](scanner/) | `scan_node.py`, an optional standalone static scanner. It uses Python's AST and the standard library only. It's faster and more precise for big batches and works without Claude. | Yes. One Python file. |

The plugin works fully on its own. If you set `COMFYUI_NODE_REVIEW_SCANNER` to the scanner in your clone (see [Install](#install-from-a-local-clone)), or give Claude its path, the skill uses the scanner as well.

## The plugin

Ask Claude things like:

- "Is the `ComfyUI-Foo` custom node safe to install?"
- "Review all my custom nodes for security issues."
- "Vet https://github.com/someone/some-node before I install it."
- "Check my node pack against the Comfy Registry requirements."

You get a verdict per pack (**SAFE / SAFE WITH NOTES / CAUTION / UNSAFE**) with:
- `file:line` evidence;
- a table of every network destination, showing what data goes where and when;
- the nodes that can run code from a shared workflow;
- guideline violations.

### Install from a local clone

The plugin is not in the Claude plugin directory yet. Install it from a clone of this repository. The clone is a local marketplace, and Claude Code loads the plugin directly from it.

**1. Clone the repository** somewhere permanent. Don't delete or move the clone later, because Claude Code reads the plugin from it.

```
git clone https://github.com/pakfur/comfyui-node-review.git
cd comfyui-node-review
```

**2. Add the clone as a marketplace and install the plugin.** Use the absolute path to your clone:

```
claude plugin marketplace add /absolute/path/to/comfyui-node-review
claude plugin install comfyui-node-review@comfyui-node-review-tools
```

On Windows, for example: `claude plugin marketplace add C:\Users\you\src\comfyui-node-review`. You can also run the same two commands inside Claude Code as `/plugin marketplace add …` and `/plugin install …`.

**3. Point the skill at the scanner in your clone** (optional, recommended for big batches). The skill looks for the `COMFYUI_NODE_REVIEW_SCANNER` environment variable, which holds the full path to `scanner/scan_node.py`. The simplest place to set it is the `env` block of your Claude Code user settings, `~/.claude/settings.json` (`%USERPROFILE%\.claude\settings.json` on Windows). Merge it with any settings already there:

```json
{
  "env": {
    "COMFYUI_NODE_REVIEW_SCANNER": "/absolute/path/to/comfyui-node-review/scanner/scan_node.py"
  }
}
```

On Windows, use forward slashes or doubled backslashes in JSON, for example `"C:/Users/you/src/comfyui-node-review/scanner/scan_node.py"`.

You can set it as an ordinary environment variable instead. Open a new terminal afterwards so Claude Code sees it:

```powershell
[Environment]::SetEnvironmentVariable("COMFYUI_NODE_REVIEW_SCANNER", "C:\Users\you\src\comfyui-node-review\scanner\scan_node.py", "User")
```

```bash
echo 'export COMFYUI_NODE_REVIEW_SCANNER="$HOME/src/comfyui-node-review/scanner/scan_node.py"' >> ~/.bashrc
```

Without the variable, the skill falls back to its pattern searches, unless you give Claude the scanner's path in the conversation.

**4. Restart Claude Code and check the setup.**

- Run `/plugin` and confirm `comfyui-node-review` is installed and enabled.
- Check that the scanner runs (ComfyUI portable users can use `python_embeded\python.exe`):

  ```
  python -I "$COMFYUI_NODE_REVIEW_SCANNER" --version
  ```

  In PowerShell, use `python -I $env:COMFYUI_NODE_REVIEW_SCANNER --version`.
- Ask Claude: *"Which comfyui-node-review scanner would you use?"* It should name the path from your variable.

### Update

```
cd /absolute/path/to/comfyui-node-review
git pull
claude plugin marketplace update comfyui-node-review-tools
claude plugin update comfyui-node-review
```

Then restart Claude Code. The scanner needs no reinstall; `git pull` updates it in place.

### Uninstall

```
claude plugin uninstall comfyui-node-review
claude plugin marketplace remove comfyui-node-review-tools
```

Remove `COMFYUI_NODE_REVIEW_SCANNER` from your settings or environment, then delete the clone.

See [plugin/README.md](plugin/README.md) for what the skill checks and what it runs.

## The standalone scanner (optional)

[`scanner/scan_node.py`](scanner/scan_node.py) is a single file that needs Python 3.9+. Its `pyproject.toml` checks need 3.11+ or `tomli`; ComfyUI's own Python works (`python_embeded\python.exe` on Windows portable). Download that file or clone this repo, then run:

```
python -I scanner/scan_node.py path/to/ComfyUI/custom_nodes/SomePack [more packs...]
```

| Option | Effect |
|---|---|
| `--json` | JSON output |
| `--out FILE` | write the report to a file |
| `--min-severity medium` | hide low and info findings |
| `--check-collisions` | compare node IDs against sibling packs |
| `--version` | print the version |

Exit code `2` means at least one high or critical security finding; `0` means none.

To have Claude use it, set `COMFYUI_NODE_REVIEW_SCANNER` (install step 3), or tell Claude where the file is, for example "use the scanner at `C:\tools\scan_node.py`". The skill reads only that one variable, and it never downloads the scanner.

**What the scanner does and doesn't do:**
- It parses Python with `ast` and scans JS, `requirements.txt` and `pyproject.toml` as text.
- It **never imports, installs or executes** code from the pack it scans.
- It makes **no network requests**.
- It writes nothing except an optional `--out` report.
- It **never reads environment variables or credentials**. Strings in its source such as `os.environ`, `requests.post`, webhook hostnames and credential-store paths are **patterns it looks for in the code being scanned**; they are never executed.

Findings are **leads, not verdicts**. Many are false positives in test or vendored code, and a quiet scan is not proof of safety.

## Development

```
python -m unittest discover -s tests -v
```

The tests generate inert fixture packs (malicious-looking, clean V1, V3) in a temporary directory and run the scanner against them. Suspicious strings are built from fragments, and no fixture reads credentials. CI runs the tests on Linux, Windows and macOS for Python 3.9 to 3.13.

Validate the plugin and the marketplace:

```
claude plugin validate plugin --strict
claude plugin validate .
```

Found a false positive, or something malicious the tools missed? Open an issue with a minimal, inert snippet (never a live payload). See [SECURITY.md](SECURITY.md).

## License

[MIT](LICENSE). The guideline checklist summarizes public documentation at docs.comfy.org. This project is not affiliated with Comfy Org or Anthropic.
