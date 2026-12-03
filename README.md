# ComfyUI Custom Node Review

Tools for **security-reviewing ComfyUI custom nodes** and checking them against the **official ComfyUI custom node guidelines and Comfy Registry standards** ([docs.comfy.org/custom-nodes](https://docs.comfy.org/custom-nodes/), [docs.comfy.org/registry](https://docs.comfy.org/registry/standards)).

This repository contains two independent pieces:

| Folder | What it is | Contains code? |
|---|---|---|
| [`plugin/`](plugin/) | A Claude Code plugin with the `comfyui-node-review` skill. Claude triages packs using a ripgrep pattern catalog, reads the risky code, and writes a verdict per pack. | No. Markdown instructions only. |
| [`scanner/`](scanner/) | `scan_node.py`, an optional standalone static scanner. It uses Python's AST and the standard library only. It's faster and more precise for big batches and works without Claude. | Yes. One Python file. |

The plugin works fully on its own. If you also have the scanner, the skill uses it when you give Claude its path.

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

### Install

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

To have Claude use it, tell Claude where the file is, for example "use the scanner at `C:\tools\scan_node.py`". The skill never downloads or runs it on its own.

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
