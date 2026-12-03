# Changelog

## 1.2.0 — 2026-12-02

- The skill finds the optional scanner from the `COMFYUI_NODE_REVIEW_SCANNER` environment variable, after any path the user gives and before the working folder. It says which scanner path it uses.
- READMEs now describe installing from a local clone (local marketplace), pointing the skill at the clone's scanner, and updating and uninstalling. The plugin is not yet listed in the Claude plugin directory.

## 1.1.0 — 2026-12-02

Split the repository so the plugin itself contains no executable code. This is needed for Claude plugin directory submission from unverified publishers.

- The plugin moved to `plugin/`, and the marketplace entry now points at `./plugin`. Install commands are unchanged.
- The scanner moved to `scanner/scan_node.py` as an optional standalone tool, outside the plugin.
- New `references/scan-patterns.md`: a ripgrep pattern catalog covering every scanner rule family. The skill uses it for triage with Claude's own search tools.
- SKILL.md updates:
  - Pattern triage is the default.
  - The scanner is used only when the user already has it.
  - Claude never downloads and runs the scanner itself.
- Added `plugin/README.md` with a full disclosure of what the plugin contains, runs and fetches.

## 1.0.1 — 2026-12-02

- Test fixture no longer models reading a credential from the environment; its inert webhook call now sends a constant.
- README disclosure explains that the scanner never reads environment variables or credentials. Strings such as `os.environ` and webhook hosts in its source are detection patterns only, and the links in the reference docs are never fetched.
- Checklist wording no longer names a specific API-key variable.

## 1.0.0 — 2026-12-02

First public release.

- `comfyui-node-review` skill: static security and guideline review workflow, verdict rubric and report template.
- `scan_node.py`, a stdlib-only scanner covering:
  - network calls and destinations;
  - exec/eval and obfuscated loaders;
  - subprocess, pip installs and LOLBins;
  - unsafe deserialization;
  - sensitive paths and persistence;
  - HTTP routes;
  - frontend JS;
  - requirements and pyproject checks;
  - V1 and V3 node guideline checks.
- Reference checklists for security triage, ComfyUI guidelines and Comfy Registry standards.
- Regression tests with inert, generated fixture packs.
