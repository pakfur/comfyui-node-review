# Changelog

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
