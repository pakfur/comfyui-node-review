# Changelog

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
