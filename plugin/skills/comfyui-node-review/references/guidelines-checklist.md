# ComfyUI custom node guidelines & Registry standards

Condensed from https://docs.comfy.org/custom-nodes/ (overview, walkthrough, backend/server_overview, backend/lifecycle, backend/datatypes, backend/more_on_inputs, backend/images_and_masks, backend/lazy_evaluation, v3_migration) and https://docs.comfy.org/registry/ (overview, publishing, specifications, standards). Severity tags: **[ERROR]** breaks loading/execution or violates a hard rule; **[WARN]** deviates from documented convention; **[NIT]** style/quality.

## 1. Package layout & loading (backend/lifecycle)

- [ERROR] Pack is a directory in `custom_nodes/` with an `__init__.py`. It is only treated as a node pack if it exports `NODE_CLASS_MAPPINGS` (V1) or defines `comfy_entrypoint` (V3).
- [ERROR] `NODE_CLASS_MAPPINGS` is a dict of *unique-across-the-install* node name → class. Use a pack-specific prefix/suffix to avoid clashes (V3 docs: "Custom nodes should add a prefix/postfix to avoid clashes").
- [WARN] `NODE_DISPLAY_NAME_MAPPINGS` (optional) must use the same keys as `NODE_CLASS_MAPPINGS`.
- [WARN] `WEB_DIRECTORY` (optional), conventionally `"./web/js"`; must exist. "Only `.js` files will be served."
- [ERROR] Don't copy JS into ComfyUI's web folder from `__init__.py` (old pattern — docs: "Don't.").
- [NIT] Export via `__all__ = ['NODE_CLASS_MAPPINGS', 'NODE_DISPLAY_NAME_MAPPINGS', 'WEB_DIRECTORY']`.
- [WARN] Import failures should be visible, not swallowed silently; heavy optional deps should fail gracefully with a clear message rather than auto-installing.
- [NIT] Prefer `logging` over `print`.

## 2. V1 node class (backend/server_overview, walkthrough, datatypes)

- [ERROR] `INPUT_TYPES` is a `@classmethod` returning a dict that **must** contain `"required"`; may contain `"optional"` and `"hidden"`. Values are `(TYPE, {options})` tuples.
- [ERROR] `RETURN_TYPES` is a **tuple** of strings — `("IMAGE",)` with trailing comma; `()` if no outputs. `("IMAGE")` is a string, not a tuple — bug.
- [NIT] `RETURN_NAMES` (optional) same length as `RETURN_TYPES`.
- [ERROR] `FUNCTION` names an existing method. It receives required + hidden inputs as kwargs; optional inputs only when connected → give defaults or `**kwargs`.
- [ERROR] The function returns a **tuple** matching `RETURN_TYPES` (`return (image,)` not `return (image)`), or a dict with `"result"`/`"ui"` keys; `return ()` if nothing.
- [WARN] `CATEGORY` set (path with `/` for submenus), ideally under a pack-specific top-level category.
- [NIT] `OUTPUT_NODE = True` only for nodes with side effects/terminal outputs.
- [WARN] `IS_CHANGED` is a `@classmethod`, takes the same args as FUNCTION, and should **not return a bool** (it's compared to the previous value). Returning `float("NaN")` always re-runs — discouraged; prefer a seed input.
- [WARN] `VALIDATE_INPUTS` is a `@classmethod` returning `True` or an error string. Only sees widget (constant) inputs. `**kwargs` disables validation of all inputs; an `input_types` param disables type validation.
- [NIT] Lazy inputs: `{"lazy": True}` + `check_lazy_status(self, ...)` (instance method in V1) returning names still needed.
- Widget options: INT/FLOAT/STRING/BOOLEAN need `default`; INT/FLOAT may set `min`/`max`/`step`; COMBO is a list (first = default). Don't reuse reserved option keys (`default`, `min`, `max`, `step`, `multiline`, `forceInput`, `defaultInput`, `lazy`, `rawLink`, `tooltip`, …) for other purposes.
- Custom types: unique upper-case strings; wildcard `"*"` requires `VALIDATE_INPUTS(s, input_types)`.
- Hidden inputs: `UNIQUE_ID`, `PROMPT`, `EXTRA_PNGINFO`, `DYNPROMPT` (advanced only).
- Optional/quality: `DESCRIPTION`, `OUTPUT_TOOLTIPS`, input `tooltip`, `DEPRECATED`, `EXPERIMENTAL`, `SEARCH_ALIASES`, `INPUT_IS_LIST` / `OUTPUT_IS_LIST` (tuple of bools per output).
- [WARN] Nodes should be stateless between runs (no reliance on `self` state across executions).

## 3. V3 schema API (v3_migration)

- `from comfy_api.latest import ComfyExtension, io, ui` (or pin a version such as `comfy_api.v0_0_2`).
- [ERROR] Node classes inherit `io.ComfyNode`; no `__init__` state.
- [ERROR] `@classmethod define_schema(cls) -> io.Schema` with at least `node_id` (prefix it!), plus `display_name`, `category`, `description`, `inputs=[io.X.Input(...)]`, `outputs=[io.X.Output(...)]`, `hidden=[io.Hidden....]`, flags `is_output_node`, `is_input_list`, `is_deprecated`, `is_experimental`, `not_idempotent`…
- [ERROR] `@classmethod execute(cls, ...) -> io.NodeOutput` (may be `async`); return `io.NodeOutput(...)`.
- Renames: `VALIDATE_INPUTS` → `validate_inputs`, `IS_CHANGED` → `fingerprint_inputs`, `check_lazy_status` becomes a classmethod.
- [ERROR] Entry point: `class X(ComfyExtension)` with `async def get_node_list(self)`; module-level `comfy_entrypoint()` returning the extension (replaces `NODE_CLASS_MAPPINGS`).
- Use `ui.PreviewImage`, `ui.ImageSaveHelper` etc. for UI outputs.

## 4. Data conventions (datatypes, images_and_masks)

- IMAGE: `torch.Tensor` `[B,H,W,C]`, C=3, float 0–1, channel-last; a single image is batch of 1.
- MASK: `torch.Tensor` `[B,H,W]` (handle `[H,W]` defensively), float 0–1.
- LATENT: `dict` with `"samples"` `[B,C,H,W]` (channel-first; H,W = image/8); preserve other keys (e.g. `noise_mask`) when passing through.
- AUDIO: `dict` with `"waveform"` `[B,C,T]` and `"sample_rate"`.
- [WARN] Convert BHWC↔BCHW explicitly when calling torch ops; don't mutate input tensors in place (clone first) — caching means inputs are shared.
- [WARN] Use `comfy.model_management` (device selection, `get_torch_device()`, interrupt checks, `soft_empty_cache`) rather than hardcoding `"cuda"`.
- [WARN] Use `folder_paths` for model/input/output dirs rather than hardcoded paths.

## 5. Frontend JS (WEB_DIRECTORY)

- Register extensions with `app.registerExtension({ name: "<pack>.<feature>", ... })` — unique, namespaced names.
- Talk to the backend with `api.fetchApi` (local). Custom routes should be namespaced under the pack's prefix.
- No remote script loading; no overriding/hijacking core behavior that breaks other nodes (Registry "Node Compatibility").

## 6. pyproject.toml for the Comfy Registry (registry/specifications, publishing)

`[project]`
- [ERROR] `name`: < 100 chars; alphanumerics, `-`, `_`, `.`; no consecutive special chars; can't start with a digit or special char. Best practice: don't include "ComfyUI" in the name. Immutable once published.
- [ERROR] `version`: semver `X.Y.Z`; published versions are immutable.
- [WARN] `description` present.
- [WARN] `license`: `{ file = "LICENSE" }` or `{ text = "MIT License" }` — a bare string is listed as incorrect.
- [WARN] `requires-python` (e.g. `">=3.10"`), `classifiers` (OS / GPU, e.g. `"Environment :: GPU :: NVIDIA CUDA"`).
- [WARN] `dependencies` (or `dynamic = ["dependencies"]` from requirements.txt) — don't list `torch`.

`[project.urls]`
- [ERROR] `Repository` URL (spec marks it required). Recommended: `Documentation`, `"Bug Tracker"`.

`[tool.comfy]`
- [ERROR] `PublisherId` (unique, immutable).
- [NIT] `DisplayName`, `Icon` (URL, square, ≤400×400 per spec), `Banner` (21:9), `requires-comfyui`, `includes` (force-include gitignored build folders).
- `.comfyignore` excludes files from the published archive.

## 7. Registry standards (registry/standards) — hard rules

Security:
- [ERROR] "The use of `eval` and `exec` functions is prohibited in custom nodes due to security concerns."
- [ERROR] "Runtime package installation through subprocess calls is not permitted." Dependencies go in `requirements.txt` / pyproject and are installed by ComfyUI-Manager / comfy-cli.
- [ERROR] "Code obfuscation is prohibited in custom nodes."
- The Registry scans for "custom pip wheels, arbitrary system calls, etc." — flag those too.

Base standards:
- Community value; no excessive self-promotion (only in your own settings section), impersonation, misleading or malicious behavior.
- Node compatibility: must not interfere with other nodes' install/update/removal; clearly warn about dependencies on other packs and provide example workflows.
- Legal compliance.
- Quality: "fully functional, well documented, and actively maintained" — README with usage, example workflow, LICENSE.
- Forks: clearly distinct name, significant functional differences.
