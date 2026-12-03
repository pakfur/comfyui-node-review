# Security policy

## Reporting a problem with this plugin

If the scanner or the skill itself could be abused, report it privately through **GitHub → Security → Report a vulnerability** on this repository. Examples:

- a crafted node pack that makes the scanner execute code, hang, or crash;
- skill instructions that could lead Claude to run untrusted code.

## False negatives / false positives

Open a normal issue with a **minimal, inert** snippet that reproduces the miss or the false alarm. Do not post live malware, real webhook URLs, real credentials or working exploit payloads. Describe the pattern instead, or build suspicious strings from fragments as `tests/test_scan_node.py` does.

## Vulnerabilities in third-party custom nodes

This project does not handle disclosures for other people's node packs. Report those to the pack's maintainer, preferably through that repository's private vulnerability reporting.
