"""Turn scan results into a human-readable safety report (Markdown) and JSON."""
from __future__ import annotations

import json
from dataclasses import asdict

from .scanner import SEV_ORDER, FileResult, overall_verdict

ADVICE = {
    "SAFE": "No code-execution risk found in the scanned files. Prefer the safetensors files where both formats "
            "exist, and still load PyTorch files with `torch.load(path, weights_only=True)`.",
    "SUSPICIOUS": "Do not load until a human has reviewed the findings below. Something here is either malformed or "
                  "imports code outside the allowlist; it may be benign custom code, or a disguised payload.",
    "DANGEROUS": "Do not load this model. Loading it will execute code on your machine. If it came from a public "
                 "hub, report it.",
}
ICON = {"SAFE": "🟢", "SUSPICIOUS": "🟠", "DANGEROUS": "🔴"}


def to_markdown(target: str, results: list[FileResult]) -> str:
    v = overall_verdict(results)
    lines = [f"# Model safety report: `{target}`\n",
             f"## Verdict: {ICON[v]} **{v}**\n", ADVICE[v] + "\n",
             "## Files scanned\n", "| File | Format | Verdict | Worst finding |", "|---|---|---|---|"]
    for r in results:
        worst = max(r.findings, key=lambda f: SEV_ORDER[f.severity], default=None)
        lines.append(f"| `{r.path}` | {r.fmt} | {ICON[r.verdict]} {r.verdict} | {worst.title if worst else '-'} |")
    lines.append("\n## Findings\n")
    for r in results:
        for f in sorted(r.findings, key=lambda f: -SEV_ORDER[f.severity]):
            if f.severity == "info" and r.verdict != "SAFE":
                continue
            lines.append(f"- **[{f.severity.upper()}]** `{r.path}`: {f.title}  \n  {f.detail}"
                         + (f"  \n  *Action:* {f.fix}" if f.fix else ""))
    lines += ["\n## How this was decided\n",
              "- Formats are detected from file content, not extensions.",
              "- Pickle files are disassembled with `pickletools` and **never executed**. Every import the file would "
              "perform at load time is checked against an allowlist of what normal checkpoints need.",
              "- Zip archives (PyTorch, Keras, .npz) are opened and each member is scanned recursively.",
              "- safetensors headers are validated (offsets, sizes, overlaps); GGUF chat templates are checked for "
              "template injection; Keras configs for Lambda layers; repos for `trust_remote_code` code.",
              "- Limits: static analysis can't prove an allowlisted pickle is harmless if a library it uses has a "
              "bug (e.g. CVE-2025-32434 in `torch.load(weights_only=True)`). Keep libraries patched."]
    return "\n".join(lines) + "\n"


def to_json(target: str, results: list[FileResult]) -> str:
    return json.dumps({"target": target, "verdict": overall_verdict(results),
                       "files": [dict(path=r.path, format=r.fmt, verdict=r.verdict,
                                      findings=[asdict(f) for f in r.findings]) for r in results]}, indent=2)
