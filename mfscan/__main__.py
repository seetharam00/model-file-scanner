"""CLI.  python -m mfscan PATH [--md report.md] [--json report.json]
         python -m mfscan --hf ORG/MODEL   (needs `pip install huggingface_hub`)

Exit code: 0 SAFE, 1 SUSPICIOUS, 2 DANGEROUS -> usable as a CI gate before loading a model.
"""
import argparse
import sys
from pathlib import Path

from .report import to_json, to_markdown
from .scanner import overall_verdict, scan_path


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(prog="mfscan", description="Static safety scanner for ML model files")
    ap.add_argument("path", nargs="?", help="file or directory")
    ap.add_argument("--hf", help="Hugging Face repo id to download (files are scanned, never loaded)")
    ap.add_argument("--md", help="write Markdown report here")
    ap.add_argument("--json", help="write JSON report here")
    a = ap.parse_args(argv)
    if a.hf:
        from huggingface_hub import snapshot_download  # optional dependency
        target, path = a.hf, Path(snapshot_download(a.hf))
    elif a.path:
        target, path = a.path, Path(a.path)
    else:
        ap.error("give a PATH or --hf")
    results = scan_path(path)
    md = to_markdown(target, results)
    if a.md:
        Path(a.md).write_text(md)
    if a.json:
        Path(a.json).write_text(to_json(target, results))
    print(md)
    return {"SAFE": 0, "SUSPICIOUS": 1, "DANGEROUS": 2}[overall_verdict(results)]


if __name__ == "__main__":
    sys.exit(main())
