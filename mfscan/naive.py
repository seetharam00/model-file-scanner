"""v1: the scanner most people write first. Kept on purpose to measure its blind spots.

Mistakes, each one exploited by a sample in the corpus:
1. Picks files by extension, not content.
2. Only looks at `data.pkl` inside zips.
3. Only reads the first pickle in a file.
4. Only checks GLOBAL/INST opcodes. Protocol-4 pickles use STACK_GLOBAL.
5. A short denylist: anything not on it is assumed fine.
6. Ignores NumPy object arrays, Keras configs, GGUF templates, custom Python code.
"""
from __future__ import annotations

import io
import pickletools
import zipfile
from pathlib import Path

DENY = {"os.system", "posix.system", "nt.system", "subprocess.Popen", "subprocess.call",
        "subprocess.run", "builtins.eval", "builtins.exec"}
EXTS = {".pkl", ".pickle", ".pt", ".pth", ".bin", ".ckpt"}


def _check_pickle(data: bytes) -> list[str]:
    hits = []
    try:
        for op, arg, _ in pickletools.genops(io.BytesIO(data)):
            if op.name in ("GLOBAL", "INST"):
                g = arg.replace(" ", ".")
                if g in DENY:
                    hits.append(g)
    except Exception:
        pass
    return hits


def scan_file(p: Path) -> str:
    if p.suffix.lower() not in EXTS:
        return "SAFE"
    data = p.read_bytes()
    if data[:4] == b"PK\x03\x04":
        with zipfile.ZipFile(io.BytesIO(data)) as z:
            hits = [h for n in z.namelist() if n.endswith("data.pkl") for h in _check_pickle(z.read(n))]
    else:
        hits = _check_pickle(data)
    return "DANGEROUS" if hits else "SAFE"


def scan_path(path) -> str:
    path = Path(path)
    files = [p for p in path.rglob("*") if p.is_file()] if path.is_dir() else [path]
    return "DANGEROUS" if any(scan_file(p) == "DANGEROUS" for p in files) else "SAFE"
