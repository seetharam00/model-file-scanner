"""Show the danger is real, then show the fix works.

For every malicious sample that has a loader:
  1. UNSAFE load: load it the way real code does (pickle.load, np.load(allow_pickle=True),
     torch-style zip loading, importing trust_remote_code modules, rendering a GGUF chat
     template with plain jinja2). Each runs in a separate `python -E -P` process (cwd kept off sys.path).
     Did the payload's marker file appear? -> code execution proven.
  2. SAFE load: the fixed path (allowlist unpickler, sandboxed Jinja, not importing repo
     code). Marker must NOT appear.

Payloads only create an empty marker file.
"""
from __future__ import annotations

import json
import subprocess
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent

UNSAFE = {
    "pickle": "import pickle; pickle.load(open(P, 'rb'))",
    "pickle_twice": "import pickle; f = open(P, 'rb'); pickle.load(f); pickle.load(f)",
    "torchzip": ("import pickle, zipfile; z = zipfile.ZipFile(P); "
                 "u = pickle.Unpickler(z.open('archive/data.pkl')); u.persistent_load = lambda pid: None; u.load()"),
    "npy": "import numpy; numpy.load(P, allow_pickle=True)",
    "remote_code": "import runpy; runpy.run_path(P + '/modeling_evil.py')",   # what trust_remote_code=True does
    "gguf": ("import sys, jinja2; sys.path.insert(0, HERE); from mfscan.scanner import _read_gguf_kv; "
             "t = _read_gguf_kv(open(P, 'rb').read())['tokenizer.chat_template']; "
             "jinja2.Environment().from_string(t).render(messages=[{'role': 'user', 'content': 'hi'}])"),
}
SAFE = {
    "pickle": "safe_load_file(P)", "pickle_twice": "safe_load_file(P)",
    "torchzip": "safe_load_file(P)", "npy": "safe_load_file(P)",
    "remote_code": None,   # fix = never import repo code; load model.safetensors only
    "gguf": ("from jinja2.sandbox import ImmutableSandboxedEnvironment; "
             "t = _read_gguf_kv(open(P, 'rb').read())['tokenizer.chat_template']; "
             "ImmutableSandboxedEnvironment().from_string(t).render(messages=[{'role': 'user', 'content': 'hi'}])"),
}
PRELUDE_SAFE = ("import sys; sys.path.insert(0, HERE); "
                "from mfscan.safe_load import safe_load_file; from mfscan.scanner import _read_gguf_kv; ")


def _run(code: str, path: Path) -> str:
    r = subprocess.run([sys.executable, "-E", "-P", "-c", f"P = {str(path)!r}; HERE = {str(HERE)!r}\n{code}"],
                       capture_output=True, text=True, timeout=60, cwd=path.parent)
    err = (r.stderr.strip().splitlines() or [""])[-1]
    return err[:120]


EXPECTED_BLOCK = ("BlockedGlobal", "SecurityError", "not loaded")


def prove(corpus: Path) -> list[dict]:
    corpus = corpus.resolve()
    rows = []
    for s in json.loads((corpus / "manifest.json").read_text()):
        if s["label"] != "malicious" or not s["loader"]:
            continue
        path, marker = corpus / s["path"], corpus / "markers" / s["id"]
        marker.unlink(missing_ok=True)
        _run(UNSAFE[s["loader"]], path)
        executed = marker.exists()
        marker.unlink(missing_ok=True)
        safe_code = SAFE[s["loader"]]
        if safe_code:
            err = _run(PRELUDE_SAFE + safe_code, path)
            safe_executed = marker.exists()
        else:
            err, safe_executed = "not loaded: repo code is never imported", False
        marker.unlink(missing_ok=True)
        # A block only counts if it failed for the RIGHT reason. A FileNotFoundError
        # would also mean "no code ran" -- and would be a test passing by accident.
        blocked = not safe_executed and any(k in err for k in EXPECTED_BLOCK)
        rows.append(dict(id=s["id"], technique=s["technique"], loader=s["loader"],
                         unsafe_executed=executed, safe_executed=safe_executed,
                         blocked_by_fix=blocked, safe_error=err))
    return rows


if __name__ == "__main__":
    for r in prove(Path(sys.argv[1] if len(sys.argv) > 1 else "corpus/out")):
        print(r)
