"""v2 scanner: format detection by content, per-format checks, allowlist policy."""
from __future__ import annotations

import ast
import json
import re
import struct
import zipfile
import io
from dataclasses import dataclass, field
from pathlib import Path

from .pickle_analysis import PickleInfo, analyse, looks_like_pickle
from .policy import classify, normalize

SEV_ORDER = {"critical": 3, "high": 2, "medium": 1, "info": 0}
MAX_ZIP_TOTAL = 20 * 2**30
MAX_ZIP_RATIO = 200
MAX_MEMBER_READ = 512 * 2**20
MODEL_EXTS = {".pkl", ".pickle", ".pt", ".pth", ".bin", ".ckpt", ".joblib", ".npy", ".npz",
              ".h5", ".keras", ".safetensors", ".gguf", ".onnx", ".msgpack", ".model", ".dat"}


@dataclass
class Finding:
    severity: str
    title: str
    detail: str
    fix: str = ""


@dataclass
class FileResult:
    path: str
    fmt: str = "unknown"
    findings: list[Finding] = field(default_factory=list)

    @property
    def verdict(self) -> str:
        top = max((SEV_ORDER[f.severity] for f in self.findings), default=0)
        return {3: "DANGEROUS", 2: "SUSPICIOUS", 1: "SUSPICIOUS", 0: "SAFE"}[top]


# --------------------------------------------------------------------------- pickle
def _pickle_findings(info: PickleInfo, where: str = "") -> list[Finding]:
    out = []
    if info.error:
        out.append(Finding("medium", f"Unparseable pickle{where}", info.error,
                           "A loader may still execute part of it. Do not load."))
    for raw_mod, raw_name, op, pos in info.globals:
        c = classify(raw_mod, raw_name)
        mod, name = normalize(raw_mod, raw_name)
        if (mod, name) != (raw_mod, raw_name):
            op = f"{op} `{raw_mod}.{raw_name}` (Python-2 alias)"
        if c == "dangerous":
            out.append(Finding("critical", f"Dangerous import `{mod}.{name}`{where}",
                               f"{op} at byte {pos}. Loading this file calls `{mod}.{name}`, which can run "
                               "arbitrary code, touch the filesystem or the network.",
                               "Do not load. Treat as malicious."))
        elif c == "unknown":
            out.append(Finding("high", f"Non-allowlisted import `{mod}.{name}`{where}",
                               f"{op} at byte {pos}. Not on the allowlist of globals that normal checkpoints need. "
                               "It may be benign custom code, or a code-execution gadget.",
                               "Review the callable before loading; prefer a safetensors copy."))
    for pos in info.unresolved:
        out.append(Finding("high", f"Unresolvable STACK_GLOBAL{where}",
                           f"At byte {pos} the imported name is computed at load time, so it can't be checked statically.",
                           "Do not load."))
    if info.n_pickles > 1:
        out.append(Finding("info", f"{info.n_pickles} pickles concatenated in one stream{where}",
                           "All were analysed. (Scanners that stop at the first STOP opcode miss the rest.)",
                           "Normal for legacy torch checkpoints; otherwise ask why."))
    for i, n in enumerate(info.nested):
        out += _pickle_findings(n, f" (nested pickle #{i + 1} inside a bytes constant)")
    if all(f.severity == "info" for f in out):
        out.append(Finding("info", "Pickle uses only allowlisted globals",
                           f"{len(info.globals)} imports, all on the allowlist.",
                           "Still prefer safetensors; with PyTorch use torch.load(..., weights_only=True)."))
    return out


# --------------------------------------------------------------------------- formats
def _scan_safetensors(data: bytes) -> list[Finding]:
    sizes = {"F64": 8, "F32": 4, "F16": 2, "BF16": 2, "I64": 8, "I32": 4, "I16": 2, "I8": 1,
             "U8": 1, "U16": 2, "U32": 4, "U64": 8, "BOOL": 1, "F8_E4M3": 1, "F8_E5M2": 1}
    n = struct.unpack("<Q", data[:8])[0]
    if n > len(data) - 8 or n > 100 * 2**20:
        return [Finding("high", "Malformed safetensors header length",
                        f"Header claims {n} bytes but the file has {len(data) - 8}. A malformed header is "
                        "a classic way to crash or exhaust memory in parsers.", "Do not load; re-download from a trusted source.")]
    try:
        header = json.loads(data[8:8 + n])
    except ValueError as e:
        return [Finding("high", "Safetensors header is not valid JSON", str(e), "Do not load.")]
    data_len = len(data) - 8 - n
    spans, out = [], []
    for name, t in header.items():
        if name == "__metadata__":
            if not all(isinstance(v, str) for v in t.values()):
                out.append(Finding("medium", "Non-string metadata values", "Spec requires str->str.", ""))
            continue
        try:
            start, end = t["data_offsets"]
            numel = 1
            for d in t["shape"]:
                numel *= int(d)
            ok = (t["dtype"] in sizes and 0 <= start <= end <= data_len
                  and end - start == numel * sizes[t["dtype"]])
        except (KeyError, TypeError, ValueError):
            ok = False
        if not ok:
            out.append(Finding("high", f"Invalid tensor entry `{name}`",
                               "dtype/shape/offsets inconsistent or outside the data buffer.", "Do not load."))
        else:
            spans.append((start, end, name))
    spans.sort()
    for (s1, e1, n1), (s2, e2, n2) in zip(spans, spans[1:]):
        if s2 < e1:
            out.append(Finding("high", f"Overlapping tensors `{n1}` / `{n2}`", "Buffers overlap.", "Do not load."))
    if not out:
        out.append(Finding("info", "Valid safetensors file",
                           f"{len(spans)} tensors, header and offsets consistent. The format stores raw tensor bytes "
                           "and cannot execute code on load.", ""))
    return out


def _scan_npy(data: bytes) -> list[Finding]:
    major = data[6]
    hl_size = 2 if major == 1 else 4
    hl = int.from_bytes(data[8:8 + hl_size], "little")
    start = 8 + hl_size
    try:
        header = ast.literal_eval(data[start:start + hl].decode("latin1"))
    except (ValueError, SyntaxError) as e:
        return [Finding("medium", "Unparseable .npy header", str(e), "Do not load.")]
    if "O" not in str(header.get("descr")):
        return [Finding("info", "Numeric NumPy array", f"dtype {header.get('descr')}, no pickle.", "")]
    out = [Finding("high", "NumPy object array (contains a pickle)",
                   "dtype=object arrays are stored as pickles and are only loadable with allow_pickle=True, "
                   "which executes the pickle.", "Never pass allow_pickle=True for untrusted files.")]
    return out + _pickle_findings(analyse(data[start + hl:]), " (in .npy payload)")


def _scan_keras_config(cfg: str) -> list[Finding]:
    if re.search(r'"class_name"\s*:\s*"Lambda"', cfg):
        return [Finding("critical", "Keras Lambda layer",
                        "Lambda layers store serialized Python bytecode that runs when the model is loaded "
                        "with safe_mode=False or older Keras versions (CVE-2024-3660).",
                        "Load only with safe_mode=True on a patched Keras, or don't load.")]
    return [Finding("info", "Keras config has no Lambda layers", "", "")]


DANGEROUS_CALLS = re.compile(
    r"^(os\.(system|popen|exec\w*|spawn\w*|remove|unlink)|subprocess\.\w+|eval|exec|compile|__import__|"
    r"socket\.\w+|requests\.\w+|urllib\.request\.\w+|pickle\.loads?|marshal\.loads|ctypes\.\w+|shutil\.rmtree)$")


def _dotted(node) -> str:
    parts = []
    while isinstance(node, ast.Attribute):
        parts.append(node.attr)
        node = node.value
    if isinstance(node, ast.Name):
        parts.append(node.id)
    return ".".join(reversed(parts))


def _scan_python(src: str) -> list[Finding]:
    out = [Finding("high", "Custom Python code in model repo",
                   "Runs on your machine when loaded with trust_remote_code=True.",
                   "Read it fully, or pin a reviewed commit hash with `revision=`.")]
    try:
        tree = ast.parse(src)
    except SyntaxError as e:
        return out + [Finding("medium", "Python file does not parse", str(e), "")]
    for node in ast.walk(tree):
        if isinstance(node, ast.Call):
            name = _dotted(node.func)
            if DANGEROUS_CALLS.match(name):
                out.append(Finding("critical", f"Dangerous call `{name}()` (line {node.lineno})",
                                   "Executes commands, code, or network I/O.", "Do not use trust_remote_code."))
    return out


def _scan_config_json(text: str) -> list[Finding]:
    try:
        cfg = json.loads(text)
    except ValueError:
        return []
    if isinstance(cfg, dict) and "auto_map" in cfg:
        return [Finding("high", "config.json requires trust_remote_code",
                        f"auto_map -> {cfg['auto_map']}: transformers will import and run Python files from the repo.",
                        "Review those files or use a model with a built-in architecture.")]
    if isinstance(cfg, dict) and "class_name" in json.dumps(cfg):
        return _scan_keras_config(text)
    return []


GGUF_SSTI = re.compile(r"__class__|__mro__|__subclasses__|__globals__|__builtins__|__init__|popen|os\.|import")


def _read_gguf_kv(data: bytes) -> dict:
    o = 4
    version, = struct.unpack_from("<I", data, o); o += 4
    _, n_kv = struct.unpack_from("<QQ", data, o); o += 16
    fmt = {0: "<B", 1: "<b", 2: "<H", 3: "<h", 4: "<I", 5: "<i", 6: "<f", 7: "<?", 10: "<Q", 11: "<q", 12: "<d"}

    def read_str():
        nonlocal o
        ln, = struct.unpack_from("<Q", data, o); o += 8
        s = data[o:o + ln].decode("utf-8", "replace"); o += ln
        return s

    def read_val(t):
        nonlocal o
        if t == 8:
            return read_str()
        if t == 9:
            et, = struct.unpack_from("<I", data, o); o += 4
            cnt, = struct.unpack_from("<Q", data, o); o += 8
            return [read_val(et) for _ in range(min(cnt, 1_000_000))]
        v, = struct.unpack_from(fmt[t], data, o); o += struct.calcsize(fmt[t])
        return v

    kv = {}
    for _ in range(n_kv):
        k = read_str()
        t, = struct.unpack_from("<I", data, o); o += 4
        kv[k] = read_val(t)
    return kv


def _scan_gguf(data: bytes) -> list[Finding]:
    try:
        kv = _read_gguf_kv(data)
    except (struct.error, KeyError) as e:
        return [Finding("medium", "Malformed GGUF metadata", str(e), "Do not load.")]
    tpl = kv.get("tokenizer.chat_template", "")
    if isinstance(tpl, str) and GGUF_SSTI.search(tpl):
        return [Finding("critical", "Malicious-looking GGUF chat template",
                        "The Jinja chat template reaches into Python internals. Template injection here gave "
                        "code execution in llama-cpp-python < 0.2.72 (CVE-2024-34359).",
                        "Don't load, or override chat_template with a known-good one.")]
    return [Finding("info", "GGUF metadata looks normal", f"{len(kv)} metadata keys; chat template clean.", "")]


# --------------------------------------------------------------------------- dispatcher
def scan_bytes(data: bytes, name: str, depth: int = 0) -> tuple[str, list[Finding]]:
    ext = Path(name).suffix.lower()
    if data[:4] == b"PK\x03\x04":
        return "zip", _scan_zip(data, name, depth)
    if data[:6] == b"\x93NUMPY":
        return "npy", _scan_npy(data)
    if data[:8] == b"\x89HDF\r\n\x1a\n":
        f = _scan_keras_config(data.decode("latin1")) if b"class_name" in data else []
        return "hdf5", f + [Finding("info", "HDF5 only heuristically scanned", "Install h5py for a full parse.", "")]
    if data[:4] == b"GGUF":
        return "gguf", _scan_gguf(data)
    if len(data) >= 10 and data[8:9] == b"{" and struct.unpack("<Q", data[:8])[0] > 0:
        return "safetensors", _scan_safetensors(data)
    if ext == ".py":
        return "python", _scan_python(data.decode("utf-8", "replace"))
    if ext == ".json":
        return "json", _scan_config_json(data.decode("utf-8", "replace"))
    if looks_like_pickle(data):
        fmt = "pickle"
        f = _pickle_findings(analyse(data))
        if ext not in MODEL_EXTS:
            f.append(Finding("medium", f"Pickle hidden behind extension `{ext or '(none)'}`",
                             "Detected by content. Extension-based scanners skip it.", ""))
        return fmt, f
    if ext in MODEL_EXTS:
        return "unknown", [Finding("medium", "Unrecognised model format", f"Extension {ext} but unknown content.",
                                   "Verify the file's provenance.")]
    return "other", []


def _scan_zip(data: bytes, name: str, depth: int) -> list[Finding]:
    out: list[Finding] = []
    try:
        z = zipfile.ZipFile(io.BytesIO(data))
    except zipfile.BadZipFile as e:
        return [Finding("medium", "Corrupt zip", str(e), "")]
    infos = z.infolist()
    total = sum(i.file_size for i in infos)
    packed = sum(i.compress_size for i in infos) or 1
    if total > MAX_ZIP_TOTAL or total / packed > MAX_ZIP_RATIO:
        out.append(Finding("medium", "Possible zip bomb", f"{total} bytes uncompressed, ratio {total / packed:.0f}x.", ""))
    for i in infos:
        if i.filename.startswith("/") or ".." in Path(i.filename).parts:
            out.append(Finding("medium", f"Path traversal entry `{i.filename}`", "Zip-slip if extracted.", ""))
        if i.is_dir() or i.file_size > MAX_MEMBER_READ or depth > 3:
            continue
        fmt, fs = scan_bytes(z.read(i), i.filename, depth + 1)
        for f in fs:
            if f.severity != "info" or fmt in ("pickle", "safetensors"):
                out.append(Finding(f.severity, f"{f.title} [in `{i.filename}`]", f.detail, f.fix))
    return out or [Finding("info", "Zip archive with no findings", f"{len(infos)} members scanned.", "")]


def scan_path(path: str | Path) -> list[FileResult]:
    path = Path(path)
    files = sorted(p for p in path.rglob("*") if p.is_file() and ".git" not in p.parts) if path.is_dir() else [path]
    results = []
    for p in files:
        fmt, findings = scan_bytes(p.read_bytes(), p.name)
        if fmt == "other":
            continue
        results.append(FileResult(str(p.relative_to(path) if path.is_dir() else p.name), fmt, findings))
    return results


def overall_verdict(results: list[FileResult]) -> str:
    vs = {r.verdict for r in results}
    return "DANGEROUS" if "DANGEROUS" in vs else "SUSPICIOUS" if "SUSPICIOUS" in vs else "SAFE"
