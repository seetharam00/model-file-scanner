"""What a pickle is allowed to import.

v2 uses an ALLOWLIST: anything not known-safe is at least SUSPICIOUS.
A denylist alone always loses: Python has thousands of callables that can
run code (timeit.timeit, runpy._run_code, pdb.run, ...), and attackers only
need one you forgot.  The denylist is kept only to separate "definitely
malicious" (DANGEROUS) from "unknown, review it" (SUSPICIOUS).
"""

import _compat_pickle

# Globals that legitimate PyTorch / NumPy / sklearn-style checkpoints need.
SAFE_GLOBALS = {
    "collections.OrderedDict", "collections.defaultdict",
    "builtins.set", "builtins.frozenset", "builtins.slice", "builtins.range",
    "builtins.complex", "builtins.bytearray", "builtins.bytes", "builtins.dict",
    "builtins.list", "builtins.tuple", "builtins.int", "builtins.float", "builtins.str",
    "_codecs.encode",
    "copyreg._reconstructor", "copy_reg._reconstructor",
    "numpy.ndarray", "numpy.dtype",
    "numpy.core.multiarray._reconstruct", "numpy._core.multiarray._reconstruct",
    "numpy.core.multiarray.scalar", "numpy._core.multiarray.scalar",
    "torch._utils._rebuild_tensor", "torch._utils._rebuild_tensor_v2",
    "torch._utils._rebuild_parameter", "torch._utils._rebuild_parameter_with_state",
    "torch.Size", "torch.device", "torch.serialization._get_layout",
    *(f"torch.{t}Storage" for t in ("Float", "Double", "Half", "BFloat16", "Long", "Int", "Short", "Char", "Byte", "Bool")),
    *(f"torch.{t}" for t in ("float32", "float16", "bfloat16", "float64", "int64", "int32", "int8", "uint8", "bool")),
}

# Modules where (almost) everything leads to code execution, I/O or network.
DANGEROUS_MODULES = {
    "os", "posix", "nt", "subprocess", "sys", "socket", "shutil", "pty", "runpy",
    "importlib", "ctypes", "code", "codeop", "marshal", "pickle", "_pickle", "dill",
    "cloudpickle", "webbrowser", "http", "urllib", "requests", "multiprocessing",
    "asyncio", "signal", "timeit", "pdb", "bdb", "profile", "cProfile", "trace",
    "commands", "popen2", "pip", "setuptools", "distutils", "tempfile",
}
DANGEROUS_BUILTINS = {
    "eval", "exec", "execfile", "compile", "open", "__import__", "getattr", "setattr",
    "delattr", "globals", "locals", "vars", "input", "breakpoint", "apply", "memoryview",
}
DANGEROUS_EXACT = {
    "operator.attrgetter", "operator.methodcaller", "operator.itemgetter",
    "functools.partial", "types.FunctionType", "types.CodeType",
    "numpy.testing._private.utils.runstring", "numpy.load", "torch.load",
    "torch.hub.load", "torch.jit.load", "joblib.load",
}


def normalize(module: str, name: str) -> tuple[str, str]:
    """Undo Python-2 compatibility renames that pickle protocol <= 2 applies on write
    (subprocess.Popen is written as `commands.Popen`, exec as `__builtin__.exec`).
    The unpickler maps them back on load, so the scanner must too."""
    if (module, name) in _compat_pickle.NAME_MAPPING:
        return _compat_pickle.NAME_MAPPING[(module, name)]
    return _compat_pickle.IMPORT_MAPPING.get(module, module), name


def classify(module: str, name: str) -> str:
    """-> 'safe' | 'dangerous' | 'unknown'"""
    module, name = normalize(module, name)
    full = f"{module}.{name}"
    if full in SAFE_GLOBALS:
        return "safe"
    root = module.split(".")[0]
    if root in DANGEROUS_MODULES or full in DANGEROUS_EXACT:
        return "dangerous"
    if root in ("builtins", "__builtin__", "__builtins__") and name in DANGEROUS_BUILTINS:
        return "dangerous"
    return "unknown"
