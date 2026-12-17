"""Static pickle analysis: read the opcodes, never execute them.

Handles the evasions a naive scanner misses:
* STACK_GLOBAL (protocol >= 4) where module/name come from the stack,
  including via memo indirection (BINGET of a string MEMOIZEd earlier)
* several pickles concatenated in one file (only the first is "visible"
  to a scanner that stops at STOP, but a loader can read them all)
* pickles nested inside bytes constants (pickle.loads(b"..."))
"""
from __future__ import annotations

import io
import pickletools
from dataclasses import dataclass, field

STRING_OPS = {"SHORT_BINUNICODE", "BINUNICODE", "BINUNICODE8", "UNICODE",
              "SHORT_BINSTRING", "BINSTRING", "STRING"}
BYTES_OPS = {"SHORT_BINBYTES", "BINBYTES", "BINBYTES8", "BYTEARRAY8"}
CALL_OPS = {"REDUCE", "INST", "OBJ", "NEWOBJ", "NEWOBJ_EX", "BUILD"}


@dataclass
class PickleInfo:
    globals: list = field(default_factory=list)        # (module, name, opcode, offset)
    unresolved: list = field(default_factory=list)     # offsets of STACK_GLOBALs we couldn't resolve
    calls: int = 0
    n_pickles: int = 0
    nested: list = field(default_factory=list)         # PickleInfo of pickles found in bytes constants
    error: str | None = None
    trailing_bytes: int = 0


def looks_like_pickle(data: bytes) -> bool:
    if len(data) < 2:
        return False
    if data[0] == 0x80 and data[1] <= 5:              # PROTO opcode
        return True
    # protocol 0/1 pickles: must parse completely to count
    try:
        ops = list(pickletools.genops(io.BytesIO(data[:65536])))
        return bool(ops) and ops[-1][0].name == "STOP" and len(ops) > 1
    except Exception:
        return False


def analyse(data: bytes, depth: int = 0) -> PickleInfo:
    info = PickleInfo()
    f = io.BytesIO(data)
    while f.tell() < len(data):
        start = f.tell()
        stack: list = []          # approximate value stack: str values, or None
        memo: dict = {}
        try:
            for op, arg, pos in pickletools.genops(f):
                n = op.name
                if n in STRING_OPS:
                    stack.append(arg if isinstance(arg, str) else str(arg))
                elif n in BYTES_OPS:
                    stack.append(None)
                    if depth < 3 and isinstance(arg, (bytes, bytearray)) and looks_like_pickle(bytes(arg)):
                        info.nested.append(analyse(bytes(arg), depth + 1))
                elif n == "MEMOIZE":
                    memo[len(memo)] = stack[-1] if stack else None
                elif n in ("PUT", "BINPUT", "LONG_BINPUT"):
                    memo[int(arg)] = stack[-1] if stack else None
                elif n in ("GET", "BINGET", "LONG_BINGET"):
                    stack.append(memo.get(int(arg)))
                elif n in ("GLOBAL", "INST"):
                    mod, _, name = arg.partition(" ")
                    info.globals.append((mod, name, n, pos))
                    stack.append(None)
                    if n == "INST":
                        info.calls += 1
                elif n == "STACK_GLOBAL":
                    name = stack.pop() if stack else None
                    mod = stack.pop() if stack else None
                    if isinstance(mod, str) and isinstance(name, str):
                        info.globals.append((mod, name, n, pos))
                    else:
                        info.unresolved.append(pos)
                    stack.append(None)
                elif n == "STOP":
                    break
                else:
                    if n in CALL_OPS:
                        info.calls += 1
                    if op.stack_after:
                        stack.append(None)
            else:
                raise ValueError("pickle ended without STOP")
            info.n_pickles += 1
        except Exception as e:  # noqa: BLE001 - any parse failure is a finding
            if info.n_pickles == 0:
                info.error = f"{type(e).__name__}: {e}"
            else:
                # e.g. raw tensor bytes after the pickles in legacy torch files
                info.trailing_bytes = len(data) - start
            break
    return info
