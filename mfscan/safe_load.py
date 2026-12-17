"""The loading-side fix: refuse to import anything not on the allowlist.

Same idea as torch.load(..., weights_only=True): a malicious pickle can only
call functions it can import, so controlling find_class() controls what runs.
"""
from __future__ import annotations

import io
import pickle
import zipfile

from .policy import SAFE_GLOBALS, normalize


class BlockedGlobal(pickle.UnpicklingError):
    pass


class RestrictedUnpickler(pickle.Unpickler):
    def find_class(self, module, name):
        m, n = normalize(module, name)
        if f"{m}.{n}" not in SAFE_GLOBALS:
            raise BlockedGlobal(f"blocked import {m}.{n}")
        return super().find_class(module, name)

    def persistent_load(self, pid):  # tensor storages in torch zips: not needed to prove safety
        return None


def safe_loads(data: bytes):
    f = io.BytesIO(data)
    objs = []
    while f.tell() < len(data):
        objs.append(RestrictedUnpickler(f).load())
    return objs


def safe_load_file(path: str):
    data = open(path, "rb").read()
    if data[:4] == b"PK\x03\x04":
        with zipfile.ZipFile(io.BytesIO(data)) as z:
            data = z.read(next(n for n in z.namelist() if n.endswith("data.pkl")))
    elif data[:6] == b"\x93NUMPY":
        hl = int.from_bytes(data[8:10], "little")
        data = data[10 + hl:]
    return safe_loads(data)
