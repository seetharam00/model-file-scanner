import os
import pickle
import subprocess
import sys
from pathlib import Path

import numpy as np
import pytest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
from mfscan import naive  # noqa: E402
from mfscan.__main__ import main as cli  # noqa: E402
from mfscan.safe_load import BlockedGlobal, safe_loads  # noqa: E402
from mfscan.scanner import overall_verdict, scan_bytes, scan_path  # noqa: E402
from prove_danger import prove  # noqa: E402


class R:
    def __init__(self, f, a): self.f, self.a = f, a
    def __reduce__(self): return self.f, self.a


@pytest.fixture(scope="session")
def corpus(tmp_path_factory):
    out = tmp_path_factory.mktemp("corpus")
    subprocess.run([sys.executable, str(ROOT / "corpus/build_corpus.py"), str(out)], check=True, capture_output=True)
    import json
    return out, json.loads((out / "manifest.json").read_text())


def test_v2_detects_every_malicious_sample_and_no_benign(corpus):
    out, man = corpus
    for s in man:
        v = overall_verdict(scan_path(out / s["path"]))
        assert (v != "SAFE") == (s["label"] == "malicious"), (s["id"], v)


def test_v1_blind_spots_are_exactly_the_documented_ones(corpus):
    out, man = corpus
    for s in man:
        if s["label"] == "malicious":
            assert (naive.scan_path(out / s["path"]) == "SAFE") == s["beats_v1"], s["id"]


def test_payloads_really_execute_and_fix_blocks_them_for_the_right_reason(corpus):
    rows = prove(corpus[0])
    assert rows and all(r["unsafe_executed"] for r in rows)
    assert all(r["blocked_by_fix"] and not r["safe_executed"] for r in rows)


def test_allowlist_flags_a_gadget_on_no_list():
    # doctest.debug_script is in neither SAFE_GLOBALS nor the denylist.
    import doctest
    data = pickle.dumps(R(doctest.debug_script, ("print(1)",)), protocol=4)
    _, findings = scan_bytes(data, "x.pkl")
    assert any(f.severity == "high" and "doctest.debug_script" in f.title for f in findings)


def test_pickle_disguised_as_png_is_found():
    _, findings = scan_bytes(pickle.dumps(R(os.system, ("true",)), protocol=2), "cat.png")
    assert any(f.severity == "critical" for f in findings)
    assert any("extension" in f.title for f in findings)


def test_safe_loader_round_trips_benign_data():
    arr = np.arange(5.0)
    for proto in (2, 4):
        assert (safe_loads(pickle.dumps(arr, protocol=proto))[0] == arr).all()
    assert safe_loads(pickle.dumps({"a": [1, 2]}))[0] == {"a": [1, 2]}


def test_safe_loader_blocks_without_executing(tmp_path):
    marker = tmp_path / "m"
    with pytest.raises(BlockedGlobal):
        safe_loads(pickle.dumps(R(os.system, (f"touch {marker}",)), protocol=4))
    assert not marker.exists()


def test_cli_exit_codes(corpus):
    out, _ = corpus
    assert cli([str(out / "benign/model.safetensors")]) == 0
    assert cli([str(out / "malicious/bad_header.safetensors")]) == 1
    assert cli([str(out / "malicious/popen.pkl")]) == 2
