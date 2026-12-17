# Model File Scanner: is this model safe to load?

Downloading a model from a hub and calling `torch.load()` / `pickle.load()` / `np.load(allow_pickle=True)` can **run code on your machine**.
This repo contains a static scanner that inspects model files **without loading them**, a corpus of real attack techniques, proof that
the attacks actually execute, and a fixed loading path that blocks them.

```bash
pip install -r requirements.txt
python run_eval.py                              # build corpus -> scan with v1 & v2 -> prove payloads -> results/
python -m pytest -q
python -m mfscan path/to/model_dir --md report.md    # exit code 0 SAFE / 1 SUSPICIOUS / 2 DANGEROUS
python -m mfscan --hf org/model --md report.md       # needs `pip install huggingface_hub`
```

## Results

| Scanner | Malicious detected | Benign wrongly flagged |
|---|---|---|
| v1: naive (extension filter, denylist, `GLOBAL` opcode only) | 3/19 (16%) | 0/12 |
| **v2: this scanner** | **19/19 (100%)** | **0/12** |

**Proof the danger is real:** every one of the 16 executable payloads **ran code** when loaded normally. Through the fixed loader
(allowlist unpickler, sandboxed Jinja, never importing repo code), **16/16 were blocked**, and each block is checked to fail for the
expected reason, not by accident. Full tables: [`results/RESULTS.md`](results/RESULTS.md). Example reports: [`results/reports/`](results/reports/).

## What broke: how 16 of 19 attacks beat the naive scanner

| Blind spot in v1 | Attack that exploits it |
|---|---|
| Only checks the `GLOBAL` opcode | Protocol-4 pickles import via `STACK_GLOBAL` (M03), including names pulled from the memo (M13) |
| Denylist of known-bad functions | `runpy._run_code`, `timeit.timeit(setup=...)`, `getattr(__import__('os'), 'system')` gadgets (M06-M08) |
| Compares against modern names | **Pickle protocol ≤ 2 rewrites names to Python-2 aliases**: `subprocess.Popen` is stored as `commands.Popen`, `exec` as `__builtin__.exec`. A denylist checking the real names misses them (M04, M05). I didn't plan this one; the tests surfaced it. |
| Reads only the first pickle | A benign pickle followed by a malicious one (M11) |
| Picks files by extension | Pickle saved as `.joblib` (M10) |
| Pickle-only | NumPy object arrays (M12), Keras Lambda layers (M15), `trust_remote_code` Python (M16), GGUF chat-template injection (M17, CVE-2024-34359), malformed safetensors (M18, M19) |
| Doesn't look inside data | `pickle.loads(b"<another pickle>")` (M14) |

## How v2 fixes it

- **Detects format from content (magic bytes),** never from the extension.
- **Walks every opcode of every pickle in the stream,** tracks a model of the stack and memo to resolve `STACK_GLOBAL`, and recurses into nested pickles.
- **Allowlist, not denylist.** Anything a normal PyTorch/NumPy checkpoint doesn't need is at least SUSPICIOUS. The test suite checks that a gadget on *no* list (`doctest.debug_script`) is still flagged.
- **Normalises Python-2 aliases** the same way the unpickler does on load.
- **Per-format checks:** safetensors header/offset validation, `.npy` object dtype, Keras Lambda, GGUF template inspection, AST scan of repo `.py` files, `auto_map` in `config.json`, zip traversal and zip-bomb checks.
- **Loading-side fix** (`mfscan/safe_load.py`): an unpickler whose `find_class` only permits allowlisted globals, the same principle as `torch.load(weights_only=True)`.

## Limitations

- The corpus is my own, so 100% detection is measured against attacks I knew about. The allowlist is the part designed to generalise. Running it on real hub models is the next step (see GUIDE.md); this environment couldn't reach Hugging Face.
- Static analysis can't catch bugs in the loading library itself (e.g. CVE-2025-32434, a `weights_only=True` bypass in older PyTorch). Keep libraries patched.
- HDF5 (`.h5`) is checked heuristically, without a full parse.
- The PyTorch checkpoint is reproduced byte-for-byte in structure with a stand-in module, so the tests don't need torch installed.
