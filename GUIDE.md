# Guide: understand, run, and extend the scanner

## 0. The core idea

A pickle file is **a program for a tiny stack machine**, not a data file. Two instructions matter:
- `GLOBAL` / `STACK_GLOBAL`: "import `module.name`"
- `REDUCE`: "call the thing on the stack with these arguments"

So `GLOBAL posix system` + `"touch /tmp/x"` + `REDUCE` = `os.system("touch /tmp/x")`, executed the moment you call `pickle.load`.
PyTorch `.pt`/`.bin`, joblib and NumPy object arrays all use pickle. **The scanner's job: list every import the file would do, without running it.**

Try it yourself:
```bash
python -c "import pickle, pickletools, os
class R:
    def __reduce__(self): return (os.system, ('echo hi',))
pickletools.dis(pickle.dumps(R(), protocol=4))"
```
Find `STACK_GLOBAL` and `REDUCE` in the output. That's the attack.

## 1. Run it

```bash
pip install -r requirements.txt
python run_eval.py && open results/RESULTS.md
python -m mfscan corpus/out/malicious/hf_remote_code
```

## 2. Read in this order

| File | Focus |
|---|---|
| `corpus/build_corpus.py` | How each attack is built. M06 and M13 are hand-written opcodes; read them byte by byte. |
| `mfscan/naive.py` | The 6 mistakes listed at the top. Each one maps to a corpus sample. |
| `mfscan/pickle_analysis.py` | `STACK_GLOBAL` handling: why we need the memo. What happens if we can't resolve a name? (We flag it.) |
| `mfscan/policy.py` | Why an allowlist? Why `normalize()`? |
| `mfscan/scanner.py` | `scan_bytes()`: format detection by magic bytes |
| `prove_danger.py` | `EXPECTED_BLOCK`: why "it didn't run" isn't enough evidence |

## 3. Lessons worth telling an interviewer

1. **"Denylists lose."** Python has endless functions that run code. I showed `timeit` and `runpy` beating the denylist, then switched to an allowlist and tested it against a gadget that appears on no list.
2. **"My test passed for the wrong reason, and I caught it."** The first proof run said "fix blocked 16/16", but every load had failed with `FileNotFoundError`. Now a block only counts if the error is the expected `BlockedGlobal`/`SecurityError`. Tell this story; it shows rigor.
3. **"The tests found something I didn't know."** Protocol-2 pickles store `subprocess.Popen` as `commands.Popen`. My own labels assumed v1 would catch it, and the test failed. Lead with this one.
4. **Detection vs prevention.** The scanner is detection. `safe_load.py` (and `weights_only=True`, and safetensors) is prevention. Use both.
5. Related real-world items: CVE-2024-34359 (GGUF/Jinja), CVE-2024-3660 (Keras Lambda), CVE-2025-32434 (torch `weights_only` bypass), and public reports of malicious models found on model hubs.

## 4. Exercises (do at least two, and commit them yourself)

1. **Scan real models.** On your own machine: `pip install huggingface_hub`, then `python -m mfscan --hf gpt2 --md reports/gpt2.md`. gpt2 has both `pytorch_model.bin` and `model.safetensors`; does the pickle use only allowlisted globals? Try a few popular models and commit the reports. Any false positives? Fix the allowlist and add a test.
2. **Add a new evasion.** Ideas: an `INST` opcode (protocol 0), `functools.partial` chains, a pickle inside a `.tar` file. Does v2 catch it? If not, fix and test.
3. **Add a SARIF or JSON output** so the scanner can run as a GitHub Action that fails a PR that adds an unsafe model.
4. **Install `h5py`** and replace the HDF5 heuristic with a real parse of the `model_config` attribute.
