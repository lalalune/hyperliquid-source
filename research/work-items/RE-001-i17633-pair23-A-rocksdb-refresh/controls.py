"""Replay the baseline and isolated counterexamples. Run from the repo root."""
from pathlib import Path
import subprocess
import sys
import tempfile

packet = Path(__file__).resolve().parent
base = "f07bae8005c2feb18ad2973ad16e37c4c02fdd91"
model = Path("tools/refresh_callee_8a0_115.py")
test = Path("tests/test_refresh_callee_8a0_115.py")
candidate = Path(sys.argv[1]) if len(sys.argv) > 1 else Path(".")


def run(label, path, failure=None):
    result = subprocess.run([sys.executable, "-B", str(path)], capture_output=True, text=True)
    output = result.stderr.splitlines()[-1] if result.returncode else result.stdout.strip()
    print(label, "exit", result.returncode, output)
    if failure is None:
        result.check_returncode()
    elif result.returncode != 1 or not output.endswith(failure):
        raise RuntimeError(label)


def replace_one(text, old, new):
    if text.count(old) != 1:
        raise ValueError(old)
    return text.replace(old, new)


print("RE-001 #17633 Linux x86-64 node115 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301")
print("python3 -B", test)
with tempfile.TemporaryDirectory() as tmp:
    folder = Path(tmp)
    for path in (model, test):
        (folder / path).parent.mkdir()
        (folder / path).write_bytes(subprocess.check_output(["git", "show", f"{base}:{path}"]))
    run("original tests on f07bae8005", folder / test)
    (folder / test).write_bytes((candidate / test).read_bytes())
    run("new tests on f07bae8005", folder / test, "failed: fixed minimum")
    code = (candidate / model).read_text()
    (folder / model).write_text(code)
    run("new tests on candidate", folder / test)
    for label, old, new, error in (
        ("min", "max(minimum, scaled)", "min(minimum, scaled)", "fixed minimum"),
        ("reverse", "> _exact(allowed", "< _exact(allowed", "zero age skips"),
        ("equal", "> _exact(allowed", ">= _exact(allowed", "equal interval skips"),
        ("wide", "(no_progress + 1) & 0xFFFFFFFF", "no_progress + 1", "dword bump and publication"),
        ("carry", 'state["no_progress"] = filled["no_progress"]',
         'filled["no_progress"] = no_progress', "fill clears skipped copies"),
        ("pointer", "filled = fill_snapshot(seq, value,", 'filled = fill_snapshot(seq, state["head"],',
         "first clock reading stored at +0x128"),
    ):
        (folder / model).write_text(replace_one(code, old, new))
        run("negative " + label, folder / test, "failed: " + error)
    (folder / "check.py").write_bytes((packet / "check.py").read_bytes())
    pins = (packet / "pins.tsv").read_text()
    for old, new, va in (("83872401000001", "83872401000002", "0x5eee574"),
                         ("480f42e8", "480f47e8", "0x5eefada")):
        (folder / "pins.tsv").write_text(replace_one(pins, old, new))
        run(f"negative pin {old} -> {new}", folder / "check.py", "ValueError: " + va)
