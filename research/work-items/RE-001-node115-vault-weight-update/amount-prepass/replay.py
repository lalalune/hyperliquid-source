"""Static prepass evidence and event comparison, from repository root."""
import hashlib
from itertools import product
from pathlib import Path
import runpy
import subprocess
import tempfile

here = Path(__file__).resolve().parent
base = runpy.run_path(str(here.parent / "returning-total/replay.py"))
window = base["window"]
rows = window(0x44ad9e0, 0x44ae31f, 0x44ada21, 0x44add10)
window(0x44a9430, 0x44a97af, 0x44a9430, 0x44a9444)
base["location"](0x648b9c0, 0x435910, b"l1/src/qtys/mod.rs", 834)
if not (base["rel"][0x64e4ea8][:2] == (8, 0x4524e40)):
    raise AssertionError()
if not (rows[0x44ada53] == rows[0x44adc67] == ("call", "0x44a9430")):
    raise AssertionError()
if not (rows[0x44ada29] == ("jle", "0x44add10")):
    raise AssertionError()
if not (rows[0x44ada58] == ("cmp", "dword ptr [r15], 2")):
    raise AssertionError()
if not (rows[0x44adc72] == ("jo", "0x44adcb0")):
    raise AssertionError()
if not (rows[0x44adcc4] == ("cmovo", "r12, rcx")):
    raise AssertionError()
if not (rows[0x44adce1] == rows[0x44adc81] == ("jne", "0x44adaa0")):
    raise AssertionError()

# Independent signed OF and SAR/XOR model from the decoded operands.
sign = 1 << 63
mask = sign * 2 - 1


def add(a, b, wrap=False):
    result = (a + b) & mask
    overflow = bool((a ^ result) & (b ^ result) & sign)
    if overflow and not wrap:
        result = (mask if result & sign else 0) ^ sign
    return result, overflow


def trace(initial, delta, mode, owner, *children, wrap=False):
    events = "T" if add(initial, delta)[1] else ""
    if delta > 0:
        events += "0"
        if mode == 2:
            acc = owner
            for i, value in enumerate(children, 1):
                acc, overflow = add(acc, value, wrap)
                events += str(i) + ("C" if overflow else "")
    return events


bounds = [-sign, -1, 0, 1, sign-1]
cases = list(product([-sign, 1, sign-1], [-1, 0, 1], [2, 258], *([bounds]*4)))
expected = [trace(*case) for case in cases]
changed = sum(trace(*c, wrap=True) != e for c, e in zip(cases, expected))
if not (changed and "T0" in expected and "T01C2C3C" in expected):
    raise AssertionError()
print("events", len(expected), "wrap differences", changed)
for e in ("T01C2C3C", "01C23", "T0", "T"):
    print(cases[expected.index(e)], e)
inputs = "".join(" ".join(map(str, case))+"\n" for case in cases)
with tempfile.TemporaryDirectory() as tmp:
    lib = tmp + "/libweights.rlib"
    exe = tmp + "/trace"
    for level in ("0", "3"):
        flags = ["rustc", "--edition=2021", "-C", "opt-level="+level]
        subprocess.run(flags + ["--crate-type=rlib", "--crate-name=weights", base["src"], "-o", lib], check=True)
        subprocess.run(flags + [here/"trace.rs", "--extern", "weights="+lib, "-o", exe], check=True)
        result = subprocess.check_output([exe], input=inputs, text=True)
        if not (result.splitlines() == expected):
            raise AssertionError()
        print(level, "equal", hashlib.sha256(result.encode()).hexdigest())
