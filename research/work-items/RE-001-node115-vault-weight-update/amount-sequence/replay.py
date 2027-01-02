"""Trace returning 0x44a9430 calls in the pinned static evaluator."""
from collections import Counter
import hashlib
from pathlib import Path
import runpy
import subprocess
import tempfile

import vault_amount_helper115 as v

here = Path(__file__).resolve().parent
base = runpy.run_path(str(here.parent/"returning-total/replay.py"))
rows = base["window"](0x44a9430, 0x44a97af, 0x44a9430, 0x44a97af)
for slot, dest in [(v.SLOT_INIT, 0x5c87d50), (v.SLOT_OVERFLOW, 0x4524e40),
                   (v.SLOT_BASE, 0x3beb980), (v.SLOT_MAP3, 0x369a210)]:
    if not (base["rel"][slot][:2] == (8, dest)):
        raise AssertionError()
    print(hex(slot), hex(dest))
if not (rows[0x44a946c] == ("jne", "0x44a96d9")):
    raise AssertionError()
if not (rows[0x44a94d7] == ("jne", "0x44a971f")):
    raise AssertionError()
if not (rows[0x44a96a3] == ("jb", "0x44a978d")):
    raise AssertionError()
if not (rows[0x44a96c4] == ("jo", "0x44a9765")):
    raise AssertionError()


class Trace(v.Harness):
    def __init__(self, image):
        super().__init__(image)
        step = self.machine.step

        def observe(row):
            if row.va in (v.MAP1, v.MAP2):
                self.log.append(("lookup", row.va))
            return step(row)

        self.machine.step = observe


codes = {("lookup", v.MAP1): "A", ("lookup", v.MAP2): "B",
         ("init", v.FLAG1): "I", ("init", v.FLAG2): "J",
         ("base", "cell"): "C", ("base", "default"): "D",
         ("overflow", 0x6487460): "U", ("overflow", 0x648ba50): "S"}
h = Trace(v.load_image())
for slot in (0x6487460, 0x648ba50):
    print(hex(slot), h.image.location(slot, h.image.relative()))
inputs, expected = [], []
seen = Counter()
hi = 2**63-1
top = 2**64-1
for bits in range(32):
    for cell, other in [(hi, hi-1), (-hi-1, -1), (0, hi)]:
        for held, default, extra in [(0, 99, 1), (99, 100, 1), (100, 101, top),
                                     (top, top-1, 2), (top-1, 0, 1), (1, top, 99)]:
            for tag in (254, 255):
                ring = v.Store("deque", [(0, held)], 1, 0)
                fallback = v.Store("tree", root=v.Tree([0], [default]))
                third = v.Store("tree", root=v.Tree([int(not bits & 16)]))
                c = v.Case("sequence", bytes(range(20)), cell & top if bits & 1 else None,
                           other & top, 3 if bits & 2 else 0, ring if bits & 4 else v.Store("none"),
                           fallback, 3 if bits & 8 else 0, third, 0, tag, extra)
                outcome, log = h.run(c)
                if not (outcome[0] == "ret"):
                    raise AssertionError()
                trace = "".join("M" if e[0] == "map3" else "E" if e[0] == "extra"
                                else codes[e[:2]] for e in log)
                inputs.append(f"{bits} {cell} {other} {held} {default} {tag} {extra}\n")
                expected.append(f"{v.signed(outcome[1])} {trace}")
                if not seen[trace] and bits in (0, 15, 31):
                    print(inputs[-1].strip(), expected[-1], log)
                seen[trace] += 1
print("trace counts", sorted(seen.items()))
for event in ("IC", "BJM", "US"):
    n = sum(count for trace, count in seen.items() if event in trace)
    if not (n):
        raise AssertionError()
    print(event, n)
# A miss-only initializer and reversing simultaneous reports must be detectable.
for name, corrupt in [("skip default on cell hit", lambda s: s.replace("IC", "C")),
                      ("reverse diagnostics", lambda s: s.replace("US", "SU"))]:
    diff = sum(corrupt(s) != s for s in expected)
    if not (diff > 0):
        raise AssertionError()
    print(name, diff)


def builds(src, inputs, expected):
    for level in ("0", "3"):
        with tempfile.TemporaryDirectory() as tmp:
            lib = tmp + "/libweights.rlib"
            exe = tmp + "/probe"
            flags = ["rustc", "--edition=2021", "-C", "opt-level="+level]
            subprocess.run(flags + ["--crate-type=rlib", "--crate-name=weights", src, "-o", lib], check=True)
            subprocess.run(flags + [here/"probe.rs", "--extern", "weights="+lib, "-o", exe], check=True)
            out = subprocess.check_output([exe], input="".join(inputs), text=True)
            if not (out.splitlines() == expected):
                raise AssertionError()
            print(level, "matches", len(expected), hashlib.sha256(out.encode()).hexdigest())


builds(base["src"], inputs, expected)
