"""Compare the two inputs to the amount sum before rounding or saturation."""
import hashlib
from pathlib import Path
import runpy
import subprocess
import tempfile

import vault_amount_helper115 as v

here = Path(__file__).resolve().parent


class Capture(v.Harness):
    def __init__(self, image):
        super().__init__(image)
        step = self.machine.step

        def observe(row):
            if row.va == 0x44a969b:
                self.extra = self.machine.regs[v.R15]
            return step(row)

        self.machine.step = observe

    def on_map3(self, machine):
        self.held = machine.regs[v.R13]
        super().on_map3(machine)

    def on_extra(self, machine):
        super().on_extra(machine)
        self.called = True

    def run(self, case):
        self.called = False
        self.extra = 0
        return super().run(case)


def shapes():
    for cap in (1, 3, 8, 13):
        for head in range(cap):
            for count in sorted({0, 1, cap//2, cap}):
                for hit in range(min(count, 1)+1):
                    yield cap, count, head, hit
    for count in (0, 1, 11, 12, 35):
        for hit in range(min(count, 1)+1):
            yield 0, count, 0, hit


def make(shape, value):
    cap, n, head, hit = shape
    keys = list(range(1-hit, n+1-hit))
    vals = [value] + [999]*(n-1)
    if cap:
        return v.Store("deque", list(zip(keys, vals)), cap, head)
    if n == 0:
        return v.Store("tree")
    if n <= 11:
        return v.Store("tree", root=v.Tree(keys, vals))
    cuts = list(range(5, n-5, 6))
    kids = [v.Tree(keys[a+1:b], vals[a+1:b]) for a, b in zip([-1]+cuts, cuts+[n])]
    root = v.Tree([keys[i] for i in cuts], [999]*len(cuts), kids)
    return v.Store("tree", root=root, height=1)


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


if __name__ == "__main__":
    base = runpy.run_path(str(here.parent/"returning-total/replay.py"))
    rows = base["window"](0x44a9430, 0x44a97af, 0x44a94eb, 0x44a969b)
    if not (rows[0x44a957d] == ("call", "0x45584b0")):
        raise AssertionError()
    if not (rows[0x44a965d] == ("call", "0x455b7b0")):
        raise AssertionError()
    if not (rows[0x44a9687] == ("call", "0x3694920")):
        raise AssertionError()
    h = Capture(v.load_image())
    inputs, expected = [], []
    shapes_list = list(shapes())
    for i, a in enumerate(shapes_list):
        for tag in (0, 1, 254, 255):
            b = shapes_list[(i+tag) % len(shapes_list)]
            val = (0, 1, 99, 2**64-1)[tag % 4]
            c = v.Case("pair", bytes(range(20)), 1, 0, 0, make(a, val),
                       make(a, 0), 0, make(b, 0), 0, tag, 12345)
            outcome, log = h.run(c)
            if not (outcome[0] == "ret"):
                raise AssertionError()
            # Capture R15 at the addition, independent of the tag model.
            extra = h.extra
            if i in (0, len(shapes_list)-1):
                print(a, b, tag, h.held, h.called, extra, outcome, log)
            inputs.append(f"{','.join(map(str,a))} {val} {','.join(map(str,b))} {tag} 12345\n")
            expected.append(f"{h.held} {int(h.called)} {extra}")
    if not (h.called and h.extra == 0):
        raise AssertionError()
    bad = Capture(h.image)
    bad.machine.patches[0x44a9690] = 0
    bad.run(c)
    print("tag mask 1 -> 0", h.extra, bad.extra)
    if not (bad.extra == 12345):
        raise AssertionError()
    c.store2 = make((3, 3, 2, 1), 99)
    h.run(c)
    bad = Capture(h.image)
    bad.machine.patches[0x44a95ad] = 0
    bad.run(c)
    print("payload displacement 8 -> 0", h.held, bad.held)
    if not ((h.held, bad.held) == (99, 0)):
        raise AssertionError()
    builds(base["src"], inputs, expected)
