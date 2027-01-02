"""Join amount caller, address probes, empty base loop and third conversion."""
from collections import Counter
from contextlib import redirect_stdout
from pathlib import Path
import runpy
import tempfile

import vault_amount_helper115 as v

here = Path(__file__).resolve().parent
probes = runpy.run_path(str(here.parent/"address-probes/replay.py"))
with tempfile.TemporaryFile(mode="w+") as prior:
    with redirect_stdout(prior):
        third = runpy.run_path(str(here.parent/"extra-total/replay.py"))
    prior.seek(0)
    print("extra-total", prior.read().splitlines()[-2:])
base = probes["base"]
loop = 0x3beb980
if not (base["rel"][v.SLOT_BASE][:2] == (8, loop)):
    raise AssertionError()
for start in [v.FEE, loop, v.HASHER, v.SIPWRITE]:
    span = probes["image"].exact_fde(start)
    base["window"](*span, *span)


class Whole(third["Joined"]):
    def initialize(self, m):
        if m.regs[v.RDI] in (v.FLAG1, v.FLAG2):
            self.on_init(m)
        else:
            super().initialize(m)

    def fresh(self, case):
        super().fresh(case)
        mem = self.machine.memory
        mem.statics[v.SLOT_BASE] = loop
        # Empty ring and signed start in both possible base cells.
        for i in range(15):
            mem.statics[v.DEFAULT1+8*i] = 8 if i in (1, 6) else 0
        for i in range(case.m1[0]):
            at = self.maps[v.MAP1][0]+152*i
            mem.put_bytes(at, bytes(120))
            mem.write(at+8, 8, 8)
            mem.write(at+72, 8, case.cell if at == self.cell_at and case.cell is not None else 123456)
        self.fields = []
        for which, probe in probes["maps"]:
            entries, n, _, present, position = self.maps[which]
            seeds = v.HASH_WORDS[which]
            hashed = v.siphash13(*seeds, case.key)
            tags, buckets = [255]*32, [n]*32
            for i in range(n):
                slot = (hashed+3*i) & 31
                buckets[slot], tags[slot] = i, hashed >> 57
            if n > 1:
                probes["table"](mem, which, v.HEAP_BASE+(0x9000 if which == v.MAP1 else 0xa000), tags, buckets)
            self.fields.extend([n, *seeds, *tags, *buckets])
            for i in range(n):
                self.fields.extend(mem.bytes_at(entries+i*v.MAP_STRIDE[which]+v.MAP_KEY_AT[which], 20))
        return bytes(mem.heap[:v.USED])


h = probes["trace"](Whole(probes["image"]))
h.machine.real |= {loop}
h.machine.memory.put_bytes(v.KEYBUF, bytes(i*13 for i in range(20)))
for (k, l), want in zip(v.HASH_WORDS.values(), (0xcd1540e9780c6b65, 0x51e1193b4da2a90d), strict=True):
    result = h.machine.run(v.HASHER, {v.RDI: k, v.RSI: l, v.RDX: v.KEYBUF})
    print("hash", hex(k), hex(l), hex(result))
    if not (result == want):
        raise AssertionError()
inputs, expected = [], []
top, hi, scale = 2**64-1, 2**63-1, 10**14
counts = Counter()
for seed in range(64):
    key = bytes((seed*11+i*7) % 256 for i in range(20))
    for n, k in [(0, 0), (1, 4), (3, 1), (4, 3)]:
        for start, held, x, y in [(hi, 100, 0, scale), (hi+1, 99, 1, scale),
                                   (13, 1, top, scale), (101, top, 101, scale+1),
                                   (top, 199, top, top)]:
            hit1, hit2 = bool(n and seed & 1), bool(k and seed & 2)
            mode = (seed >> 2) & 3
            h.params = mode, 2, 0, x, y
            ring = v.Store("deque", [(0, held)], 1, 0)
            empty = v.Store("deque", [], 0, 0)
            c = v.Case("indexed", key, start if hit1 else None, 0, 3,
                       ring if hit2 else v.Store("none"), empty, 3,
                       v.Store("tree"), 0, 0, 0, (n, 0), (k, 0))
            h.machine.seen.clear()
            outcome, log = h.run(c)
            if not (outcome[0] == "ret"):
                raise AssertionError()
            if not ([e for e in log if e[0] != "overflow"] == [
                ("init", v.FLAG1), ("init", v.FLAG2), ("once",)]):
                raise AssertionError()
            seen = h.machine.seen
            if not (loop in seen and (v.PROBE1 in seen) == (n > 1) and (v.PROBE2 in seen) == (k > 1)):
                raise AssertionError()
            events = "-" + "".join({v.LOC_SUM:"U", v.LOC_TOTAL:"S"}[e[1]]
                                   for e in log if e[0] == "overflow")
            inputs.append(" ".join(map(str, [*key, start, held, x, y, mode, *h.fields]))+"\n")
            expected.append(f"{v.signed(outcome[1])} {events}")
            group = (hit1, hit2, mode & 1, events)
            if not counts[group]:
                print(key.hex(), n, k, group, start, held, x, y, expected[-1], log)
            counts[group] += 1
print(sorted(counts.items()))
for level in (0, 3):
    probes["build"](here/"probe.rs", inputs, expected, level)
for mutation in [("block[23] = 20;", "block[23] = 19;"),
                 ("cell.start\n", "0\n"), ("self.third.finish(&key, base, held,", "self.third.finish(&key, base, 0,")]:
    probes["build"](here/"probe.rs", inputs, expected, 3, mutation)
