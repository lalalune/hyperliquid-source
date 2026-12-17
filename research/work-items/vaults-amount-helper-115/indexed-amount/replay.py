"""Follow both #115 probe bodies, including candidate bounds and misses."""
from collections import Counter
from pathlib import Path
import runpy

import vault_amount_helper115 as v

here = Path(__file__).resolve().parent
prior = runpy.run_path(str(here.parent/"address-bonus/replay.py"))
builds = prior["builds"]
builds.__globals__["here"] = here


class Indexed(prior["Joined"]):
    def __init__(self, image, patches=None):
        super().__init__(image, patches)
        m = self.machine
        del m.calls[v.PROBE1], m.calls[v.PROBE2]
        m.real |= {v.PROBE1, v.PROBE2}
        step = m.step

        def observe(row):
            if row.va in (v.PROBE1, v.PROBE2):
                which = v.MAP1 if row.va == v.PROBE1 else v.MAP2
                seeds = [word ^ self.case.key[0] for word in v.HASH_WORDS[which]]
                assert m.regs[v.RSI] == v.siphash13(*seeds, self.case.key)
                if self.case.key[0] == 0 and self.case.m1[0] == 7 and self.case.cell is not None and self.case.store2.kind != "none":
                    print(hex(row.va), "hash", hex(m.regs[v.RSI]))
            return step(row)

        m.step = observe

    def decoy_lane(self, i):
        return (self.case.key[0]+7*i) % 20

    def build_map(self, arena, which, shape, present, words):
        ptr = super().build_map(arena, which, shape, present, words)
        rows, size, bad, _, pos = self.maps[which]
        mem = self.machine.memory
        salt = self.case.key[0]
        seeds = [word ^ salt for word in v.HASH_WORDS[which]]
        data = [*seeds, size]
        for i in range(size):
            data.extend([20] if present and i == pos else [self.decoy_lane(i), 1+i])
        if size < 2:
            self.inputs.extend([*data, 0])
            return ptr
        base = v.MAP_BASE[which]
        n = 4 if size == 2 else (16 if size >= 7 else 64)
        ctrl = arena.alloc(8*n + max(n, 16) + 16) + 8*n
        mem.write(base+0x18, 8, ctrl)
        mem.write(base+0x20, 8, n-1)
        for i, seed in enumerate(seeds):
            mem.write(base+0x38+8*i, 8, seed)
        h = v.siphash13(*seeds, self.case.key)
        tag, home = h >> 57, h % n
        # Adversarial metadata. First candidate differs in one byte.
        # Deleted controls force triangular probes through up to four groups.
        slots = [(255, 0)] * n
        if size >= 7:
            # Populate every occupied slot with the actual row fingerprint.
            for i in range(size):
                row = rows + i*v.MAP_STRIDE[which]
                key = mem.bytes_at(row+v.MAP_KEY_AT[which], 20)
                digest = v.siphash13(*seeds, key)
                at = digest % n
                while slots[at][0] != 255:
                    at = (at+1) % n
                slots[at] = (digest >> 57, i)
        else:
            depth = size-3 if n == 64 else 0
            for j in range(depth):
                for lane in range(16):
                    slots[(home+lane) % n] = (128, 0)
                home = (home + 16*(j+1)) % n
            slots[home] = (tag, (pos+1) % size)
            if present:
                lane = 1 if n == 4 else 15
                slots[(home+lane) % n] = (tag, size+3 if bad else pos)
        mem.put_bytes(ctrl, bytes([255])*(max(n, 16)+16))
        for i, (control, row) in enumerate(slots):
            mem.write(ctrl+i, 1, control)
            if i < 16:
                mem.write(ctrl+max(16, n)+i, 1, control)
            mem.write(ctrl-8*(i+1), 8, row)
        self.inputs.extend([*data, n])
        for pair in slots:
            self.inputs.extend(pair)
        return ptr

    def result(self, c, params):
        self.params, self.inputs = params, []
        self.machine.seen.clear()
        outcome, log = self.run(c)
        if outcome == ("panic", "bounds"):
            return "bounds %d %d" % log[-1][1:]
        assert outcome[0] == "ret"
        events = "-" + "".join({v.LOC_SUM:"U", v.LOC_TOTAL:"S"}[e[1]] for e in log if e[0] == "overflow")
        return " ".join(map(str, (v.signed(outcome[1]), events, *self.acc)))


image = v.load_image()
h = Indexed(image)
mutants = [Indexed(image, {pc: 56}) for pc in (0x3ee674a, 0x3ee69ca)]
counts = Counter()
inputs, expected = [], []
for salt in range(20):
    for kind in range(11):
        for flags in range(4 if kind >= 7 else 6):
            key = bytes(range(salt, salt+20))
            size = kind
            bad1, bad2 = flags == 4 and size >= 2, flags == 5 and size >= 2
            held = 701
            params = salt % 4, 2, 0, 101, 10**14
            balance = v.Store("tree", root=v.Tree([0], [held]))
            fallback = v.Store("tree", root=v.Tree([0], [199]))
            c = v.Case("indexed", key, None if not size or flags in (1, 3) else 7, 42, 0,
                       v.Store("none") if not size or flags in (2, 3) else balance,
                       fallback, 0, v.Store("tree"), 0, 0, 0, (size, bad1), (size, bad2))
            want = h.result(c, params)
            assert want.startswith("bounds") == (bad1 or bad2)
            counts["first bounds" if bad1 else "second bounds" if bad2 else "return"] += 1
            for pc in (v.PROBE1, v.PROBE2, 0x3ee6822, 0x3ee6a92, v.EXTRA):
                counts[hex(pc)] += int(pc in h.machine.seen)
            if 2 <= size <= 6 and flags == 0:
                for i, mutant in enumerate(mutants):
                    counts[f"shift{i}"] += mutant.result(c, params) != want
            inputs.append(" ".join(map(str, (*params, 7, held, salt, *h.inputs)))+"\n")
            expected.append(want)
            if salt == 0 and size == 6:
                print(size, flags, want)
print(sorted(counts.items()))
assert min(counts["shift0"], counts["shift1"]) > 0
builds(inputs, expected)
