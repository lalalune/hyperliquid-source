"""Compare two consecutive third lookups with static #115 address selection."""
from pathlib import Path
import hashlib
import runpy
import subprocess as sp
import tempfile

import bole_user_reply115 as v

here = Path(__file__).resolve().parent
b = runpy.run_path(str(here.parent / "returning-total/replay.py"))
rows = b["window"](v.USERS, v.USERS_END, v.USERS, v.USERS_END)
assert rows[0x369a303] == ("call", "0x4555250")
b["window"](v.USER_SEARCH, 0x455544d, v.USER_SEARCH, 0x455544d)
assert b["rel"][v.SLOT_USERS][:2] == (8, v.USERS)
assert b["rel"][v.LAZY][:2] == (8, v.LAZY_INIT)
image = v.load_image()
assert [(kind, v.dynamic_symbol(image, sym)) for at, kind, _, sym in image.relocations()
        if at == v.SLOT_MEMCMP] == [(6, "memcmp")]


class Trace(v.Harness):
    def on_memcmp(self, machine):
        r = machine.regs
        assert r[v.RDX] == 20
        a, c = [machine.memory.bytes_at(r[i], 20) for i in (v.RDI, v.RSI)]
        assert self.case.addr in (a, c)
        r[v.RAX] = ((a > c) - (a < c)) & 0xffffffff


h = Trace(image)
m = h.machine
del m.calls[v.USER_SEARCH]
m.real |= {v.USER_SEARCH}
inputs, answers = [], []
for cap, head, n in [(0, 0, 0), (0, 0, 7), (0, 0, 23), (9, 0, 0),
                     (9, 0, 9), (9, 7, 8), (9, 8, 9), (4, 3, 1)]:
    form = ("ring", cap, head) if cap else ("tree", int(n > 11), 3)
    for pos in (0, 9, 19):
        def key(i):
            return bytes([128]*pos + [104+i] + [128]*(19-pos))
        keys = [key(2*i) for i in range(1, n+1)]
        for query in range(1, 2*n+2):
            for state in (0, 3):
                case = v.Case("weight", addr=key(query), users=form, user_keys=keys,
                              once=state, parse=("ok", 0), umap_keys=[0])
                h.case = case
                layout = v.Layout(case)
                layout.blob(v.INPUT, case.addr)
                m.memory.reset(v.USED)
                m.memory.put_bytes(v.HEAP_BASE, bytes(layout.data))
                h.statics(case)
                inputs.append(f"{cap} {head} {n} {pos} {query} {state}\n")
                locations = {layout.user_at[k]: i for i, k in enumerate(keys, 1)}
                locations[v.LAZY] = 0
                for _ in range(2):
                    h.events = []
                    result = m.run(v.USERS, {v.RDI: v.STORE_S, v.RSI: v.INPUT})
                    index = locations[result]
                    assert h.events in ([], [("once",)])
                    assert m.memory.statics[v.LAZY_STATE] == 0
                    assert m.memory.bytes_at(v.HEAP_BASE, v.USED) == bytes(layout.data)
                    if index:
                        root = m.memory.read(result+8, 8)
                        assert m.memory.read(root+0x1c2, 2) == 1
                        assert m.memory.read(root+0x168, 8) == 0
                    else:
                        assert m.memory.read(result, 8) == m.memory.read(result+24, 8) == 0
                    answers.append(f"{index} {len(h.events)} {100 if index else 0}")
    print(form, n, len(answers))

assert v.USER_SEARCH in m.seen and 0x369a2ec in m.seen
for level, change in [(0, None), (3, None), (3, "lazy"), (3, "prefix")]:
    with tempfile.TemporaryDirectory() as tmp:
        root = Path(tmp)
        for name in ("lib.rs", "amount.rs"):
            source = b["src"].with_name(name).read_text(encoding="utf-8")
            if name == "amount.rs" and change:
                old, new = {
                    "lazy": ("found.unwrap_or(", "found.unwrap_or_else(|| "),
                    "prefix": ("entry.0.cmp(key)", "entry.0[..19].cmp(&key[..19])"),
                }[change]
                loc = source.index("impl ThirdIndex")
                assert source[loc:].count(old) == 1
                source = source[:loc] + source[loc:].replace(old, new)
            (root/name).write_text(source, encoding="utf-8")
        flags = ["rustc", "--edition=2021", "-C", f"opt-level={level}"]
        sp.run(flags + ["--crate-name=weights", "--crate-type=rlib", "lib.rs"], cwd=root, check=True)
        sp.run(flags + [here/"probe.rs", "--extern", "weights=libweights.rlib", "-o", "probe"],
               cwd=root, check=True)
        out = sp.check_output([root/"probe"], input="".join(inputs), text=True)
        got = out.splitlines()
        assert len(got) == len(answers)
        differences = sum(x != y for x, y in zip(got, answers))
        print(level, change, "differences", differences, "of", len(answers),
              hashlib.sha256(out.encode()).hexdigest())
        assert bool(differences) == bool(change)
