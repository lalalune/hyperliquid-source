"""Static #115 comparison. Run from project root, with the Rust probe as argv[1]."""
import hashlib
import subprocess
import sys
from pathlib import Path

sys.path.insert(0, "tools")
import re007_oracle_sum_115 as t

image = t.load_image()
print("RE-007 node115", t.SHA256)
for start, end in [(0x5acec10, 0x5acf069), (0x5acf070, 0x5acf4c9)]:
    assert image.exact_fde(start) == (start, end)
    raw = image.blob[image.offset(start):image.offset(start)+end-start]
    print(hex(start), hex(end), hashlib.sha256(raw).hexdigest())
for site, dest in zip([0x5b9074c, 0x5b907f5, 0x5b9190c, 0x5b919b5],
                      [t.FILTERED_A]*2 + [t.FILTERED_B]*2):
    off = image.offset(site)
    raw = image.blob[off:off+5]
    assert t.direct_call_target(site, raw) == dest
    print("collector", *map(hex, image.fde(site)), hex(site), raw.hex(), hex(dest))

state, out = t.NESTED_STATE, t.NESTED_OUT
rig = t.FilteredRig(image)
mem = rig.machine.memory
t.filter_word = lambda k, salt=0: k if k % 6 else t.U64


def tree(keys):
    rows = [(key, 0x55) for key in keys]
    return t.Node(rows[6:7], [t.Node(rows[:6]), t.Node(rows[7:])])


def walk(entry, mask, corrupt=False):
    keys = range(13)
    if mask & 8:
        child = t.InnerCollection("tree", tree=tree(k.to_bytes(20, "big") for k in keys))
    else:
        child = t.InnerCollection("ring", keys, capacity=13, head=6)
    rows = [(bytes([i])*20, child) for i in range(2, 15)]
    if mask & 16:
        outer = t.OuterCollection("tree", rows, tree(k for k, _ in rows))
    else:
        outer = t.OuterCollection("ring", rows, capacity=13, head=6)
    phase = t.NestedPhase(outer, child, bytes([15])*20)
    rig.prepare_filtered(t.FilteredCase("native", phase, 17 if mask & 32 else t.U64))
    rig.write_cursor(state+80, rig.inner_header(child, 0), 96)
    mem.put_bytes(state+160, bytes([1])*20)
    for off, bit, word in [(80, 1, 1), (184, 4, 11)]:
        cell = t.FILTER_CELL + 8*bit
        mem.write(cell, 8, word)
        mem.write(state+off+72, 8, cell)
        if not mask & bit:
            mem.write(state+off, 8, 3)
            mem.write(state+off+72, 8, 0)
    if not mask & 2:
        mem.write(state, 8, 3)
    if corrupt:
        mem.write(t.FILTER_CELL, 8, 17)
    result = [str(mask)]
    for _ in range(44):
        mem.put_bytes(out, bytes([0xaa])*64)
        rig.machine.run(entry, {t.RDI: out, t.RSI: state})
        tag = mem.read(out, 8)
        if tag == 0:
            assert all(mem.read(state+off, 8) == 3 for off in (80, 184))
            result.append("end")
            if result[-2:] == ["end", "end"]:
                return " ".join(result)
        else:
            assert tag == 1 and "end" not in result
            address = mem.bytes_at(out+8, 20)
            assert address == address[:1]*20
            result.append(f"{address[0]}/{mem.read(out+32, 8)}")
    raise AssertionError("no exhaustion")


rust = subprocess.check_output([sys.argv[1]], text=True).splitlines()
assert len(rust) == 64
for entry in t.FILTERED_WALKERS:
    rejected = 0
    for mask, expected in enumerate(rust):
        observed = walk(entry, mask)
        assert observed == expected, (entry, mask, expected, observed)
        print(hex(entry), observed)
        if mask & 2 and not mask & 32:
            assert walk(entry, mask, True) != expected
            rejected += 1
    print(hex(entry), "matched", len(rust), "wrong selection rejected", rejected)
