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

# Override only the synthetic payload generator for full-width edge values.
keys = (0, 1, 2, 3, t.U64)
t.filter_word = lambda k, salt=0: (1 << 63) if k == 3 else k
rig = t.FilteredRig(image)
state, out = t.NESTED_STATE, t.NESTED_OUT
memory = rig.machine.memory


def walk(entry, mask, wanted, collapse=False):
    a, b, c = wanted

    def child(bit):
        if mask & bit:
            leaf = t.Node([(k.to_bytes(20, "big"), 0) for k in keys])
            return t.InnerCollection("tree", tree=leaf)
        return t.InnerCollection("ring", keys, capacity=5, head=3)

    entries = [(bytes([i])*20, child(4)) for i in (2, 3)]
    if mask & 2:
        outer = t.OuterCollection("tree", entries, t.Node([(k, 0) for k, _ in entries]))
    else:
        outer = t.OuterCollection("ring", entries, capacity=2, head=1)
    phase = t.NestedPhase(outer, child(8), bytes([4])*20)
    rig.prepare_filtered(t.FilteredCase("cursor", phase, b))
    rig.write_cursor(state+0x50, rig.inner_header(child(1), 0), 96)
    memory.put_bytes(state+0xa0, bytes([1])*20)
    for i, (offset, word) in enumerate([(0x98, a), (0x100, c)], 1):
        cell = t.FILTER_CELL + 8*i
        memory.write(cell, 8, word)
        memory.write(state+offset, 8, t.FILTER_CELL if collapse else cell)
    result = []
    for _ in range(22):
        memory.put_bytes(out, bytes([0xaa])*64)
        rig.machine.run(entry, {t.RDI: out, t.RSI: state})
        tag = memory.read(out, 8)
        if tag == 0:
            result.append("end")
            if result[-2:] == ["end", "end"]:
                return " ".join(result)
        else:
            assert tag == 1 and "end" not in result
            result.append(f"{memory.bytes_at(out+8, 20).hex()}/{memory.read(out+32, 8)}")
    raise AssertionError("no exhaustion")


rust = subprocess.check_output([sys.argv[1]], text=True).splitlines()
assert len(rust) == 64
modes = [(1, 2, 0), (0, 0, 0), (1 << 63, t.U64, 1), (4, 4, 4)]
for entry in t.FILTERED_WALKERS:
    rejected = 0
    for i, expected in enumerate(rust):
        mask, mode = divmod(i, 4)
        observed = walk(entry, mask, modes[mode])
        print(hex(entry), mask, mode, observed)
        assert observed == expected, (entry, i, expected)
        if mode in (0, 2):
            assert walk(entry, mask, modes[mode], True) != expected
            rejected += 1
    print(hex(entry), "passed", len(rust), "collapsed filter rejected", rejected)
