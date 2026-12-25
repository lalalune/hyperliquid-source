"""Replay the fee driver clock comparison in isolation."""
import hashlib
from pathlib import Path
import sys

sys.path.insert(0, "tools")
import x86_115 as x

blob = Path("artifacts/node/115/hl-node").read_bytes()
sha = hashlib.sha256(blob).hexdigest()
assert sha == "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
img = x.Image(blob)
assert img.exact_fde(0x54c7b10) == (0x54c7b10, 0x54c870b)
print("#", sha, "FDE 54c7b10..54c870b")
start, scan, skip = 0x54c7c4c, 0x54c7cce, 0x54c85e8
print("# gate", hex(start), blob[img.offset(start):img.offset(scan)].hex())
for site in (0x538edd1, 0x5392b3b, 0x54ba941, 0x5529620, 0x55f9fde):
    off = img.offset(site)
    raw = blob[off:off+5]
    assert raw[0] == 232 and site + 5 + int.from_bytes(raw[1:], "little", signed=True) == 0x54c7b10
    print("# call", hex(site), raw.hex())

def run(mode, before, then, today, now, patches=None):
    m = x.Machine(img, patches)
    base = x.HEAP_BASE + 256
    prev = base + 4096
    m.memory.reset()
    m.regs[x.R15], m.regs[x.RSI] = base, prev
    for addr, v in [(prev, before), (prev+4, then), (base+96, today), (base+100, now)]:
        m.memory.write(addr, 4, v)
    m.memory.write(base+0xb9a, 1, mode)
    pc = start
    while start <= pc < scan:
        nxt = m.step(x.decode(m.read_code, pc))
        assert nxt > pc
        pc = nxt
    assert pc in (skip, scan)
    if pc == scan:
        assert m.regs[x.RBP] == today
    return int(pc == scan)

day = 0xfc8011
for mode in [0, 1, 2, 255]:
    for old, new in [(day, day), (day, day+16), (day+16, day), (0xfffffff0, 16), (16, 0xfffffff0)]:
        for a, b in [(0, 59), (59, 60), (3599, 3600), (3600, 3599), (0, 3600),
                     (86399, 0), (86340, 86399), (0, 0), (0xffffffff, 0xfffffffe)]:
            print(mode, old, a, new, b, run(mode, old, a, new, b))
for addr, opcode, case in [(0x54c7cb7, 0x85, (2, day, 59, day, 60)),
                           (0x54c7cc9, 0x83, (1, 0xfffffff0, 0, 16, 0))]:
    expected = run(*case)
    mutant = run(*case, {addr: opcode})
    assert mutant != expected
    print("# mutant", hex(addr), hex(opcode), case, expected, mutant)
