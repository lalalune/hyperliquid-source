"""Static #115 prefix through the parallel dispatch call site."""
from pathlib import Path
import runpy
import struct
import hashlib

shape = runpy.run_path("research/work-items/RE-004-i3913-volume-writer-window-shapes/verify.py")
x = shape["x"]
blob = Path("artifacts/node/115/hl-node").read_bytes()
sha = hashlib.sha256(blob).hexdigest()
assert sha == "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
print("#", sha)
img = x.Image(blob)
for a in [0x54c7b10, 0x45547e0, 0x5b012a0, 0x16290d0, 0x57f8750]:
    _, b = img.exact_fde(a)
    print("# FDE", hex(a), hex(b))
    if a in (0x54c7b10, 0x45547e0):
        print("# bytes", hex(a), blob[img.offset(a):img.offset(min(b, 0x54c7e71))].hex())
assert img.exact_fde(0x5b359e0) == (0x5b359e0, 0x5b35f76)
print("# consumer", hex(0x5b35b16), blob[img.offset(0x5b35b16):img.offset(0x5b35b48)].hex())
got = img.relative()
MAX = (1 << 64) - 1
rows = [(2, 101), (4, 0), (10, 103), (12, 104), (18, 105), (MAX, 106)]
def run(kind, tag, key, mode, patches=None):
    m = x.Machine(img, patches)
    mem = m.memory
    mem.reset()
    mem.statics.update({k: got[k] for k in (0x64e0aa0, 0x64e4ea8, 0x64df770)})
    m.real = {0x45547e0, 0x16290d0, 0x5b012a0, 0x57f8750}
    heap = shape["Heap"](mem)
    base = x.HEAP_BASE + 256
    prev, ptr = base + 4096, base + 8192
    def put(at, *words):
        mem.put_bytes(at, struct.pack("<"+"Q"*len(words), *words))
    put(base+0x80, tag, key)
    if kind == "tree":
        put(base+0x590, 1 << 63, ptr, 0, len(rows))
        mem.write(ptr+0xba, 2, len(rows))
        for i, (k, v) in enumerate(rows):
            put(ptr+8+8*i, k)
            put(ptr+96+8*i, v)
    else:
        head = 5 if kind == "wrap" else 0
        put(base+0x590, 8, ptr, head, len(rows))
        for i, row in enumerate(rows):
            put(ptr+16*((head+i)%8), *row)
    put(prev, 0xfc76df)
    put(base+0x60, (60 << 32) | 0xfc8011)
    mem.write(base+0xb9a, 1, mode)
    mem.write(base+0x884, 1, 1)
    put(base+0x7c8, 8, 0)
    put(base+0x970, 8, 0)
    shape["put_deque"](mem, heap, base+0x550, [(0xfc76df, 17, 900)], 4, 3)
    m.regs[x.RDI], m.regs[x.RSI], m.regs[x.RSP] = base, prev, x.STACK_TOP-8
    pc = 0x54c7b10
    for _ in range(30000):
        if pc == 0x54c7e6c:
            closure = mem.read(m.regs[x.RSI]+16, 8)
            # Supply this captured closure to the consumer, omitting scheduler internals.
            sp = m.regs[x.RSP] - 0x400
            m.regs[x.R13], m.regs[x.RSP] = closure, sp
            pc = 0x5b35b16
            while pc < 0x5b35b43:
                pc = m.step(x.decode(m.read_code, pc))
            assert pc == 0x5b35b43 and x.decode(m.read_code, pc).target == 0x54c2af0
            assert m.regs[x.RSI] == base and m.regs[x.RDX] == sp+96
            present = m.regs[x.R9]
            assert present in (0, 1)
            return m.regs[x.RCX], m.regs[x.R8], mem.read(sp, 8) if present else "-"
        pc = m.step(x.decode(m.read_code, pc))
    raise AssertionError("step limit")

for kind in ["tree", "wrap", "linear"]:
    for tag, key in [(0, 2), (2, 2)] + [(1, k) for k in (0, 2, 3, 4, 10, 11, 12, 18, MAX-1, MAX)]:
        for mode in (0, 2):
            print(kind, tag, key, mode, *run(kind, tag, key, mode))
for addr, val in [(0x54c7b2a, 2), (0x54c7c2e, 0), (0x54c7e25, 0xa0)]:
    case = ("wrap", 1, 12, 2)
    clean = run(*case)
    mutant = run(*case, {addr: val})
    assert mutant != clean
    print("# mutation", hex(addr), hex(val), clean, mutant)
