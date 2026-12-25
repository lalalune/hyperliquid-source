"""Static #115 reduction through the compact/deque branch."""
import hashlib
import subprocess
import sys
from pathlib import Path

sys.path.insert(0, "tools")
import x86_115 as x

node = "artifacts/node/115/hl-node"
blob = Path(node).read_bytes()
sha = hashlib.sha256(blob).hexdigest()
assert sha == "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
img = x.Image(blob)
print("#", sha)
rel = next(line for line in subprocess.check_output(["readelf", "-rW", node], text=True).splitlines()
           if line.startswith("00000000064dfb50 "))
assert "memcmp@" in rel
print("#", rel)
for entry in (0x54c7b10, 0x4dbfd70, 0x53e7f20, 0x5b2e160):
    a, b = img.exact_fde(entry)
    lo, hi = (0x54c7e71, 0x54c7e81) if entry == 0x54c7b10 else (a, b)
    assert a <= lo < hi <= b
    print("# FDE", hex(a), hex(b), hex(lo), blob[img.offset(lo):img.offset(hi)].hex())


def replay(keys, patches=None):
    m = x.Machine(img, patches)
    r, mem = m.regs, m.memory
    mem.reset()
    base = x.HEAP_BASE
    rows = base+1024
    r[x.RSP], r[x.R14] = x.STACK_TOP-1024, base
    m.real = {0x4dbfd70, 0x53e7f20, 0x5b2e160}
    for i, v in enumerate((len(keys), rows, len(keys))):
        mem.write(base+8*i, 8, v)
    for i, k in enumerate(keys):
        addr = rows+48*i
        mem.put_bytes(addr, bytes.fromhex(k))
        mem.write(addr+20, 4, i)
        for j, v in enumerate((1, base+4096+152*i, 1)):
            mem.write(addr+24+8*j, 8, v)
    pc, freed = 0x54c7e71, []
    for _ in range(12000):
        if pc == 0x4dbfe50:
            return "large", []
        if pc == 0x4dbfda1:
            assert r[x.R14] == base
            kept = []
            for i in range(mem.read(base+16, 8)):
                addr = rows+48*i
                index = (mem.read(addr+32, 8)-base-4096)//152
                assert mem.bytes_at(addr, 20).hex() == keys[index]
                assert mem.read(addr+24, 8) == mem.read(addr+40, 8) == 1
                kept.append(index)
            assert sorted(kept+freed) == list(range(len(keys)))
            return kept, freed
        if pc in (0x53e7fc3, 0x53e802d):
            assert r[x.RDX] == 20
            a, b = (mem.bytes_at(r[i], 20) for i in (x.RDI, x.RSI))
            r[x.RAX] = int(a > b) - int(a < b) & 0xffffffff
            pc += 2
        elif pc in (0x5b2e1b0, 0x5b2e2ae):
            assert m.read_code(pc, 4).hex() == "660fdbd1"
            m.xmm[2] &= m.xmm[1]
            pc += 4
        elif pc in (0x5b2e229, 0x5b2e312):
            assert r[x.RSI] == 152 and r[x.RDX] == 0
            freed.append((r[x.RDI]-base-4096)//152)
            pc += 6 if pc == 0x5b2e229 else 2
        else:
            pc = m.step(x.decode(m.read_code, pc))
    raise AssertionError("step limit")


def key(i):
    return (bytes([i >> 8])+bytes(18)+bytes([i & 255])).hex()


cases = [[], [0], [2, 1], [1, 1], [3, 1, 3, 2, 1, 3], [0x8000, 255, 0, 256],
         [4]*20, list(reversed(range(20))), list(range(21))]
vectors = [list(map(key, row)) for row in cases]
vectors += [[key(0), (1 << (8*i)).to_bytes(20, "little").hex(), key(0)] for i in range(20)]
for keys in vectors:
    kept, freed = replay(keys)
    if len(keys) > 20:
        assert kept == "large"
        print("# large", len(keys))
        continue
    print("case", ",".join(keys) or "-", ",".join(map(str, kept)) or "-", ",".join(map(str, freed)) or "-")
for va, value, i in [(0x53e7fc7, 0x78, 2), (0x5b2e1bd, 0x75, 3)]:
    assert replay(vectors[i], {va: value}) != replay(vectors[i])
    print("# mutation", hex(va), hex(value))
