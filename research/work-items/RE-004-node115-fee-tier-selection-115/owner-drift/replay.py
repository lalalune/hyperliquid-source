"""Static owner reduction across the driftsort cutoff."""
import drift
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
relocs = subprocess.check_output(["readelf", "-rW", node], text=True).splitlines()
for slot, name in [(0x64dfb50, "memcmp@"), (0x64df508, "memcpy@"), (0x64e8140, "4f42680"),
                   (0x64eb378, "4e6fac0"), (0x64df480, "6355830"), (0x64df4a0, "635de30")]:
    rel = next(line for line in relocs if line.startswith(f"{slot:016x} "))
    assert name in rel
    print("#", rel)
for entry in (0x54c7b10, 0x4dbfd70, 0x53e7f20, 0x5b2e160, *drift.ENTRIES):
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
    sizes = drift.bind(m, img)
    path = set()
    for i, v in enumerate((len(keys), rows, len(keys))):
        mem.write(base+8*i, 8, v)
    for i, k in enumerate(keys):
        addr = rows+48*i
        mem.put_bytes(addr, bytes.fromhex(k))
        mem.write(addr+20, 4, i)
        for j, v in enumerate((1, base+32768+152*i, 1)):
            mem.write(addr+24+8*j, 8, v)
    pc, freed = 0x54c7e71, []
    for _ in range(250000):
        if pc in drift.ENTRIES or pc == 0x53e7f20:
            path.add(pc)
        if pc == 0x4dbfda1:
            assert r[x.R14] == base
            kept = []
            for i in range(mem.read(base+16, 8)):
                addr = rows+48*i
                index = (mem.read(addr+32, 8)-base-32768)//152
                assert mem.bytes_at(addr, 20).hex() == keys[index]
                assert mem.read(addr+24, 8) == mem.read(addr+40, 8) == 1
                kept.append(index)
            assert sorted(kept+freed) == list(range(len(keys)))
            return kept, freed, sizes, sorted(map(hex, path))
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
            freed.append((r[x.RDI]-base-32768)//152)
            pc += 6 if pc == 0x5b2e229 else 2
        else:
            pc = m.step(x.decode(m.read_code, pc))
    raise AssertionError("step limit")



def run(values, patches=None):
    return replay([i.to_bytes(20, "big").hex() for i in values], patches)


for n in [20, 21, 22, 31, 32, 33, 63, 64, 65, 85, 86, 127, 128, 255]:
    for values in [[1]*n, list(reversed(range(n))), [(i*13)%17 for i in range(n)],
                   [((i*37) ^ (i >> 2)) % 11 for i in range(n)]]:
        kept, freed, sizes, path = run(values)
        latest = {key: i for i, key in enumerate(values)}
        assert kept == [latest[k] for k in sorted(latest)]
        assert sizes == ([] if n <= 85 else [48*n, -48*n])
        print("case", *(",".join(map(str, v)) or "-" for v in (values, kept, freed, sizes, path)))

for address, old, new, values in [
    (0x4f96846, 0x78, 0x79, [1, 0] + list(range(2, 65))),
    (0x5b2e1bd, 0x74, 0x75, [1]*21),
]:
    assert blob[img.offset(address)] == old
    changed = run(values, {address: new})[0]
    assert changed != run(values)[0]
    print("# mutation", hex(address), hex(old), hex(new), len(values), changed)
assert run([1]*65, {0x4f96846: 0x79})[0] == [64]
print("# insensitive: JNS on 65 equal keys retains 64")
