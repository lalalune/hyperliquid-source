"""Static unsplit dispatch, selector returns and grow supplied by fixtures."""
from pathlib import Path
import hashlib
import sys
sys.path.insert(0, "tools")
import x86_115 as x

blob = Path("artifacts/node/115/hl-node").read_bytes()
sha = hashlib.sha256(blob).hexdigest()
assert sha == "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
print("#", sha)
img = x.Image(blob)
for a, stop in [(0x54c7e0c, 0x54c7e71), (0x5b33d50, 0x5b33e07),
                (0x5b359e0, 0x5b35cd4), (0x54c2af0, 0x54c2b57)]:
    start, end = img.exact_fde(0x54c7b10 if a == 0x54c7e0c else a)
    assert start <= a < stop <= end
    print("# FDE", hex(start), hex(end), "slice", hex(a), hex(stop),
          blob[img.offset(a):img.offset(stop)].hex())


def run(n, budget, supply, patches=None):
    m = x.Machine(img, patches)
    r, mem = m.regs, m.memory
    mem.reset()
    m.real = {0x5b33d50, 0x5b359e0}
    base = x.HEAP_BASE
    users, tls, out = base+4096, base+8192, base+12288
    sp = x.STACK_TOP-1024
    r[x.RSP], r[x.RBX] = sp, base
    def put(addr, *words):
        for i, word in enumerate(words):
            mem.write(addr+i*8, 8, word)
    put(base+0x970, users, n)
    put(sp+0x2c, 0xfc8011)
    put(sp+0x98, 1700, int(supply is not None), 99 if supply is None else supply)
    put(tls, tls+8)
    put(tls+8+0x110, tls+512)
    put(tls+512+0x208, budget)
    for i in range(n):
        mem.put_bytes(users+96*i+72, bytes(range(1+20*i, 21+20*i)))
    pc = 0x54c7e0c
    calls = []
    for _ in range(4000):
        frame = r[x.RSP]
        if pc == 0x5b33da6:
            assert x.decode(m.read_code, pc).target == 0x5bbd780
            r[x.RAX], pc = tls, 0x5b33dab
        elif pc == 0x5b35b43:
            assert x.decode(m.read_code, pc).target == 0x54c2af0 and r[x.RSI] == base
            user = r[x.RDX]
            assert mem.read(user+24, 8) == users+96*len(calls)+8
            calls.append((mem.bytes_at(user, 20).hex(), r[x.RCX], r[x.R8],
                          mem.read(frame, 8) if r[x.R9] else "-"))
            length = [2, 0, 1, 0][len(calls)-1]
            put(r[x.RDI], length, base+16384+512*len(calls), length)
            pc = 0x5b35b48
        elif pc == 0x5b35b9c:
            put(r[x.RDI], 4, out)
            pc = 0x5b35ba2
        elif pc in (0x5b35cb1, 0x5b35c0e, 0x5b35cac):
            count = len(calls)
            assert count in (0, n)
            kept = []
            if count:
                for j in range(mem.read(frame+24, 8)):
                    row = out+48*j
                    kept.append((mem.bytes_at(row, 20).hex(), mem.read(row+40, 8)))
            return hex(pc), calls, kept
        else:
            pc = m.step(x.decode(m.read_code, pc))
    raise AssertionError("step limit")


for n, budget in [(0, 1), (1, 1), (2, 1), (4, 0)]:
    for supply in (None, 0, 9):
        stop, calls, kept = run(n, budget, supply)
        print("# stop", n, budget, supply, stop)
        for i, call in enumerate(calls):
            print(n, i, *call, dict(kept).get(call[0], 0))
        assert [u for u, _ in kept] == [c[0] for c in calls[::2]]
for addr, value in [(0x5b35a51, 0x47), (0x5b35b02, 0x0f), (0x54c7e25, 0xa0)]:
    mutant = run(1, 1, 9, {addr: value})
    assert mutant != run(1, 1, 9)
    print("# mutation", hex(addr), hex(value), mutant)
