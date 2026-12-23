"""Follow the actual flat search and first next through both owner frames."""
import hashlib
import struct
import subprocess
import sys
import capstone
import book_insert_ring_115 as b

partition = 0x57f2e20
base = b.HEAP_BASE + 0x10000
maximum = (1 << 64) - 1
high = (1 << 32) - 1


class Trace(b.Harness):
    def on_level(self, m):
        at = b.LEVEL + 0x50
        for i, word in enumerate((cap, base, head, len(rows))):
            self.word(at + 8*i, word)
        for i, (a, z, value) in enumerate(rows):
            slot = (head + i) % cap
            m.memory.put_bytes(base + slot*24, struct.pack('<QIIQ', a, z, 0xdeadbeef, value))


image = b.load_image()
trace = Trace(image)
trace.machine.real = {b.DERIVE, b.NEXT, partition}
print('RE-006 #3915', b.SHA256, sys.version.split()[0], capstone.__version__)
md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
for va in [o['owner'] for o in b.OWNERS] + [b.DERIVE, b.NEXT, partition]:
    start, end = image.exact_fde(va)
    assert va == start
    off = image.offset(va)
    body = image.blob[off:off+end-start]
    print('FDE', hex(start), hex(end), hex(off), hashlib.sha256(body).hexdigest())
    ops = {i.address: i for i in md.disasm(body, va)}
    assert sum(i.size for i in ops.values()) == len(body)
    for at, i in ops.items():
        if va in (b.DERIVE, b.NEXT, partition) or 0x9e <= at-va <= 0x1af:
            print(hex(at), i.bytes.hex(), i.mnemonic, i.op_str or "-")
    if va == b.DERIVE:
        assert ops[0x4dce692].op_str == hex(partition)
    for owner in b.OWNERS:
        if va == owner['owner']:
            for at, dest in [(0xde,b.DERIVE),(0xe8,b.NEXT),(0x1af,owner['insert'])]:
                assert ops[va+at].op_str == hex(dest)
compiled = open(sys.argv[2], 'rb').read()
print('compiled after', compiled.hex())
print('unmasked full equality', body == compiled, 'target', len(body), 'Rust', len(compiled))
keys = [(0,high),(maximum,high),(0,1<<31),(1<<63,1<<31),(1,1),(3,1),(maximum,1),(0,0),(maximum,0)]
queries = keys + [(1,high),(0,2),(2,1),(1<<63,0)]
data = bytearray()
hits = misses = wraps = 0
for twin in range(2):
    for cap in [0,1,2,3,5,9,64]:
        pool = keys if cap < 64 else [(i*2, 1) for i in range(cap)]
        for head in range(max(1,cap)) if cap < 64 else [0,1,31,63]:
            for length in range(cap+1) if cap < 64 else [32,63,64]:
                rows = [(a,z,[0,maximum,1<<63,i+42][i%4]) for i,(a,z) in enumerate(pool[:length])]
                for a,z in queries + [(62,1),(125,1)]:
                    flag = (hits + misses) % 2
                    c = b.Case(twin=twin, kind=1, cap=2, f0=a, dc=z, flag=flag, cached=901)
                    events = trace.run(c)['events']
                    pair, = [e[-2:] for e in events if e[0]=='insert']
                    if pair == (flag,901):
                        misses += 1
                    else:
                        hits += 1
                    wraps += head + length > cap
                    words = [cap,head,length,a,z,flag,901,*pair,*sum((list(r) for r in rows),[])]
                    data.extend(struct.pack('<'+'Q'*len(words), *words))
assert {partition,b.DERIVE,b.NEXT,0x4e18930,0x4e189ff} <= trace.machine.seen
print('fixture SHA256', hashlib.sha256(data).hexdigest(), hits, 'hits', misses, 'fallbacks', wraps, 'wrapped')
subprocess.run([sys.argv[1]], input=data, check=True)
for index in (7,8):
    bad = data.copy()
    bad[index*8] ^= 1
    r = subprocess.run([sys.argv[1]], input=bad, capture_output=True)
    assert r.returncode == 101 and b'assertion' in r.stderr
    print('rejected corrupted word', index)
print('PASS flat and tree Rust against both flat owners')
