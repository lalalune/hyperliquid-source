"""Check #115 parent separators, child indexing and two simultaneous trees."""
from pathlib import Path
import hashlib
import runpy
import struct
import subprocess
import tempfile

here = Path(__file__).resolve().parent
d = runpy.run_path(str(here.parent / 'type-only-and-schedule/compare.py'))
elf, oracle, delayed = d['elf'], d['oracle'], d['delayed']
elf.packet = here.parent / 'account-vault-records'
base = d['signing'].STR
d['trace']([13], [0x2387b20, 0x23885b0])
elf.arm(13, b'NetChildVaultPositionsAction', 0x2768e70)


def tree(width, height, leaf_count):
    head = 12+11*width
    number = 0
    def build(depth, parent, index):
        nonlocal number
        at = len(pool)
        n = leaf_count if not depth else (1 if depth == height else 5)
        if not depth and isinstance(leaf_count, tuple):
            n = leaf_count[index]
        pool.extend(bytes(head + (96 if depth else 0)))
        struct.pack_into('<Q', pool, at, parent)
        struct.pack_into('<HH', pool, at+head-4, index, n)
        for i in range(n+1):
            if depth:
                struct.pack_into('<Q', pool, at+head+8*i, base+len(pool))
                build(depth-1, base+at, i)
            if i < n:
                number += 1
                key = (number*65537).to_bytes(4,'little') if width == 4 else number.to_bytes(20,'big')
                pos = at+8+width*i
                pool[pos:pos+width] = key
        return base+at
    root = build(height, 0, 0)
    return root, height, number


lines, expected = [], []
for h1,h2,n in [(1,0,5),(0,1,6),(1,1,7),(1,1,(7,8)),(1,1,8),(2,1,5),(1,2,5),(2,2,6)]:
    pool = bytearray()
    left = tree(20,h1,n)
    right = tree(4,h2,n)
    native = struct.pack('<7Q',147,*left,*right)
    corrupt = []
    for offset, (root,height,count), size in [(8,left,232),(32,right,56)]:
        if height:
            for at,value in [(offset+8,64),(offset+16,count-1),(offset+16,count+1)]:
                x = bytearray(native)
                struct.pack_into('<Q',x,at,value)
                corrupt.append((x,pool))
            edge = root-base+size
            first = struct.unpack_from('<Q',pool,edge)[0]-base
            for pos,value in [(edge,root),(edge+8,base+first),(first,0),
                              (first+size-4,1),(first+size-2,12)]:
                x = pool.copy()
                struct.pack_into('<H' if pos>first else '<Q',x,pos,value)
                corrupt.append((native,x))
    corrupt.append((native,pool[:-1]))
    print('tree',left,right,hashlib.sha256(pool).hexdigest())
    for flags in range(32):
        keys,human,front,present,actor = [(flags>>i)&1 for i in range(5)]
        r = bytearray(314 if actor else 326)
        struct.pack_into('<2Q',r,0,present,128)
        r[16:72] = native
        struct.pack_into('<2Q',r,256,255,65536)
        r[292:294] = bytes([front,actor])
        r[294:] = bytes(range(len(r)-294))
        objects = [(base,pool)]
        inner = bytes.fromhex(oracle.wire(13,r[24:256],objects,keys,human))
        a,b = [delayed.envelope(oracle,va,r,objects,keys,human)
               for va in (delayed.INLINE,delayed.BORROWED)]
        assert a == b and a.count(inner)==1
        print(flags,len(inner),hashlib.sha256(inner).hexdigest(),hashlib.sha256(a).hexdigest())
        if flags == 1 and h1 == h2 == 1:
            print('wire',inner.hex())
        def add(x,p,result=None):
            for mode,record,out in [('-',x,b'pre'+inner),(human,r[:16]+x+r[72:],a)]:
                lines.append(f'{keys} {mode} {record.hex()} {p.hex()}\n')
                expected.append(out.hex() if result else 'rejected')
        add(native,pool,True)
        if flags < 4:
            for x,p in corrupt:
                add(x,p)
with tempfile.TemporaryDirectory() as tmp:
    actual = subprocess.check_output([elf.compile_probe(tmp)],input=''.join(lines),
                                     text=True).splitlines()
assert len(actual)==len(expected)
print('matches',sum(x==y and x!='rejected' for x,y in zip(actual,expected)),
      'rejections',sum(x==y=='rejected' for x,y in zip(actual,expected)),
      'total',len(actual),hashlib.sha256('\n'.join(actual).encode()).hexdigest())
assert actual == expected
