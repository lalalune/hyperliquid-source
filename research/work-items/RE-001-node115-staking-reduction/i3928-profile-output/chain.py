"""Static differential in synthetic memory. Run from the repository root."""
import sys
from pathlib import Path
from struct import pack_into
from subprocess import check_output
from tempfile import TemporaryDirectory
from hashlib import sha256

here = Path(__file__).resolve().parent
sys.dont_write_bytecode = True
sys.path.insert(0, str(here.parent/'i3928-profile-entry'))
from replay import Search, base, dump, fixtures, image, key, source, x

from struct import pack, unpack_from
epoch = Path('src/node115-validator-epoch-ring/src/lib.rs')
for path in [source, source.with_name('profile_build.rs'),source.with_name('profile_insert.rs'),epoch]:
    print(path.name,sha256(path.read_bytes()).hexdigest())
print("growth.rs",sha256((source.parent/'profile_build/growth.rs').read_bytes()).hexdigest())
if not (image.exact_fde(0x351b730)==(0x351b730,0x351c1dd)):
    raise AssertionError()
dump(0x36c7b30,0x36c7f6d)
for line in check_output(['readelf','-Wr','artifacts/node/115/hl-node'], text=True).splitlines():
    if line.startswith(('00000000064df480','00000000064df508','00000000064df568')):
        print(line)
capacity = 12288

leaf = base+65536


class Chain(Search):
    def run(self, arena, query, residue):
        self.setup(arena)
        sp = x.STACK_TOP-0x108
        out = sp+64
        self.memory.write(sp,8,0)
        self.memory.put_bytes(out,bytes([0xcd])*40)
        self.memory.put_bytes(sp-0x158+0x60,residue)
        self.memory.put_bytes(leaf,b'\xa5'*capacity)
        self.regs[x.RSP], self.regs[x.RDI], self.regs[x.RSI], self.regs[x.RDX] = sp,out,base,query
        self.real = {0x4551810,0x37c5530,0x4351de0,0x37c4430,0x3901070,0x3710230,0x351b730}
        pc, allocated = 0x36c7b30, 0
        for _ in range(700000):
            if pc in (0,0x36c7f35):
                if not (self.memory.bytes_at(base,len(arena)) == arena):
                    raise AssertionError()
                if not pc:
                    if not (self.regs[x.RAX] == out and self.regs[x.RSP] == sp+8):
                        raise AssertionError()
                result = 'return ' if not pc else 'assert '
                return result+self.memory.bytes_at(out,40).hex()+self.memory.bytes_at(leaf,capacity).hex()
            if pc in (0x37102b0,0x351b843,0x351be18,0x351bab5):
                size = 640 if pc in (0x351be18,0x351bab5) else 544
                if not (self.regs[x.RDI] == size and allocated+size<=capacity):
                    raise AssertionError()
                self.regs[x.RAX] = leaf+allocated
                allocated += size
                pc += 6
            elif pc in (0x351b795,0x351b8cf,0x351b964,0x351bf25,0x351bf65,0x351bb47,0x351bbc9,0x351bc8e,0x351bcd4):
                dst, src, size = [self.regs[i] for i in (x.RDI,x.RSI,x.RDX)]
                if not (0 < size <= 480):
                    raise AssertionError()
                self.memory.copy(dst,src,size)
                self.regs[x.RAX] = dst
                pc += 6
            else:
                pc = self.advance(pc)
        raise AssertionError('step limit')


def fixture(values, tree, mode):
    n = len(values)
    cap = n+1
    buf = bytearray(128+(0x488 if tree else 104*cap))
    pack_into('<4Q',buf,0,1,base+64,0,1)
    pack_into('<Q',buf,64,77)
    if tree:
        pack_into('<4Q',buf,72,1<<63,base+128,0,n)
        pack_into('<H',buf,128+0x482,n)
    else:
        pack_into('<4Q',buf,72,cap,base+128,n,n)
    for i,v in enumerate(values):
        off = 128+(0x168+72*i if tree else 32+104*((n+i)%cap))
        pack_into('<4Q',buf,off,2,base+len(buf),1,2)
        buf[off+32:off+72] = bytes([mode])*40
        if mode in (1,2):
            buf[off+31+20*mode] = v
        a,b = [(v,7),(3,4),(1,2**64-1),(v,2**64-1)][mode]
        buf.extend(bytes(24)+pack('<Q',a)+bytes(24)+pack('<Q',b))
    return bytes(buf)


base, tag, maximum = x.HEAP_BASE, 1 << 63, 2**64-1


def members(buf, pos, number):
    if number % 5 == 0:
        return
    count = 1 + number % 2
    ptr = base + len(buf)
    if number % 3:
        pack_into('<4Q', buf, pos, 2, ptr, 1, count)
        buf.extend(bytes(208))
        offsets = [ptr-base+136, ptr-base+32]
    else:
        pack_into('<4Q', buf, pos, tag, ptr, 0, count)
        buf.extend(bytes(0x488))
        pack_into('<H', buf, ptr-base+0x482, count)
        offsets = [ptr-base+0x168, ptr-base+0x1b0]
    for i, off in enumerate(offsets[:count]):
        pack_into('<4Q', buf, off, 1, base+len(buf), 0, 1)
        buf[off+32:off+72] = bytes([number, i])*20
        buf.extend(bytes(24)+pack('<Q', number*100+i))


def ring(cap, head, keys):
    buf = bytearray(64 + cap*56)
    pack_into('<4Q', buf, 0, cap, base+64, head, len(keys))
    for i, key in enumerate(keys):
        pos = 64 + (head+i) % cap*56
        pack_into('<Q', buf, pos, key)
        members(buf, pos+8, i+1)
    return bytes(buf)


def tree(height, width):
    buf = bytearray(64)
    keys = []

    def node(level):
        pos = len(buf)
        buf.extend(bytes(0x2d8))
        n = width if level == height else 5
        pack_into('<H', buf, pos+0x272, n)
        for i in range(n+1):
            if level:
                child = node(level-1)
                pack_into('<Q', buf, pos+0x278+i*8, child)
            if i < n:
                key = tag-9 + 2*len(keys)
                keys.append(key)
                pack_into('<Q', buf, pos+0x218+8*i, key)
                members(buf, pos+48*i, len(keys))
        return base+pos
    root = node(height) if width else 0
    pack_into('<4Q', buf, 0, tag, root, height, len(keys))
    return bytes(buf), keys


cases = []
def add(data, k):
    cases.append((data,k,pack('<Q',0x9876fedcba000000+len(cases))))

for n in (0,1,11,12,89,103):
    for mode in range(3):
        data=fixture(list(range(n)),False,mode)
        add(data,77)
        add(data,78)
        if n:
            add(fixture(list(range(n))+[0],False,mode),77)
for keys in [[],[0,1,tag,maximum],[1,1,1,1,2]]:
    for cap in range(len(keys),len(keys)+2):
        for head in range(max(cap,1)):
            for k in [0,1,2,tag,maximum]:
                add(ring(cap,head,keys),k)
for h,w in [(0,0),(0,11),(1,3),(2,2)]:
    data,keys=tree(h,w)
    for k in [0,maximum,*(v+j for v in keys for j in (0,1))]:
        add(data,k)
machine=Chain(image)
expected=[machine.run(*c) for c in cases]
with TemporaryDirectory() as tmp:
    args = []
    for name, path, edition in [('node115_validator_epoch_ring', epoch, '2024'),
                                ('node115_staking_projection', source, '2021')]:
        lib = tmp+'/lib'+name+'.rlib'
        check_output(['rustc', '--edition='+edition, '-O', '--crate-name='+name,
                      '--crate-type=rlib', path, '-o', lib])
        args += ['--extern', name+'='+lib]
    exe = tmp+'/probe'
    check_output(['rustc', '--edition=2024', '-O', here/'probe.rs', *args, '-o', exe])
    inputs = b''.join(pack('<IQ',len(data),k)+r+data for data,k,r in cases)
    actual = check_output([exe], input=inputs).decode().splitlines()
if not (len(actual)==len(expected)):
    raise AssertionError()
for i,(u,v) in enumerate(zip(expected,actual)):
    if not (u==v):
        raise AssertionError((i,u[:180],v[:180]))
from collections import Counter
print(len(actual),Counter(r.split()[0] for r in actual),sha256('\n'.join(actual).encode()).hexdigest())
print(Counter(r[:11] for r in actual))
for i in (0,1,6,8,39):
    print(i,actual[i][:87])
for va,value,i in [(0x36c7c19,16,1),(0x36c7f18,24,6),(0x36c7f0d,0x50,0)]:
    changed=Chain(image,{va:value}).run(*cases[i])
    if not (actual[i]!=changed):
        raise AssertionError()
    print(hex(va),value,'detected',i,changed[:87])
