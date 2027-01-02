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
dump(0x351b9dd,0x351bee4,False)
for line in check_output(['readelf','-Wr','artifacts/node/115/hl-node'], text=True).splitlines():
    if line.startswith(('00000000064df480','00000000064df508','00000000064df568')):
        print(line)
capacity = 24576
edges=set()
leaf = base+65536


class Chain(Search):
    def run(self, arena):
        self.setup(arena)
        sp = x.STACK_TOP-0x108
        out = sp+64
        self.memory.write(sp,8,0)
        self.memory.put_bytes(leaf,b'\xa5'*capacity)
        self.regs[x.RSP], self.regs[x.RDI], self.regs[x.RSI], self.regs[x.RDX] = sp,out,base,77
        self.real = {0x4551810,0x37c5530,0x4351de0,0x37c4430,0x3901070,0x3710230,0x351b730}
        pc, allocated = 0x36c7b30, 0
        for _ in range(700000):
            if pc in (0,0x36c7f35):
                if not (self.memory.bytes_at(base,len(arena)) == arena):
                    raise AssertionError()
                if not pc:
                    if not (self.regs[x.RAX] == out and self.regs[x.RSP] == sp+8):
                        raise AssertionError()
                    h = self.memory.bytes_at(out+8,24)
                    if not self.memory.read(out+8,8):
                        h = h[:8]+bytes(8)+h[16:]
                    prefix = f'{self.memory.read(out,2)} {self.memory.read(out+32,8)} {h.hex()}'
                else:
                    prefix = 'assert' if pc == 0x36c7f35 else 'split'
                return prefix+' '+self.memory.bytes_at(leaf,capacity).hex()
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
                if pc==0x351ba4e:
                    edges.add((self.regs[x.R13],self.regs[x.RDX]))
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


cases = []
from random import Random
rng=Random(3928)
for edge in range(12):
    prefix = [3*i for i in range(82)]
    extra = [21*edge+3*i+j for i in range(4) for j in (1,2)]
    cases.append((fixture(prefix+extra[:6+(edge==11)],False,0),77))
for n in (89,96,131,180,235):
    for mode in range(3):
        seq=list(range(n))
        for order in (seq,seq[::-1],rng.sample(seq,n)):
            cases.append((fixture(order,False,mode),77))
            cases.append((fixture(order+[order[n//2]],False,mode),77))
machine = Chain(image)
expected = [machine.run(a) for a,_ in cases]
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
    inputs = b''.join(pack('<I', len(data))+data for data, k in cases)
    actual = check_output([exe], input=inputs).decode().splitlines()
if not (len(actual)==len(expected)):
    raise AssertionError()
for i,(u,v) in enumerate(zip(expected,actual)):
    if not (u==v):
        raise AssertionError((i,u[:180],v[:180]))
from collections import Counter
print(len(actual),Counter(r.split()[0] for r in actual),sha256('\n'.join(actual).encode()).hexdigest())
print("parent occupancy, insertion edge",sorted(edges))
if not (edges == {(11,e) for e in range(12)}):
    raise AssertionError()
for va,value,i in [(0x351bbf9+3,0x1c,0),(0x351bd22+5,0x1c,5),(0x351ba59+2,5,0)]:
    changed=Chain(image,{va:value}).run(cases[i][0])
    if not (actual[i]!=changed):
        raise AssertionError()
    print(hex(va),value,'detected',i,next((j,u,v) for j,(u,v) in enumerate(zip(actual[i],changed)) if u!=v))
