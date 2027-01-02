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

for path in [source.with_name('profile_insert.rs'), source, here/'probe.rs']:
    print(path.name, sha256(path.read_bytes()).hexdigest())
if not (image.exact_fde(0x351b730) == (0x351b730, 0x351c1dd)):
    raise AssertionError()
dump(0x3710230, 0x3710363)
dump(0x351b730, 0x351b7de, False)
dump(0x351c083, 0x351c0a3, False)
for line in check_output(['readelf','-Wr','artifacts/node/115/hl-node'], text=True).splitlines():
    if line.startswith(('00000000064df480','00000000064df568')):
        print(line)


class Write(Search):
    def run(self, arena):
        self.setup(arena)
        self.real = {0x3710230, 0x351b730}
        pc = 0x3901070
        for _ in range(3000):
            if pc in (0, 0x351b7de):
                if not pc:
                    if not (self.regs[x.RSP] == x.STACK_TOP):
                        raise AssertionError()
                status = 2 if pc else self.regs[x.RAX] & 255
                return bytes([status])+self.memory.bytes_at(base, len(arena))
            if pc == 0x37102b0:
                if not (self.regs[x.RDI] == 544 and not self.memory.read(base,8)):
                    raise AssertionError()
                self.regs[x.RAX] = base+128
                pc += 6
            elif pc == 0x351b795:
                dst, src, size = [self.regs[i] for i in (x.RDI,x.RSI,x.RDX)]
                if not (0 < size <= 480):
                    raise AssertionError()
                self.memory.copy(dst, src, size)
                self.regs[x.RAX] = dst
                pc += 6
            else:
                pc = self.advance(pc)
        raise AssertionError('step limit')


def extra():
    for n in (0, 2**64-1):
        buf = bytearray([0xa5])*8192
        pack_into('<QQQ',buf,0,0,0xdeadbeef,n)
        buf[24:72] = key(255)
        yield bytes(buf)
    for count in range(1,11):
        for pos in range(count+1):
            buf = bytearray([0xcc])*8192
            pack_into('<QQQ',buf,0,base+128,0,count)
            pack_into('<H',buf,128+0x21a,count)
            buf[24:72] = key(2*pos)
            for j in range(count):
                buf[128+j*48:176+j*48] = key(2*j+1)
            yield bytes(buf)


cases = [*fixtures(), *extra()]
with TemporaryDirectory() as tmp:
    lib = tmp+'/libprojection.rlib'
    rust = ['rustc', '--edition=2021', '-O']
    check_output(rust+['--crate-type=rlib','--crate-name=node115_staking_projection',source,'-o',lib])
    check_output(rust+[here/'probe.rs','--extern','node115_staking_projection='+lib,'-o',tmp+'/probe'])
    raw = check_output([tmp+'/probe'], input=b''.join(cases))
if not (len(raw) == 8193*len(cases)):
    raise AssertionError()
machine = Write(image)
counts = [0,0,0]
for i, arena in enumerate(cases):
    target = machine.run(arena)
    actual = raw[i*8193:(i+1)*8193]
    if not (actual == target):
        raise AssertionError((i, next((j,a,b) for j,(a,b) in enumerate(zip(actual,target)) if a!=b)))
    counts[target[0]] += 1
print('inserted duplicate split-stop', counts, 'raw SHA256', sha256(raw).hexdigest())
for va, value, case in [(0x37102be, 0x08, 897), (0x371031a, 8, 899), (0x351b7cd, 8, 899)]:
    mutant = Write(image, {va:value}).run(cases[case])
    original = raw[case*8193:(case+1)*8193]
    if not (mutant != original):
        raise AssertionError(hex(va))
    print('detected', hex(va), value, case, 'first difference (flag then arena)',
          next((j,a,b) for j,(a,b) in enumerate(zip(original,mutant)) if a!=b))
