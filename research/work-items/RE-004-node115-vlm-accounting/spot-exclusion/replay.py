"""Interpret the exclusion branch on synthetic address spaces."""
import contextlib, hashlib, io, runpy, subprocess as sp
from pathlib import Path

assert __debug__
here = Path(__file__).resolve().parent
prev = here.parent/'spot-books'
with contextlib.redirect_stdout(io.StringIO()) as log:
    books = runpy.run_path(str(prev/'replay.py'))
assert log.getvalue() == (prev/'offline.log').read_text(encoding="utf-8")
route = books['indexed']['route']
dec, image, cpu = (route[k] for k in ('dec','image','cpu'))
m = books['m']
image = cpu.Image(m["b"])
print('spot-books matched',m['digest'],m['cs'].__version__)
c = m['decode'](0x1243258,0x3c11570,0x3c118d7)
base, pairs, root = 0x72200000,0x72300000,0x72400000
high = 1 << 63

def interpret(mode, token):
    vm = dec.Recorder(image)
    vm.setup({})
    dec.build_tokens(vm,dict(toks=[]))
    put = vm.put_mem
    put(base+24,pairs)
    put(base+32,1)
    put(pairs,token)
    put(base+528,0 if mode==0 else root)
    put(base+536,int(mode>=2))
    def node(addr, keys):
        put(addr+98,len(keys),2)
        for i,k in enumerate(keys):
            put(addr+8+i*8,k)
    split = 12 if mode==3 else high
    node(root,[split,split+12] if mode>=2 else list(range(1,23,2)))
    for i,start in enumerate([split-11,split+1,split+13]):
        addr = root+256*(i+1)
        put(root+104+8*i,addr)
        node(addr,range(start,start+11))
    vm.set_reg(cpu.RDI,base)
    vm.set_reg(cpu.RSI,0)
    vm.pc=min(c)
    for _ in range(400):
        if vm.pc in (0x3c1184d,0x3c11610):
            return int(vm.pc==0x3c11610)
        vm.step()
    raise AssertionError

for cmd in ['rustc -V','cargo -V','python3 -V']:
    print(sp.check_output(cmd.split(),text=True).strip())
for f in ['src/spot_exclusion.rs','tests/spot_exclusion.rs','Cargo.lock']:
    print(f,hashlib.sha256((Path('src/node115-fees')/f).read_bytes()).hexdigest())
expected={}
for mode in range(4):
    for k in [*range(39),*range(high-13,high+27),2**64-1]:
        expected[mode,k]=interpret(mode,k)
for profile in [[],['--release']]:
    cmd='cargo test -q --offline --locked --manifest-path src/node115-fees/Cargo.toml --test spot_exclusion'.split()
    seen=set()
    for line in sp.check_output(cmd+profile+['--','--nocapture','--test-threads=1'],text=True).splitlines():
        line=line.lstrip('.')
        if line.startswith('T '):
            mode,k,actual=map(int,line.split()[1:])
            assert actual==expected[mode,k]
            seen.add((mode,k))
            print(line,expected[mode,k])
    assert len(seen)==len(expected)==320
    print(profile,'matches',len(seen))
changed=bytearray(m['b'])
assert c[0x3c115f3].bytes[:2]==bytes.fromhex('0f84')
changed[0x3c115f4-4096]^=1
image=cpu.Image(bytes(changed))
bad=sum(interpret(*args)!=v for args,v in expected.items())
assert bad
print('inverted equality mismatches',bad)
