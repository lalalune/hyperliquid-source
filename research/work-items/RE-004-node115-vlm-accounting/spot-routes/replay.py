"""Interpret #115 price routing with a supplied price reader. No native execution."""
import contextlib
import hashlib
import io
from pathlib import Path
import runpy
import struct
import subprocess

assert __debug__
prev = Path(__file__).resolve().parent.parent/'spot-valuation'
with contextlib.redirect_stdout(io.StringIO()) as log:
    data = runpy.run_path(str(prev/'replay.py'))
assert log.getvalue() == (prev/'offline.log').read_text(encoding="utf-8")
m, dec, image = (data[k] for k in ('m','dec','image'))
cpu = dec.cpu
print('spot-valuation matched',m['digest'],m['cs'].__version__)
for cmd in ['rustc -V','cargo -V','python3 -V']:
    print(subprocess.check_output(cmd.split(),text=True).strip())
for f in ['src/spot_routes.rs','tests/spot_routes.rs','Cargo.lock']:
    print(f,hashlib.sha256((data['src']/f).read_bytes()).hexdigest())
c = m['decode'](0xe4f88c,0x3bf61d0,0x3bf6514)
m['decode'](0xe51910,0x3c201e0,0x3c20385)
slot = 0x64e4e90
assert struct.unpack_from('<QQQ',m['b'],0x145200)==(slot,8,0x3c11570)
for pc in [0x3bf6406,0x3bf6471]:
    assert data['spot']['dex']['rip'](c[pc])==slot
assert c[0x3bf64ab].operands[0].imm==0x3c201e0
base, pairs, lists = 0x72200000,0x72300000,0x72400000


def interpret(mode,d,a,b):
    vm = dec.Recorder(image)
    vm.setup({})
    toks = [(0,0),(0,0),(0,d),(0,0)]
    dec.build_tokens(vm,dict(toks=toks))
    put = vm.put_mem
    put(slot,0x3c11570)
    put(base+24,pairs)
    put(base+32,5)
    put(base+48,dec.TOKS)
    put(base+56,4)
    for i,q in enumerate([3,2,0,0,3]):
        put(pairs+32*i+8,q)
    for off,k,v in [(88,1,9),(160,9,17),(304,18 if mode==6 else 17,9 if mode==1 else 10)]:
        row=base+4096+off*8
        put(base+off+8,row)
        put(base+off+16,int(mode!=0))
        put(row+(112 if off==304 else 8),k)
        put(row+(48 if off==304 else 16),v)
    first={2:[],3:[1,3,2],4:[0,1]}.get(mode,[1,0])
    for i,indices in enumerate([[],first,[4] if mode==5 else [4,2,3],[]]):
        addr=lists+64*i
        put(dec.TOKS+344*i+88,addr)
        put(dec.TOKS+344*i+96,len(indices))
        for j,p in enumerate(indices):
            put(addr+8*j,p)
    vm.set_reg(cpu.RDI,base)
    vm.set_reg(cpu.RSI,int(mode!=7))
    vm.set_reg(cpu.RDX,12345)
    vm.pc=min(c)
    trace=0
    for _ in range(500):
        pc=vm.pc
        if pc in (0x3bf6406,0x3bf6481,0x3bf648f):
            assert vm.get(cpu.RDI,64)==base and vm.get(cpu.RDX,64)==12345
            if pc!=0x3bf6406:
                assert vm.get(cpu.RBP,64)==0x3c11570
            p=vm.get(cpu.RSI,64)
            trace=10*trace+p
            vm.clobber()
            vm.set_reg(cpu.RAX,{1:b,2:a,3:37}[p])
            if pc==0x3bf6406:
                break
            vm.pc+=c[pc].size
            continue
        try:
            vm.step()
        except cpu.Done as done:
            assert done.how=='ret'
            break
    else:
        raise AssertionError('step bound')
    price=vm.get(cpu.RAX,64)
    value=-2
    if price:
        got,_,_=dec.execute(image,dict(kind='percent',toks=toks,tok=1,a=199,b=price,up=0))
        assert got[0]=='ok'
        value=got[2] if got[1] else -1
    return trace,price,value


cmd='cargo test -q --offline --locked --manifest-path src/node115-fees/Cargo.toml --test spot_routes routes -- --nocapture'
n=wide=reverse=0
for line in subprocess.check_output(cmd.split(),text=True).splitlines():
    if not line.startswith('R '):
        continue
    mode,d,a,b,t,p,v=map(int,line.split()[1:])
    got=interpret(mode,d,a,b)
    assert got==(t,p,v),(line,got)
    if t==21:
        q=a*b//10**d
        wide+=p!=(q if q<2**64 else 0)
        reverse+=t!=12
    print(line,*got)
    n+=1
assert n==400 and wide and reverse
print('matches',n,'widened-product mismatches',wide,'reversed reads',reverse)
# Mutate the equality branch into inequality in a private byte array.
assert c[0x3bf6387].bytes[:2]==bytes.fromhex('0f84')
changed=bytearray(m['b'])
changed[0x3bf6388-4096]^=1
image=cpu.Image(bytes(changed))
bad=0
for line in subprocess.check_output(cmd.split(),text=True).splitlines():
    if line.startswith('R '):
        mode,d,a,b,t,p,v=map(int,line.split()[1:])
        bad+=interpret(mode,d,a,b)!=(t,p,v)
assert bad
print('inverted suppression mismatches',bad)
