"""Compose selected levels, pricing vectors and static account-loop interpretation."""
import contextlib, hashlib, io, itertools, runpy, subprocess as sp
from pathlib import Path

assert __debug__
here=Path(__file__).resolve().parent
prev=here.parent/'spot-levels'
with contextlib.redirect_stdout(io.StringIO()) as out:
    levels=runpy.run_path(str(prev/'replay.py'))
assert out.getvalue()==(prev/'offline.log').read_text()
m,dec,cpu,image=(levels[k] for k in ('m','dec','cpu','image'))
print('RE-004 #115 fees',m['digest'],m['cs'].__version__)
for cmd in ['rustc -V','cargo -V','python3 -V']:
    print(sp.check_output(cmd.split(),text=True).strip())
for f in ['src/spot_balance.rs','src/spot_books.rs','src/spot_members.rs',
          'src/spot_levels.rs','tests/spot_balance.rs','Cargo.lock']:
    print(f,hashlib.sha256((Path('src/node115-fees')/f).read_bytes()).hexdigest())
code=m['decode'](0xe4f7b0,0x3bf4cb0,0x3bf4f9f)
slot=lambda pc: pc+code[pc].size+code[pc].disp
assert image.slots[slot(0x3bf4db2)]==0x3bf61d0
assert image.slots[slot(0x3bf4e56)]==dec.PERCENT
print('slots',hex(slot(0x3bf4db2)),hex(slot(0x3bf4e56)))

def keys(a,b):
    vm=levels['Reader'](image)
    vm.setup({})
    dec.build_tokens(vm,dict(toks=[]))
    header,ring,leaf,out=range(0x72300000,0x72700000,0x100000)
    for i,w in enumerate([2,ring,3,1,2**63,leaf,0,1]):
        vm.put_mem(header+i*8,w)
    vm.put_mem(ring+136,a%2**64)
    vm.put_mem(leaf+0x5e2,1,2)
    vm.put_mem(leaf+0x588,b%2**64)
    vm.set_reg(cpu.RSI,header)
    vm.set_reg(cpu.RDI,out)
    vm.pc=min(levels['ordinary'])
    for _ in range(400):
        if vm.pc==0x46df5a7:
            return vm.read_mem(out,8),vm.read_mem(out+8,8)
        vm.step()
    raise AssertionError

local=keys(-2,-95)
peer=keys(-1,99999964)
vectors=here.parents[1]/'RE-011-i3918-precompile-routing/spot-paired-price/vectors.py'
raw=sp.check_output(['python3',vectors])
def price(other):
    values=set()
    for line in raw.splitlines():
        order,*x,y=map(int,line.split())
        if not order and list(map(abs,x))==[*local,77,*other,99999947]:
            values.add(y)
    result,=values
    return result

paired=price(peer)
# Force a rejected peer to select the independent fallback projection.
fallback=price([100000000,peer[1]])
print('vectors',hashlib.sha256(raw).hexdigest(),local,peer,paired,fallback)

class Account(dec.Recorder):
    def call(self,target,where):
        if target==dec.PERCENT:
            assert where==0x3bf4e56
            return cpu.Machine.call(self,target,where)
        return super().call(target,where)

def fold(price,length,hype,amount):
    vm=Account(image)
    vm.setup({})
    dec.build_tokens(vm,dict(toks=[(0,0)]*4))
    row,ring,name=0x72300000,0x72400000,0x72500000
    put=vm.put_mem
    for i,x in enumerate([2,ring,3,2]):
        put(row+i*8,x)
    put(ring,2)
    put(ring+8,amount)
    put(ring+32,0)
    put(ring+40,299)
    put(dec.TOKS+688+64,length)
    if length==4:
        put(dec.TOKS+688+56,name)
        put(name,int.from_bytes(b'HYPE' if hype else b'HYPx','little'),4)
    put(slot(0x3bf4db2),0x3bf61d0)
    vm.set_reg(cpu.RSP,dec.STACK_TOP-160)
    vm.set_reg(cpu.RSI,row)
    vm.set_reg(cpu.R14,dec.CTX-16)
    vm.set_reg(cpu.RBX,123)
    vm.pc=0x3bf4cec
    calls=names=0
    for _ in range(500):
        pc=vm.pc
        if pc==0x3bf4f3a:
            assert calls==1
            return vm.get(cpu.RBP,64),names
        if pc==0x3bf4e3b:
            assert [vm.get(r,64) for r in (cpu.R13,cpu.RDI,cpu.RSI,cpu.RDX)]==[0x3bf61d0,dec.CTX-16,2,123]
            calls+=1
            vm.clobber()
            vm.set_reg(cpu.RAX,price)
            vm.pc+=code[pc].size
        else:
            names+=pc==0x3bf4e92
            vm.step()
    raise AssertionError

expected={}
for mode,length,hype,amount in itertools.product(range(3),[3,4,5,2**32+4],range(2),
                                                [0,199,20_000_000_000_000_000,2**64-1]):
    total,names=fold(fallback if mode else paired,length,hype,amount)
    expected[mode,length,hype,amount]=(total,names+(2 if mode else 4))
for profile in [[],['--release']]:
    cmd='cargo test -q --offline --locked --manifest-path src/node115-fees/Cargo.toml --test spot_balance physical_account'.split()
    seen=set()
    for row in sp.check_output(cmd+profile+['--','--nocapture'],text=True).splitlines():
        if row.startswith('B '):
            *inputs,total,reads=map(int,row[1:].split())
            k=tuple(inputs)
            print(row,*expected[k])
            assert (total,reads)==expected[k]
            seen.add(k)
    assert seen==expected.keys()
    print(profile,len(seen),'matches')
bad=sum(expected[mode,4,1,a][0]!=v[0] for (mode,n,h,a),v in expected.items() if n==4 and not h)
assert bad
print('corrupted fourth byte changes',bad,'of 12 totals')
