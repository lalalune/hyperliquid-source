"""Static caller replay for both physical balance representations."""
import contextlib, hashlib, io, runpy, subprocess as sp
from pathlib import Path

assert __debug__
here = Path(__file__).resolve().parent
prev = here.parent/'spot-balance'
with contextlib.redirect_stdout(io.StringIO()) as log:
    base = runpy.run_path(str(prev/'replay.py'))
assert log.getvalue() == (prev/'offline.log').read_text(encoding="utf-8")
m, dec, cpu, image, code, slot = (base[k] for k in ['m','dec','cpu','image','code','slot'])
print('RE-004 #115 fees',m['digest'],m['cs'].__version__)
for cmd in ['rustc -V','cargo -V','python3 -V']:
    print(sp.check_output(cmd.split(),text=True).strip())
for f in ['src/spot_balance.rs','src/spot_ordered.rs','src/vlm/table_fold.rs',
          'tests/spot_balance.rs','Cargo.lock']:
    print(f,hashlib.sha256((Path('src/node115-fees')/f).read_bytes()).hexdigest())
print('prior replay',hashlib.sha256(log.getvalue().encode()).hexdigest())
iterator = m['decode'](0x1213bf4,0x37c4880,0x37c4a94)
assert code[0x3bf4e15].operands[0].imm == min(iterator)

class Account(base['Account']):
    def call(self,target,where):
        if where == 0x3bf4e15:
            assert target == min(iterator)
            return cpu.Machine.call(self,target,where)
        return super().call(target,where)

def fold(storage,mode,length,hype,amount,wrong=False):
    price=base["fallback" if mode else "paired"]
    vm=Account(image)
    vm.setup({})
    dec.build_tokens(vm,dict(toks=[(0,0)]*4))
    row,ring,name=0x72300000,0x72400000,0x72500000
    put=vm.put_mem
    header=[2,ring,3,2] if storage==7 else [1<<63,ring,0,2]
    for i,x in enumerate(header):
        put(row+i*8,x)
    if storage==7:
        put(ring,2)
        put(ring+8,amount)
        put(ring+32,0)
        put(ring+40,299)
    else:
        put(ring+362,2,2)
        put(ring+8,0)
        put(ring+16,2)
        put(ring+96,299)
        put(ring+104,amount if wrong else 0)
        put(ring+120,0 if wrong else amount)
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
    calls=names=steps=0
    entries=[]
    for _ in range(500):
        pc=vm.pc
        if pc==0x3bf4f3a:
            assert calls==1
            assert steps==(3 if storage==9 else 0)
            assert entries==[(0,299),(2,0 if wrong else amount)]
            return vm.get(cpu.RBP,64),names,steps
        steps+=pc==0x3bf4e15
        if pc==0x3bf4e23:
            entries.append(tuple(vm.read_mem(vm.get(r,64),8) for r in [cpu.RAX,cpu.RDX]))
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
bad=0
for inputs,(previous,_) in base['expected'].items():
    for storage in (7,9):
        total,names,steps=fold(storage,*inputs)
        assert total==previous and names==int(inputs[1]==4)
        expected[storage,*inputs]=total
        if storage==9:
            bad+=total!=fold(storage,*inputs,wrong=True)[0]
        print('trace',storage,*inputs,total,names,steps)
assert bad
for profile in [[],['--release']]:
    cmd='cargo test -q --offline --locked --manifest-path src/node115-fees/Cargo.toml --test spot_balance physical_account'.split()
    seen=set()
    for line in sp.check_output(cmd+profile+['--','--nocapture'],text=True).splitlines():
        if line.startswith('P '):
            *inputs,total=map(int,line[2:].split())
            key=tuple(inputs)
            print(line,expected[key])
            assert expected[key]==total
            seen.add(key)
    assert seen==expected.keys()
    print(profile,len(seen),'matches, misplaced tree value changes',bad,'of 96 totals')
