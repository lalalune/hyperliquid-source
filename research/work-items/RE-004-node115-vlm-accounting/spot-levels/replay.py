"""Static instruction comparison of local and paired level reads."""
import contextlib, hashlib, io, runpy, subprocess as sp, sys
from pathlib import Path

assert __debug__
here=Path(__file__).resolve().parent
sys.path.insert(0,'tools')
import token_decimal_scaling_115 as dec
cpu=dec.cpu
with contextlib.redirect_stdout(io.StringIO()):
    m=runpy.run_path(str(here.parent/'table-hash/replay.py'))
print('RE-004 #115 fees',m['digest'],m['cs'].__version__)
for cmd in ['rustc -V','cargo -V','python3 -V']:
    print(sp.check_output(cmd.split(),text=True).strip())
for path in ['src/spot_levels.rs','tests/spot_levels.rs','Cargo.lock']:
    print(path,hashlib.sha256((Path('src/node115-fees')/path).read_bytes()).hexdigest())
decode=m['decode']
ordinary=decode(0xca6ed8+0x250480,0x46df360,0x46df5b8)
paired=decode(0xef36ec,0x469f430,0x469f80f)
tree=decode(0xca6ed8+0x56ceac,0x37c5dd0,0x37c5ff4)
assert m['b'][0x38d27a9-4096:0x38d27ae-4096].hex()=='e8b2cbe000'
image=cpu.Image(m['b'])

class Reader(dec.Recorder):
    def call(self,target,where):
        assert target==min(tree)
        cpu.Machine.call(self,target,where)

def interpret(left,right,pair,wrong=False):
    vm=Reader(image)
    vm.setup({})
    dec.build_tokens(vm,dict(toks=[]))
    put=vm.put_mem
    book,out=0x72200000,0x72300000
    for side,mode in enumerate((left,right)):
        addr=book+168+32*side
        ptr=0x72400000+side*0x100000
        key=[0,-19,37,-2**63,99999999][(left+right*2+side)%5] % 2**64
        if mode==0:
            header=(0,0,0,0)
        elif mode<=6:
            head=[0,0,3,4,5,7,2][mode]
            header=(4,ptr,0 if wrong else head,[0,1,4,2,3,1,2][mode])
            for j in range(4):
                put(ptr+136*j,key if j==head%4 else 12345)
        elif mode<=8:
            header=(2**63,ptr if mode==8 else 0,0,0)
        else:
            depth=mode-9
            header=(2**63,ptr,depth,[5,35,215][depth])
            for j in range(depth+1):
                node=ptr+j*4096
                put(node+0x5e2,5,2)
                put(node+0x588,key if j==depth else 9876)
                put(node+0x5e8,node+4096)
        for i,x in enumerate(header):
            put(addr+i*8,x)
    vm.set_reg(cpu.RDI,out)
    vm.set_reg(cpu.RSI,book+168)
    vm.pc=min(ordinary)
    if pair:
        vm.pc=0x469f493
        vm.set_reg(cpu.RBP,book)
        vm.set_reg(cpu.RAX,book)
        vm.set_reg(cpu.RCX,0)
        vm.set_reg(cpu.RDX,0)
        vm.set_reg(cpu.RBX,out)
        vm.set_reg(cpu.RSP,dec.STACK_TOP-160)
    for _ in range(500):
        if vm.pc==0x469f723:
            return vm.get(cpu.R13,64),vm.get(cpu.RBP,64)
        if vm.pc==0x46df5a7:
            return vm.read_mem(out,8),vm.read_mem(out+8,8)
        vm.step()
    raise AssertionError

expected={}
bad=0
for l in range(12):
    for r in range(12):
        result=interpret(l,r,False)
        assert result==interpret(l,r,True)
        expected[l,r]=result
        bad+=result!=interpret(l,r,False,True)
assert bad
for profile in [[],['--release']]:
    cmd='cargo test -q --offline --locked --manifest-path src/node115-fees/Cargo.toml --test spot_levels'.split()
    seen=set()
    for row in sp.check_output(cmd+profile+['--','--nocapture','--test-threads=1'],text=True).splitlines():
        if row.lstrip('.').startswith('L '):
            l,r,x,y=map(int,row.lstrip('.')[1:].split())
            print(l,r,x,y,*expected[l,r])
            assert (x,y)==expected[l,r]
            seen.add((l,r))
    assert seen==expected.keys()
    print(profile,len(seen),'matched both readers, head forced zero mismatches',bad)
