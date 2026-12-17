"""Static #115 map handoffs. Probe mask model, interpreted callers and hash."""
import contextlib, hashlib, io, runpy, subprocess as sp, sys
from pathlib import Path

assert __debug__
here = Path(__file__).resolve().parent
sys.path[:0] = ['tools', 'research/work-items/RE-014-u64-key-hash-115']
import token_decimal_scaling_115 as dec
import native
cpu = dec.cpu
with contextlib.redirect_stdout(io.StringIO()) as log:
    m = runpy.run_path(str(here.parent/'table-hash/replay.py'))
print('RE-004 #115 fees',m['digest'],m['cs'].__version__)
for cmd in ['rustc -V','cargo -V','python3 -V']:
    print(sp.check_output(cmd.split(),text=True).strip())
for f in ['src/spot_members.rs','tests/spot_members.rs','src/spot_index.rs','Cargo.lock']:
    print(f,hashlib.sha256((Path('src/node115-fees')/f).read_bytes()).hexdigest())
decode=m['decode']
route=decode(0xe4f88c,0x3bf61d0,0x3bf6514)
caller=decode(0x1243258,0x3c11570,0x3c118d7)
helper=decode(0xe50480,0x3c059f0,0x3c05be3)
decode(0xef36ec,0x469f430,0x469f80f)
small=decode(0xe6e37c,0x3ed2180,0x3ed2274)
large=decode(0xe6e3b8,0x3ed2280,0x3ed2374)
assert large[0x3ed2303].disp==152 and small[0x3ed21ff].disp==8
assert large[0x3ed22fd].operands[1].imm==5
assert large[0x3ed22f9].operands[1].mem.scale==4
assert large[0x3ed22cc].mnemonic=='pmovmskb'
assert helper[0x3c05ac4].disp==24 and helper[0x3c05af5].disp==56
code=route|caller|helper
image=cpu.Image(m['b'])
im=native.Image()
vectors=here.parents[1]/'RE-011-i3918-precompile-routing/spot-paired-price/vectors.py'
raw=sp.check_output(['python3',vectors])
print('paired vectors',hashlib.sha256(raw).hexdigest())
prices={int(v[0]):int(v[-1]) for line in raw.splitlines() if
        (v:=line.split())[1:7]==b'0 0 0 0 0 99999947'.split()}
assert prices=={0:0,1:26}

def probe(seed,mode,i,h):
    # Control mirror and negative bucket addressing expressed in logical lanes.
    step=(seed+i)%4
    pos=(h+8*step*(step+1))%64
    ctrl=[254]*64
    ctrl[pos]=255
    ctrl[(pos+1)%64]=ctrl[(pos+15)%64]=h>>57
    slots=[0]*64
    slots[(pos+15)%64]=0 if mode==2+i else 2 if mode==4+i or (i and mode in (6,8)) else 1
    where=h%64
    for stride in range(16,65,16):
        lanes=(ctrl*2)[where:where+16]
        mask=sum(1<<j for j,b in enumerate(lanes) if b==h>>57)
        while mask:
            j=(mask&-mask).bit_length()-1
            row=slots[(where+j)%64]
            if row!=0: # row 0 has a different key, 2 trips the bound
                return row
            mask&=mask-1
        if 255 in lanes:
            return 0
        where=(where+stride)%64
    raise AssertionError

def interpret(seed,mode,hashes):
    base,pairs,links,groups,tree=range(0x72200000,0x72700000,0x100000)
    vm=dec.Recorder(image)
    vm.setup({})
    dec.build_tokens(vm,dict(toks=[(0,0)]*3))
    put=vm.put_mem
    put(base+24,pairs)
    put(base+32,2)
    put(pairs,1)
    put(pairs+8,0)
    put(base+48,dec.TOKS)
    put(base+56,3)
    put(base+168,base+1024)
    put(base+176,int(mode==8))
    put(base+1032,9)
    put(base+1040,17)
    put(base+312,base+2048)
    put(base+320,1)
    put(base+2160,17)
    put(base+2096,9)
    put(base+528,tree if mode==6 else 0)
    put(base+536,0)
    put(tree+98,1,2)
    put(tree+8,1)
    count=1 if mode==7 else 2
    for off,ptr,extra,n in [(88,links,24,37),(232,groups,160,41)]:
        put(base+off+8,ptr+(2-count)*extra)
        put(base+off+16,count)
        put(base+off+56,seed+int(off==232))
        put(base+off+64,n)
    put(links+32,1)
    put(links+40,9)
    put(groups+312,9)
    a=1 if mode==1 else 2
    put(groups+184,a)
    put(groups+216,3-a)
    for k in [1,2]:
        at=dec.TOKS+344*k
        put(at+88,pairs+128+8*k)
        put(at+96,2 if k==2 and mode==9 else 1)
        put(pairs+128+8*k,k-1)
    vm.set_reg(cpu.RDI,base)
    vm.set_reg(cpu.RSI,1)
    vm.set_reg(cpu.RDX,123)
    vm.pc=min(route)
    for _ in range(500):
        pc=vm.pc
        if pc==0x3bf6406:
            assert [vm.get(r,64) for r in (cpu.RDI,cpu.RSI,cpu.RDX)]==[base,0,123]
            vm.pc=min(caller)
            continue
        if pc in (0x3bf64b0,0x3c1184d,0x3c05b58):
            return -2
        if pc==0x3c11730:
            # Compose the second helper on successful first helper, group 9.
            vm.set_reg(cpu.RDI,base+4096)
            vm.set_reg(cpu.RSI,base+88)
            vm.set_reg(cpu.RDX,9)
            vm.set_reg(cpu.RCX,0)
            vm.set_reg(cpu.R8,123)
            vm.set_reg(cpu.R9,dec.CTX)
            vm.pc=min(helper)
            continue
        if pc==0x3c05b5e:
            stack=vm.get(cpu.RSP,64)
            x,y=[vm.load(stack+j,8) for j in (88,96)]
            assert sorted([x,y])==[0,1]
            return prices[x]*199//100 if prices[x] else -2
        ins=code[pc]
        if ins.mnemonic=='call':
            dest=ins.operands[0].imm
            left,right,key=[vm.get(reg,64) for reg in (cpu.RDI,cpu.RSI,cpu.RDX)]
            vm.clobber()
            if dest==native.START:
                i=int(key==9)
                assert (left,right,key)==(seed+i,37+4*i,1+8*i)
                vm.set_reg(cpu.RAX,hashes[i])
            else:
                assert dest in (min(small),min(large))
                i=int(dest==min(large))
                assert (left,right,vm.load(key,8))==(base+88+144*i,hashes[i],1+8*i)
                row=probe(seed,mode,i,right)
                if row==2:
                    return -3
                vm.set_reg(cpu.RAX,row)
                vm.set_reg(cpu.RDX,row)
            vm.pc+=ins.size
        else:
            vm.step()
    raise AssertionError

expected={}
for seed in range(32):
    hashes=[native.evaluate(im,t)[0] for t in [(seed,37,1),(seed+1,41,9)]]
    for mode in range(10):
        expected[seed,mode]=hashes+[interpret(seed,mode,hashes)]
im.close()
for profile in [[],['--release']]:
    cmd='cargo test -q --offline --locked --manifest-path src/node115-fees/Cargo.toml --test spot_members through_quote'.split()
    seen=set()
    for line in sp.check_output(cmd+profile+['--','--nocapture'],text=True).splitlines():
        if line.startswith('M '):
            seed,mode,*result=map(int,line.split()[1:])
            assert result==expected[seed,mode],(line,expected[seed,mode])
            print(line,*expected[seed,mode])
            seen.add((seed,mode))
    assert len(seen)==320
    print(profile,'matches',len(seen))
assert all(expected[s,0]!=expected[s,1] for s in range(32))
print('reversed order mismatches 32/32')
