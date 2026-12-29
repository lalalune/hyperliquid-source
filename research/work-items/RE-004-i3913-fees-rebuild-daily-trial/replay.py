#!/usr/bin/env python3
"""Static instruction interpretation versus independently compiled Rust. No target execution."""
import hashlib, importlib.util, json, math, pathlib, random, struct, subprocess, sys, tempfile
P = pathlib.Path(__file__).resolve().parent
R = P.parents[2]
sys.path.insert(0, str(R/'tools'))
import x86_115 as x
from capstone import Cs, CS_ARCH_X86, CS_MODE_64
spec = importlib.util.spec_from_file_location('selection_emu', R/'research/work-items/RE-004-node115-fee-tier-selection-115/selection_emu.py')
e = importlib.util.module_from_spec(spec); spec.loader.exec_module(e)
SHA = 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
START, END = 0x54c3d45, 0x54c3ee8
W = R/'work/worker28-round5/daily-trial'; W.mkdir(parents=True, exist_ok=True)
bits = x.to_bits

def cases():
    # Native packed-date bit patterns; deliberately include signed-order controls.
    ds = [(99,100),(100,100),(101,100),(0x80000001,0x7fffffff),(0x7fffffff,0x80000001),(100,0)]
    rates = [([4.,3.,2.,1.],[1.,1.,1.,1.]),([1.]*4,[2.]*4),([1.]*4,[1.]*4),
             ([1.,-0.,0.,-1.],[0.,0.,-0.,-2.]),([math.nan,2.,math.inf,-math.inf],[1.,1.,math.inf,-math.inf]),
             ([2.,math.nan,0.,-0.],[1.,math.nan,-0.,0.]),([math.inf]*4,[math.inf]*4)]
    tables = [([],0.), ([(10.,.25)],10.), ([(10.,.25)],9.),
              ([(0.,.1),(math.nan,.2),(10.,.5)],5.), ([(0.,.1),(10.,.5)],math.nan),
              ([(0.,math.nan)],1.), ([(0.,2.)],1.)]
    result=[]
    for today,end in ds:
        for base,req in rates:
            for stake,level in tables: result.append((today,end,base,req,level,stake))
    rng=random.Random(391328)
    choices=[-math.inf,-10.,-0.,0.,1e-300,.01,1.,10.,math.inf,math.nan]
    for _ in range(150):
        result.append((rng.choice([99,100,101]),100,[rng.choice(choices) for _ in range(4)],
                       [rng.choice(choices) for _ in range(4)],rng.choice([0.,1.,math.nan]),[(0.,rng.choice([0.,.25,.5,1.,math.nan]))]))
    return result

def interpret(image, case, patches=None):
    today,end,base,req,level,stake=case
    m=e.Machine(image,patches); mem=m.memory; mem.reset(0x1000)
    sp=x.STACK_TOP-0x1000; table=x.HEAP_BASE
    m.regs[x.RSP]=sp
    m.regs[x.RAX]=table; m.regs[x.RSI]=len(stake); m.regs[x.RCX]=len(stake)*16; m.regs[x.RDX]=table+len(stake)*16
    m.xmm[0]=bits(1.)
    for at,values in [(0,base[:2]),(0x30,base[2:]),(0x2a8,req)]: mem.put_bytes(sp+at,struct.pack('<'+'d'*len(values),*values))
    mem.write(sp+0x60,8,bits(level)); mem.write(sp+0x14,4,today); mem.write(sp+0x2e8,4,end); mem.write(sp+0x128,8,0)
    for i,row in enumerate(stake): mem.put_bytes(table+16*i,struct.pack('<2d',*row))
    pc=START
    for _ in range(1000):
        if pc==END: break
        assert START <= pc < END, hex(pc)
        row=e.decode_local(m.read_code,pc); m.seen.add(pc); pc=m.step(row)
    else: raise AssertionError('step limit')
    date=m.regs[x.R13]&0xffffffff
    result=[mem.read(sp+0x20,1),mem.read(sp+0x14,4),date]
    result += [mem.read(sp+at,8) for at in (0,8,0x30,0x38)]
    if date: result += [mem.read(sp+at,8) for at in (0x50,0x58,0x40,0x48,0x150,0x158,0x140,0x148)]
    return result,m.seen

def main():
    image=x.load_image(R/'artifacts/node/115/hl-node',SHA)
    assert image.exact_fde(0x54c2af0)==(0x54c2af0,0x54c4508)
    assert image.relative()[0x64e6a50]==0x3c18260
    assert image.blob[image.offset(0x4592b0):image.offset(0x4592b0)+8]==struct.pack('<d',1.)
    cs=Cs(CS_ARCH_X86,CS_MODE_64)
    ranges=[(0x54c2b11,0x54c2b15),(0x54c2c13,0x54c2c31),(0x54c3c84,0x54c3c9d),
            (START,END),(0x54c40b6,0x54c4122),(0x54c4264,0x54c42d0)]
    raw=''
    for a,b in ranges:
        buf=image.blob[image.offset(a):image.offset(a)+(b-a)]
        rows=list(cs.disasm(buf,a)); assert sum(i.size for i in rows)==b-a
        raw+=''.join(f'{i.address:#x} {i.bytes.hex()} {i.mnemonic} {i.op_str}'.rstrip()+'\n' for i in rows)
    (W/'observations.txt').write_text(raw, encoding="utf-8")
    if (P/'observations.txt').exists(): assert (P/'observations.txt').read_text(encoding="utf-8")==raw
    cc=cases(); native=[]; seen=set()
    for c in cc:
        result,visited=interpret(image,c); native.append(result); seen |= visited
    rows=list(cs.disasm(image.blob[image.offset(START):image.offset(END)],START))
    missing=[hex(i.address) for i in rows if i.address not in seen and i.mnemonic!='nop']
    assert not missing,missing
    controls=[(0x54c3e64,0x7e,0x7c,'inclusive end date'),(0x54c3e55,0x74,0x75,'benefit before expiry'),
              (0x54c3ddf+4,1,2,'positive rates only'),(0x54c3eaa+2,3,0,'NaN minimum blend')]
    detected=[]
    for at,old,new,label in controls:
        assert image.blob[image.offset(at)]==old,(hex(at),old)
        changed=False
        for c,expected in zip(cc,native):
            try: actual,_=interpret(image,c,{at:new})
            except (x.Halt,x.EvidenceError,AssertionError): changed=True; break
            if actual!=expected: changed=True; break
        assert changed,label
        detected.append(label)
    inputs=[]
    for today,end,base,req,level,stake in cc:
        v=[today,end]+list(map(bits,base+req+[level]+[v for row in stake for v in row]))
        inputs.append(' '.join(f'{n:x}' for n in v))
    outputs=[]
    for n in (1,2):
        target=pathlib.Path(tempfile.mkdtemp(prefix=f'build{n}-',dir=W))
        cmd=['cargo','build','--offline','--locked','-j','2','--manifest-path',str(R/'src/node115-fees/Cargo.toml'),'--target-dir',str(target)]
        run=subprocess.run(cmd,cwd=R,text=True,stdout=subprocess.PIPE,stderr=subprocess.STDOUT)
        (W/f'build{n}.log').write_text(run.stdout, encoding="utf-8"); assert run.returncode==0,run.stdout[-3000:]
        probe=W/f'probe{n}'
        subprocess.run(['rustc','--edition=2024','-C','opt-level=2',str(P/'probe.rs'),'--extern',f'node115_fees={target}/debug/libnode115_fees.rlib','-L',f'dependency={target}/debug/deps','-o',str(probe)],check=True,cwd=R)
        out=subprocess.run([str(probe)],input='\n'.join(inputs)+'\n',text=True,capture_output=True,check=True).stdout
        actual=[[int(v,16) for v in line.split()] for line in out.splitlines()]
        assert len(actual)==len(native)
        for i,(a,b) in enumerate(zip(actual,native)): assert a==b,(i,cc[i],a,b)
        outputs.append(out)
    assert outputs[0]==outputs[1]
    report={'target':SHA,'range':[hex(START),hex(END)],'fde':['0x54c2af0','0x54c4508'],
            'target_range_sha256':hashlib.sha256(image.blob[image.offset(START):image.offset(END)]).hexdigest(),
            'cases':len(cc),'instructions_visited':len(seen),'instructions_total':len(rows),
            'controls':detected,'two_fresh_build_outputs_equal':True,
            'output_sha256':hashlib.sha256(outputs[0].encode()).hexdigest(),
            'rustc':subprocess.check_output(['rustc','--version'],text=True).strip(),
            'raw_body_identity':'not measured; Rust behavior compared with static interpretation'}
    (W/'results.json').write_text(json.dumps(report,indent=2)+'\n', encoding="utf-8")
    if (P/'results.json').exists(): assert json.loads((P/'results.json').read_text(encoding="utf-8"))==report
    print(json.dumps(report,indent=2))
if __name__=='__main__': main()
