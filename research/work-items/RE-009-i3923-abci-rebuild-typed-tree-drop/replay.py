"""No-argument, offline concrete history destruction comparison; MIT."""
import hashlib, json, struct, subprocess, sys
from pathlib import Path
import capstone, elftools
HERE=Path(__file__).resolve().parent
ROOT=HERE.parents[2]
sys.path.insert(0,str(HERE.parent/'RE-009-node115-abci-round-outcome-map'))
import record as elf
FLAGS=[*elf.BASE,'-Ccodegen-units=4','-Clto=thin','--emit=obj']
STARTS={0x5248d30:'BTreeMap',0x51e06d0:'10dying_next17h'}
EXPECTED={0x5248d30:{119:0x51e06d0},0x51e06d0:{233:0x64df4a0,302:0x64df4a0,499:0x64df4a0,904:0x64df4a0,911:0x64a36e8,917:0x64df830,926:0x64a37a8,932:0x64df830}}
def sha(b):return hashlib.sha256(b).hexdigest()
def build(folder, flags=FLAGS):
    folder.mkdir(parents=True,exist_ok=True)
    text=(HERE/'probe.rs').read_text(encoding="utf-8").replace('../RE-009-node115-abci-history-split-off/',str(HERE.parent/'RE-009-node115-abci-history-split-off')+'/')
    (folder/'probe.rs').write_text(text, encoding="utf-8")
    subprocess.run([*flags,str(folder/'probe.rs'),'--out-dir',str(folder)],check=True)
    units=list(elf.functions(folder,'_ZN'))
    result={}
    for start,token in STARTS.items():
        found=[u for u in units if token in u[1] and ('dying_next' in u[1] or 'Drop$GT$4drop17h' in u[1])]
        assert len(found)==1,(token,len(found))
        result[start]=found[0]
    return result

def equivalent(a,b,fields):
    mask={i for f,_,_ in fields for i in range(f['offset'],f['offset']+4)}
    return len(a)==len(b) and all(x==y for i,(x,y) in enumerate(zip(a,b)) if i not in mask)
class Changed:
    def __init__(self,t,at):self.t=t;self.at=at
    def __getattr__(self,n):return getattr(self.t,n)
    def read(self,a,n):
        b=bytearray(self.t.read(a,n))
        if a<=self.at<a+n:b[self.at-a]^=1
        return bytes(b)

def main():
    out=ROOT/'work/abci-typed-tree-drop-replay';out.mkdir(parents=True,exist_ok=True)
    t=elf.Target();assert sha(t.data)=='a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
    builds=[build(out/name) for name in ('first','repeat')]
    records=[];raw=[];archive=b''
    for start,token in STARTS.items():
        obj,sym,body,fields=builds[0][start];other=builds[1][start]
        assert body==other[2] and fields==other[3]
        native=t.body(start);assert equivalent(body,native,fields),(hex(start),len(body),len(native))
        ins=t.disassemble(start,native);assert sum(i.size for i in ins)==len(native)
        boundaries={i.address for i in ins}
        for i in ins:
            if i.group(capstone.CS_GRP_JUMP):
                assert i.operands[0].type==capstone.x86_const.X86_OP_IMM
                assert i.operands[0].imm in boundaries
        edges=elf.operands(ins,start,start+len(native))
        assert {k:v for k,(_,v) in edges.items()}==EXPECTED[start]
        assert set(edges)=={f['offset'] for f,_,_ in fields}
        links=[]
        for f,s,place in fields:
            off=f['offset'];dest=EXPECTED[start][off];row={**f,'symbol':s.split('.llvm.')[0],'destination':hex(dest)}
            assert f['kind'] in (2,4,9) and f['width']==4 and f['addend']==-4
            if dest==0x51e06d0:
                assert s==builds[0][dest][1]
                row['same_build_complete_callee']=True
            elif f['kind']==2:
                row['location']=elf.constant(obj,*place,t,dest)
                for a in [dest+8,dest+16,dest+20,t.relative[dest]]:
                    try:elf.constant(obj,*place,Changed(t,a),dest)
                    except (AssertionError,ValueError):pass
                    else:raise AssertionError('accepted Location corruption')
                saved=t.relative[dest];t.relative[dest]=saved+1
                try:
                    try:elf.constant(obj,*place,t,dest)
                    except (AssertionError,ValueError):pass
                    else:raise AssertionError('accepted Location pointer corruption')
                finally:t.relative[dest]=saved
                row['constant_controls_rejected']=5
            else:
                name,pointee=('sdallocx',0x635de30) if dest==0x64df4a0 else ('unwrap_failed',0x1680c10)
                assert name in s and t.relative[dest]==pointee
                row['got_pointee']=hex(pointee)
                row['external_body_compared']=False
            links.append(row)
            raw.append(f'{edges[off][0].address:08x} {edges[off][0].bytes.hex()} {edges[off][0].mnemonic} {edges[off][0].op_str}')
            corrupt=bytearray(native);corrupt[off]^=1
            assert equivalent(body,corrupt,fields)
            assert elf.operands(t.disassemble(start,corrupt),start,start+len(native))[off][1]!=dest
        mask={i for f,_,_ in fields for i in range(f['offset'],f['offset']+4)}
        for i in range(len(native)):
            if i in mask:continue
            bad=bytearray(native);bad[i]^=1;assert not equivalent(body,bad,fields)
        assert not equivalent(body,native+b'\xcc',fields)
        sec=t.section(start)
        records.append({'start':hex(start),'fde':t.fdes[start],'file_offset':hex(sec['offset']+start-sec['address']),
            'symbol':sym.split('.llvm.')[0],'bytes':len(body),'compiler_offset':len(archive),
            'source_sha256':sha(body),'target_sha256':sha(native),'raw_equal_bytes':sum(a==b for a,b in zip(body,native)),
            'equal_non_relocation_bytes':len(body)-len(mask),'bindings':links,'byte_controls':len(body)-len(mask),
            'operand_controls':len(fields),'extent_control':True,'decoded_instructions':len(ins)})
        archive+=body
    # Reproduce and retain the previously observed typed-helper failure at eight CGUs.
    wrong=build(out/'eight-cgu',[x.replace('codegen-units=4','codegen-units=8') for x in FLAGS])
    bad=wrong[0x51e06d0]
    assert not equivalent(bad[2],t.body(0x51e06d0),bad[3])
    controls={'eight_cgu_helper_bytes':len(bad[2]),'eight_cgu_sha256':sha(bad[2]),'target_bytes':938,'rejected':True}
    callers=[]
    for start in (0x5a03fa0,0x5a046f0):
        for i,d in elf.operands(t.disassemble(start,t.body(start)),start,start+len(t.body(start))).values():
            if d==0x5248d30:
                callers.append({'caller_fde':t.fdes[start],'site':hex(i.address),'bytes':i.bytes.hex(),'destination':hex(d)})
                raw.append(f'{i.address:08x} {i.bytes.hex()} {i.mnemonic} {i.op_str}')
    assert len(callers)==2
    subprocess.run([*elf.BASE,'--test',str(HERE/'probe.rs'),'-o',str(out/'cases')],check=True)
    tests=subprocess.check_output([str(out/'cases'),'--nocapture','--test-threads=1'],text=True)
    print(tests);(out/'tests.txt').write_text(tests, encoding="utf-8")
    inputs=[HERE/'probe.rs',HERE/'cases.rs',HERE.parent/'RE-009-node115-abci-history-split-off/probe/alloc.rs']
    report={'target_sha256':sha(t.data),'compiler':subprocess.check_output(['rustc','+1.95.0','-Vv'],text=True),
        'flags':FLAGS,'capstone':capstone.__version__,'pyelftools':elftools.__version__,
        'source_inputs':{str(p.relative_to(ROOT)):sha(p.read_bytes()) for p in inputs},
        'records':records,'callers':callers,'negative_build':controls,'boundary_cases':672,
        'raw_equal_bodies':0,'relocation_equal_bodies':2,'full_identity':False}
    outputs={'comparison.json':(json.dumps(report,indent=2)+'\n').encode(),'compiler.bin':archive,
        'original-edges.txt':('\n'.join(raw)+'\n').encode()}
    for name,b in outputs.items():
        (out/name).write_bytes(b)
        if '--write' in sys.argv:(HERE/name).write_bytes(b)
        else:assert (HERE/name).read_bytes()==b,name
    print(json.dumps({'complete_bodies':2,'bytes':len(archive),'same_build_typed_edge':True,'boundary_cases':672,'full_identity':False}))
if __name__=='__main__':main()
