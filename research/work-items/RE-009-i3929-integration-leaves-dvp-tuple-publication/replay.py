"""MIT. Static byte-origin propagation over explicit straight-line copy windows."""
import hashlib,json,sys,subprocess,importlib.util,struct
from pathlib import Path
import capstone
from capstone.x86 import X86_OP_REG,X86_OP_MEM,X86_OP_IMM
P=Path(__file__).resolve().parent; ROOT=P.parents[2]
sys.path.insert(0,str(ROOT/'tools'))
from freeze_snapshot_115 import read_va,relative_relocations,rip_target
from elf_index import unwind_index
from fde_extents import eh_frame_records
DIGEST='a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
COPY=[(0x1b46d84,0x1b46f6a),(0x1b46f73,0x1b46ffb),(0x1b47012,0x1b47019),(0x1b4702f,0x1b470a5),(0x1b466fd,0x1b4677e)]
RANGES=[(0x1b46542,0x1b46651),(0x1b466ee,0x1b467aa),(0x1b46d20,0x1b47019),(0x1b47019,0x1b470b4)]
md=capstone.Cs(capstone.CS_ARCH_X86,capstone.CS_MODE_64);md.detail=True

def origins(data, patch=None):
    # A static def-use map: uninterpreted input-byte identities, no scalar values,
    # branch evaluation, calls, target execution, allocation or target emulator.
    mem={i:[f'unknown:{i:x}'] for i in range(0x400)}
    for i in range(64):mem[0x1e0+i]=[f'payload:{i}']
    reg={'r13':[f'time:{i}' for i in range(4)]+['zero']*4,
         'r15':[f'time:{i}' for i in range(4,12)],'rax':['payload:56']+['unknown:rax']*7}
    ptr={'rsp':0}
    aliases={'ax':('rax',2),'eax':('rax',4),'al':('rax',1),'ecx':('rcx',4),'edx':('rdx',4),'esi':('rsi',4),'ebp':('rbp',4),'r13d':('r13',4)}
    def rn(o):
        n=md.reg_name(o.reg);return aliases.get(n,(n,o.size))[0]
    def addr(o):
        assert not o.mem.index
        return ptr[md.reg_name(o.mem.base)]+o.mem.disp
    def read(o):
        if o.type==X86_OP_REG:return reg[rn(o)][:o.size]
        assert o.type==X86_OP_MEM
        a=addr(o);return sum((mem[i] for i in range(a,a+o.size)),[])
    for a,b in COPY:
        raw=bytearray(read_va(data,a,b-a))
        if patch and a<=patch[0]<b:raw[patch[0]-a]=patch[1]
        for ins in md.disasm(raw,a):
            dst,src=ins.operands
            if ins.mnemonic=='lea':ptr[rn(dst)]=addr(src);continue
            assert ins.mnemonic in ('mov','movups','movaps','movzx'),(hex(ins.address),ins.mnemonic)
            value=read(src)
            if dst.type==X86_OP_REG:
                reg[rn(dst)]=value+['zero']*(max(8,dst.size)-len(value))
            else:
                a=addr(dst)
                for i,v in enumerate(value):mem[a+i]=[v]
    out=sum((mem[i] for i in range(0x220,0x268)),[])+reg['rbp'][:1]+sum((mem[i] for i in range(0x128,0x12f)),[])
    assert len(out)==80
    return out

def capture():
    data=(ROOT/'artifacts/node/115/hl-node').read_bytes();assert hashlib.sha256(data).hexdigest()==DIGEST
    sec,ix=unwind_index(data);_,fdes=eh_frame_records(data,sec);indexed={(f['start'],f['fde']) for f in ix}
    fdes=[f for f in fdes if (f['start'],f['fde']) in indexed]
    windows=[];lines=[]
    for a,b in RANGES:
        raw=read_va(data,a,b-a);ins=list(md.disasm(raw,a));assert sum(i.size for i in ins)==len(raw)
        f=next(f for f in fdes if f['start']<=a<b<=f['end'])
        windows.append(dict(va=hex(a),end=hex(b),fde=[hex(f['start']),hex(f['end'])],bytes=raw.hex()))
        lines.extend(f'{i.address:x}: {i.bytes.hex()} {i.mnemonic} {i.op_str}'.rstrip() for i in ins)
    calls={0x1b46d2b:0x269ee20,0x1b46d6f:0x1b18ec0}
    for a,b in calls.items():assert rip_target(data,a,b'\xe8',5)==b
    # Independently state the guarded append arithmetic and all final stores.
    expected={
      0x1b465b7:('lea','rdx, [rcx + 1]'),
      0x1b465bb:('mov','qword ptr [rsp + 0x120], rdx'),
      0x1b465c3:('add','rcx, qword ptr [rsp + 0x118]'),
      0x1b465ce:('cmp','rcx, rax'),
      0x1b465d1:('mov','edx, 0'),
      0x1b465d6:('cmovb','rax, rdx'),
      0x1b465da:('sub','rcx, rax'),
      0x1b465e5:('lea','rcx, [rcx + rcx*4]'),
      0x1b465e9:('shl','rcx, 4'),
      0x1b4660d:('movups','xmmword ptr [rax + rcx + 0x10], xmm1'),
      0x1b46612:('movups','xmmword ptr [rax + rcx + 0x20], xmm2'),
      0x1b46617:('movups','xmmword ptr [rax + rcx + 0x30], xmm3'),
      0x1b46624:('mov','qword ptr [rax + rcx + 0x40], rdx'),
      0x1b46629:('movups','xmmword ptr [rax + rcx], xmm0'),
      0x1b4662d:('mov','byte ptr [rax + rcx + 0x48], bpl'),
      0x1b46640:('mov','dword ptr [rax + rcx + 0x49], edx'),
      0x1b46644:('mov','dword ptr [rax + rcx + 0x4c], esi'),
      0x1b4678e:('cmp','rcx, rax'),
      0x1b46791:('jne','0x1b465b7'),
      0x1b46d7c:('cmp','al, 6'),
      0x1b46d7e:('je','0x1b47888'),
      0x1b46f6a:('cmp','ebp, 2'),
      0x1b46f6d:('jne','0x1b46ffd'),
      0x1b470a5:('cmp','bpl, 6'),
      0x1b470a9:('jne','0x1b466fd')}
    for a,wanted in expected.items():
        i=next(md.disasm(read_va(data,a,15),a));assert (i.mnemonic,i.op_str)==wanted,(hex(a),i.op_str)
    provenance=origins(data)
    record=dict(target_sha256=DIGEST,windows=windows,calls={hex(a):hex(b) for a,b in calls.items()},record_byte_origins=provenance)
    if '--capture' in sys.argv:
        (P/'native.json').write_text(json.dumps(record,indent=2)+'\n', encoding="utf-8");(P/'observations.txt').write_text('\n'.join(lines)+'\n', encoding="utf-8")
    else:
        assert record==json.loads((P/'native.json').read_text(encoding="utf-8"))
        assert '\n'.join(lines)+'\n'==(P/'observations.txt').read_text(encoding="utf-8")
    assert provenance[:12]==[f'time:{i}' for i in range(12)]
    assert provenance[12:16]==[f'payload:{i}' for i in range(4)]
    assert provenance[16:]==[f'payload:{i}' for i in range(64)]
    # Operand corruption changes the symbolic output, without running code.
    for address,value in [(0x1b46e54,0x61),(0x1b46e59,0x65),(0x1b46ffa,0x40)]:
        try: changed=origins(data,(address,value))!=provenance
        except (AssertionError,KeyError,ValueError): changed=True
        assert changed,hex(address)
    print('PASS 80 byte origins; 3 copy-operand corruption controls; 2 decoder calls; 4 FDE-contained ranges')
    # Recheck the existing root consumer independently of the new copy chain.
    dependency=ROOT/'research/work-items/RE-009-i3929-integration-leaves-dvp-event-kind'
    spec=importlib.util.spec_from_file_location('event_kind',dependency/'replay.py')
    m=importlib.util.module_from_spec(spec);spec.loader.exec_module(m)
    result=m.extract(data)
    assert result[0]==json.loads((dependency/'native.json').read_text(encoding="utf-8"))
    print('PASS existing event-kind/root consumer extraction (supporting evidence only)')
    return provenance
def check(provenance):
    cases=[]
    for cap in range(13):
        for head in range(cap+1):
            for count in range(cap+1):
                for tag in range(6):
                    time=bytes((i*19+tag)%256 for i in range(12))
                    payload=bytearray((i*37+tag)%256 for i in range(64));payload[56]=tag
                    cases.append((cap,head,count,time,bytes(payload)))
    # Each input byte, including padding and every copied word, gets a one-bit
    # perturbation. This is not a native invalid-value admission test.
    for i in range(76):
        t=bytearray(range(12));p=bytearray(range(64));p[56]=2
        if i<12:t[i]^=128
        else:p[i-12]^=128
        cases.append((3,2,1,bytes(t),bytes(p)))
    def expected(c):
        cap,head,count,t,p=c
        out=bytes((t if name=='time' else p)[int(i)] for name,i in (v.split(':') for v in provenance))
        if cap==0 or head>=cap or count>=cap:return 'refused|'+out.hex()
        index=(head+count)%cap
        stream=b''.join(struct.pack('<Q',((head+j)%cap)%6) for j in range(count))+struct.pack('<Q',p[56])
        return f'{index}:{count+1}|{out.hex()}|{stream.hex()}'
    wanted=[expected(c) for c in cases]
    inputs=''.join(f'{c} {h} {n} {t.hex()} {p.hex()}\n' for c,h,n,t,p in cases)
    w=ROOT/'work/w48/dvp-tuple';w.mkdir(parents=True,exist_ok=True)
    print(subprocess.check_output(['rustc','--version'],text=True).strip())
    for opt in [0,2]:
        exe=w/f'check-{opt}'
        subprocess.run(['rustc','--edition=2024','-C',f'opt-level={opt}',str(P/'check.rs'),'-o',str(exe)],check=True)
        got=subprocess.run([str(exe)],input=inputs,text=True,capture_output=True,check=True).stdout.splitlines()
        assert got==wanted
    source=(P/'project.rs').read_text(encoding="utf-8")
    mutants=[('payload-shift','record[16..80].copy_from_slice(payload);','record[15..79].copy_from_slice(payload);'),
             ('time-order','record[..12].copy_from_slice(time);','record[..12].copy_from_slice(time); record[..12].reverse();'),
             ('head-ignored','let sum = head + *count;','let sum = *count;'),
             ('wrap-fence','if sum < cap','if sum <= cap'),
             ('lost-padding','record[12..16].copy_from_slice(&payload[..4]);',''),
             ('event-shift','record\n}','record[72] = payload[55]; record\n}')]
    for name,old,new in mutants:
        assert old in source,name
        d=w/name;d.mkdir(exist_ok=True)
        (d/'project.rs').write_text(source.replace(old,new), encoding="utf-8");(d/'check.rs').write_text((P/'check.rs').read_text(encoding="utf-8"), encoding="utf-8")
        subprocess.run(['rustc','--edition=2024','-C','opt-level=2',str(d/'check.rs'),'-o',str(d/'check')],check=True)
        result=subprocess.run([str(d/'check')],input=inputs,text=True,capture_output=True)
        assert result.returncode or result.stdout.splitlines()!=wanted,name
        print(f'REJECT Rust mutant {name}')
    print(f'PASS {len(cases)} comparisons at each of opt-level 0 and 2; six compiled mutants rejected')
    print('Static target inspection only; synthetic fixtures; no native-code identity or whole-reader claim.')
if __name__=='__main__':
    for path,digest in json.loads((P/'dependencies.json').read_text(encoding="utf-8")).items():
        assert hashlib.sha256((ROOT/path).read_bytes()).hexdigest()==digest,path
    provenance=capture()
    check(provenance)
