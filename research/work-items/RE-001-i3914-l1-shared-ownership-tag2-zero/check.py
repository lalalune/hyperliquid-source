#!/usr/bin/env python3
"""MIT. Static ELF checks and abstract CFG paths; never executes target bytes."""
import hashlib, io, itertools, json, pathlib, random, re, struct, subprocess, sys
import capstone
from elftools.elf.elffile import ELFFile
P=pathlib.Path(__file__).resolve().parent
ROOT=P.parents[2]
DIGEST='a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
TARGET=ROOT/'artifacts/node/115/hl-node'
START,END=0x2c32960,0x2c3323d
JUMPS=[0x2c3298b,0x2c32dc7,0x2c32cb4,0x2c32d7b,0x2c32be0]
SLOTS={0x2c32ceb:(0x64e7b50,0x3c3bf50),0x2c32d13:(0x64e78d0,0x3bf61d0),
       0x2c32d37:(0x64e71b8,0x434f790),0x2c3313f:(0x64df830,0x1680c10),
       0x2c32d75:(0x64df6a0,0x1680c30)}
# Complete reviewed straight-line blocks of tag 2, including ABI and branch tests.
SPANS=[(START,0x2c3298b),(0x2c32cb4,0x2c32d7b),(0x2c32e05,0x2c32e0d),
       (0x2c32e44,0x2c32e64),(0x2c330dc,0x2c33145)]
ANCHORS={
0x2c32977:('movzx','eax, sil'),0x2c32982:('movsxd','rax, dword ptr [rcx + rax*4]'),
0x2c32989:('jmp','rax'),0x2c32cb4:('cmp','dword ptr [r15 + 0x80], 1'),
0x2c32cbc:('jne','0x2c32e05'),0x2c32cc2:('mov','r12, qword ptr [r15 + 0x88]'),
0x2c32cc9:('lea','rdi, [r15 + 0xd88]'),0x2c32ce6:('mov','edx, 1'),
0x2c32cf1:('xor','ebx, ebx'),0x2c32cf3:('test','al, 1'),0x2c32cf5:('cmovne','rbx, rdx'),
0x2c32cf9:('test','r12, r12'),0x2c32cfc:('je','0x2c32e44'),
0x2c32d02:('lea','rdi, [r15 + 0x80]'),0x2c32d09:('lea','rdx, [r15 + 0x3ad8]'),
0x2c32d10:('mov','rsi, r12'),0x2c32d19:('test','rax, rax'),0x2c32d1c:('je','0x2c32e05'),
0x2c32d22:('lea','r8, [r15 + 0x90]'),0x2c32d29:('xor','r14d, r14d'),
0x2c32d2c:('mov','rdi, rbx'),0x2c32d2f:('mov','rsi, r12'),0x2c32d32:('mov','rdx, rax'),
0x2c32d35:('xor','ecx, ecx'),0x2c32d3d:('test','al, 1'),0x2c32d3f:('cmovne','r14, rdx'),
0x2c32d43:('cmp','r12, 1'),0x2c32d47:('jne','0x2c330f1'),
0x2c32d4d:('test','r14, r14'),0x2c32d50:('jns','0x2c330dc'),
0x2c32e05:('xor','r14d, r14d'),0x2c32e44:('shr','rbx, 2'),
0x2c32e48:('movabs','rcx, 0x28f5c28f5c28f5c3'),0x2c32e55:('mul','rcx'),
0x2c32e58:('mov','r14, rdx'),0x2c32e5b:('shr','r14, 2'),
0x2c330dc:('mov','rax, r14'),0x2c33108:('cmp','qword ptr [rax + rcx + 0x40], 4'),
0x2c33101:('imul','rcx, r12, 0x158'),0x2c3310e:('jne','0x2c33125'),
0x2c3311f:('je','0x2c32d4d'),0x2c33125:('movabs','rax, 0x2386f26fc10000'),
0x2c3312f:('cmp','r14, rax'),0x2c33132:('cmovae','r14, rax'),
0x2c33136:('jmp','0x2c330dc'),0x2c33117:('mov','eax, dword ptr [rax]'),
0x2c33113:('mov','rax, qword ptr [rax + 0x38]'),
0x2c33119:('cmp','eax, dword ptr [rip - 0x27d920f]'),
0x2c330f1:('cmp','r12, qword ptr [r15 + 0xb8]'),0x2c330f8:('jae','0x2c33138'),
0x2c330fa:('mov','rax, qword ptr [r15 + 0xb0]')}
def facts(ins):
    for a,w in ANCHORS.items():
        i=ins.get(a);assert i is not None and (i.mnemonic,i.op_str)==w,(hex(a),w,None if i is None else (i.mnemonic,i.op_str))
def main():
    raw=TARGET.read_bytes();assert hashlib.sha256(raw).hexdigest()==DIGEST
    e=ELFFile(io.BytesIO(raw));sections=list(e.iter_sections())
    def read(a,n):
        s=next(s for s in sections if s['sh_type']!='SHT_NOBITS' and s['sh_addr']<=a and a+n<=s['sh_addr']+s['sh_size'])
        off=a-s['sh_addr']+s['sh_offset'];return raw[off:off+n],off
    md=capstone.Cs(capstone.CS_ARCH_X86,capstone.CS_MODE_64);md.detail=True
    body,off=read(START,END-START);ins={i.address:i for i in md.disasm(body,START)}
    assert sum(i.size for i in ins.values())==len(body);facts(ins)
    frames=subprocess.check_output(['readelf','--debug-dump=frames',str(TARGET)],text=True)
    fdes={(int(a,16),int(b,16)) for a,b in re.findall(r'FDE .*?pc=([0-9a-f]+)\.\.([0-9a-f]+)',frames)}
    assert (START,END) in fdes
    assert (0x24e5f90,0x24e61af) in fdes
    callback,coff=read(0x24e5f90,0x21f)
    caller={i.address:i for i in md.disasm(callback,0x24e5f90)}
    for a,w in {0x24e6054:('mov','esi, 2'),0x24e605c:('call','0x2c32960'),0x24e6061:('test','rax, rax'),0x24e6064:('jne','0x24e60c0')}.items():
        assert (caller[a].mnemonic,caller[a].op_str)==w
    assert (START+1,END) not in fdes and (START,END-1) not in fdes
    table,toff=read(0x60a778,20)
    def table_check(b):assert [0x60a778+x for x in struct.unpack('<5i',b)]==JUMPS
    table_check(table);assert all(a in ins for a in JUMPS)
    lea=ins[0x2c3297b];assert lea.address+lea.size+lea.operands[1].mem.disp==0x60a778
    rel={r['r_offset']:r for r in e.get_section_by_name('.rela.dyn').iter_relocations()}
    for a,(slot,target) in SLOTS.items():
        i=ins[a];assert i.mnemonic=='call' and i.address+i.size+i.operands[0].mem.disp==slot
        r=rel[slot];assert (r['r_info_type'],r['r_info_sym'],r['r_addend'])==(8,0,target)
    magic,moff=read(0x459f10,4)
    # Abstract branch walk: helper outcomes and metadata are explicit assumptions.
    # No memory dereference, target call, native instruction execution or emulator.
    def walk(c):
        mode,index,ltag,payload,rate,gtag,scaled,length,kind,match=c
        amount=payload if ltag&1 else 0
        value=scaled if gtag&1 else 0
        predicates={0x2c32cbc:mode!=1,0x2c32cfc:index==0,0x2c32d1c:rate==0,
          0x2c32d47:index!=1,0x2c32d50:value<1<<63,0x2c330f8:index>=length,
          0x2c3310e:kind!=4,0x2c3311f:bool(match)}
        pc=0x2c32cb4;calls=0;seen=set()
        while pc!=0x2c330dc:
            assert pc not in seen;seen.add(pc)
            if pc==0x2c32d56:return 'negative 0 '+str(calls|16),seen
            if pc==0x2c33138:return 'bounds 0 '+str(calls|8),seen
            if pc==0x2c32e05:value=0
            if pc==0x2c32e44:value=(((amount>>2)*0x28f5c28f5c28f5c3)>>64)>>2
            if pc==0x2c33132:value=0x2386f26fc10000 if value>=0x2386f26fc10000 else value
            i=ins[pc]
            if pc in (0x2c32ceb,0x2c32d13,0x2c32d37):calls|={0x2c32ceb:1,0x2c32d13:2,0x2c32d37:4}[pc]
            if i.mnemonic=='jmp':pc=int(i.op_str,16)
            elif i.mnemonic.startswith('j'):
                assert pc in predicates
                pc=int(i.op_str,16) if predicates[pc] else pc+i.size
            else:pc+=i.size
        return f'return {value} {calls}',seen
    vals=[0,1,99,100,101,10**16-1,10**16,10**16+1,(1<<63)-1,1<<63,(1<<64)-1]
    cases=[]
    for mode,index,ltag,rate,gtag,scaled,kind,match in itertools.product([0,1,2],[0,1,2,3],[0,1,2,3],[0,1],[0,1,2,3],vals,[3,4],[0,1]):
        cases.append((mode,index,ltag,101,rate,gtag,scaled,3,kind,match))
    # For n=floor(x/4), n<=2^62-1: reciprocal error cannot carry
    # even at remainder 24, proving floor(n/25) for the entire u64 domain.
    reciprocal=0x28f5c28f5c28f5c3
    error=25*reciprocal-(1<<66)
    assert error==11 and ((1<<62)-1)*error < (1<<66)
    rng=random.Random(3914)
    dividends=vals+list(range(1001))+[rng.getrandbits(64) for _ in range(4096)]
    cases += [(1,0,1,v,1,1,0,0,4,1) for v in dividends]
    cases += [(1,i,1,100,1,1,v,n,4,1) for i,n,v in itertools.product([1,2,(1<<64)-1],[0,1,2,(1<<64)-1],vals)]
    expected=[];visited=set()
    for c in cases:
        out,path=walk(c);expected.append(out);visited|=path
    # The Rust executable contains only independently authored model code.
    outdir=ROOT/'work/worker39-tag2';outdir.mkdir(exist_ok=True)
    rustc=subprocess.check_output(['rustc','--version'],text=True).strip();assert '1.95.0' in rustc
    for label,opt in [('debug','0'),('release','2')]:
        exe=outdir/label
        subprocess.run(['rustc','--edition=2021','-C',f'opt-level={opt}',str(P/'model.rs'),'-o',str(exe)],check=True)
        result=subprocess.run([str(exe)],input=''.join(' '.join(map(str,c))+'\n' for c in cases),text=True,capture_output=True,check=True)
        assert result.stdout.splitlines()==expected,label
    rejected=0
    for a in ANCHORS:
        b=bytearray(ins[a].bytes);b[-1]^=1;d=list(md.disasm(bytes(b),a));bad=dict(ins);bad[a]=d[0] if d else None
        try:facts(bad)
        except AssertionError:rejected+=1
        else:raise AssertionError(('mutation survived',hex(a)))
    for k in range(5):
        b=bytearray(table);b[4*k]^=1
        try:table_check(b)
        except AssertionError:rejected+=1
        else:raise AssertionError('table mutation survived')
    selected=[i for i in ins.values() if any(a<=i.address<b for a,b in SPANS)]
    excerpt='\n'.join(f'{i.address:#x} {i.bytes.hex():24} {i.mnemonic} {i.op_str}'.rstrip() for i in selected)+'\n'
    records={'target_sha256':DIGEST,'fde':[hex(START),hex(END)],'file_offset':hex(off),
      'body_sha256':hashlib.sha256(body).hexdigest(),'caller':{'fde':['0x24e5f90','0x24e61af'],'file_offset':hex(coff),'sha256':hashlib.sha256(callback).hexdigest(),'tag2_xref':[[hex(i.address),i.bytes.hex(),i.mnemonic,i.op_str] for i in caller.values() if 0x24e6054<=i.address<0x24e606a]},'jump_table':{'va':'0x60a778','offset':hex(toff),'bytes':table.hex(),'targets':list(map(hex,JUMPS))},
      'metadata_magic':{'va':'0x459f10','offset':hex(moff),'bytes':magic.hex(),'u32':int.from_bytes(magic,'little')},
      'slots':{hex(a):list(map(hex,p)) for a,p in SLOTS.items()},
      'reviewed_spans':[[hex(a),hex(b)] for a,b in SPANS],
      'observations_sha256':hashlib.sha256(excerpt.encode()).hexdigest(),
      'cases_sha256':hashlib.sha256(json.dumps(cases).encode()).hexdigest(),
      'division_proof':{'multiplier':hex(reciprocal),'error':error,'max_n':(1<<62)-1,'no_carry':((1<<62)-1)*error < (1<<66)},
      'cases':len(cases),'division_cases':len(dividends),'visited_instructions':len(visited),
      'result_sha256':hashlib.sha256(('\n'.join(expected)+'\n').encode()).hexdigest(),
      'corruption_controls':rejected,'boundary_controls':2}
    if '--write' in sys.argv:
        (P/'records.json').write_text(json.dumps(records,indent=2)+'\n', encoding="utf-8")
        (P/'observations.asm').write_text(excerpt, encoding="utf-8")
    else:
        assert records==json.loads((P/'records.json').read_text(encoding="utf-8"))
        assert (P/'observations.asm').read_text(encoding="utf-8")==excerpt
    print(json.dumps({k:records[k] for k in ['target_sha256','cases','division_cases','visited_instructions','corruption_controls','boundary_controls','result_sha256']}|{'result':'PASS','rustc':rustc,'capstone':capstone.__version__},sort_keys=True))
if __name__=='__main__':main()
