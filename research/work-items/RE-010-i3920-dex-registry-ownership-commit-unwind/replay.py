#!/usr/bin/env python3
"""MIT. Static slot-commit exception/ownership contracts; never executes target."""
import argparse, hashlib, json, struct, sys, subprocess, tempfile
from pathlib import Path
import capstone
HERE=Path(__file__).resolve().parent
ROOT=HERE.parents[2]
sys.path.insert(0,str(ROOT/'tools'))
from elf_index import sections
from fde_extents import fde_extents
SHA='a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
START,END=0x38b4550,0x38b46fd

def need(x,m):
    if not x: raise ValueError(m)

def derive(b,fs):
    ss=sections(b)
    def off(a):
        s=next(s for s in ss if s['type']!=8 and s['address']<=a<s['address']+s['size'])
        return s['offset']+a-s['address']
    f=next(f for f in fs if f['start']==START)
    need(f['end']==END and f['lsda']==0x2cfc08,'FDE/LSDA extent')
    raw=b[off(START):off(END)]
    md=capstone.Cs(capstone.CS_ARCH_X86,capstone.CS_MODE_64);md.detail=True
    ins={i.address:i for i in md.disasm(raw,START)}
    need(sum(i.size for i in ins.values())==END-START,'full decode')
    contracts={
      0x38b4564:('mov','rbx, qword ptr [rsi + 8]'),
      0x38b4568:('cmp','dword ptr [rsi], 1'),
      0x38b456b:('jne','0x38b4575'),
      0x38b4570:('jmp','0x38b4652'),
      0x38b4575:('mov','rbp, qword ptr [rsi + 0x10]'),
      0x38b4585:('mov','edx, 0x200'),
      0x38b4590:('lea','r12, [rbx + 0x200]'),
      0x38b459f:('mov','edx, 0x510'),
      0x38b45aa:('mov','r13, qword ptr [rsp + 0x258]'),
      0x38b45b2:('mov','r15, qword ptr [rbp + 8]'),
      0x38b45b6:('cmp','r13, qword ptr [r15 + 0x10]'),
      0x38b45ba:('jne','0x38b465e'),
      0x38b45d6:('cmp','r13, qword ptr [r15]'),
      0x38b45d9:('jne','0x38b45e4'),
      0x38b45e4:('imul','rdi, r13, 0x510'),
      0x38b45eb:('add','rdi, qword ptr [r15 + 8]'),
      0x38b45f7:('mov','edx, 0x510'),
      0x38b4602:('lea','rax, [r13 + 1]'),
      0x38b4606:('mov','qword ptr [r15 + 0x10], rax'),
      0x38b460a:('mov','r15, qword ptr [rbp]'),
      0x38b460e:('mov','r12, qword ptr [r15 + 0x10]'),
      0x38b4612:('cmp','r12, qword ptr [r15]'),
      0x38b4615:('jne','0x38b4620'),
      0x38b4623:('shl','rdi, 9'),
      0x38b4627:('add','rdi, qword ptr [r15 + 8]'),
      0x38b4630:('mov','edx, 0x200'),
      0x38b463b:('inc','r12'),
      0x38b463e:('mov','qword ptr [r15 + 0x10], r12'),
      0x38b4642:('mov','esi, 0x710'),
      0x38b4652:('mov','qword ptr [r14 + 8], r13'),
      0x38b4656:('mov','word ptr [r14], 0x1a2'),
      0x38b465e:('mov','word ptr [r14], 0x194'),
      0x38b4664:('lea','rdi, [rsp + 0x208]'),
      0x38b4671:('lea','rdi, [rsp + 8]'),
      0x38b468b:('mov','rax, r14'),
      0x38b46a0:('mov','r14, rax'),
      0x38b46a3:('lea','rdi, [rsp + 8]'),
      0x38b46ad:('jmp','0x38b46df'),
      0x38b46b5:('mov','r14, rax'),
      0x38b46b8:('lea','rdi, [rsp + 0x718]'),
      0x38b46c5:('jmp','0x38b46d5'),
      0x38b46cd:('mov','r14, rax'),
      0x38b46d0:('jmp','0x38b46df'),
      0x38b46d2:('mov','r14, rax'),
      0x38b46d5:('lea','rdi, [rsp + 8]'),
      0x38b46df:('mov','esi, 0x710'),
      0x38b46e4:('mov','rdi, rbx'),
      0x38b46e7:('xor','edx, edx'),
      0x38b46ef:('mov','rdi, r14'),
    }
    for a,c in contracts.items():
        need((ins[a].mnemonic,ins[a].op_str)==c,f'instruction {a:x}')
    rs=next(s for s in ss if s['name']=='.rela.dyn')
    rel={}
    for p in range(rs['offset'],rs['offset']+rs['size'],24):
        a,i,v=struct.unpack_from('<QQq',b,p);rel[a]=(i,v,p)
    edges=[]
    expected={0x64e6118:0x43bd1d0,0x64e60c8:0x43bc6e0,
              0x64df4a0:0x635de30,0x64df4c0:0x1680cab}
    for a,i in ins.items():
        if i.mnemonic not in ('call','mov') or not i.operands:continue
        o=i.operands[-1]
        if o.type!=capstone.x86.X86_OP_MEM or i.reg_name(o.mem.base)!='rip':continue
        slot=a+i.size+o.mem.disp
        need(slot in expected or slot==0x64df508,'unexpected indirect edge')
        info,v,p=rel[slot]
        if slot==0x64df508:
            need(info & 0xffffffff == 6,'copy relocation type')
            sy=next(s for s in ss if s['name']=='.dynsym');st=next(s for s in ss if s['name']=='.dynstr')
            nameoff=struct.unpack_from('<I',b,sy['offset']+(info>>32)*24)[0]
            n=st['offset']+nameoff;name=b[n:b.index(0,n)].decode()
            need(name=='memcpy','copy symbol')
            target=name
        else:
            need((info,v)==(8,expected[slot]),'relative callee')
            target=hex(v)
        edges.append(dict(site=hex(a),slot=hex(slot),target=target,relocation_file_offset=hex(p)))
    site_slots={int(e['site'],16):int(e['slot'],16) for e in edges}
    need(site_slots=={0x38b457e:0x64df508,0x38b45d0:0x64df508,0x38b45de:0x64e6118,
      0x38b45fc:0x64df508,0x38b461a:0x64e60c8,0x38b4635:0x64df508,
      0x38b464c:0x64df4a0,0x38b4685:0x64df4a0,0x38b46af:0x64df4c0,
      0x38b46c7:0x64df4c0,0x38b46e9:0x64df4a0,0x38b46f7:0x64df4c0},'edge site ownership')
    directs={a:i.operands[0].imm for a,i in ins.items() if i.mnemonic=='call' and i.operands[0].type==capstone.x86.X86_OP_IMM}
    need(directs=={0x38b466c:0x38fb820,0x38b4676:0x38f9d40,0x38b46a8:0x38f9d40,0x38b46c0:0x38fb820,0x38b46da:0x38f9d40,0x38b46f2:0x63f0a50},'direct cleanup edges')
    # Decode actual exception call-site tuples. No guessed linear fallthrough into landing pads.
    p=off(f['lsda']);begin=p
    def uleb():
        nonlocal p
        v=k=0
        while True:
            x=b[p];p+=1;v|=(x&127)<<k
            if x<128:return v
            k+=7;need(k<64,'uleb bound')
    need(b[p:p+2]==bytes.fromhex('ff9b'),'LSDA encodings');p+=2
    delta=uleb();type_end=p+delta
    need(b[p]==1,'call site encoding');p+=1
    size=uleb();cs_end=p+size;rows=[]
    while p<cs_end:
        a,n,l,t=uleb(),uleb(),uleb(),uleb()
        rows.append([START+a,START+a+n,START+l if l else 0,t])
    need(p==cs_end,'call-site boundary')
    want=[(0x38b4550,0x38b45db,0,0),(0x38b45db,0x38b45e4,0x38b46b5,0),
      (0x38b45e4,0x38b4617,0,0),(0x38b4617,0x38b4620,0x38b46a0,0),
      (0x38b4620,0x38b4664,0,0),(0x38b4664,0x38b4671,0x38b46d2,0),
      (0x38b4671,0x38b467b,0x38b46cd,0),(0x38b46a3,0x38b46ad,0x38b46af,1),
      (0x38b46b8,0x38b46c5,0x38b46c7,1),(0x38b46d5,0x38b46df,0x38b46f7,1),
      (0x38b46df,0x38b46fd,0,0)]
    need(rows==[list(r) for r in want],'exception routing')
    need(b[cs_end:type_end]==bytes.fromhex('7f00000000'),'action/type bytes')
    # CFG traces stop at resume; calls are recorded as boundaries, not executed.
    def trace(a):
        calls=[];seen=set()
        while a!=0x38b46f7:
            need(a not in seen,'cleanup loop');seen.add(a);i=ins[a]
            if i.mnemonic=='jmp':a=i.operands[0].imm;continue
            need(not i.mnemonic.startswith('j'),'unexpected cleanup branch')
            if i.mnemonic=='call':
                calls.append(a)
                if a==0x38b46f2:return calls
            if i.operands and i.operands[0].type==capstone.x86.X86_OP_MEM:
                need(not (i.operands[0].access & capstone.CS_AC_WRITE),'cleanup memory write')
            a+=i.size
        raise ValueError('unexpected termination path')
    traces={hex(a):[hex(v) for v in trace(a)] for a in (0x38b46b5,0x38b46a0,0x38b46d2,0x38b46cd)}
    need(trace(0x38b46b5)==[0x38b46c0,0x38b46da,0x38b46e9,0x38b46f2],'first growth cleanup')
    need(trace(0x38b46a0)==[0x38b46a8,0x38b46e9,0x38b46f2],'second growth cleanup')
    need(trace(0x38b46d2)==[0x38b46da,0x38b46e9,0x38b46f2],'mismatch ch-drop unwind')
    need(trace(0x38b46cd)==[0x38b46e9,0x38b46f2],'mismatch pd-drop unwind')
    records=dict(target_sha256=SHA,fde={k:hex(f[k]) for k in ('start','end','fde','cie','lsda')},
      file_offset=hex(off(START)),body_sha256=hashlib.sha256(raw).hexdigest(),
      lsda_raw=b[begin:type_end].hex(),call_sites=[[hex(a),hex(z),hex(l),t] for a,z,l,t in rows],
      edges=edges,direct_calls={hex(a):hex(v) for a,v in directs.items()},cleanup_traces=traces,
      instructions=len(ins))
    selected=sorted(set(contracts)|set(directs)|{int(e['site'],16) for e in edges})
    text='va\tbytes\tinstruction\n'+''.join(f'{a:#x}\t{ins[a].bytes.hex()}\t{ins[a].mnemonic} {ins[a].op_str}\n' for a in selected)
    return records,text,off

def main():
    ap=argparse.ArgumentParser();ap.add_argument('--write',action='store_true');args=ap.parse_args()
    b=(ROOT/'artifacts/node/115/hl-node').read_bytes();need(hashlib.sha256(b).hexdigest()==SHA,'target digest')
    _,fs,_=fde_extents(b);records,text,off=derive(b,fs)
    outputs={'observations.json':json.dumps(records,indent=2)+'\n','contracts.tsv':text}
    for name,value in outputs.items():
        if args.write:(HERE/name).write_text(value, encoding="utf-8")
        else:need((HERE/name).read_text(encoding="utf-8")==value,name+' drift')
    controls=0
    # Changes below the digest guard must fail the structural proof itself.
    for a in (0x38b456a,0x38b45b9,0x38b45ba,0x38b4609,0x38b460d,0x38b4626,
              0x38b46ad+1,0x38b46c0+1,0x2cfc08+12,0x38b45de+2):
        altered=bytearray(b);altered[off(a)]^=1
        try:derive(altered,fs)
        except (ValueError,KeyError,StopIteration):controls+=1
        else:raise ValueError(f'missed corruption {a:x}')
    changed=[dict(f) for f in fs];next(f for f in changed if f['start']==START)['end']-=1
    try:derive(b,changed)
    except ValueError:controls+=1
    else:raise ValueError('missed FDE mutation')
    altered=bytearray(b);altered[0]^=1;need(hashlib.sha256(altered).hexdigest()!=SHA,'digest control');controls+=1
    # Compile and run only independently authored Rust ownership fixtures.
    work=ROOT/'work';work.mkdir(exist_ok=True)
    with tempfile.TemporaryDirectory(prefix='dex-commit-unwind-',dir=work) as tmp:
        exe=Path(tmp)/'checks'
        subprocess.run(['rustc','--edition=2021','--test',str(HERE/'ownership.rs'),'-o',str(exe)],check=True)
        subprocess.run([str(exe),'--test-threads=1'],check=True)
    print(f'PASS: complete 429-byte FDE, 11 LSDA rows, 4 cleanup CFG traces, {controls} corruption controls')
    print('Static target inspection only; independent Rust fixtures are not captured-node execution or byte identity.')
if __name__=='__main__':main()
