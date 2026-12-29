#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""Static target validation + execution of independently compiled Rust only."""
import csv, hashlib, io, json, random, subprocess, tempfile
from pathlib import Path
from capstone import Cs, CS_ARCH_X86, CS_MODE_64
from elftools.elf.elffile import ELFFile
P=Path(__file__).resolve().parent
R=json.loads((P/'records.json').read_text(encoding="utf-8"))
def sha(b): return hashlib.sha256(b).hexdigest()
def run(args,**kw): return subprocess.check_output(args,text=True,**kw)
def target_path():
    if (P/'target.bin').exists(): return P/'target.bin'
    for parent in P.parents:
        path=parent/'artifacts/node/115/hl-node'
        if path.is_file(): return path
    raise FileNotFoundError('authenticated #115 artifact required')
def facts(body):
    ins={i.address:(i.mnemonic,i.op_str) for i in Cs(CS_ARCH_X86,CS_MODE_64).disasm(body,R['start'])}
    expected={
        0x3d4a211:('mov','rax, qword ptr [rsi + 8]'),
        0x3d4a215:('mov','rbx, qword ptr [rsi + 0x10]'),
        0x3d4a23a:('mov','edx, 2'),
        0x3d4a354:('je','0x3d4a4bb'),
        0x3d4a365:('je','0x3d4a4bb'),
        0x3d4a385:('je','0x3d4a4bb'),
        0x3d4a390:('cmp','r13, r14'),
        0x3d4a393:('ja','0x3d4a4bb'),
        0x3d4a3ad:('test','eax, eax'),
        0x3d4a3af:('jne','0x3d4a4bb'),
        0x3d4a3b5:('cmp','r14, rbx'),
        0x3d4a3b8:('jb','0x3d4a340'),
        0x3d4a3ba:('lea','rax, [rbx + 0x34]'),
        0x3d4a3c1:('jne','0x3d4a340'),
        0x3d4a3c7:('mov','eax, dword ptr [rbp + rbx + 0x10]'),
        0x3d4a3cf:('movups','xmm0, xmmword ptr [rbp + rbx]'),
        0x3d4a3d9:('mov','rax, qword ptr [rbp + rbx + 0x14]'),
        0x3d4a3e6:('mov','r14, qword ptr [rbp + rbx + 0x1c]'),
        0x3d4a3eb:('mov','r12, qword ptr [rbp + rbx + 0x24]'),
        0x3d4a3f0:('mov','rbp, qword ptr [rbp + rbx + 0x2c]'),
        0x3d4a400:('je','0x3d4a340'),
        0x3d4a420:('je','0x3d4a340'),
        0x3d4a436:('call','0x3d48180'),
        0x3d4a43b:('bswap','rbp'),0x3d4a43e:('bswap','r12'),
        0x3d4a441:('bswap','r14'),0x3d4a44c:('bswap','rax'),
        0x3d4a2ec:('lea','rcx, [r14 + r14*2]'),
        0x3d4a2f0:('shl','rcx, 5'),
    }
    for a,v in expected.items(): assert ins.get(a)==v,(hex(a),ins.get(a),v)
    # No discriminator-dependent exit between decode and row push.
    region=[(a,m) for a,(m,_) in ins.items() if 0x3d4a43b<=a<0x3d4a49b]
    assert not any(m.startswith('j') or m=='call' for a,m in region)
    return expected

def oracle(base,query,key,flags,present):
    if not flags[0] or not flags[1] or key is None: return 'stop'
    prefix=base+query
    if len(prefix)>len(key) or key[:len(prefix)]!=prefix: return 'stop'
    if len(key)<len(base) or len(key)!=len(base)+52:return 'skip'
    if not flags[2] or not present:return 'skip'
    raw=key[len(base):]
    words=[int.from_bytes(raw[i:i+8],'little') for i in (20,28,36,44)]
    words=[int.from_bytes(w.to_bytes(8,'little'),'big') for w in words[::-1]]
    return 'row '+raw[:20].hex()+''.join(f' {w:016x}' for w in words)
def fixtures():
    rng=random.Random(1135805);cases=[]
    for n in [0,1,2,7,20,31,52,63]:
        base=rng.randbytes(n);tail=bytes(range(52));key=base+tail
        for qn in [0,1,19,20,21,31,32,51,52,53]:
            query=(tail+b'X')[:qn]
            for size in range(n+56):
                k=(key+b'xyz')[:size]
                for flags,present in [((1,1,1),1),((0,1,1),1),((1,0,1),1),((1,1,0),1),((1,1,1),0)]:cases.append((base,query,k,flags,present))
        for pos in range(len(key)):
            k=bytearray(key);k[pos]^=128;cases.append((base,tail[:20],bytes(k),(1,1,1),1))
        cases.append((base,b'',None,(1,1,1),1))
    for _ in range(2000):
        base=rng.randbytes(rng.randrange(16));tail=rng.randbytes(52);q=tail[:rng.randrange(53)]
        cases.append((base,q,base+tail,(1,1,1),1))
    return cases

def main():
    data=target_path().read_bytes();assert sha(data)==R['target_sha256']
    e=ELFFile(io.BytesIO(data))
    def read(a,n):
        for s in e.iter_sections():
            if s['sh_type']!='SHT_NOBITS' and s['sh_addr']<=a and a+n<=s['sh_addr']+s['sh_size']:
                o=s['sh_offset']+a-s['sh_addr'];return data[o:o+n]
        raise AssertionError(hex(a))
    body=read(R['start'],R['end']-R['start']);assert sha(body)==R['body_sha256'];assert body==bytes.fromhex((P/'target.hex').read_text(encoding="utf-8"))
    f=R['fde'];assert read(int(f['fde_va'],16),len(bytes.fromhex(f['raw'])))==bytes.fromhex(f['raw'])
    # Parse the actual selected FDE header independently: CIE augmentation is zR/zPLR;
    # the target PC encoding is signed pcrel32, and address_range is uint32.
    raw=bytes.fromhex(f['raw']);fdeva=int(f['fde_va'],16)
    assert fdeva+8+int.from_bytes(raw[8:12],'little',signed=True)==R['start']
    assert int.from_bytes(raw[12:16],'little')==len(body)
    ins=list(Cs(CS_ARCH_X86,CS_MODE_64).disasm(body,R['start']));assert sum(i.size for i in ins)==len(body)
    expected=facts(body);mutations=0
    for a in expected:
        inst=next(i for i in ins if i.address==a);b=bytearray(body);b[a-R['start']+inst.size-1]^=1
        try:facts(b)
        except AssertionError:mutations+=1
        else:raise AssertionError(('undetected fact mutation',hex(a)))
    rel={r['r_offset']:r for r in e.get_section_by_name('.rela.dyn').iter_relocations()};sym=e.get_section_by_name('.dynsym')
    for call in R['calls']:
        assert read(call['site'],len(bytes.fromhex(call['bytes'])))==bytes.fromhex(call['bytes'])
        if 'slot' in call:
            r=rel[call['slot']];assert r['r_info_type']==call['relocation_type']
            if 'destination' in call:assert r['r_addend']==call['destination']
            else:assert sym.get_symbol(r['r_info_sym']).name==call['symbol']
    cases=fixtures();encode=lambda b:b.hex() or '-'
    lines=[' '.join([encode(a),encode(b),'null' if k is None else encode(k),''.join(map(str,f)),str(p)]) for a,b,k,f,p in cases]
    expected_lines=[oracle(*c) for c in cases];feed='\n'.join(lines)+'\n'
    with tempfile.TemporaryDirectory(prefix='.replay-',dir=P) as t:
        t=Path(t);args=['rustc','+1.95.0','--edition=2021','-C','opt-level=3','-C','debuginfo=0','--remap-path-prefix',str(P)+'=/packet']
        run(args+[str(P/'candidate.rs'),'-o',str(t/'candidate')]);run(args+[str(P/'candidate.rs'),'-o',str(t/'candidate2')])
        assert (t/'candidate').read_bytes()==(t/'candidate2').read_bytes()
        actual=run([str(t/'candidate')],input=feed).splitlines();assert actual==expected_lines
        run(args+['--test',str(P/'candidate.rs'),'-o',str(t/'tests')]);print(run([str(t/'tests')]).strip())
        # Real Rust mutant builds demonstrate discriminating byte fixtures.
        source=(P/'candidate.rs').read_text(encoding="utf-8");controls={
            'tail-size':('wrapping_add(52)','wrapping_add(51)'),
            'endianness':('u64::from_be_bytes','u64::from_le_bytes'),
            'limb-order':('(3-i)*8','i*8'),
            'ignore-query':('prefix.extend_from_slice(query);','let _ = query;'),
            'skip-as-stop':('return Admission::Skip;','return Admission::Stop;'),
        };counts={}
        for name,(a,b) in controls.items():
            assert a in source;(t/'mutant.rs').write_text(source.replace(a,b), encoding="utf-8")
            run(args+['--crate-name','mutant',str(t/'mutant.rs'),'-o',str(t/'mutant')],stderr=subprocess.DEVNULL)
            result=subprocess.run([str(t/'mutant')],input=feed,text=True,capture_output=True)
            got=result.stdout.splitlines();differences=sum(a!=b for a,b in zip(got,expected_lines))
            counts[name]={'exit_code':result.returncode,'completed_lines':len(got),'disagreements':differences}
            if name=='tail-size':
                assert result.returncode==101 and 'range end index 52 out of range for slice of length 51' in result.stderr
            else:
                assert result.returncode==0 and len(got)==len(expected_lines) and differences>0
        # Compare complete generated admission symbol to complete target FDE honestly.
        run(args+['--emit=obj',str(P/'candidate.rs'),'-o',str(t/'candidate.o')])
        with (t/'candidate.o').open('rb') as f:
            obj=ELFFile(f);symbols=obj.get_section_by_name('.symtab');s=next(s for s in symbols.iter_symbols() if '5admit' in s.name)
            sec=obj.get_section(s['st_shndx']);compiled=sec.data()[s['st_value']:s['st_value']+s['st_size']]
            comparison={'target_bytes':len(body),'candidate_admission_bytes':len(compiled),'raw_equal':compiled==body,'candidate_body_sha256':sha(compiled),'normalization':'none; different scope/ABI; no match claimed'}
    print(json.dumps({'target_sha256':R['target_sha256'],'static_fact_mutations_rejected':mutations,'ffi_calls_bound':len(R['calls']),'offline_cases':len(cases),'outcomes':{x:sum(v.startswith(x) for v in actual) for x in ['row','stop','skip']},'rust_mutant_disagreements':counts,'comparison':comparison},indent=2,sort_keys=True))
if __name__=='__main__':main()
