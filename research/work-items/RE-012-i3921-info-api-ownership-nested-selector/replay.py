#!/usr/bin/env python3
"""Static #115 selector proof; execute only independently authored Rust. MIT."""
import hashlib, io, json, subprocess, sys, tempfile
from pathlib import Path
import capstone
from elftools.elf.elffile import ELFFile
HERE=Path(__file__).resolve().parent
ROOT=HERE.parents[2]
sys.path.insert(0,str(ROOT/'tools'))
from fde_extents import eh_frame_records
SHA='a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
START,END=0x26994a0,0x269974b
MD=capstone.Cs(capstone.CS_ARCH_X86,capstone.CS_MODE_64);MD.detail=True
A={
0x26994a8:('mov','rcx, qword ptr [rsi + 0x18]'),
0x26994af:('neg','rdx'),0x26994b2:('jno','0x269958e'),
0x26994bf:('je','0x26996c4'),0x26994c5:('cmp','word ptr [rdx + 0x1c2], 0'),
0x26994cd:('jne','0x26994fa'),0x26994e3:('je','0x26996c4'),
0x26994e9:('mov','rdx, qword ptr [rdx + 0x1c8]'),0x26994fa:('add','rdx, 8'),
0x269950b:('cmp','rdi, rsi'),0x269951b:('je','0x26996c4'),
0x2699521:('cmp','word ptr [rcx + 0x2ca], 0'),0x2699529:('jne','0x269955a'),
0x2699543:('je','0x26996c4'),0x2699549:('mov','rcx, qword ptr [rcx + 0x2d0]'),
0x269956f:('test','rdx, rdx'),0x2699578:('mov','rdi, qword ptr [rcx + 0x18]'),
0x269957c:('mov','rcx, qword ptr [rcx + 0x10]'),
0x26995a0:('cmovae','rdx, rcx'),0x26995aa:('cmp','rdx, rdi'),0x26995ad:('jb','0x26995d2'),
0x26995c3:('shr','r9, 1'),0x26995c6:('add','rdx, r9'),0x26995c9:('sub','r8, r9'),
0x26995d0:('ja','0x26995c0'),0x26995d5:('jb','0x26995e7'),
0x26995f0:('cmovae','rdi, rcx'),0x26995f7:('lea','rdx, [rdx + rdx*4]'),0x26995fb:('shl','rdx, 3'),
0x269962f:('cmovae','rcx, rdi'),0x269963c:('jb','0x2699662'),
0x2699653:('shr','r10, 1'),0x2699656:('add','rcx, r10'),0x2699659:('sub','r9, r10'),
0x2699660:('ja','0x2699650'),0x2699665:('jae','0x26996c4'),0x2699678:('shl','rcx, 6'),
0x2699693:('je','0x26996d1'),0x269969e:('cmovae','rdi, rdx'),
0x26996ae:('sub','rdi, r9'),0x26996b1:('ja','0x26996d7'),
0x26996c4:('mov','qword ptr [rax], 0'),
0x26996db:('lea','rsi, [rsi + rsi*4]'),0x26996df:('lea','r8, [rcx + rsi*4]'),
0x26996e3:('lea','rdx, [rdx + rdx*4]'),0x26996e7:('lea','rdx, [rcx + rdx*4]'),
0x26996eb:('lea','rsi, [rdi + rdi*4]'),0x26996ef:('lea','rsi, [rcx + rsi*4]'),
0x26996f3:('mov','r9d, 2'),
0x26996f9:('mov','qword ptr [rsp + 8], r9'),0x26996fe:('mov','qword ptr [rsp + 0x10], r8'),
0x2699703:('mov','qword ptr [rsp + 0x18], rdx'),0x2699708:('mov','qword ptr [rsp + 0x20], rcx'),
0x269970d:('mov','qword ptr [rsp + 0x28], rsi'),0x2699712:('mov','qword ptr [rsp + 0x30], 0'),
0x269971b:('mov','qword ptr [rsp + 0x38], rdx'),0x2699720:('mov','qword ptr [rsp + 0x40], rcx'),
0x2699725:('mov','qword ptr [rsp + 0x48], rdi'),
0x269972a:('lea','rdi, [rax + 8]'),0x2699736:('call','0x22bdb00'),0x269973e:('mov','qword ptr [rbx], 1')}
def semantic(body):
    ins=list(MD.disasm(body,START));by={i.address:i for i in ins}
    assert sum(i.size for i in ins)==END-START
    for a,w in A.items(): assert (by[a].mnemonic,by[a].op_str)==w,hex(a)
    for i in ins:
        if i.group(capstone.CS_GRP_JUMP):assert i.operands[0].imm in by
    assert [i.address for i in ins if i.mnemonic=='call']==[0x2699736]
    assert [i.address for i in ins if i.mnemonic=='ret']==[0x26996d0,0x269974a]
    return ins

def main():
    blob=(ROOT/'artifacts/node/115/hl-node').read_bytes();assert hashlib.sha256(blob).hexdigest()==SHA
    elf=ELFFile(io.BytesIO(blob));cies,fdes=eh_frame_records(blob)
    def read(a,n):
        for s in elf.iter_segments():
            if s['p_type']=='PT_LOAD' and s['p_vaddr']<=a and a+n<=s['p_vaddr']+s['p_filesz']:
                o=a-s['p_vaddr']+s['p_offset'];return blob[o:o+n]
        raise AssertionError(hex(a))
    def owner(a):
        fs=[f for f in fdes if f['start']<=a<f['end']];assert len(fs)==1;return fs[0]
    f=owner(START);assert (f['start'],f['end'],f['lsda'])==(START,END,None)
    body=read(START,END-START);ins=semantic(body)
    mutated=[0x26994a8,0x26994c5,0x26994e9,0x26994fa,0x2699521,0x2699549,0x26995fb,0x2699678,0x26996f3,0x269972a,0x269973e]
    for a in mutated:
        b=bytearray(body);i=next(i for i in ins if i.address==a);b[a-START+i.size-1]^=1
        try:semantic(b)
        except (AssertionError,KeyError):pass
        else:raise AssertionError('mutation accepted '+hex(a))
    refs=[]
    for a,t in [(0x2360ef3,START),(0x2361223,START),(0x2699736,0x22bdb00)]:
        i=next(MD.disasm(read(a,5),a));assert i.mnemonic=='call' and i.operands[0].imm==t
        refs.append({'va':hex(a),'bytes':i.bytes.hex(),'target':hex(t),'owner':owner(a),'callee':owner(t)})
    # Collector witnesses tie the row stride to copied bytes and the allocated response.
    witnesses={0x22bdb95:('lea','rcx, [rax + 0x14]'),0x22bdbbb:('mov','ecx, dword ptr [rax + 0x10]'),
      0x22bdbc2:('movups','xmm0, xmmword ptr [rax]'),0x22bdc32:('mov','ecx, 0x14'),
      0x22bdc6e:('call','qword ptr [rip + 0x422180c]'),0x22bdca0:('movups','xmmword ptr [r13], xmm0'),
      0x22bde63:('mov','edi, 0xe8')}
    extra=[]
    for a,w in witnesses.items():
        i=next(MD.disasm(read(a,15),a));assert (i.mnemonic,i.op_str)==w
        extra.append({'va':hex(a),'bytes':i.bytes.hex(),'instruction':i.mnemonic+' '+i.op_str})
    rs=[r for r in elf.get_section_by_name('.rela.dyn').iter_relocations() if r['r_offset']==0x64df480]
    assert len(rs)==1
    r=rs[0];assert r['r_info_type']==8 and r['r_addend']==0x6355830
    relocation={'slot':'0x64df480','type':r['r_info_type'],'addend':r['r_addend']}
    if r['r_info_sym']:
        relocation['symbol']=elf.get_section_by_name('.dynsym').get_symbol(r['r_info_sym']).name
    data={'target_sha256':SHA,'fde':f,'cie':cies[f['cie']],'body_sha256':hashlib.sha256(body).hexdigest(),
      'instructions':len(ins),'semantic_anchors':len(A),'direct_edges':refs,'collector_witnesses':extra,
      'collector_allocation_slot':relocation,'mutations_rejected':[hex(a) for a in mutated],
      'branches':[{'va':hex(i.address),'condition':i.mnemonic,'target':hex(i.operands[0].imm)} for i in ins if i.group(capstone.CS_GRP_JUMP)]}
    def record(name,value):
        if '--record' in sys.argv:(HERE/name).write_text(value, encoding="utf-8")
        else:assert (HERE/name).read_text(encoding="utf-8")==value,name
    record('observations.json',json.dumps(data,indent=2)+'\n')
    record('raw.txt','\n'.join(f'{i.address:08x} {i.bytes.hex():28s} {i.mnemonic} {i.op_str}'.rstrip() for i in ins)+'\n')
    print(f'Target {SHA}; FDE {START:#x}..{END:#x}: {len(body)} bytes / {len(ins)} instructions; {len(A)} anchors; {len(mutated)} mutations rejected')
    rust=['rustc','+1.95.0'];print(subprocess.check_output(rust+['--version'],text=True).strip())
    work=ROOT/'work/worker41-selector';work.mkdir(parents=True,exist_ok=True)
    with tempfile.TemporaryDirectory(dir=work) as temp:
        tmp=Path(temp);objects=[]
        for n in [1,2]:
            sd=tmp/f'checkout{n}';sd.mkdir();(sd/'model.rs').write_bytes((HERE/'model.rs').read_bytes());obj=sd/'model.o'
            subprocess.run(rust+['--edition=2024','--crate-name','nested_selector','--crate-type=lib','-C','opt-level=3','--emit=obj','--remap-path-prefix',str(sd)+'=/evidence',str(sd/'model.rs'),'-o',str(obj)],check=True)
            objects.append(obj.read_bytes())
        assert objects[0]==objects[1]
        se=ELFFile(io.BytesIO(objects[0]));s=next(s for s in se.get_section_by_name('.symtab').iter_symbols() if s.name=='nested_selector')
        sb=se.get_section(s['st_shndx']).data()[s['st_value']:s['st_value']+s['st_size']]
        relocations=[]
        for sec in se.iter_sections():
            if sec['sh_type']=='SHT_RELA' and sec['sh_info']==s['st_shndx']:
                symbols=se.get_section(sec['sh_link'])
                for r in sec.iter_relocations():relocations.append({'offset':r['r_offset'],'type':r['r_info_type'],'symbol':symbols.get_symbol(r['r_info_sym']).name,'addend':r['r_addend']})
        assert any(r['symbol']=='collect_rows' for r in relocations)
        comparison={'source_size':len(sb),'target_size':len(body),'source_sha256':hashlib.sha256(sb).hexdigest(),
          'target_sha256':hashlib.sha256(body).hexdigest(),'classification':'extent-mismatch' if len(sb)!=len(body) else 'unequal',
          'raw_equal':sb==body,'masks':[],'two_builds_equal':True,'distinct_source_directories':True,'source_relocations':relocations}
        record('comparison.json',json.dumps(comparison,indent=2)+'\n')
        record('source-disassembly.txt','\n'.join(f'{i.address:04x} {i.bytes.hex():28s} {i.mnemonic} {i.op_str}'.rstrip() for i in MD.disasm(sb,0))+'\n')
        exe=tmp/'tests';subprocess.run(rust+['--edition=2024','--test',str(HERE/'model.rs'),'-o',str(exe)],check=True)
        subprocess.run([str(exe),'--test-threads=1'],check=True)
        source=(HERE/'model.rs').read_text(encoding="utf-8")
        mutants=[('len - 1','0','pivot_exhaustive'),('distance < len','false','pivot_exhaustive'),
                 ('count - available)','count - available + 1)','ring_slices_exhaustive'),
                 ('out.write(1)','out.write(2)','selector_layout_and_ownership')]
        for n,(old,new,test) in enumerate(mutants):
            assert old in source;path=tmp/f'mutant{n}.rs';path.write_text(source.replace(old,new), encoding="utf-8");ex=tmp/f'mutant{n}'
            subprocess.run(rust+['--edition=2024','--test',str(path),'-o',str(ex)],check=True,capture_output=True)
            result=subprocess.run([str(ex),test,'--test-threads=1'],capture_output=True,timeout=30)
            assert result.returncode==101,(n,result.returncode)
        print('3 Rust tests passed; 4 semantic mutants rejected with exit 101; collector is explicitly stubbed')
        print(f'Two fresh objects identical; complete source symbol {len(sb)} bytes / target {len(body)}; no masks, no identity claim')
    print('Static target inspection only; original node never executed')
if __name__=='__main__':main()
