#!/usr/bin/env python3
"""Read-only #115 inspection; build/run only independent Rust. MIT."""
import hashlib, io, json, subprocess, sys, tempfile
from pathlib import Path
import capstone
from elftools.elf.elffile import ELFFile
HERE=Path(__file__).resolve().parent
ROOT=HERE.parents[2]
sys.path.insert(0,str(ROOT/'tools'))
from fde_extents import eh_frame_records
SHA='a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
START,END=0x238c6d0,0x238c8fa
MD=capstone.Cs(capstone.CS_ARCH_X86,capstone.CS_MODE_64);MD.detail=True
# Data/control anchors cover every logical block, including both unrolled loops.
A={
0x238c6d1:('mov','rax, qword ptr [rdi + 0x40]'),0x238c6d8:('je','0x238c713'),
0x238c6da:('dec','rax'),0x238c6dd:('mov','qword ptr [rdi + 0x40], rax'),
0x238c6e1:('cmp','dword ptr [rdi], 1'),0x238c6e4:('jne','0x238c8eb'),
0x238c6ea:('mov','rax, qword ptr [rdi + 8]'),0x238c6f1:('je','0x238c717'),
0x238c6f3:('mov','rsi, qword ptr [rdi + 0x10]'),0x238c6f7:('mov','rdx, qword ptr [rdi + 0x18]'),
0x238c6fb:('movzx','ecx, word ptr [rax + 0xd1a]'),0x238c702:('cmp','rdx, rcx'),
0x238c705:('jae','0x238c7d0'),0x238c713:('xor','eax, eax'),
0x238c71b:('mov','rax, qword ptr [rdi + 0x10]'),0x238c71f:('mov','rdx, qword ptr [rdi + 0x18]'),
0x238c726:('je','0x238c79e'),0x238c72b:('and','rsi, 7'),
0x238c72f:('je','0x238c8ca'),0x238c740:('mov','rax, qword ptr [rax + 0xd20]'),
0x238c747:('inc','r8'),0x238c74a:('cmp','rsi, r8'),0x238c74d:('jne','0x238c740'),
0x238c752:('sub','rsi, r8'),0x238c755:('cmp','rdx, 8'),0x238c759:('jb','0x238c79e'),
0x238c798:('add','rsi, -8'),0x238c79c:('jne','0x238c760'),
0x238c79e:('mov','qword ptr [rdi], 1'),0x238c7a5:('mov','qword ptr [rdi + 8], rax'),
0x238c7ac:('movups','xmmword ptr [rcx], xmm0'),0x238c7af:('xor','edx, edx'),0x238c7b1:('xor','esi, esi'),
0x238c7b3:('movzx','ecx, word ptr [rax + 0xd1a]'),0x238c7bd:('jb','0x238c70b'),
0x238c7d0:('mov','rcx, qword ptr [rax + 0xd10]'),0x238c7da:('je','0x238c8dc'),
0x238c7e0:('inc','rsi'),0x238c7e3:('movzx','edx, word ptr [rax + 0xd18]'),
0x238c7ea:('mov','rax, rcx'),0x238c7ed:('cmp','dx, word ptr [rcx + 0xd1a]'),0x238c7f4:('jae','0x238c7d0'),
0x238c7f9:('je','0x238c842'),0x238c7fb:('lea','rax, [rcx + rdx*8]'),
0x238c7ff:('add','rax, 0xd28'),0x238c808:('and','r9, 7'),0x238c80c:('je','0x238c84b'),
0x238c820:('mov','r8, qword ptr [rax]'),0x238c823:('lea','rax, [r8 + 0xd20]'),
0x238c82a:('inc','r10'),0x238c82d:('cmp','r9, r10'),0x238c830:('jne','0x238c820'),
0x238c835:('sub','r9, r10'),0x238c838:('cmp','rsi, 8'),0x238c83c:('jae','0x238c854'),
0x238c83e:('xor','esi, esi'),0x238c842:('lea','rsi, [rdx + 1]'),0x238c846:('mov','r8, rcx'),
0x238c84e:('cmp','rsi, 8'),0x238c852:('jb','0x238c83e'),0x238c854:('xor','esi, esi'),
0x238c860:('mov','rax, qword ptr [rax]'),0x238c88d:('mov','r8, qword ptr [rax + 0xd20]'),
0x238c894:('lea','rax, [r8 + 0xd20]'),0x238c89b:('add','r9, -8'),0x238c89f:('jne','0x238c860'),
0x238c8a1:('imul','rax, rdx, 0xb0'),0x238c8a8:('add','rax, rcx'),0x238c8ab:('add','rax, 0x580'),
0x238c8b1:('shl','rdx, 7'),0x238c8b5:('add','rdx, rcx'),
0x238c8b8:('mov','qword ptr [rdi + 8], r8'),0x238c8bc:('mov','qword ptr [rdi + 0x10], 0'),
0x238c8c4:('mov','qword ptr [rdi + 0x18], rsi'),0x238c8cd:('cmp','rdx, 8'),
0x238c8d1:('jae','0x238c760'),0x238c8d7:('jmp','0x238c79e'),0x238c8e9:('ud2',''),0x238c8f8:('ud2','')}
for a in range(0x238c760,0x238c798,7):A[a]=('mov','rax, qword ptr [rax + 0xd20]')
for a in range(0x238c863,0x238c88d,7):A[a]=('mov','rax, qword ptr [rax + 0xd20]')
def semantic(body):
    ins=list(MD.disasm(body,START));by={i.address:i for i in ins}
    assert sum(i.size for i in ins)==END-START
    for a,w in A.items():assert (by[a].mnemonic,by[a].op_str)==w,hex(a)
    for i in ins:
        if i.group(capstone.CS_GRP_JUMP):assert i.operands[0].imm in by
    assert [i.address for i in ins if i.mnemonic=='call']==[0x238c8e3,0x238c8f2]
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
    f=owner(START);assert f['start']==START and f['end']==END
    body=read(START,END-START);ins=semantic(body)
    mutations=[0x238c6d1,0x238c6e1,0x238c6dd,0x238c740,0x238c7e3,0x238c7ff,0x238c8a1,0x238c8ab,0x238c8b1,0x238c8bc]
    for a in mutations:
        changed=bytearray(body);changed[a-START+next(i.size for i in ins if i.address==a)-1]^=1
        try:semantic(changed)
        except (AssertionError,KeyError):pass
        else:raise AssertionError('accepted mutation '+hex(a))
    refs=[]
    for a,target in [(0x2360e19,START),(0x2361155,START),(0x26670c7,0x2360db0)]:
        i=next(MD.disasm(read(a,5),a));assert i.mnemonic=='call' and i.operands[0].imm==target
        refs.append({'va':hex(a),'bytes':i.bytes.hex(),'target':hex(target),'fde':owner(a)})
    # Both caller continuations test RAX, retain RDX and branch on the empty key.
    anchors={0x2360e1e:('mov','rsi, rax'),0x2360e21:('mov','rbx, rdx'),0x2360e24:('test','rsi, rsi'),
      0x236115a:('mov','rbx, rdx'),0x236115d:('test','rax, rax')}
    caller=[]
    for a,w in anchors.items():
        i=next(MD.disasm(read(a,15),a));assert (i.mnemonic,i.op_str)==w
        caller.append({'va':hex(a),'bytes':i.bytes.hex(),'instruction':i.mnemonic+' '+i.op_str})
    relas=elf.get_section_by_name('.rela.dyn'); deps=[]
    for i in ins:
        if i.mnemonic=='call':
            slot=i.address+i.size+i.disp
            rs=[r for r in relas.iter_relocations() if r['r_offset']==slot];assert len(rs)==1
            r=rs[0];assert r['r_info_type']==8
            deps.append({'call':hex(i.address),'slot':hex(slot),'type':8,'target':hex(r['r_addend']),'callee_fde':owner(r['r_addend'])})
    assert deps[0]['target']==deps[1]['target']
    records={'target_sha256':SHA,'fde':f,'cie':cies[f['cie']],'body_sha256':hashlib.sha256(body).hexdigest(),
      'instructions':len(ins),'anchors':len(A),'direct_xrefs':refs,'caller_return_anchors':caller,'dependencies':deps,
      'branches':[{'va':hex(i.address),'condition':i.mnemonic,'target':hex(i.operands[0].imm)} for i in ins if i.group(capstone.CS_GRP_JUMP)],
      'mutations':[hex(a) for a in mutations]}
    raw='\n'.join(f'{i.address:08x} {i.bytes.hex():28s} {i.mnemonic} {i.op_str}'.rstrip() for i in ins)+'\n'
    def record(name,value):
        if '--record' in sys.argv:(HERE/name).write_text(value, encoding="utf-8")
        else:assert (HERE/name).read_text(encoding="utf-8")==value,name
    record('observations.json',json.dumps(records,indent=2)+'\n');record('raw.txt',raw)
    print(f'Target {SHA}; complete FDE {START:#x}..{END:#x}: {len(body)} bytes, {len(ins)} instructions')
    print(f'{len(A)} semantic anchors, 3 direct xrefs, 5 caller return anchors; 10 instruction mutations rejected')
    rust=['rustc','+1.95.0'];print(subprocess.check_output(rust+['--version'],text=True).strip())
    work=ROOT/'work/worker41-round8';work.mkdir(parents=True,exist_ok=True)
    with tempfile.TemporaryDirectory(prefix='vote-tree-',dir=work) as temporary:
        tmp=Path(temporary);objects=[]
        for n in [1,2]:
            source_dir=HERE if n==1 else tmp/'different-checkout'/HERE.name
            if n==2:
                source_dir.mkdir(parents=True)
                (source_dir/'model.rs').write_bytes((HERE/'model.rs').read_bytes())
            obj=tmp/f'model{n}.o'
            subprocess.run(rust+['--edition=2024','--crate-name','vote_tree','--crate-type=lib','-C','opt-level=3','--emit=obj','--remap-path-prefix',str(source_dir)+'=/evidence',str(source_dir/'model.rs'),'-o',str(obj)],check=True)
            objects.append(obj.read_bytes())
        assert objects[0]==objects[1]
        se=ELFFile(io.BytesIO(objects[0]));ss=[s for s in se.get_section_by_name('.symtab').iter_symbols() if s.name=='vote_tree_next'];assert len(ss)==1
        s=ss[0];sb=se.get_section(s['st_shndx']).data()[s['st_value']:s['st_value']+s['st_size']]
        relocations=[]
        for sec in se.iter_sections():
            if sec['sh_type']=='SHT_RELA' and sec['sh_info']==s['st_shndx']:
                table=se.get_section(sec['sh_link'])
                for r in sec.iter_relocations():relocations.append({'offset':r['r_offset'],'type':r['r_info_type'],'symbol':table.get_symbol(r['r_info_sym']).name,'addend':r['r_addend']})
        comp={'target_size':len(body),'target_sha256':hashlib.sha256(body).hexdigest(),'source_size':len(sb),
          'source_sha256':hashlib.sha256(sb).hexdigest(),'source_relocations':relocations,'two_fresh_builds_equal':True,'distinct_source_directories':True,'source_path_remap':'/evidence',
          'raw_equal':body==sb,'masks':[],'classification':'extent-mismatch' if len(body)!=len(sb) else 'unequal' if body!=sb else 'raw-equal'}
        record('comparison.json',json.dumps(comp,indent=2)+'\n')
        record('source-disassembly.txt','\n'.join(f'{i.address:04x} {i.bytes.hex():28s} {i.mnemonic} {i.op_str}'.rstrip() for i in MD.disasm(sb,0))+'\n')
        print(f'Two fresh builds equal; complete source {len(sb)} bytes / target {len(body)}; raw_equal={sb==body}; no masks')
        exe=tmp/'tests';subprocess.run(rust+['--edition=2024','--test',str(HERE/'model.rs'),'-o',str(exe)],check=True)
        subprocess.run([str(exe),'--test-threads=1'],check=True)
        source=(HERE/'model.rs').read_text(encoding="utf-8")
        mutants=[('cursor.0[8] -= 1;','cursor.0[8] -= 0;'),
          ('index = (*node).parent_index as usize;','index = 0;'),
          ('(*node).children[index + 1]','(*node).children[index]'),
          ('(node, index + 1)','(node, index)'),
          ('for _ in 0..index','for _ in 1..index'),
          ('cursor.0[2] = 0;','cursor.0[2] = 1;')]
        for n,(old,new) in enumerate(mutants):
            assert old in source;path=tmp/f'mutant{n}.rs';path.write_text(source.replace(old,new), encoding="utf-8");ex=tmp/f'mutant{n}'
            subprocess.run(rust+['--edition=2024','--test',str(path),'-o',str(ex)],check=True,capture_output=True)
            r=subprocess.run([str(ex),'--test-threads=1'],capture_output=True,timeout=30)
            # A crash is never accepted as a useful semantic negative control.
            assert r.returncode==101,(n,r.returncode)
        print('6 Rust tests passed: 216 lazy-depth/leaf cases, 9 branching trees, 17 deep two-sided trees, 12 active frontiers; layout, empty and invalid-state controls')
        print('6 freshly built Rust mutations rejected by test assertions (exit 101); target never executed')
if __name__=='__main__':main()
