#!/usr/bin/env python3
"""MIT. Root-relative, offline static comparison plus independently authored tests."""
import hashlib, json, struct, subprocess, sys, tempfile
from pathlib import Path
from io import BytesIO
import capstone
from elftools.elf.elffile import ELFFile
P=Path(__file__).resolve().parent
ROOT=P.parents[2]
sys.path.insert(0,str(ROOT/'tools'))
from bole_rate115 import load_image
SHA='a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
MD=capstone.Cs(capstone.CS_ARCH_X86,capstone.CS_MODE_64);MD.detail=True
BIND={'CALLBACK_TABLE':0x6401170,'ONCE_LOCATION':0x6401130,'TAKE_LOCATION':0x64011e8,'ID_LOCATION':0x6401258,'once':0x64df9f0,'allocate':0x64df480,'allocation_error':0x64df498,'taken':0x64df830,'construct':0x64e1078,'memcpy':0x64df508}
EXPECTED_RELS={0x6401188:0x15d8450,0x6401190:0x15d2ed0,0x64df9f0:0x5c87d50,0x64df480:0x6355830,0x64df498:0x141e264,0x64df830:0x1680c10,0x64e1078:0x154c700}
FDE={0x15d31c7:0x15d3214,0x15d2ed0:0x15d2fa4,0x15d8450:0x15d8524,0x150b310:0x150baaf}
LABELS=['entry','length','overflow','empty_test','allocate','copy','empty','publish','taken','oom']
TARGET=dict(zip([0,0x29,0x2e,0x39,0x3b,0x49,0x5d,0x63,0xb9,0xc6],LABELS))
SOURCE=dict(zip([0,0x29,0xc3,0x32,0x34,0x46,0x5a,0x60,0xb6,0xce],LABELS))
def sha(b):return hashlib.sha256(b).hexdigest()
def run(args):return subprocess.check_output(args,cwd=ROOT,text=True,stderr=subprocess.STDOUT)
def object_body(path,name):
    e=ELFFile(BytesIO(path.read_bytes()));syms=e.get_section_by_name('.symtab');sym=next(s for s in syms.iter_symbols() if s.name==name)
    sec=e.get_section(sym['st_shndx']);raw=sec.data();assert len(raw)==sym['st_size'] and sym['st_value']==0
    rel=e.get_section_by_name('.rela'+sec.name);rs={}
    for r in rel.iter_relocations():
        s=syms.get_symbol(r['r_info_sym']);n=s.name or e.get_section(s['st_shndx']).name
        hits=[k for k in BIND if k==n or k.upper()==k and k in n];assert len(hits)==1,(n,hits)
        assert r['r_addend']==-4 and r['r_info_type'] in (2,9)
        rs[r['r_offset']]={'name':hits[0],'type':r['r_info_type']}
    return raw,rs

def cfg(raw,base,labels,relocs=None):
    ins=list(MD.disasm(raw,base));assert sum(i.size for i in ins)==len(raw)
    starts=set(labels);assert starts <= {i.address-base for i in ins}
    result={};seen=set()
    for off,label in labels.items():
        end=min([s for s in starts if s>off]+[len(raw)])
        block=[i for i in ins if off<=i.address-base<end];out=[]
        for i in block:
            here=i.address-base;op=i.op_str
            if i.mnemonic.startswith('j'):
                dest=labels[i.operands[0].imm-base]
                fall=labels.get(here+i.size)
                if label=='length':
                    assert i.mnemonic in ('js','jns')
                    negative,positive=(dest,fall) if i.mnemonic=='js' else (fall,dest)
                    out.append(['negative',negative,positive])
                elif i.mnemonic=='jmp':out.append(['jmp',dest])
                else:out.append([i.mnemonic,dest,fall])
            else:
                rip=[o for o in i.operands if o.type==capstone.x86.X86_OP_MEM and o.mem.base==capstone.x86.X86_REG_RIP]
                if rip:
                    assert len(rip)==1 and i.disp_size==4
                    if relocs is not None:
                        at=here+i.disp_offset;seen.add(at);name=relocs[at]['name']
                        assert relocs[at]['type']==(9 if i.mnemonic=='call' else 2)
                    else:
                        addr=i.address+i.size+rip[0].mem.disp
                        names=[k for k,v in BIND.items() if v==addr];assert len(names)==1,hex(addr);name=names[0]
                    start=op.index('[');stop=op.index(']',start)
                    op=op[:start]+'['+name+']'+op[stop+1:]
                encoding=bytearray(i.bytes)
                if rip: encoding[i.disp_offset:i.disp_offset+4]=b'\x00'*4
                out.append([i.mnemonic,op,encoding.hex()])
        last=block[-1]
        if not last.mnemonic.startswith('j') and last.mnemonic!='ret':
            if label in ('overflow','taken','oom'):out.append(['noreturn'])
            else:out.append(['fallthrough',labels[end]])
        result[label]=out
    if relocs is not None:assert seen==set(relocs)
    return result

def main():
    work=ROOT/'work';work.mkdir(exist_ok=True);out=Path(tempfile.mkdtemp(prefix='i3906-lock-init-',dir=work))
    assert run(['rustc','--version']).startswith('rustc 1.95.0 '), 'requires pinned rustc 1.95.0'
    im=load_image(ROOT/'artifacts/node/115/hl-node',SHA);rel=im.relative()
    def read(a,n):return im.blob[im.offset(a):im.offset(a)+n]
    bodies={}
    for a,b in FDE.items():
        assert im.exact_fde(a)==(a,b)
        bodies[hex(a)]={'end':hex(b),'file_offset':hex(im.offset(a)),'sha256':sha(read(a,b-a))}
    for slot,dest in EXPECTED_RELS.items():assert rel[slot]==dest
    assert read(0x6401170,24)==struct.pack('<QQQ',0,8,8)
    for key,line,col in [('ONCE_LOCATION',219,20),('TAKE_LOCATION',219,49),('ID_LOCATION',35,29)]:
        expect='base/src/lazy_mutex.rs' if key=='ID_LOCATION' else 'library/std/src/sync/once.rs'
        assert im.location(BIND[key],rel)==(expect,line,col)
    call=next(MD.disasm(read(0x150b79a,5),0x150b79a));assert call.mnemonic=='call' and call.operands[0].imm==0x15d31c7
    assert read(0x5c87e44,3)==bytes.fromhex('ff5020')
    owner=next(MD.disasm(read(0x150b793,7),0x150b793))
    assert owner.mnemonic=='lea' and owner.op_str.startswith('rdi, ')
    assert owner.address+owner.size+owner.operands[1].mem.disp==0x64efed0
    # Verify dynamic memcpy symbol; no runtime address or implementation claim.
    elf=ELFFile(BytesIO(im.blob));dyn=elf.get_section_by_name('.dynsym')
    rr=next(r for r in elf.get_section_by_name('.rela.dyn').iter_relocations() if r['r_offset']==BIND['memcpy'])
    assert dyn.get_symbol(rr['r_info_sym']).name=='memcpy'
    outputs={};objects={}
    for opt,name in [('z','initialize'),('3','consume')]:
        for build in ['a','b']:
            obj=out/f'{name}-{build}.o'
            run(['rustc','--edition=2021','--crate-type=lib','--emit=obj','-C',f'opt-level={opt}','-C','panic=unwind','-C','codegen-units=1',str(P/'helper.rs'),'-o',str(obj)])
            raw,rs=object_body(obj,name)
            if build=='a':objects[name]=(raw,rs);outputs[name]=sha(obj.read_bytes())
            else:assert objects[name]==(raw,rs) and outputs[name]==sha(obj.read_bytes())
    src,rs=objects['initialize'];target=read(0x15d31c7,77);assert len(src)==77
    assert set(rs)=={0x34,0x3b,0x44}
    placed=bytearray(src)
    for at,r in rs.items():
        assert r['type']==(9 if r['name']=='once' else 2)
        placed[at:at+4]=struct.pack('<i',BIND[r['name']]-(0x15d31c7+at+4))
    assert placed==target
    # Comparison only: do not execute placed bytes or save a synthesized executable.
    source,cr=objects['consume'];assert len(source)==220
    canonical=cfg(source,0,SOURCE,cr)
    for address in [0x15d2ed0,0x15d8450]:
        actual=cfg(read(address,212),address,TARGET)
        assert canonical==actual,(canonical,actual)
    rejected=0
    for a,n,labels in [(0x15d2ed0,212,TARGET),(0x15d8450,212,TARGET)]:
        original=read(a,n)
        for j in range(n):
            mutant=bytearray(original);mutant[j]^=1
            try: same=cfg(bytes(mutant),a,labels)==canonical
            except (AssertionError,KeyError,ValueError,IndexError):same=False
            assert not same,(hex(a),j)
            rejected+=1
    for j in range(77):
        mutant=bytearray(target);mutant[j]^=1;assert mutant!=placed;rejected+=1
    # A source change to the final detection flag must fail the same full-CFG comparison.
    bad=out/'bad.rs';bad.write_text((P/'helper.rs').read_text(encoding="utf-8").replace('value.enabled = true','value.enabled = false'), encoding="utf-8")
    badobj=out/'bad.o';run(['rustc','--edition=2021','--crate-type=lib','--emit=obj','-C','opt-level=3',str(bad),'-o',str(badobj)])
    badraw,badrel=object_body(badobj,'consume')
    try: same=cfg(badraw,0,SOURCE,badrel)==canonical
    except (AssertionError,KeyError,ValueError,IndexError):same=False
    assert not same
    checks=out/'checks';run(['rustc','--edition=2021','--test','-C','opt-level=3',str(P/'tests.rs'),'-o',str(checks)])
    print(run([str(checks)]).strip())
    report={'target_sha256':SHA,'bodies':bodies,'initializer':{'target_bytes':77,'source_bytes':77,'raw_equal':sum(a==b for a,b in zip(src,target)),'bound_relocations':rs,'equal_after_binding':77},'callback':{'target_bytes':212,'source_bytes':220,'byte_identity':False,'complete_cfg_equal':True,'blocks':len(canonical),'instances':[hex(x) for x in [0x15d2ed0,0x15d8450]],'source_relocations':cr},'negative_controls':{'single_bit_target_mutations':rejected,'compiled_flag_mutant_rejected':True},'two_build_object_sha256':outputs,'rustc':run(['rustc','-Vv']).strip(),'capstone':capstone.__version__,'helpers':{hex(k):hex(v) for k,v in EXPECTED_RELS.items()}}
    (out/'result.json').write_text(json.dumps(report,indent=2)+'\n', encoding="utf-8")
    (out/'cfg.json').write_text(json.dumps(canonical,indent=2)+'\n', encoding="utf-8")
    dumps=[]
    for a,n in [(0x15d31c7,77),(0x15d2ed0,212),(0x15d8450,212),(0x150b78e,22)]:
        dumps.append(f'ELF VA {a:#x}, file offset {im.offset(a):#x}')
        dumps.extend(f'{i.address:08x} {i.bytes.hex():24s} {i.mnemonic} {i.op_str}'.rstrip() for i in MD.disasm(read(a,n),a))
    (out/'target-disassembly.txt').write_text('\n'.join(dumps)+'\n', encoding="utf-8")
    (out/'compiler-disassembly.txt').write_text(run(['objdump','-dr','-M','intel',str(out/'initialize-a.o'),str(out/'consume-a.o')]), encoding="utf-8")
    print(json.dumps(report,indent=2));print('OUTPUT',out.relative_to(ROOT))
if __name__=='__main__':main()
