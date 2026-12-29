#!/usr/bin/env python3
"""Static #115 comparator comparison; executes only authored Rust tests. MIT."""
import hashlib, importlib.util, io, json, struct, subprocess, sys
from pathlib import Path
import capstone
from capstone.x86 import X86_OP_IMM, X86_OP_MEM, X86_REG_RIP
from elftools.elf.elffile import ELFFile
HERE=Path(__file__).resolve().parent
ROOT=HERE.parents[2]
PIN='a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
START,END=0x26a7880,0x26a79d4
FIELDS=[(48,4,0x2e35350),(244,9,0x64dfb50),(260,4,0x2387b20),(271,4,0x2387b20)]
def need(ok,message):
    if not ok: raise RuntimeError(message)
def sha(b): return hashlib.sha256(b).hexdigest()
def run(args): subprocess.run(args,cwd=ROOT,check=True)
def load(name,path):
    spec=importlib.util.spec_from_file_location(name,path);m=importlib.util.module_from_spec(spec);spec.loader.exec_module(m);return m

def main():
    record=sys.argv[1:]==['--record']
    need(not sys.argv[1:] or record,'only optional author --record mode')
    work=ROOT/'work/w10-row-comparator';work.mkdir(parents=True,exist_ok=True)
    data=(ROOT/'artifacts/node/115/hl-node').read_bytes();need(sha(data)==PIN,'target digest')
    helper=load('image',ROOT/'research/work-items/RE-001-node115-registry-row-labels/verify.py')
    image=helper.Image(data);_,fdes=helper.eh_frame_records(data,image.sections)
    fde=next(f for f in fdes if f['start']==START);need(fde['end']==END,'complete target FDE')
    target=image.get(START,END-START)
    flags=['rustc','+1.95.0','--edition=2021','-C','opt-level=3','-C','overflow-checks=yes','-C','codegen-units=1']
    objects=[]
    for n in range(2):
        out=work/f'row{n}.o';run(flags+['--emit=obj',str(HERE/'probe.rs'),'-o',str(out)]);objects.append(out.read_bytes())
    need(objects[0]==objects[1],'two build objects identical')
    elf=ELFFile(io.BytesIO(objects[0]));symbols=list(elf.get_section_by_name('.symtab').iter_symbols())
    symbol=next(s for s in symbols if 'compare_history' in s.name)
    index=symbol['st_shndx'];source=elf.get_section(index).data()
    need(symbol['st_value']==0 and symbol['st_size']==len(source)==340,'complete source function')
    def rels(idx):
        rows=[]
        for sec in elf.iter_sections():
            if sec['sh_type']=='SHT_RELA' and sec['sh_info']==idx:
                for r in sec.iter_relocations():
                    sym=elf.get_section(sec['sh_link']).get_symbol(r['r_info_sym']);si=sym['st_shndx']
                    rows.append(dict(offset=r['r_offset'],type=r['r_info_type'],addend=r['r_addend'],symbol=sym.name,
                        section=elf.get_section(si).name if isinstance(si,int) else si,value=sym['st_value']))
        return rows
    relocations=rels(index);need(len(relocations)==4,'four real object relocation records')
    linked=bytearray(source);mask=set();dependencies=[]
    for r,(off,kind,dest) in zip(relocations,FIELDS):
        need((r['offset'],r['type'],r['addend'],r['value'])==(off,kind,-4,0),'relocation identity')
        need(source[off:off+4]==bytes(4),'unmodified compiler relocation field')
        if kind==9: need(r['symbol']=='memcmp','import symbol')
        elif off==48: need('L1Map' in r['section'] and '3cmp' in r['section'],'map specialization')
        else: need('Keys' in r['section'] and '4next' in r['section'],'key iterator binding')
        struct.pack_into('<i',linked,off,dest-4-START-off);mask.update(range(off,off+4));r['target']=hex(dest)
        if off in [48,260]:
            sec=elf.get_section_by_name(r['section']);sid=next(i for i,s in enumerate(elf.iter_sections()) if s.name==sec.name)
            sym=next(s for s in symbols if s['st_shndx']==sid and s['st_info']['type']=='STT_FUNC');body=sec.data()
            tf=next(f for f in fdes if f['start']==dest);tb=image.get(dest,tf['end']-dest)
            dependencies.append(dict(role='map' if off==48 else 'key-next',source_length=len(body),target_fde=tf,
                source_sha256=sha(body),target_sha256=sha(tb),raw_equal=body==tb,relocations=rels(sid)))
    need(bytes(linked)==target,'all 340 relocation-resolved bytes equal')
    need(all(source[i]==target[i] for i in range(340) if i not in mask),'all 324 non-relocation bytes equal')
    # Reject every single-byte corruption, including relocation fields, after linking.
    for i in range(340):
        bad=bytearray(linked);bad[i]^=1;need(bytes(bad)!=target,'corruption rejected')
    for off,kind,dest in FIELDS:
        bad=bytearray(linked);struct.pack_into('<i',bad,off,dest+1-4-START-off);need(bytes(bad)!=target,'wrong binding rejected')
    need(bytes(linked[:-1])!=target and bytes(linked)+b'\0'!=target,'extent controls')
    md=capstone.Cs(capstone.CS_ARCH_X86,capstone.CS_MODE_64);md.detail=True
    rows=list(md.disasm(target,START));need(sum(i.size for i in rows)==340,'complete decode')
    boundaries={i.address for i in rows};edges=[];calls=[]
    for i in rows:
        if i.mnemonic.startswith('j'):
            need(i.operands[0].type==X86_OP_IMM and i.operands[0].imm in boundaries,'local CFG target')
            edges.append([hex(i.address),i.mnemonic,hex(i.operands[0].imm)])
        if i.mnemonic=='call':calls.append([hex(i.address),i.op_str])
    need(calls==[['0x26a78af','0x2e35350'],['0x26a7983','0x2387b20'],['0x26a798e','0x2387b20'],['0x26a79a8','r12']],'complete call list')
    loadr=next(i for i in rows if i.address==0x26a7971)
    need(loadr.mnemonic=='mov' and loadr.op_str.startswith('r12,') and loadr.operands[1].mem.base==X86_REG_RIP and loadr.address+loadr.size+loadr.operands[1].mem.disp==0x64dfb50,'memcmp register provenance')
    rel=image.relocs()[0x64dfb50];need(rel[0]&0xffffffff==6,'GLOB_DAT import')
    dyn=next(s for s in image.sections if s['name']=='.dynsym');strings=next(s for s in image.sections if s['name']=='.dynstr')
    name=struct.unpack('<I',image.get(dyn['address']+(rel[0]>>32)*24,4))[0]
    need(image.get(strings['address']+name,7)==b'memcmp\0','target memcmp name')
    caller=next(f for f in fdes if f['start']==0x2af7150)
    cr=list(md.disasm(image.get(caller['start'],caller['end']-caller['start']),caller['start']))
    xrefs=[hex(i.address) for i in cr if i.mnemonic=='call' and i.operands[0].type==X86_OP_IMM and i.operands[0].imm==START]
    need(xrefs,'execution selector calls comparator')
    result=dict(target_sha256=PIN,target_fde=fde,source_symbol=symbol.name,source_sha256=sha(source),target_body_sha256=sha(target),
      two_build_equal=True,raw_equal_bytes=sum(a==b for a,b in zip(source,target)),length=340,
      outside_relocations_equal=324,relocation_resolved_equal=340,relocations=relocations,dependencies=dependencies,
      original_calls=calls,local_cfg_edges=edges,caller_fde=caller,caller_xrefs=xrefs,byte_corruptions_rejected=340,
      wrong_target_controls=4,extent_controls=2,capstone=capstone.__version__,
      reused_map_source_sha256=sha((HERE.parent/'RE-001-i3914-l1-map-eq-and-cmp-wave2/l1_map_eq_cmp.rs').read_bytes()))
    raw='\n'.join(f'{i.address:x}\t{i.bytes.hex()}\t{i.mnemonic} {i.op_str}'.rstrip() for i in rows)+'\n'
    for name,text in [('observations.json',json.dumps(result,indent=2)+'\n'),('original.tsv',raw),('rebuilt.hex',source.hex()+'\n')]:
        path=HERE/name
        if record: need(not path.exists(),'record never overwrites');path.write_text(text, encoding="utf-8")
        else: need(path.read_text(encoding="utf-8")==text,'retained '+name)
    # A semantic negative candidate: signed word ordering must not reproduce the body.
    wrong=(HERE/'probe.rs').read_text(encoding="utf-8").replace('left.word.cmp(&right.word)', '(left.word as i64).cmp(&(right.word as i64))')
    wrong=wrong.replace('../RE-001-i3914-l1-map-eq-and-cmp-wave2/l1_map_eq_cmp.rs', str(HERE.parent/'RE-001-i3914-l1-map-eq-and-cmp-wave2/l1_map_eq_cmp.rs'))
    wrong_path=work/'wrong_signed.rs';wrong_path.write_text(wrong, encoding="utf-8")
    run(flags+['--emit=obj',str(wrong_path),'-o',str(work/'wrong.o')])
    wrong_elf=ELFFile(io.BytesIO((work/'wrong.o').read_bytes()))
    ws=next(s for s in wrong_elf.get_section_by_name('.symtab').iter_symbols() if 'compare_history' in s.name)
    wb=wrong_elf.get_section(ws['st_shndx']).data()
    need(len(wb)!=340 or any(wb[i]!=source[i] for i in range(340) if i not in mask), 'signed semantic mutation rejected outside relocation fields')
    print('signed-word compiler mutation: rejected outside relocation fields')
    for opt in [0,3]:
        out=work/f'tests{opt}'
        run(['rustc','+1.95.0','--edition=2021','--test','-C',f'opt-level={opt}','-C','overflow-checks=yes',str(HERE/'probe.rs'),'-o',str(out)])
        run([str(out),'tests::','--test-threads=2'])
    print(json.dumps({k:result[k] for k in ['length','raw_equal_bytes','outside_relocations_equal','relocation_resolved_equal','byte_corruptions_rejected','caller_xrefs','dependencies']},indent=2))
if __name__=='__main__':main()
