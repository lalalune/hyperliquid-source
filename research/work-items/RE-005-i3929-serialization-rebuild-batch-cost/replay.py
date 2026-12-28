#!/usr/bin/env python3
"""Offline replay; execute only independently compiled Rust fixtures. MIT."""
from pathlib import Path
import hashlib, io, json, subprocess, tempfile, struct, sys
from elftools.elf.elffile import ELFFile
from elftools.dwarf.callframe import FDE
from capstone import Cs, CS_ARCH_X86, CS_MODE_64, CS_GRP_JUMP
from capstone.x86 import X86_OP_IMM, X86_OP_MEM, X86_REG_RIP
P=Path(__file__).resolve().parent
TARGET=Path('artifacts/node/115/hl-node')
SHA='a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
START,END=0x5861e30,0x5861ec5
FLAGS=['--edition=2021','-Copt-level=3','-Coverflow-checks=yes','-Csymbol-mangling-version=v0']
def digest(b): return hashlib.sha256(b).hexdigest()
def run(args,**kw): return subprocess.run(list(map(str,args)),check=True,text=True,capture_output=True,**kw)
def object_data(path):
    e=ELFFile(io.BytesIO(path.read_bytes()))
    body=e.get_section_by_name('.text.batch_cost').data()
    def relocs(name):
        sec=e.get_section_by_name(name); sym=e.get_section(sec['sh_link']); result=[]
        for r in sec.iter_relocations():
            s=sym.get_symbol(r['r_info_sym']); n=s.name or e.get_section(s['st_shndx']).name
            result.append(dict(offset=r['r_offset'],type=r['r_info_type'],symbol=n,addend=r['r_addend']))
        return result
    return body,relocs('.rela.text.batch_cost'),relocs('.rela.rodata.batch_cost')
def main():
    write='--record' in sys.argv
    if not write:
        for line in (P/'MANIFEST.sha256').read_text(encoding="utf-8").splitlines():
            h,n=line.split('  ',1); assert digest((P/n).read_bytes())==h,n
    raw=TARGET.read_bytes(); assert digest(raw)==SHA
    e=ELFFile(io.BytesIO(raw))
    def read(va,n):
        for s in e.iter_segments():
            if s['p_type']=='PT_LOAD' and s['p_vaddr']<=va and va+n<=s['p_vaddr']+s['p_filesz']:
                o=s['p_offset']+va-s['p_vaddr']; return raw[o:o+n]
        raise AssertionError(hex(va))
    fdes={f['initial_location']:f for f in e.get_dwarf_info().EH_CFI_entries() if isinstance(f,FDE)}
    def fde(va):
        f=fdes[va]; n=f['address_range']; return dict(start=va,end=va+n,fde_offset=f.offset,body_sha256=digest(read(va,n)))
    assert fde(START)['end']==END
    target=read(START,END-START)
    md=Cs(CS_ARCH_X86,CS_MODE_64);md.detail=True
    ins=list(md.disasm(target,START)); assert sum(i.size for i in ins)==149
    edges=[]
    for i in ins:
        if i.group(CS_GRP_JUMP) and i.operands[0].type==X86_OP_IMM:
            d=i.operands[0].imm; assert d in {j.address for j in ins};edges.append([i.address,d])
    table=[0x935e20+x for x in struct.unpack('<8i',read(0x935e20,32))]
    assert table==[START+x for x in [91,91,91,110,91,135,91,100]]
    calls=[(i.address,i.operands[0].imm) for i in ins if i.mnemonic=='call' and i.operands[0].type==X86_OP_IMM]
    assert calls==[(START+49,0x5b569b0),(START+135,0x57e1970)]
    rip=[(i.address,i.address+i.size+o.mem.disp) for i in ins for o in i.operands if o.type==X86_OP_MEM and o.mem.base==X86_REG_RIP]
    assert rip==[(START+75,0x935e20),(START+120,0x64df4a0)]
    slot=[]
    for sec in e.iter_sections():
        if sec['sh_type']=='SHT_RELA':
            for r in sec.iter_relocations():
                if r['r_offset']==0x64df4a0:slot.append(dict(type=r['r_info_type'],addend=r['r_addend']))
    assert len(slot)==1 and slot[0]['type']==8
    caller=fde(0x4faef80)
    xrefs=[i.address for i in md.disasm(read(caller['start'],caller['end']-caller['start']),caller['start']) if i.mnemonic=='call' and i.operands[0].type==X86_OP_IMM and i.operands[0].imm==START]
    assert xrefs
    observation=dict(target_sha256=SHA,function=fde(START),helpers=[fde(0x5b569b0),fde(0x57e1970),fde(slot[0]['addend'])],caller=caller,xrefs=xrefs,calls=calls,rip=rip,slot=slot,branches=edges,table=table,target_hex=target.hex(),tools=dict(rustc=run(['rustc','+1.95.0','--version']).stdout.strip(),objdump=run(['objdump','--version']).stdout.splitlines()[0]))
    Path('work').mkdir(exist_ok=True)
    with tempfile.TemporaryDirectory(prefix='batch-cost-',dir=Path('work')) as td:
        t=Path(td)
        builds=[]
        for index in range(2):
            obj=t/f'candidate{index}.o'
            run(['rustc','+1.95.0',*FLAGS,'--crate-type=lib','--emit=obj',P/'candidate.rs','-o',obj])
            builds.append(object_data(obj))
        assert builds[0]==builds[1]
        body,rels,tbl=builds[0]; assert len(body)==149
        assert [(r['offset'],r['type'],r['addend']) for r in rels]==[(50,4,-4),(78,2,-4),(122,9,-4),(136,4,-4)]
        assert 'encode_batch' in rels[0]['symbol'] and rels[1]['symbol']=='.rodata.batch_cost' and rels[2]['symbol']=='release_storage' and 'release_io' in rels[3]['symbol']
        assert [r['offset'] for r in tbl]==list(range(0,32,4))
        assert all(r['type']==2 and r['symbol']=='.text.batch_cost' for r in tbl)
        assert [r['addend']-r['offset'] for r in tbl]==[v-START for v in table]
        masks={o for r in rels for o in range(r['offset'],r['offset']+4)}
        def compare(a,b):return len(a)==len(b)==149 and all(a[i]==b[i] for i in range(149) if i not in masks)
        assert compare(body,target)
        for i in set(range(149))-masks:
            bad=bytearray(body);bad[i]^=1;assert not compare(bad,target)
        # Independently check every excluded target operand, not just the mask.
        bindings=[0x5b569b0,0x935e20,0x64df4a0,0x57e1970]
        for r,d in zip(rels,bindings):
            o=r['offset']; assert START+o+4+struct.unpack('<i',target[o:o+4])[0]==d
            for j in range(4):
                bad=bytearray(target[o:o+4]);bad[j]^=1
                assert START+o+4+struct.unpack('<i',bad)[0]!=d
        for i in range(8):
            wrong=table[:];wrong[i]+=1;assert wrong!=[START+r['addend']-r['offset'] for r in tbl]
        comparison=dict(length=149,raw_equal=sum(a==b for a,b in zip(body,target)),nonrelocation_equal=133,nonrelocation_total=133,relocations=rels,table_relocations=tbl,source_hex=body.hex(),source_sha256=digest(body),flags=FLAGS,byte_controls=133,operand_controls=16,table_controls=8)
        for opt in (0,3):
            exe=t/f'checks{opt}'
            run(['rustc','+1.95.0','--edition=2021',f'-Copt-level={opt}','-Coverflow-checks=yes','--cfg','wrapper_checks',P/'checks.rs','-o',exe])
            print(run([exe]).stdout.strip(),f'(opt-level={opt})')
        mutations=[('let mut counter = 0;','let mut counter = 1;'),('pointer, capacity, 0','pointer, capacity, 1'),('release_io(inner)','release_io(inner.wrapping_add(1))'),('pointer, 16, 0','pointer, 8, 0'),('if capacity != 0','if capacity == 0')]
        src=(P/'candidate.rs').read_text(encoding="utf-8")
        for i,(old,new) in enumerate(mutations):
            d=t/f'mutant{i}';d.mkdir();assert old in src
            (d/'candidate.rs').write_text(src.replace(old,new), encoding="utf-8");(d/'checks.rs').write_bytes((P/'checks.rs').read_bytes())
            exe=d/'checks';run(['rustc','+1.95.0','--edition=2021','-Copt-level=3','-Coverflow-checks=yes','--cfg','wrapper_checks',d/'checks.rs','-o',exe])
            assert subprocess.run([exe],capture_output=True).returncode!=0
        for filename, expected in [('negative-native-error.rs',292),('negative-raw-tag.rs',180)]:
            obj=t/(filename+'.o')
            run(['rustc','+1.95.0',*FLAGS,'--crate-name','negative','--crate-type=lib','--emit=obj',P/filename,'-o',obj])
            ne=ELFFile(io.BytesIO(obj.read_bytes())); nb=ne.get_section_by_name('.text.batch_cost').data()
            assert len(nb)==expected and len(nb)!=149
        print('292-byte native-error and 180-byte raw-tag negative candidates reproduced')
        print('5 compiled semantic mutants rejected; 157 byte/operand/table controls passed')
        for name,data in [('observations.json',observation),('comparison.json',comparison)]:
            encoded=json.dumps(data,indent=2)+'\n'
            if write:(P/name).write_text(encoded, encoding="utf-8")
            else:assert json.loads((P/name).read_text(encoding="utf-8"))==json.loads(encoded),name
        if write:
            (P/'target.asm').write_text('\n'.join(f'{i.address:x}: {i.bytes.hex():24} {i.mnemonic} {i.op_str}'.rstrip() for i in ins)+'\n', encoding="utf-8")
            (P/'compiler.asm').write_text('\n'.join(line.rstrip() for line in run(['objdump','-dr','-Mintel','--disassemble=batch_cost',t/'candidate0.o']).stdout.replace(str(t/'candidate0.o'),'candidate.o').splitlines())+'\n', encoding="utf-8")
    print('149-byte complete wrapper: 133/133 non-relocation bytes; all 4 bindings and 8 jump targets checked')
if __name__=='__main__':main()
