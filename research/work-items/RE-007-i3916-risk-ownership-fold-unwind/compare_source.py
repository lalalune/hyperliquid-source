#!/usr/bin/env python3
"""MIT. Inspect rebuilt independent Rust's linked ELF, without executing it."""
import sys
import json
import hashlib
from pathlib import Path
from elftools.elf.elffile import ELFFile
from elftools.dwarf.callframe import FDE
sys.dont_write_bytecode=True
import check as c

def main():
    path=c.ROOT/'work/worker23-followup/build/release/recon'
    with path.open('rb') as f:
        elf=ELFFile(f)
        symbols=[s for s in elf.get_section_by_name('.symtab').iter_symbols()
                 if all(x in s.name for x in ['12consume_iter','15FilterMapFolder','13ListVecFolder'])]
        assert len(symbols)==1
        sym=symbols[0];base=sym['st_value'];size=sym['st_size'];assert size==636
        sec=elf.get_section(sym['st_shndx']);off=base-sec['sh_addr'];body=sec.data()[off:off+size]
        ins={i.address:i for i in c.MD.disasm(body,base)}
        assert sum(i.size for i in ins.values())==size and len(ins)==161
        fdes=[d for d in elf.get_dwarf_info().EH_CFI_entries() if isinstance(d,FDE) and d['initial_location']==base]
        assert len(fdes)==1 and fdes[0]['address_range']==size
        lsda=fdes[0].lsda_pointer
        sec=elf.get_section_by_name('.gcc_except_table');off=lsda-sec['sh_addr'];assert 0<=off<sec['sh_size']
        rows,raw=c.parse_lsda(sec.data()[off:off+64],base,base+size,ins)
        relative=[dict(start=r['start']-base,end=r['end']-base,landing=r['landing']-base if r['landing'] else 0) for r in rows]
        assert relative==[dict(start=0x16c,end=0x17d,landing=0x255),dict(start=0x1ab,end=0x1b5,landing=0x239),dict(start=0x22c,end=0x237,landing=0x257),dict(start=0x237,end=0x27c,landing=0)]
        # Pricing and the one merged bounds call converge to original-allocation cleanup.
        c.require(ins,base+0x255,'jmp',hex(base+0x257))
        c.require(ins,base+0x23c,'mov','rax, qword ptr [rsp + 0x10]')
        c.require(ins,base+0x249,'mov','rax, qword ptr [rsp + 0x18]')
        c.require(ins,base+0x227,'mov','qword ptr [rsp + 0x28], rax')
        c.require(ins,base+0x22c,'mov','rdx, qword ptr [rsp + 0x28]')
        calls=[]
        for i in ins.values():
            if i.mnemonic=='call':
                owners=[r for r in relative if r['start']<=i.address-base and i.address+i.size-base<=r['end']]
                assert len(owners)==1
                calls.append(dict(offset=i.address-base,landing=owners[0]['landing']))
        assert len(calls)==5
        target=c.v.Target(); target_size=target.fde_extent(c.START)
        assert target_size==647
        target_ins={i.address:i for i in c.MD.disasm(target.read(c.START,target_size),c.START)}
        for mapping,start,anchors in [
            (target_ins,c.START,[(0x21c,'ret'),(0x21d,'lea'),(0x23b,'mov'),(0x257,'jmp'),(0x25b,'mov')]),
            (ins,base,[(0x21f,'ret'),(0x220,'lea'),(0x239,'mov'),(0x255,'jmp'),(0x257,'mov')])]:
            for offset,mnemonic in anchors:
                assert mapping[start+offset].mnemonic==mnemonic
        parts=[('entry-through-return',0x21d,0x220),('bounds-panic-blocks',0x23b-0x21d,0x239-0x220),
               ('grow-cleanup',0x257-0x23b,0x255-0x239),('landing-trampolines',4,2),
               ('shared-cleanup-and-resume',0x287-0x25b,0x27c-0x257)]
        assert sum(t for _,t,_ in parts)==647 and sum(s for _,_,s in parts)==636
        result=dict(source_symbol=sym.name,source_base=hex(base),source_body_sha256=c.v.sha(body),
                    source_lsda_hex=raw.hex(),source_rows_relative=relative,source_calls=calls,
                    source_instructions=len(ins),target_instructions=165,
                    partitions=[dict(region=n,target_bytes=t,source_bytes=s,source_minus_target=s-t) for n,t,s in parts],
                    masks=[],claim='extent decomposition and cleanup topology only, not aligned or semantic identity')
        text='offset\tbytes\tmnemonic\toperands\n'+'\n'.join(f'{i.address-base:#x}\t{i.bytes.hex()}\t{i.mnemonic}\t{i.op_str}'.rstrip() for i in ins.values() if i.address>=base+0x220)+'\n'
    if '--write' in sys.argv:
        (c.HERE/'source-comparison.json').write_text(json.dumps(result,indent=2)+'\n');(c.HERE/'source-cleanup.tsv').write_text(text)
    else:
        assert json.loads((c.HERE/'source-comparison.json').read_text())==result
        assert (c.HERE/'source-cleanup.tsv').read_text()==text
    print('PASS rebuilt Rust: 636 bytes/161 instructions, 4 LSDA rows/5 calls versus target 647/165, 5 rows/6 calls')
    for n,t,s in parts: print(f'{n}: target {t}, source {s}, delta {s-t:+d}')
    print('Both target bounds pads converge to the same cleanup; different pad addresses do not imply different ownership.')
if __name__=='__main__':main()
