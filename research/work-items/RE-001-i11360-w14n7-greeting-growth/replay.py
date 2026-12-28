#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""Read authenticated ELF data; interpret writer and growth helpers, never execute it."""
import hashlib, io, json, struct, subprocess, sys, tempfile
from pathlib import Path
sys.dont_write_bytecode=True
HERE=Path(__file__).resolve().parent
ROOT=HERE.parents[2]
sys.path.insert(0,str(ROOT/'tools'))
import x86_115 as X
from elftools.elf.elffile import ELFFile

ENTRY=0x2cd8270
BASE=X.HEAP_BASE
OUT,ENC,VALUE,REF,DATA,NEW=[BASE+n for n in (0x100,0x200,0x300,0x400,0x1000,0x2000)]
DEPS=['tools/x86_115.py','tools/elf_index.py','tools/fde_extents.py']
def digest(p): return hashlib.sha256(p.read_bytes()).hexdigest()
def check(x,msg):
    if not x: raise ValueError(msg)

def interpret(image,case,patches=None):
    flag,group,length,room,fail,moving=case
    capacity=length+room
    m=X.Machine(image,patches=patches)
    m.real=frozenset([0x231e050,0x231dc90])
    m.memory.put_bytes(OUT,b'\xa5'*32)
    m.memory.put_bytes(DATA,b'\xcc'*(2*capacity+32))
    m.memory.put_bytes(DATA,bytes((i*37+11)%256 for i in range(length)))
    m.memory.put_bytes(ENC,struct.pack('<QQQQQ',0,0,capacity,DATA,length))
    m.memory.put_bytes(VALUE,bytes([flag,group]))
    m.memory.write(REF,8,VALUE)
    events=[]
    allocations=[]
    class AllocationFailure(Exception): pass
    def allocate(q,realloc):
        old=q.memory.read(ENC+16,8)
        used=q.memory.read(ENC+32,8)
        size=q.regs[X.RSI] if realloc else q.regs[X.RDI]
        if realloc: check(q.regs[X.RDI]==q.memory.read(ENC+24,8),'realloc pointer')
        check(realloc == (old!=0),'allocation kind')
        events.append(f'{old}:{used}:{size}')
        if fail:
            q.regs[X.RAX]=0
            return
        pointer=NEW if moving or old==0 else DATA
        if pointer!=DATA:
            q.memory.put_bytes(pointer,b'\xcc'*(size+16))
            q.memory.put_bytes(pointer,q.memory.bytes_at(DATA,used))
            if old: q.memory.put_bytes(DATA,b'\xdd'*old)
        allocations.append((pointer,size))
        q.regs[X.RAX]=pointer
    def failure(q):
        check(fail,'unexpected failure')
        check(q.regs[X.RDI]==1,'allocation failure alignment')
        check(q.regs[X.RSI]==int(events[-1].split(':')[-1]),'allocation failure size')
        raise AllocationFailure()
    for slot,hook in [(0x64df480,lambda q:allocate(q,False)),
                      (0x64df588,lambda q:allocate(q,True)),(0x64df498,failure)]:
        address=0xf0000000+slot
        m.memory.statics[slot]=address
        m.slots[address]=hook
    ok=True
    try: m.run(ENTRY,{X.RDI:OUT,X.RSI:REF,X.RDX:ENC})
    except AllocationFailure: ok=False
    if ok: check(m.memory.read(OUT,8)==8,'result tag')
    else: check(m.memory.bytes_at(OUT,8)==b'\xa5'*8,'failure wrote result')
    check(m.memory.bytes_at(OUT+8,24)==b'\xa5'*24,'inactive result payload overwritten')
    cap,ptr,used=[m.memory.read(ENC+n,8) for n in (16,24,32)]
    check(used<=cap,'writer overrun')
    check(m.memory.bytes_at(ptr+used,16)==b'\xcc'*16,'write beyond logical end')
    if ptr!=DATA and capacity:
        check(m.memory.bytes_at(DATA,capacity)==b'\xdd'*capacity,'stale pointer write')
        check(m.memory.bytes_at(DATA+capacity,16)==b'\xcc'*16,'old allocation overrun')
    text=' '.join(map(str,case))+f'|{int(ok)}|{cap}|{used}|'+m.memory.bytes_at(ptr,used).hex()+'|'+','.join(events)
    return text,m.seen

def static(image):
    records=[]
    for entry in (ENTRY,0x231e050,0x231dc90):
        lo,hi=image.exact_fde(entry)
        raw=bytes(image.blob[image.offset(lo):image.offset(lo)+hi-lo])
        records.append(dict(start=hex(lo),end=hex(hi),sha256=hashlib.sha256(raw).hexdigest()))
    calls=[]
    for site,dst in [(0x232ba08,ENTRY),(0x2cd82ec,0x231e050),(0x2cd8317,0x231e050),(0x2cd8350,0x231e050),(0x231e0af,0x231dc90)]:
        raw=bytes(image.blob[image.offset(site):image.offset(site)+5])
        check(raw[0]==0xe8 and site+5+struct.unpack('<i',raw[1:])[0]==dst,'call edge')
        calls.append(dict(site=hex(site),destination=hex(dst),bytes=raw.hex()))
    elf=ELFFile(io.BytesIO(image.blob)); symbols=elf.get_section_by_name('.dynsym')
    slots=[]
    for slot,kind,addend,symbol in image.relocations():
        if slot in (0x64df480,0x64df588,0x64df498):
            slots.append(dict(slot=hex(slot),kind=kind,addend=addend,symbol=symbols.get_symbol(symbol).name if symbol else None))
    return dict(target_sha256=X.SHA256,fdes=records,calls=calls,allocator_slots=slots,inputs={p:digest(ROOT/p) for p in DEPS})

def compile_and_run(tmp):
    results=[]
    for opt in (0,3):
        exe=tmp/f'probe{opt}'
        subprocess.run(['rustc','+1.95.0','--edition=2021','-C',f'opt-level={opt}','-C','overflow-checks=yes',str(HERE/'driver.rs'),'-o',str(exe)],check=True)
        results.append(subprocess.check_output([str(exe)],text=True).splitlines())
    check(results[0]==results[1],'Rust optimization mismatch')
    obj=tmp/'candidate.o'
    subprocess.run(['rustc','+1.95.0','--edition=2021','--crate-type=lib','--emit=obj','-C','opt-level=3','-C','overflow-checks=no',str(HERE/'candidate.rs'),'-o',str(obj)],check=True)
    elf=ELFFile(io.BytesIO(obj.read_bytes()))
    symbol=elf.get_section_by_name('.symtab').get_symbol_by_name('encode_greeting')[0]
    section=elf.get_section(symbol['st_shndx'])
    raw=section.data()[symbol['st_value']:symbol['st_value']+symbol['st_size']]
    relocs=[]
    for sec in elf.iter_sections():
        if sec['sh_type']=='SHT_RELA' and sec['sh_info']==symbol['st_shndx']:
            symbols=elf.get_section(sec['sh_link'])
            for r in sec.iter_relocations():
                relocs.append(dict(offset=r['r_offset'],kind=r['r_info_type'],addend=r['r_addend'],symbol=symbols.get_symbol(r['r_info_sym']).name))
    return results[0],dict(relocations=relocs,length=len(raw),sha256=hashlib.sha256(raw).hexdigest(),hex=raw.hex(),comparison='extent-mismatch',target_length=248,normalization='none')

def main():
    image=X.load_image()
    evidence=static(image)
    if '--record' not in sys.argv:
        check(evidence==json.loads((HERE/'static.json').read_text(encoding="utf-8")),'static input drift')
    with tempfile.TemporaryDirectory(prefix='.replay-',dir=HERE) as name:
        rows,compiled=compile_and_run(Path(name))
    seen=set()
    for row in rows:
        case=list(map(int,row.split('|')[0].split()))
        actual,visits=interpret(image,case)
        check(row==actual,f'differential mismatch: {row}\n{actual}')
        seen.update(visits)
    # Each mutation is anchored to a specific authenticated original byte.
    controls=[]
    specs=[(0x2cd8288,0x74,0x75,[1,0,7,0,0,1]),
           (0x2cd82a4,0x74,0x75,[1,0,7,1,0,1]),
           (0x2cd82b3,0x74,0x75,[1,0,7,2,0,1]),
           (0x2cd82b8,0,1,[1,0,7,0,0,1]),
           (0x2cd829c,1,0,[1,0,7,0,0,1]),
           (0x231e093,8,7,[1,0,0,0,0,1])]
    for va,old,new,case in specs:
        check(image.blob[image.offset(va)]==old,'mutation anchor')
        baseline,_=interpret(image,case)
        try:
            mutant,_=interpret(image,case,{va:new})
            detected=mutant!=baseline
            reason='changed result'
        except ValueError as e:
            detected=True;reason=str(e)
        check(detected,'undetected mutation')
        controls.append(dict(va=hex(va),old=old,new=new,case=case,detected=detected,reason=reason))
    result=dict(comparisons=len(rows),rust_optimization_levels=[0,3],compiled_candidate=compiled,controls=controls,
                writer_instruction_addresses=[hex(a) for a in sorted(seen) if ENTRY<=a<0x2cd8368])
    if '--record' in sys.argv:
        (HERE/'static.json').write_text(json.dumps(evidence,indent=2)+'\n', encoding="utf-8")
        (HERE/'results.json').write_text(json.dumps(result,indent=2)+'\n', encoding="utf-8")
        (HERE/'vectors.txt').write_text('\n'.join(rows)+'\n', encoding="utf-8")
    else:
        check(result==json.loads((HERE/'results.json').read_text(encoding="utf-8")),'result drift')
        check('\n'.join(rows)+'\n'==(HERE/'vectors.txt').read_text(encoding="utf-8"),'vector drift')
    print(f'PASS: {len(rows)} Rust/target comparisons, two optimization levels; {len(controls)} corruption controls; candidate remains unmatched')
if __name__=='__main__': main()
