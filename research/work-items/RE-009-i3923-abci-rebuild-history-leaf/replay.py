#!/usr/bin/env python3
"""Static ELF checks and execution of independently authored Rust only."""
import hashlib
import io
import json
import os
from pathlib import Path
import subprocess
import sys
import capstone
from elftools.elf.elffile import ELFFile

ROOT = Path(__file__).resolve().parents[3]
PACKET = Path(__file__).resolve().parent
sys.path.insert(0, str(ROOT / 'tools'))
from elf_index import sections
from fde_extents import eh_frame_records
TARGET = 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'

def inspect(data):
    if hashlib.sha256(data).hexdigest() != TARGET:
        raise ValueError('target identity mismatch')
    sec = sections(data)
    _, frames = eh_frame_records(data, sec)
    bounds = [(f['start'], f['end']) for f in frames if f['start'] in (0x4c5f1b0,0x51f32f0)]
    assert sorted(bounds) == [(0x4c5f1b0,0x4c5fda6),(0x51f32f0,0x51f3414)]
    def read(a,n):
        hits=[s for s in sec if s['type'] != 8 and s['address']<=a and a+n<=s['address']+s['size']]
        assert len(hits)==1
        s=hits[0]; off=s['offset']+a-s['address']; return data[off:off+n]
    md=capstone.Cs(capstone.CS_ARCH_X86,capstone.CS_MODE_64); md.detail=True
    ranges=[(0x4c5f1b0,0x4c5f4d7),(0x4c5fc46,0x4c5fc66),(0x51f3320,0x51f333d)]
    listing=[]; edges=[]; records=[]
    for start,end in ranges:
        code=read(start,end-start); ins=list(md.disasm(code,start))
        assert sum(i.size for i in ins)==len(code)
        records.append({'start':hex(start),'end':hex(end),'sha256':hashlib.sha256(code).hexdigest(),'instructions':len(ins)})
        for i in ins:
            listing.append(f'{i.address:08x} {i.bytes.hex():22s} {i.mnemonic} {i.op_str}'.rstrip())
            if i.group(capstone.CS_GRP_JUMP) or i.group(capstone.CS_GRP_CALL):
                op=i.operands[0]
                if op.type==capstone.x86.X86_OP_IMM:
                    dest=op.imm
                    assert 0x4c5f1b0<=dest<0x4c5fda6
                    edges.append({'site':hex(i.address),'kind':i.mnemonic,'target':hex(dest)})
                elif op.type==capstone.x86.X86_OP_MEM and op.mem.base==capstone.x86.X86_REG_RIP:
                    edges.append({'site':hex(i.address),'kind':i.mnemonic,'slot':hex(i.address+i.size+op.mem.disp)})
                else:
                    assert i.mnemonic=='call' and i.op_str=='r12'
                    edges.append({'site':hex(i.address),'kind':'call r12','slot':'0x64df508'})
    assert read(0x51f3338,5)==bytes.fromhex('e873bea6ff')
    elf=ELFFile(io.BytesIO(data)); rels=[]
    for s in elf.iter_sections():
        if s['sh_type'] not in ('SHT_RELA','SHT_REL'): continue
        sy=elf.get_section(s['sh_link'])
        for r in s.iter_relocations():
            if r['r_offset'] in (0x64df508,0x64df568,0x64df480):
                rels.append({'slot':hex(r['r_offset']),'type':r['r_info_type'],'addend':r['r_addend'],
                             'symbol':sy.get_symbol(r['r_info_sym']).name if r['r_info_sym'] else ''})
    assert sorted((r['slot'],r['symbol']) for r in rels)==[('0x64df480',''),('0x64df508','memcpy'),('0x64df568','memmove')]
    return {'target_sha256':TARGET,'fde_bounds':[[hex(a),hex(b)] for a,b in sorted(bounds)],'ranges':records,'edges':edges,'relocations':rels}, '\n'.join(listing)+'\n'

def main():
    os.chdir(ROOT)
    data=(ROOT/'artifacts/node/115/hl-node').read_bytes()
    observed, listing=inspect(data)
    assert observed==json.loads((PACKET/'observations.json').read_text(encoding="utf-8"))
    assert listing==(PACKET/'target.txt').read_text(encoding="utf-8")
    for addr in (0x4c5f1d5,0x4c5f216,0x4c5f2d3,0x4c5f301,0x4c5f4ce):
        ss=next(s for s in sections(data) if s['type']!=8 and s['address']<=addr<s['address']+s['size'])
        changed=bytearray(data); changed[ss['offset']+addr-ss['address']]^=1
        try: inspect(changed)
        except ValueError: pass
        else: raise AssertionError('corrupt ELF accepted')
    out=ROOT/'work/worker14-round5/replay'; out.mkdir(parents=True,exist_ok=True)
    def run(args): subprocess.run(args,check=True)
    run(['rustc','--version'])
    print('capstone',capstone.__version__,flush=True)
    hashes=[]
    for n in (1,2):
        build=out/str(n); build.mkdir(exist_ok=True)
        lib=build/'libretention.rlib'
        run(['rustc','--edition=2024','--crate-name','node115_raw_history_retention','--crate-type','rlib','-C','opt-level=3','src/node115-raw-history-retention/lib.rs','-o',str(lib)])
        hashes.append(hashlib.sha256(lib.read_bytes()).hexdigest())
    assert hashes[0]==hashes[1],hashes
    exe=out/'cases'
    run(['rustc','--edition=2024','--test',str(PACKET/'cases.rs'),'--extern',f'node115_raw_history_retention={out}/1/libretention.rlib','-o',str(exe)])
    run([str(exe)])
    # Negative controls compile modified independent source, never captured bytes.
    leaf_source=(ROOT/'src/node115-raw-history-retention/leaf.rs').read_text(encoding="utf-8")
    mutants=[('pivot', '(4, Side::Left, index)', '(5, Side::Left, index)'),
             ('digest', '.copy_from_slice(&digest);', '.copy_from_slice(&[0; 32]);')]
    for name, old, new in mutants:
        assert old in leaf_source
        build=out/name; build.mkdir(exist_ok=True)
        (build/'leaf.rs').write_text(leaf_source.replace(old,new,1), encoding="utf-8")
        (build/'lib.rs').write_text('pub type Digest = [u8;32];\npub mod leaf;\n', encoding="utf-8")
        lib=build/'libretention.rlib'; exe=build/'cases'
        run(['rustc','--edition=2024','--crate-name','node115_raw_history_retention','--crate-type','rlib',str(build/'lib.rs'),'-o',str(lib)])
        run(['rustc','--edition=2024','--test',str(PACKET/'cases.rs'),'--extern',f'node115_raw_history_retention={lib}','-o',str(exe)])
        rejected=subprocess.run([str(exe)],capture_output=True,text=True)
        (build/'result.txt').write_text(rejected.stdout+rejected.stderr, encoding="utf-8")
        assert rejected.returncode != 0, f'{name} corruption escaped tests'
        assert 'every_size_and_position_with_unsigned_boundaries ... FAILED' in rejected.stdout
        print(f'PASS negative control: {name} mutant rejected by insertion oracle',flush=True)
    run(['cargo','test','--offline','--locked','--manifest-path','src/node115-raw-history-retention/Cargo.toml','-j2'])
    print(json.dumps({'target_sha256':TARGET,'two_build_rlib_sha256':hashes[0], 'valid_insertions':234,'ELF_mutation_controls':5,'ranges':observed['ranges']},indent=2))
    print('PASS: static target bindings, deterministic Rust builds, leaf cases and retention tests; no target execution')
if __name__=='__main__': main()
