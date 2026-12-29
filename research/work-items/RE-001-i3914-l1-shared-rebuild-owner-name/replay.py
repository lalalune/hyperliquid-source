#!/usr/bin/env python3
"""Static target checks and fresh authored Rust builds; no target execution."""
import importlib.util
import io
import json
import os
from pathlib import Path
import struct
import subprocess
import sys
import capstone
from capstone.x86 import X86_OP_IMM, X86_OP_MEM, X86_REG_RIP
from elftools.elf.elffile import ELFFile
P = Path(__file__).resolve().parent
R = P.parents[2]
s = importlib.util.spec_from_file_location('prior', R/'research/work-items/RE-010-node115-l1-shared-hash-byte-matches/verify.py')
m = importlib.util.module_from_spec(s); s.loader.exec_module(m)
W = R/'work/worker40-owner-name-replay'
SOURCE = R/'src/node115-token-id/src/owner_lookup.rs'
MD = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64); MD.detail = True
RANGES = [(0x3cc6780, 0x3cc68d7), (0x4558a10, 0x4558cd2)]

def run(*args):
    print('+', ' '.join(map(str,args)), flush=True)
    subprocess.run(list(map(str,args)), cwd=R, check=True, env={**os.environ,'CARGO_BUILD_JOBS':'2'})

def extract(path):
    found = {}
    for name, body, rels in m.functions(path):
        key = 'search' if 'search_owner' in name else 'get' if 'OwnerLookup3get' in name else None
        if key:
            assert key not in found
            found[key] = {'bytes':body.hex(),'sha256':m.sha(body),'length':len(body),'relocations':rels}
    assert set(found)=={'get','search'}
    return found

def qualify(source, target, rels, start):
    m.need(len(source)==len(target),'extent')
    m.need(m.bp.compare(source,target,rels)['relocation_qualified'],'instructions')
    for rel in rels:
        m.need((rel['kind'],rel['width'],rel['addend'],rel['symbol'])==(9,4,-4,'memcmp'),'relocation identity')
        off=rel['offset']
        m.need(start+off+4+struct.unpack_from('<i',target,off)[0]==0x64dfb50,'callee slot')


def main():
    record = '--record' in sys.argv
    W.mkdir(parents=True,exist_ok=True)
    image=m.Image(m.BINARY.read_bytes())
    fdes={f['start']:f['end'] for f in m.eh_frame_records(image.data,image.sections)[1]}
    elf=ELFFile(io.BytesIO(image.data))
    imports={}
    for sec in elf.iter_sections():
        if sec['sh_type']=='SHT_RELA':
            syms=elf.get_section(sec['sh_link'])
            for rel in sec.iter_relocations():
                if rel['r_info_sym']:
                    imports[rel['r_offset']]=syms.get_symbol(rel['r_info_sym']).name
    assert imports[0x64dfb50]=='memcmp'
    assembly=[]; observations=[]
    for start,end in [*RANGES,(0x3c48e2f,0x3c48eb1)]:
        if (start,end) in RANGES: assert fdes[start]==end
        else: assert fdes[0x3c48b40]==0x3c49212
        body=image.read(start,end-start)
        ins=list(MD.disasm(body,start)); assert sum(i.size for i in ins)==len(body)
        bounds={i.address for i in ins}; edges=[]; calls=[]
        for i in ins:
            assembly.append(f'{i.address:08x}  {i.bytes.hex():<32} {i.mnemonic} {i.op_str}'.rstrip())
            if i.mnemonic.startswith('j') and i.operands[0].type==X86_OP_IMM:
                dest=i.operands[0].imm
                if start<=dest<end: assert dest in bounds
                edges.append([hex(i.address),hex(dest)])
            if i.mnemonic=='call':
                op=i.operands[0]
                if op.type==X86_OP_IMM: calls.append([hex(i.address),hex(op.imm)])
                elif op.type==X86_OP_MEM and op.mem.base==X86_REG_RIP:
                    slot=i.address+i.size+op.mem.disp
                    calls.append([hex(i.address),hex(slot),imports.get(slot)])
        observations.append({'start':hex(start),'end':hex(end),'sha256':m.sha(body),'branches':edges,'calls':calls})
    assert observations[0]['calls']==[['0x3cc6820','0x64dfb50','memcmp'],['0x3cc688a','0x4558a10']]
    assert observations[2]['calls']==[['0x3c48e3b','0x3cc6780']]
    assert image.read(0x3c48e2f,7).hex()=='498dbea8020000' # state+0x2a8
    assert image.read(0x3c48e36,5).hex()=='488d742410' # first TokenSpec field
    assert image.read(0x3c48e5c,4).hex()=='4080fd01'
    assert image.read(0x3c48e8d,5).hex()=='3dffff0000'
    builds=[]
    for suffix in ['a','b']:
        out=W/f'owner-{suffix}.o'
        run('rustc','+1.95.0','--edition=2021','--crate-type=lib','--emit=obj','-C','opt-level=3',SOURCE,'-o',out)
        builds.append(extract(out))
    assert builds[0]==builds[1]
    native=image.read(0x4558a10,706)
    source=bytes.fromhex(builds[0]['search']['bytes']); rels=builds[0]['search']['relocations']
    qualify(source,native,rels,0x4558a10)
    # Do not truncate the 344-byte wrapper to fit the 343-byte target.
    assert builds[0]['get']['length']==344
    run('rustc','+1.95.0','--edition=2021','--emit=obj','-C','opt-level=3',P/'probe.rs','-o',W/'probe.o')
    probe=extract(W/'probe.o')
    result={'target':m.SHA256,'source_sha256':m.sha(SOURCE.read_bytes()),'observations':observations,
            'build':builds[0],'probe_mismatches':probe,
            'comparison':m.bp.compare(source,native,rels),'wrapper_status':'extent-mismatch:344 vs 343'}
    if record:
        (P/'records.json').write_text(json.dumps(result,indent=2)+'\n', encoding="utf-8")
        (P/'observations.asm').write_text('\n'.join(assembly)+'\n', encoding="utf-8")
    else:
        assert result==json.loads((P/'records.json').read_text(encoding="utf-8"))
        assert '\n'.join(assembly)+'\n'==(P/'observations.asm').read_text(encoding="utf-8")
    cases=[(bytes([source[0]^1])+source[1:],native,rels,0x4558a10),
           (source,native,rels[1:],0x4558a10),
           (source+b'\0',native,rels,0x4558a10),
           (source,native,[{**r,'symbol':'bcmp'} for r in rels],0x4558a10),
           (source,native,rels,0x4558a11)]
    for args in cases:
        try: qualify(*args)
        except ValueError: pass
        else: raise AssertionError('corruption accepted')
    try: m.Image(image.data[:-1]+bytes([image.data[-1]^1]))
    except ValueError: pass
    else: raise AssertionError('wrong digest accepted')
    for mode in [[],['--release']]:
        run('cargo','+1.95.0','test',*mode,'--offline','--locked','--manifest-path',R/'src/node115-token-id/Cargo.toml','--target-dir',W/'cargo')
    print('PASS: two reproducible builds, 706-byte ring search, 6 corruption controls; wrapper mismatch retained.')

if __name__=='__main__': main()
