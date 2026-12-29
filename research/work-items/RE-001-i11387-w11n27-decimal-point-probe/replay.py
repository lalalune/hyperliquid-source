#!/usr/bin/env python3
"""Offline static target comparison; execute only freshly built licensed probes."""
import hashlib
import io
import json
import os
from pathlib import Path
import shutil
import struct
import subprocess
import sys
import capstone
import elftools
from elftools.elf.elffile import ELFFile

P = Path(__file__).resolve().parent
ROOT = P.parents[2]
DIGEST = 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
START, END = 0x5c423d0, 0x5c42401

def sha(b): return hashlib.sha256(b).hexdigest()
def require(x, message):
    if not x: raise AssertionError(message)
def run(args, **kw): return subprocess.check_output(args, text=True, cwd=ROOT, **kw)

def object_functions(archive):
    out = {}
    for member in run(['ar', 't', str(archive)]).splitlines():
        if not member.endswith('.o'): continue
        data = subprocess.check_output(['ar', 'p', str(archive), member], cwd=ROOT)
        elf = ELFFile(io.BytesIO(data))
        symbols = elf.get_section_by_name('.symtab')
        for sym in symbols.iter_symbols():
            if sym['st_info']['type'] != 'STT_FUNC' or not sym['st_size']: continue
            index = sym['st_shndx']
            if not isinstance(index, int): continue
            section = elf.get_section(index)
            require(sym['st_value'] == 0 and sym['st_size'] == section['sh_size'], 'whole section function')
            rels = []
            for rs in elf.iter_sections():
                if rs['sh_type'] != 'SHT_RELA' or rs['sh_info'] != index: continue
                for r in rs.iter_relocations():
                    dest = elf.get_section(rs['sh_link']).get_symbol(r['r_info_sym'])
                    name = dest.name
                    if not name and isinstance(dest['st_shndx'], int): name = elf.get_section(dest['st_shndx']).name
                    rels.append(dict(offset=r['r_offset'], type=r['r_info_type'], addend=r['r_addend'], destination=name))
            out[sym.name] = dict(body=section.data(), relocations=rels, member=member)
    return out

def mask_match(source, target):
    if len(source['body']) != len(target): return False
    mask=set()
    for r in source['relocations']:
        require(r['type'] in (2,4,9) and r['addend']==-4, 'supported relocation')
        mask.update(range(r['offset'], r['offset']+4))
    return all(a==b for i,(a,b) in enumerate(zip(source['body'],target)) if i not in mask)

def main():
    os.chdir(ROOT)
    node=Path('artifacts/node/115/hl-node').read_bytes()
    require(sha(node)==DIGEST,'target identity')
    elf=ELFFile(io.BytesIO(node))
    def read(va,n):
        for s in elf.iter_segments():
            d=va-s['p_vaddr']
            if s['p_type']=='PT_LOAD' and 0<=d<=s['p_filesz']-n:
                off=s['p_offset']+d
                return node[off:off+n]
        raise ValueError(hex(va))
    fde=read(0xfddb78,16)
    length,cie,offset,span=struct.unpack('<IIiI',fde)
    require(length>=12 and 0xfddb7c-cie==0xca6ed8,'FDE CIE')
    require((0xfddb80+offset,span)==(START,END-START),'FDE extent')
    body=read(START,END-START)
    instructions=list(capstone.Cs(capstone.CS_ARCH_X86,capstone.CS_MODE_64).disasm(body,START))
    require(sum(i.size for i in instructions)==len(body),'complete disassembly')
    # All three external edges independently decoded from target instructions.
    fields={5:0x5c422c0,36:0x5c42540,45:0x5c439f0}
    def edges_ok(data):
        return len(data)==49 and all(START+k+4+struct.unpack_from('<i',data,k)[0]==v for k,v in fields.items())
    require(edges_ok(body),'branch destinations')
    for k in fields:
        bad=bytearray(body);bad[k]^=1
        require(not edges_ok(bad),'relocation corruption rejected')
    registry=json.loads(Path('research/byte-windows.json').read_text(encoding="utf-8"))
    rows=registry['windows'][:]
    for p in registry['shards']: rows.extend(json.loads(Path(p).read_text(encoding="utf-8"))['windows'])
    overlaps=[r['id'] for r in rows if r['start']<END and START<r['end']]
    # Record status rather than assuming future integration never adds this window.
    builds=[]
    for cgu in (1,16,16):
        build=P/f'.build{cgu}'
        if build.exists(): shutil.rmtree(build)
        log=run(['bash',str(P/'build.sh')],env={**os.environ,'CGU':str(cgu)})
        funcs=object_functions(build/'librust_decimal.rlib')
        candidates={k:v for k,v in funcs.items() if '3str12handle_point' in k}
        matches={k:v for k,v in candidates.items() if mask_match(v,body)}
        details=[]
        for name,source in sorted(matches.items()):
            require([r['offset'] for r in source['relocations']]==list(fields),'exact masks')
            require(all(r['type']==4 for r in source['relocations']),'PLT32 fields')
            refs=[]
            for r in source['relocations']:
                dest=r['destination'].removeprefix('.text.unlikely.').removeprefix('.text.')
                child=funcs[dest]
                at=fields[r['offset']]
                size={0x5c422c0:17,0x5c42540:243,0x5c439f0:5}[at]
                refs.append(dict(**r,target=hex(at),source_child_length=len(child['body']),target_child_length=size,
                                 child_nonrelocation_match=mask_match(child,read(at,size))))
            details.append(dict(symbol=name,body_hex=source['body'].hex(),body_sha256=sha(source['body']),references=refs))
        builds.append(dict(codegen_units=cgu,probe_stdout=log,functions={k:dict(length=len(v['body']),sha256=sha(v['body'])) for k,v in sorted(candidates.items())},matches=details))
        shutil.rmtree(build)
    require(not builds[0]['matches'],'one-CGU negative profile')
    require(len(builds[1]['matches'])==4,'four identical parent candidates')
    require(builds[1]==builds[2],'two clean build equality')
    require(sum(all(r['child_nonrelocation_match'] for r in m['references']) for m in builds[1]['matches'])==2,'two immediate child compatible candidates')
    first=builds[1]['matches'][0]
    source=dict(body=bytes.fromhex(first['body_hex']),relocations=first['references'])
    masked={i for k in fields for i in range(k,k+4)}
    for i in range(49):
        if i in masked: continue
        bad=bytearray(body);bad[i]^=1
        require(not mask_match(source,bad),'nonrelocation corruption rejected')
    require(not mask_match(source,body[:-1]),'truncation rejected')
    require(not mask_match(source,read(START+1,49)),'shift rejected')
    sources={}
    for root in ['src/hl-node/vendor/rust_decimal-1.36.0','src/hl-node/vendor/arrayvec-0.7.9','src/node-runtime/vendor/num-traits-0.2.19']:
        base=Path(root)
        files=sorted(p for p in base.rglob('*') if p.is_file() and (p.suffix=='.rs' or p.name.startswith('LICENSE') or p.name in ['Cargo.toml','.cargo_vcs_info.json','README.md']))
        sources[root]={str(p.relative_to(base)):sha(p.read_bytes()) for p in files}
    report=dict(target_sha256=DIGEST,start=hex(START),end=hex(END),fde_hex=fde.hex(),target_body_hex=body.hex(),
                target_body_sha256=sha(body),disassembly=[f'{i.address:x} {i.bytes.hex()} {i.mnemonic} {i.op_str}' for i in instructions],
                registered_overlaps=overlaps,tools=dict(rustc=run(['rustc','+1.95.0','-Vv']),python=sys.version,capstone=capstone.__version__,pyelftools=elftools.__version__,ar=run(['ar','--version']).splitlines()[0]),
                sources=sources,builds=builds,controls=dict(nonrelocation_bit_flips=37,branch_displacement_bit_flips=3,truncation=True,shift=True),
                version_result='1.36.0 compatible; exact version unresolved; no other rust_decimal source version available in repository')
    encoded=json.dumps(report,indent=2,sort_keys=True)+'\n'
    if '--record' in sys.argv: (P/'measurements.json').write_text(encoded, encoding="utf-8")
    else:
        saved=json.loads((P/'measurements.json').read_text(encoding="utf-8"))
        # Tool patch versions and later registry additions are descriptive, not content masks.
        for k in ['target_sha256','target_body_hex','fde_hex','sources','builds','controls']:
            require(report[k]==saved[k],f'replay {k}')
    print('PASS: full 49-byte FDE; 37/37 nonrelocation bytes; 3 branch destinations; 4 parent candidates, 2 immediate-child-compatible candidates')
    print('PASS: 2 clean CGU16 builds; CGU1 negative control; 40 byte corruptions, truncation and shift rejected')
    print('PASS: licensed source probe, 14 strings and 128 ASCII classifications in each build')
    print(report['version_result'])

if __name__=='__main__': main()
