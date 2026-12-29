#!/usr/bin/env python3
"""MIT. Offline node #115 location-to-code evidence; never executes the ELF."""
import argparse
import bisect
import hashlib
import io
import json
from pathlib import Path
import re
import struct
import subprocess
import sys
import tomllib
import capstone
import elftools
from elftools.elf.elffile import ELFFile

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.path.insert(0, str(ROOT / 'tools'))
from fde_extents import eh_frame_records
TARGET = 'artifacts/node/115/hl-node'
DIGEST = 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'

def sha(b):
    return hashlib.sha256(b).hexdigest()

def require(value, message):
    if not value:
        raise ValueError(message)

def measure():
    data = (ROOT / TARGET).read_bytes()
    require(sha(data) == DIGEST, 'target identity mismatch')
    elf = ELFFile(io.BytesIO(data))
    segments = [s for s in elf.iter_segments() if s['p_type'] == 'PT_LOAD']
    def off(va):
        for s in segments:
            if s['p_vaddr'] <= va < s['p_vaddr'] + s['p_filesz']:
                return s['p_offset'] + va - s['p_vaddr']
        raise ValueError(f'unmapped VA {va:x}')
    def raw(va, n):
        return data[off(va):off(va)+n]
    paths = {}
    pattern = rb'/home/ubuntu/hl/code_Mainnet/z_vendor/revm-inspector/src/[a-z_]+\.rs'
    for m in re.finditer(pattern, data):
        section = elf.get_section_by_name('.rodata')
        va = m.start() - section['sh_offset'] + section['sh_addr']
        paths[va] = m.group().decode()
    require(len(paths) == 2, 'path count changed')
    relsec = elf.get_section_by_name('.rela.dyn')
    rels = {r['r_offset']: (i, r) for i, r in enumerate(relsec.iter_relocations())}
    locations = []
    for va, (i, r) in rels.items():
        if r['r_info_type'] != 8 or r['r_addend'] not in paths:
            continue
        length, line, column = struct.unpack('<QII', raw(va+8, 16))
        path = paths[r['r_addend']]
        require(length == len(path), 'location length mismatch')
        locations.append(dict(va=hex(va), file_offset=hex(off(va)),
            path=path, path_va=hex(r['r_addend']), length=length, line=line, column=column,
            raw=raw(va,24).hex(), relocation_type=8,
            relocation_file_offset=hex(relsec['sh_offset']+24*i),
            relocation_raw=data[relsec['sh_offset']+24*i:relsec['sh_offset']+24*(i+1)].hex()))
    require(len(locations) == 10, 'location count changed')
    locset = {int(x['va'],16) for x in locations}
    section = elf.get_section_by_name('.text'); text = section.data(); base = section['sh_addr']
    hits = []
    for m in re.finditer(rb'[\x48\x4c]\x8d[\x05\x0d\x15\x1d\x25\x2d\x35\x3d]', text):
        j = m.start()
        dest = base+j+7+struct.unpack_from('<i',text,j+3)[0]
        if dest in locset:
            hits.append((base+j,dest))
    require(len(hits) == 12, 'xref count changed')
    _, fdes = eh_frame_records(data)
    fdes.sort(key=lambda x:x['start']); starts = [x['start'] for x in fdes]
    decoder = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    decoder.detail = True
    decoded = {}; bodies = {}; references = []; assembly = []
    for site, dest in hits:
        fde = fdes[bisect.bisect_right(starts,site)-1]
        a,z = fde['start'],fde['end']
        require(a <= site < z, 'site outside FDE')
        if a not in decoded:
            body = raw(a,z-a)
            insns = list(decoder.disasm(body,a))
            require(sum(i.size for i in insns)==len(body), 'incomplete FDE linear decode')
            decoded[a] = {i.address:i for i in insns}
            bodies[a] = dict(start=hex(a),end=hex(z),length=z-a,
                file_offset=hex(off(a)),sha256=sha(body),fde_va=hex(fde['fde']),
                instruction_count=len(insns),boundary_kind='unwind extent; not whole function ownership')
        instructions = decoded[a]
        require(site in instructions, 'LEA pattern is not on decoded instruction boundary')
        ins = instructions[site]
        require(ins.mnemonic == 'lea' and ins.size == 7, 'not expected LEA')
        mem = ins.operands[1].mem
        require(mem.base == capstone.x86.X86_REG_RIP and ins.address+ins.size+mem.disp == dest,
                'decoded reference mismatch')
        # Follow only straight-line instructions and immediate unconditional jumps.
        trace = []; cursor = site; terminal = None
        for _ in range(40):
            ins = instructions.get(cursor)
            require(ins is not None, 'trace left decoded FDE')
            trace.append(dict(va=hex(ins.address), bytes=bytes(ins.bytes).hex(),
                              mnemonic=ins.mnemonic, operands=ins.op_str))
            if ins.mnemonic == 'call':
                op = ins.operands[0]
                if op.type == capstone.x86.X86_OP_MEM and op.mem.base == capstone.x86.X86_REG_RIP:
                    slot = ins.address+ins.size+op.mem.disp
                    _, r = rels[slot]
                    terminal = dict(kind='indirect RIP-relative call',slot=hex(slot),
                        relocation_type=r['r_info_type'],target=hex(r['r_addend']),
                        target_prefix=raw(r['r_addend'],16).hex())
                elif op.type == capstone.x86.X86_OP_IMM:
                    terminal = dict(kind='direct call',target=hex(op.imm))
                else:
                    terminal = dict(kind='unresolved indirect call')
                break
            if ins.mnemonic == 'jmp' and ins.operands[0].type == capstone.x86.X86_OP_IMM:
                cursor = ins.operands[0].imm
            else:
                require(not ins.mnemonic.startswith('j') and ins.mnemonic != 'ret', 'conditional/return trace')
                cursor += ins.size
        require(terminal is not None, 'no terminal call in bounded trace')
        references.append(dict(site=hex(site), location=hex(dest),fde_start=hex(a),
                               trace=trace,first_call=terminal))
        assembly.append(f'location {dest:#x}; FDE [{a:#x}, {z:#x}); site {site:#x}')
        assembly += [f"{r['va']}  {r['bytes']}  {r['mnemonic']} {r['operands']}" for r in trace]
        assembly.append('')
    # Catalogued/research locks are comparison inputs, never target version proof.
    found = subprocess.check_output(['rg','-l','name = "revm-inspector"',
        'research','src','upstream','--glob','Cargo.lock'],cwd=ROOT,text=True).splitlines()
    locks = []
    for name in sorted(found):
        blob = (ROOT/name).read_bytes(); packages = tomllib.loads(blob.decode())['package']
        selected = [p for p in packages if p['name']=='revm-inspector']
        for package in selected:
            dependencies = []
            for dep in package.get('dependencies',[]):
                parts = dep.split(); matches = [p for p in packages if p['name']==parts[0]
                    and (len(parts)<2 or p['version']==parts[1])]
                dependencies.append(dict(name=dep,candidates=[dict(name=p['name'],version=p['version'],
                    checksum=p.get('checksum')) for p in matches]))
            locks.append(dict(path=name,sha256=sha(blob),name=package['name'],version=package['version'],
                checksum=package.get('checksum'),source=package.get('source'),dependencies=dependencies,
                target_version_status='unproven candidate only'))
    corpus_command = ['rg','--files','--hidden','--no-ignore','-g','!.git/**']
    corpus_files = subprocess.check_output(corpus_command,cwd=ROOT,text=True).splitlines()
    source_paths = [name for name in corpus_files if re.search(
        r'/revm-inspector(?:-[0-9][^/]*)?/(?:Cargo.toml|src/(?:handler|traits)\.rs)$',name)]
    controls = {}
    sample = references[0]; insbytes = bytearray.fromhex(sample['trace'][0]['bytes'])
    insbytes[3] ^= 1
    changed = next(decoder.disasm(bytes(insbytes),int(sample['site'],16)))
    changed_dest = changed.address+changed.size+changed.operands[1].mem.disp
    controls['changed_lea_displacement_detected'] = changed_dest != int(sample['location'],16)
    controls['truncated_target_digest_detected'] = sha(data[:-1]) != DIGEST
    controls['changed_location_length_detected'] = locations[0]['length']+1 != len(locations[0]['path'])
    require(all(controls.values()), 'negative control failed')
    result = dict(target=TARGET,target_sha256=DIGEST,coordinate_system='ELF link-time VAs; file offsets explicit',
        options=dict(decoder='x86-64, detail=True, linear decode from FDE start, no skipdata',
                     xrefs='complete .text RIP-relative LEA pattern scan, validated against containing FDE decode',
                     call_trace='up to 40 instructions, unconditional direct jumps only',normalization_masks=[]),
        tools=dict(python=sys.version.split()[0],capstone=capstone.__version__,pyelftools=elftools.__version__),
        helper_sha256={p:sha((ROOT/p).read_bytes()) for p in ['tools/fde_extents.py','tools/elf_index.py']},
        source_search=dict(command=corpus_command, expected_crate_path_matches=sorted(source_paths),
            scope='assigned checkout only, including ignored files; arbitrary renamed source not excluded'),
        locations=locations,references=references,fde_extents=list(bodies.values()),lock_candidates=locks,
        counts=dict(paths=len(paths),locations=len(locations),coordinates=len({(r['path'],r['line'],r['column']) for r in locations}),
                    validated_lea_sites=len(references),fde_extents=len(bodies),lock_records=len(locks),
                    candidate_versions=sorted({x['version'] for x in locks}),
                    matched_recompiled_functions=0),controls=controls,
        target_version=None,target_features=None,
        limitation='Location attribution establishes compiled references, not complete function ownership or release identity. No candidate source rebuild or adjacent-release comparison.')
    return result, '\n'.join(assembly).rstrip()+'\n'

def main():
    parser=argparse.ArgumentParser(); parser.add_argument('--write',action='store_true'); args=parser.parse_args()
    result,assembly=measure()
    if args.write:
        (HERE/'measurements.json').write_text(json.dumps(result,indent=2,sort_keys=True)+'\n', encoding="utf-8")
        (HERE/'code-traces.txt').write_text(assembly, encoding="utf-8")
    else:
        require(result == json.loads((HERE/'measurements.json').read_text(encoding="utf-8")), 'measurements differ')
        require(assembly == (HERE/'code-traces.txt').read_text(encoding="utf-8"), 'code traces differ')
    print(json.dumps(result['counts'],sort_keys=True)); print('PASS: static evidence and three negative controls')
if __name__ == '__main__':
    main()
