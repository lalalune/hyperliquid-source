#!/usr/bin/env python3
"""Static #115 recovery; never executes target instructions or captured programs."""
import hashlib
import importlib.util
import io
import json
from pathlib import Path
import struct
import sys
from capstone import Cs, CS_ARCH_X86, CS_MODE_64
from capstone.x86 import X86_OP_IMM, X86_OP_MEM, X86_REG_RIP
from elftools.elf.elffile import ELFFile

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.path.insert(0, str(ROOT / 'tools'))
from byte_progress import load_registry, compare
TARGET = ROOT / 'artifacts/node/115/hl-node'
DIGEST = 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
START, END = 0x2699d20, 0x2699e37
OLD = ROOT / 'research/work-items/RE-001-node115-first-party-serialize-census'
OTHER = ROOT / 'research/work-items/RE-002-i3929-p12-vote-action-pretty-json'


def require(ok, why):
    if not ok:
        raise AssertionError(why)


def sha(b):
    return hashlib.sha256(b).hexdigest()


def read_va(elf, va, size):
    for s in elf.iter_sections():
        if s['sh_type'] != 'SHT_NOBITS' and s['sh_addr'] <= va and va + size <= s['sh_addr'] + s['sh_size']:
            return s.data()[va-s['sh_addr']:va-s['sh_addr']+size]
    raise AssertionError('VA outside file-backed section')


def decode(body, start):
    cs = Cs(CS_ARCH_X86, CS_MODE_64)
    cs.detail = True
    ins = list(cs.disasm(body, start))
    require(sum(i.size for i in ins) == len(body), 'incomplete decode')
    return ins


def facts(body):
    ins = decode(body, START)
    boundaries = {i.address for i in ins}
    branches, calls, rip = [], [], []
    for i in ins:
        if i.mnemonic.startswith('j'):
            require(i.operands[0].type == X86_OP_IMM, 'unexpected indirect jump')
            dest = i.operands[0].imm
            require(dest in boundaries, 'branch outside instruction boundary')
            branches.append([hex(i.address), i.mnemonic, hex(dest)])
        if i.mnemonic == 'call':
            o = i.operands[0]
            dest = o.imm if o.type == X86_OP_IMM else i.address+i.size+o.mem.disp
            calls.append([hex(i.address), 'direct' if o.type == X86_OP_IMM else 'slot', hex(dest)])
        for o in i.operands:
            if o.type == X86_OP_MEM and o.mem.base == X86_REG_RIP:
                rip.append([hex(i.address), hex(i.address+i.size+o.mem.disp)])
    return {'instructions': [[hex(i.address), bytes(i.bytes).hex(), i.mnemonic, i.op_str] for i in ins],
            'branches': branches, 'calls': calls, 'rip_references': rip}


def overlapping(rows, start, end):
    return [r for r in rows if r['start'] < end and start < r['end']]


def reject(fn, label):
    try:
        fn()
    except (AssertionError, ValueError):
        return label
    raise AssertionError('negative control accepted: '+label)


def main():
    evidence = json.loads((HERE / 'observations.json').read_text(encoding="utf-8"))
    data = TARGET.read_bytes()
    require(sha(data) == DIGEST, 'wrong target digest')
    elf = ELFFile(io.BytesIO(data))
    require(elf['e_machine'] == 'EM_X86_64' and elf.elfclass == 64, 'wrong architecture')
    body = read_va(elf, START, END-START)
    require(sha(body) == evidence['body_sha256'], 'body digest drift')
    fdes = [e for e in elf.get_dwarf_info().EH_CFI_entries() if hasattr(e, 'header') and 'initial_location' in e.header]
    require(any(e['initial_location'] == START and e['address_range'] == END-START for e in fdes), 'FDE mismatch')
    require(facts(body) == evidence['facts'], 'instruction/CFG/reference drift')
    require(read_va(elf, 0x447160, 8).hex() == 'c0012dc0012dc000', 'format template drift')
    rel = {r['r_offset']: r['r_addend'] for r in elf.get_section_by_name('.rela.dyn').iter_relocations() if r['r_info_type'] == 8}
    for slot, dest in evidence['relative_slots'].items():
        require(rel[int(slot,16)] == int(dest,16), 'relative relocation drift')
    for x in evidence['callers']:
        s,e,site = (int(x[k],16) for k in ('start','end','site'))
        require(any(f['initial_location']==s and f['address_range']==e-s for f in fdes), 'caller FDE drift')
        ins = decode(read_va(elf,s,e-s),s)
        require(any(i.address==site and i.mnemonic=='call' and i.operands[0].type==X86_OP_IMM and i.operands[0].imm==START for i in ins), 'caller xref drift')

    # Materialized shards, not the stale inline-only census registry reader.
    registry = load_registry(ROOT)
    current = [w for w in registry['windows'] if w['target']=='node115']
    require(not overlapping(current, START, END), 'new recovery already owned by registry')
    spec = importlib.util.spec_from_file_location('w14n15_census', OLD/'census.py')
    census = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(census)
    sibling = [{'start':a,'end':b,'label':label} for a,b,label in census.collect_existing_intervals(False,True)]
    require(not overlapping(sibling, START, END), 'new recovery overlaps sibling census/records')

    # Preserve the real blocker. Authenticate exact focused rows, not registry file hashes.
    collision = json.loads((HERE/'collision.json').read_text(encoding="utf-8"))
    for name, packet in [('original',OLD),('newer',OTHER)]:
        rows = json.loads((packet/'records.json').read_text(encoding="utf-8"))['records']
        selected = [r for r in rows if r['start']==0x269b490]
        require(selected == [collision[name]], 'focused collision record drift')
        r = selected[0]
        require(r['end']==0x269b61a, 'collision extent drift')
        src = (packet/'bodies.bin').read_bytes()[r['source_offset']:r['source_offset']+r['end']-r['start']]
        require(sha(src)==r['source_body_sha256'], 'collision source digest')
        target = read_va(elf,r['start'],r['end']-r['start'])
        require(sha(target)==collision['original']['target_body_sha256'], 'collision target digest')
        require(compare(src,target,r['relocations'])['relocation_qualified'], 'collision comparison')
    require(collision['original']['source_body_sha256']==collision['newer']['source_body_sha256'], 'different collision sources')
    require(overlapping([collision['newer']],0x269b490,0x269b61a), 'real collision lost')

    controls = []
    controls.append(reject(lambda: require(sha(data[:-1]+bytes([data[-1]^1]))==DIGEST,'digest'), 'target mutation'))
    for offset,label in [(0x9f,'writer call'),(0xb1,'success discriminator'),(0xb2,'error branch'),(0xe1,'cleanup call')]:
        bad=bytearray(body);bad[offset]^=1
        controls.append(reject(lambda: require(facts(bytes(bad))==evidence['facts'],'facts'), label+' mutation'))
    controls.append(reject(lambda: require(not overlapping(current+[{'start':START+1,'end':END+1}],START,END),'overlap'), 'injected partial ownership'))
    require(not overlapping([{'start':END,'end':END+1},{'start':START-1,'end':START}],START,END),'adjacency is not overlap')
    controls.append(reject(lambda: require(any(f['initial_location']==START and f['address_range']==END-START-1 for f in fdes),'extent'),'truncated FDE'))
    print(json.dumps({'target_sha256':DIGEST,'recovered_function':[hex(START),hex(END)],'bytes':len(body),
        'instructions':len(evidence['facts']['instructions']),'callers':len(evidence['callers']),
        'controls_rejected':controls,'registry_overlap':False,'census_overlap':False,
        'historical_census_collision':'confirmed; focused regression remains failing',
        'captured_target_executed':False},indent=2))

if __name__ == '__main__':
    main()
