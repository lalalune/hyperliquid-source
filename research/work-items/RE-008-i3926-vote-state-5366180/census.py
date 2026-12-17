"""Static comparison of #115 vote-state serializers with batch 31 Rust objects."""
import argparse
import hashlib
import json
import struct
import sys
from pathlib import Path

from capstone import Cs, CS_ARCH_X86, CS_MODE_64
from elftools.elf.elffile import ELFFile

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.path.insert(0, str(ROOT / 'tools'))
from byte_progress import compare, summarize
from fde_extents import eh_frame_records

SHA = 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
WINDOW_PREFIX = 'node115-consensus-vote-state-rmp-'
# Target VA, length, layout model, one direct call site (where found).
CASES = [
    (0x5366180, 668, 'ValueState 104/72 BufWriter', 0x5322152),
    (0x5369540, 666, 'ValueState 32/12 BufWriter', 0x529bb40),
    (0x53697e0, 832, 'ValueState NoVoter Vec', 0x5322022),
    (0x5369f10, 730, 'UniqueKeyStateC V134 BufWriter', 0x52ebd7a),
    (0x536a1f0, 630, 'UniqueKeyState B32 BufWriter', 0x52e398a),
    (0x536a470, 710, 'UniqueKeyState UserUsd BufWriter', 0x52b50da),
    (0x536a740, 1014, 'UniqueKeyState UserUsd Vec', 0x52b5273),
    (0x536ab40, 1062, 'UniqueKeyState Hash Vec', 0x5277453),
    (0x536af70, 1162, 'UniqueKeyState unit Vec', 0x5319468),
    (0x536b400, 1021, 'UniqueKeyStateC V134 Vec', 0x52ebef3),
    (0x536b800, 664, 'UniqueKeyState Hash BufWriter', 0x52772ba),
    (0x536baa0, 1162, 'UniqueKeyState unit Vec', 0x52a7493),
]


def check(ok, why):
    if not ok:
        raise ValueError(why)


def sha(data):
    return hashlib.sha256(data).hexdigest()


def candidates(build):
    deps = build / 'x86_64-unknown-linux-gnu/release/deps'
    for path in sorted(deps.glob('consensus_rmp_batch31-*.consensus*.rcgu.o')):
        with path.open('rb') as stream:
            if stream.read(4) != b'\x7fELF':  # pre-LTO bitcode
                continue
            stream.seek(0)
            elf = ELFFile(stream)
            check(elf['e_type'] == 'ET_REL' and elf['e_machine'] == 'EM_X86_64', path)
            symbols = elf.get_section_by_name('.symtab')
            for sym in symbols.iter_symbols():
                if sym['st_size'] not in {case[1] for case in CASES}:
                    continue
                if sym['st_info']['type'] != 'STT_FUNC' or not sym['st_shndx'] or not any(
                        x in sym.name for x in ('ValueState', 'UniqueKeyState')):
                    continue
                section = elf.get_section(sym['st_shndx'])
                body = section.data()
                check(sym['st_value'] == 0 and len(body) == sym['st_size'], sym.name)
                rela = elf.get_section_by_name('.rela' + section.name)
                check(rela['sh_info'] == sym['st_shndx'], section.name)
                fields = []
                for r in rela.iter_relocations():
                    ref = symbols.get_symbol(r['r_info_sym'])
                    k = r['r_info_type']
                    check(k in (2, 4, 9) and r['r_addend'] == -4, ref.name)
                    row = dict(offset=r['r_offset'], width=4, kind=k, addend=-4, symbol=ref.name)
                    if k == 2:
                        i = ref['st_value']
                        literal = elf.get_section(ref['st_shndx']).data()[i:i+ref['st_size']]
                        check(literal in (b'vks', b'hvs', b'qst', b'vts', b'N', b'Q',
                                          b'QuorumStatus'), literal)
                        row['literal'] = literal.decode()
                    fields.append(row)
                yield sym.name, body, fields


def require_match(source, target, fields):
    result = compare(source, target, fields)
    check(result['relocation_qualified'], 'non-relocation difference')
    return result


def controls(source, target, fields):
    masked = {j for r in fields for j in range(r['offset'], r['offset']+4)}
    positions = [i for i in range(len(target)) if i not in masked]
    for i in (positions[0], positions[len(positions)//2], positions[-1], None):
        damaged = bytearray(target)
        if i is None:
            damaged.pop()
        else:
            damaged[i] ^= 1
        try:
            require_match(source, damaged, fields)
        except ValueError:
            continue
        raise ValueError(f'accepted damaged body at {i}')


def analyze(build):
    raw = (ROOT / 'artifacts/node/115/hl-node').read_bytes()
    check(sha(raw) == SHA, 'wrong capture')
    fdes = {r['start']: r['end'] for r in eh_frame_records(raw)[1]}
    with (ROOT / 'artifacts/node/115/hl-node').open('rb') as stream:
        elf = ELFFile(stream)
        text = elf.get_section_by_name('.text')
        ro = elf.get_section_by_name('.rodata')
        for sec, delta in ((text, 4096), (ro, 0)):
            check(sec['sh_addr'] - sec['sh_offset'] == delta, sec.name)
        rela = elf.get_section_by_name('.rela.dyn')
        got = [(r['r_info_type'], r['r_addend']) for r in rela.iter_relocations()
               if r['r_offset'] == 0x64e4d08]
        check(got == [(8, 0x2eabb50)] and 0x2eabb50 in fdes, 'hex helper slot')
    funcs = sorted(candidates(build))
    md = Cs(CS_ARCH_X86, CS_MODE_64)
    records, known, bodies = [], {}, bytearray()
    for va, size, label, caller in CASES:
        check(fdes[va] == va + size, hex(va))
        check(text['sh_addr'] <= va < va+size <= text['sh_addr']+text['sh_size'], hex(va))
        target = raw[va-4096:va-4096+size]
        matches = [(s, body, fields) for s, body, fields in funcs
                   if len(body) == size and label.split()[0] in s
                   and compare(body, target, fields)['relocation_qualified']]
        check(matches, f'no complete symbol match for {va:#x}')
        sym, body, fields = matches[0]
        result = require_match(body, target, fields)
        controls(body, target, fields)
        edges = []
        for r in fields:
            i = r['offset']
            dst = va + i + 4 + struct.unpack_from('<i', target, i)[0]
            edge = dict(offset=i, destination=hex(dst))
            if r['kind'] == 2:
                data = r['literal'].encode()
                check(ro['sh_addr'] <= dst < dst+len(data) <= ro['sh_addr']+ro['sh_size']
                      and raw[dst:dst+len(data)] == data, edge)
            elif r['kind'] == 9:
                check(dst == 0x64e4d08 and 'to_hex_raw' in r['symbol'], edge)
                edge['relative'] = '0x2eabb50'
            else:
                check(target[i-1] in (0xe8, 0xe9) and dst in fdes, edge)
                edge['end'] = hex(fdes[dst])
            edges.append(edge)
        ref = None
        if caller:
            base = max(a for a in fdes if a <= caller)
            decoded = md.disasm(raw[base-4096:fdes[base]-4096], base)
            check(any(ins.address == caller and ins.mnemonic in ('call', 'jmp') and
                      ins.op_str == hex(va) for ins in decoded), hex(caller))
            ref = dict(start=hex(base), end=hex(fdes[base]), site=hex(caller))
        if body not in known:
            known[body] = len(bodies)
            bodies.extend(body)
        records.append(dict(start=va, end=va+size, label=label, caller=ref,
                            target_body_sha256=sha(target), source_offset=known[body],
                            source_body_sha256=sha(body), symbol=sym, matches=len(matches),
                            relocations=fields, edges=edges, comparison=result))
    summary = summarize([r['comparison'] for r in records])
    return bytes(bodies), dict(target_sha256=SHA, summary=summary, records=records)


def build_delta(records, bodies_sha, census_sha):
    prefix = HERE.relative_to(ROOT).as_posix()
    path, evidence = prefix + '/bodies.bin', prefix + '/census.json'
    windows = []
    for n, r in enumerate(records):
        va = r['start']
        # Already registered by RE-001 in exact-copies.json. Keep the
        # independent rebuild and caller evidence without duplicate credit.
        if va in (0x53697e0, 0x536ab40, 0x536af70, 0x536baa0):
            continue
        windows.append(dict(
            id=WINDOW_PREFIX + f'{va:x}', component='consensus', target='node115',
            label=f"{r['label']} RMP serialize ({va:#x})", start=va, end=r['end'],
            target_body_sha256=r['target_body_sha256'],
            source=dict(path=path, encoding='binary', offset=r['source_offset'],
                        length=r['end']-va, body_sha256=r['source_body_sha256']),
            source_kind='first-party clean-room rebuild (Rust 1.95.0 batch 31 ThinLTO)',
            boundary_basis='Full #115 .text FDE and complete Rust STT_FUNC',
            evidence=evidence, relocations=dict(path=evidence, pointer=['records', n, 'relocations'])))
    return dict(windows=windows, evidence_sha256={path: bodies_sha, evidence: census_sha})


if __name__ == '__main__':
    parser = argparse.ArgumentParser()
    parser.add_argument('build', type=Path)
    parser.add_argument('--record', action='store_true')
    args = parser.parse_args()
    bodies, doc = analyze(args.build)
    print('RE-008 #3926 node115', SHA)
    for r in doc['records']:
        c = r['comparison']
        print(hex(r['start']), hex(r['end']), r['label'], c['raw_equal_bytes'], '/',
              c['bytes'], 'raw, fields', len(r['edges']), 'non-reloc diffs',
              c['non_relocation_difference_offsets'])
    print(doc['summary'])
    for name, blob in [('bodies.bin', bodies), ('census.json', (json.dumps(doc, indent=2)+'\n').encode())]:
        print(name, sha(blob))
        if args.record:
            (HERE / name).write_bytes(blob)
        else:
            check((HERE / name).read_bytes() == blob, name)
    print('PASS first/middle/last non-relocation flips and one-byte truncation rejected per FDE')
