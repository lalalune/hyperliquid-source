#!/usr/bin/env python3
"""Audit the full unlinked TIF writer, including its compiler jump table."""
import argparse
import copy
import hashlib
import io
import json
from pathlib import Path
import struct
import subprocess
import sys
import tempfile

from capstone import Cs, CS_ARCH_X86, CS_MODE_64
from elftools.elf.elffile import ELFFile

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.path.insert(0, str(ROOT / 'tools'))
from byte_progress import compare, load_registry
from fde_extents import fde_extents

SHA = 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
START, END = 0x25da9d0, 0x25daaaa
WINDOW_ID = 'node115-re006-lower-tif-json-25da9d0'
# Offset in the complete unlinked body, RELA type, source binding, target VA.
EDGES = [
    (0x29, 2, 'jump-table', 0x5f004c),
    (0x39, 2, 'Alo', 0x5f145e),
    (0x42, 2, 'LiquidationMarket', 0x5f1475),
    (0x50, 2, 'Gtc', 0x5f1464),
    (0x59, 2, 'FrontendMarket', 0x5f1467),
    (0x67, 2, 'Ioc', 0x5f1461),
    (0x74, 4, 'ob_tif_escape', 0x25bf330),
    (0xad, 4, 'ob_tif_reserve', 0x231e050),
    (0xd0, 4, 'ob_tif_reserve', 0x231e050),
]
JUMPS = [0x36, 0x64, 0x4d, 0x56, 0x3f]
HELPERS = {
    0x25bf330: (0x25bf558, '99cbf31fe9220ad4cbc4788c82e3c3233e580dcd9219aef920bac7bb0f6ad18d'),
    0x231e050: (0x231e0de, '7b5b854d582267ec58848028410466269d55ee53fc950f2551acf0a9dffbb484'),
}


def require(ok, message):
    if not ok:
        raise ValueError(message)


def sha(data):
    return hashlib.sha256(data).hexdigest()


def build():
    with tempfile.TemporaryDirectory(prefix='lower-tif-json-') as tmp:
        subprocess.run(['cargo', '+1.95.0', 'rustc', '--release', '--offline', '--locked',
                        '--target-dir', tmp, '--', '--emit=obj', '-C', 'relocation-model=pie',
                        '-C', 'symbol-mangling-version=v0'], cwd=HERE, check=True)
        path, = (Path(tmp) / 'release/deps').glob('lower_tif_json-*.o')
        obj = ELFFile(io.BytesIO(path.read_bytes()))
    section, = [s for s in obj.iter_sections() if s.name.startswith('.text.') and s.name.endswith('9write_tif')]
    rela = obj.get_section_by_name('.rela' + section.name)
    symbols = obj.get_section(rela['sh_link'])
    rows, data = [], {}
    for r in rela.iter_relocations():
        sym = symbols.get_symbol(r['r_info_sym'])
        require(sym['st_value'] == 0, 'nonzero section symbol offset')
        dest = obj.get_section(sym['st_shndx'])
        binding = sym.name
        if dest.name.startswith('.rodata.'):
            sub = obj.get_section_by_name('.rela' + dest.name)
            if sub:
                binding = 'jump-table'
                data['source_table'] = dest.data().hex()
                data['source_table_relocations'] = []
                for entry in sub.iter_relocations():
                    ss = obj.get_section(sub['sh_link']).get_symbol(entry['r_info_sym'])
                    require(ss['st_value'] == 0, 'jump target section offset')
                    name = 'write_tif' if obj.get_section(ss['st_shndx']).name == section.name else ss.name
                    data['source_table_relocations'].append(dict(offset=entry['r_offset'], kind=entry['r_info_type'],
                                                                  addend=entry['r_addend'], symbol=name))
            else:
                binding = dest.data().decode('ascii')
                data.setdefault('source_literals', {})[binding] = dest.data().hex()
        rows.append(dict(offset=r['r_offset'], width=4, kind=r['r_info_type'], addend=r['r_addend'],
                         symbol=binding, object_symbol=sym.name or dest.name))
    return section.data(), rows, data


def target():
    node = (ROOT / 'artifacts/node/115/hl-node').read_bytes()
    require(sha(node) == SHA, 'target digest')
    elf = ELFFile(io.BytesIO(node))
    _, ranges, _ = fde_extents(node)
    fdes = {r['start']: r['end'] for r in ranges if r['section'] == '.text'}

    def read(name, start, size):
        sec = elf.get_section_by_name(name)
        offset = start - sec['sh_addr']
        require(0 <= offset <= sec['sh_size'] - size, f'{start:#x} outside {name}')
        return sec.data()[offset:offset+size]

    require(fdes[START] == END, 'writer FDE')
    for start, (end, digest) in HELPERS.items():
        require(fdes[start] == end and sha(read('.text', start, end-start)) == digest, 'helper FDE/digest')
    callers = []
    decoder = Cs(CS_ARCH_X86, CS_MODE_64)
    for start, end, pc in [(0x2598f40, 0x259941c, 0x259923c), (0x260cdc0, 0x260cedb, 0x260ce47)]:
        require(fdes[start] == end, 'caller FDE')
        instructions = {i.address: i for i in decoder.disasm(read('.text', start, end-start), start)}
        ins = instructions[pc]
        edge(ins.bytes, 1, pc, START)
        require(ins.mnemonic == 'call', 'caller instruction')
        callers.append(dict(start=start, end=end, site=pc, instruction=bytes(ins.bytes).hex()))
    data = dict(target_table=read('.rodata', 0x5f004c, 20).hex(), target_literals={}, callers=callers)
    for _, _, label, address in EDGES[1:6]:
        data['target_literals'][label] = read('.rodata', address, len(label)).hex()
    return read('.text', START, END-START), data


def edge(body, offset, start, dest):
    require(offset >= 1 and body[offset-1] == 0xe8, 'expected direct call')
    require(start + offset + 4 + struct.unpack_from('<i', body, offset)[0] == dest, 'call destination')


def audit(body, rows, auxiliary, target_body, observed):
    require(len(body) == len(target_body) == END-START, 'whole FDE extent')
    require(len(rows) == len(EDGES), 'RELA count')
    for row, (offset, kind, binding, destination) in zip(rows, EDGES, strict=True):
        require((row['offset'], row['width'], row['kind'], row['addend'], row['symbol']) ==
                (offset, 4, kind, -4, binding), 'RELA binding')
        require(body[offset:offset+4] == bytes(4), 'source operand was placed')
        actual = START + offset + 4 + struct.unpack_from('<i', target_body, offset)[0]
        require(actual == destination, 'target destination')
        if kind == 4:
            edge(target_body, offset, START, destination)
    require(set(auxiliary['source_literals']) == set(observed['target_literals']) ==
            {row[2] for row in EDGES[1:6]}, 'literal set')
    for label in auxiliary['source_literals']:
        require(bytes.fromhex(auxiliary['source_literals'][label]) == label.encode() ==
                bytes.fromhex(observed['target_literals'][label]), 'literal differs')
    require(auxiliary['source_table'] == bytes(20).hex(), 'unlinked jump table contents')
    expected = [dict(offset=i*4, kind=2, addend=dest+i*4, symbol='write_tif') for i, dest in enumerate(JUMPS)]
    require(auxiliary['source_table_relocations'] == expected, 'compiler jump table binding')
    disps = struct.unpack('<5i', bytes.fromhex(observed['target_table']))
    require([0x5f004c + d for d in disps] == [START+d for d in JUMPS], 'target jump table binding')
    for row in observed['callers']:
        edge(bytes.fromhex(row['instruction']), 1, row['site'], START)
    stats = compare(body, target_body, rows)
    require(stats['relocation_qualified'] and stats['non_relocation_bytes'] == 182, 'non-RELA mismatch')
    return stats


def controls(body, rows, auxiliary, target_body, observed):
    count = 0
    def reject(b=body, r=rows, a=auxiliary, t=target_body, o=observed):
        nonlocal count
        try:
            audit(b, r, a, t, o)
        except (ValueError, struct.error):
            count += 1
            return
        raise AssertionError('corruption accepted')
    reject(b=body[:-1]); reject(t=target_body[:-1])
    reject(b=bytes([body[0]^1])+body[1:]); reject(r=rows[:-1])
    for i, (off, _, _, dest) in enumerate(EDGES):
        bad = copy.deepcopy(rows); bad[i]['symbol'] = 'wrong-binding'; reject(r=bad)
        bad = bytearray(target_body)
        # Also rejects substituting another valid FDE/literal, not only interior addresses.
        alternative = 0x231e050 if dest == 0x25bf330 else 0x25bf330
        struct.pack_into('<i', bad, off, alternative-START-off-4); reject(t=bad)
        bad = bytearray(body); bad[off] = 1; reject(b=bad)
    for i in range(5):
        bad = copy.deepcopy(auxiliary); bad['source_table_relocations'][i]['addend'] += 1; reject(a=bad)
        bad = copy.deepcopy(observed); raw = bytearray.fromhex(bad['target_table']); raw[i*4] ^= 1
        bad['target_table'] = raw.hex(); reject(o=bad)
    for label in auxiliary['source_literals']:
        bad = copy.deepcopy(auxiliary); bad['source_literals'][label] = b'wrong'.hex(); reject(a=bad)
        bad = copy.deepcopy(observed); bad['target_literals'][label] = b'wrong'.hex(); reject(o=bad)
    for i in range(2):
        bad = copy.deepcopy(observed); raw = bytearray.fromhex(bad['callers'][i]['instruction']); raw[1] ^= 1
        bad['callers'][i]['instruction'] = raw.hex(); reject(o=bad)
    return count


def overlaps():
    matches = [w for w in load_registry(ROOT)['windows'] if w['target'] == 'node115' and
               w['start'] < END and START < w['end']]
    require(all(w['id'] == WINDOW_ID and (w['start'],w['end']) == (START,END) for w in matches),
            'another registered interval overlaps')
    require(len(matches) <= 1, 'duplicate registration')
    print('Overlap check:', len(matches), 'own window(s), zero competing intervals')


def main():
    parser = argparse.ArgumentParser(); parser.add_argument('--write', action='store_true'); args = parser.parse_args()
    version = subprocess.check_output(['rustc', '+1.95.0', '--version'], text=True).strip()
    require(version == 'rustc 1.95.0 (59807616e 2026-04-14)', 'compiler identity')
    print(version, 'node115', SHA, flush=True)
    overlaps()
    target_body, observed = target()
    body, rows, auxiliary = build()
    require((body, rows, auxiliary) == build(), 'two clean builds differ')
    stats = audit(body, rows, auxiliary, target_body, observed)
    negative = controls(body, rows, auxiliary, target_body, observed)
    for row, (_, _, _, dest) in zip(rows, EDGES, strict=True):
        row['destination'] = hex(dest)
        print(f"+{row['offset']:#x} {row['symbol']} -> {dest:#x}")
    record = dict(target_sha256=SHA, start=START, end=END, source_body_sha256=sha(body),
                  target_body_sha256=sha(target_body), relocations=rows, source_data=auxiliary,
                  target_data=observed, comparison=stats, raw_differences=[dict(offset=i,source=a,target=b)
                  for i,(a,b) in enumerate(zip(body,target_body)) if a!=b], negative_controls=negative,
                  helpers={hex(k):dict(end=v[0],sha256=v[1]) for k,v in HELPERS.items()})
    for name, data in [('bodies.bin', body), ('records.json', (json.dumps(record,indent=2)+'\n').encode())]:
        if args.write: (HERE/name).write_bytes(data)
        require((HERE/name).read_bytes() == data, name+' drift')
    print(f"Full FDE: {len(body)} bytes; raw {stats['raw_equal_bytes']}/{len(body)}; "
          f"outside nine RELAs 182/182; {negative} corruption controls rejected")
    print('Two clean offline locked builds agree. No address placement or captured execution.')
    overlaps()


if __name__ == '__main__':
    main()
