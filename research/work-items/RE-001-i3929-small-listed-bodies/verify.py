#!/usr/bin/env python3
"""Compare two small compiled functions with complete node #115 FDEs. Static only, nothing is linked or run.

  verify.py             recheck bodies.bin and records.json against the node
  verify.py --rebuild   compile both functions again first (rustc 1.95.0, offline) and compare with bodies.bin
  verify.py --write     compile and write bodies.bin and records.json
"""
import hashlib
import json
import struct
import subprocess
import sys
import tempfile
from pathlib import Path

from elftools.elf.elffile import ELFFile

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.path.insert(0, str(ROOT / 'tools'))
from byte_progress import compare  # noqa: E402
from fde_extents import fde_extents  # noqa: E402

NODE = ROOT / 'artifacts/node/115/hl-node'
SHA = 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
LABEL = b'tokio_spawn_forever_scheduled'
CASES = (('scheduled', 0x15d86b0, 114), ('zero', 0x59450a0, 3))
CONSTRUCTOR = 0x1548bb0  # registered as node115-fp-transport-3911-dec24-observer-constructor-1548bb0


def need(ok, why):
    if not ok:
        raise SystemExit('FAIL ' + why)


def sha(data):
    return hashlib.sha256(data).hexdigest()


def functions(path):
    """Code and relocation fields of the two exported functions of an object file."""
    found = {}
    with open(path, 'rb') as handle:
        elf = ELFFile(handle)
        symbols = elf.get_section_by_name('.symtab')
        for name, _, size in CASES:
            for symbol in symbols.get_symbol_by_name(name) or ():
                section = elf.get_section(symbol['st_shndx'])
                need(symbol['st_value'] == 0 and symbol['st_size'] == section['sh_size'], name + ' is not its whole section')
                fields = []
                rows = elf.get_section_by_name('.rela' + section.name)
                for r in rows.iter_relocations() if rows else ():
                    to = symbols.get_symbol(r['r_info_sym'])
                    if r['r_info_type'] == 2:  # PC32 to a constant, named by its bytes
                        what = 'const:' + elf.get_section(to['st_shndx']).data()[to['st_value']:].hex()
                    else:
                        what = to.name
                    fields.append({'offset': r['r_offset'], 'width': 4, 'kind': r['r_info_type'],
                                   'addend': r['r_addend'], 'symbol': what})
                found[name] = section.data(), fields
    return found


def build():
    with tempfile.TemporaryDirectory() as folder:
        out = Path(folder)
        rust = ['rustc', '+1.95.0', '--edition=2021', '--target', 'x86_64-unknown-linux-gnu', '-O']
        lib = out / 'libnode115_scheduled_factor.rlib'
        subprocess.run(rust + ['--crate-name=node115_scheduled_factor', '--crate-type=rlib',
                               ROOT / 'src/node115-scheduled-factor/src/lib.rs', '-o', lib], check=True)
        result = {}
        for source in (HERE.parent / 'RE-015-node115-part-constants-03-proof/probe.rs', HERE / 'zero.rs'):
            obj = out / (source.stem + '.o')
            subprocess.run(rust + ['--extern', f'node115_scheduled_factor={lib}', '--crate-type=lib', '--emit=obj',
                                   source, '-o', obj], check=True)
            result.update(functions(obj))
        return result


def main(args):
    need(set(args) <= {'--rebuild', '--write'}, 'unknown option')
    data = NODE.read_bytes()
    need(sha(data) == SHA, 'node digest')
    fdes = {row['start']: row['end'] for row in fde_extents(data)[1]}
    with NODE.open('rb') as handle:
        elf = ELFFile(handle)
        loads = [(s['p_vaddr'], s['p_offset'], s['p_filesz']) for s in elf.iter_segments() if s['p_type'] == 'PT_LOAD']
        rows = elf.get_section_by_name('.rela.dyn')
        names = elf.get_section(rows['sh_link'])
        slots = {}
        for r in rows.iter_relocations():
            slots[r['r_offset']] = r['r_addend'] if r['r_info_type'] == 8 else names.get_symbol(r['r_info_sym']).name

    def read(va, size):
        for start, offset, length in loads:
            if start <= va and va + size <= start + length:
                return data[offset + va - start:offset + va - start + size]
        raise SystemExit(f'FAIL unmapped {va:#x}')

    saved = HERE / 'bodies.bin', HERE / 'records.json'
    if '--write' in args or '--rebuild' in args:
        built = build()
    else:
        doc, code = json.loads(saved[1].read_text()), saved[0].read_bytes()
        built = {r['name']: (code[r['source_offset']:r['source_offset'] + r['end'] - r['start']],
                             [{k: v for k, v in f.items() if k != 'target'} for f in r['relocations']])
                 for r in doc['records']}
    bodies, records = b'', []
    for name, start, size in CASES:
        body, fields = built[name]
        need(fdes.get(start) == start + size and len(body) == size, name + ' extent')
        target = read(start, size)
        for f in fields:
            to = start + f['offset'] - f['addend'] + struct.unpack_from('<i', target, f['offset'])[0]
            if f['symbol'].startswith('const:'):
                value = bytes.fromhex(f['symbol'][6:])
                need(value in (LABEL, struct.pack('<d', 0.1)) and read(to, len(value)) == value, f'{name} constant')
            else:
                need(slots.get(to) == {'construct': CONSTRUCTOR, 'memcpy': 'memcpy'}[f['symbol']], f'{name} call')
            f['target'] = hex(to)
        result = compare(body, target, fields)
        need(result['relocation_qualified'], name + ' differs outside its operands')
        for at in range(size):  # one flipped bit in any compared byte must be noticed
            if not any(f['offset'] <= at < f['offset'] + 4 for f in fields):
                bad = body[:at] + bytes([body[at] ^ 1]) + body[at + 1:]
                need(not compare(bad, target, fields)['relocation_qualified'], f'{name}: flipped byte {at} accepted')
        records.append({'name': name, 'start': start, 'end': start + size, 'source_offset': len(bodies),
                        'source_body_sha256': sha(body), 'target_body_sha256': sha(target),
                        'raw_equal_bytes': result['raw_equal_bytes'], 'relocations': fields})
        bodies += body
        print(f"{start:#x} {name} {size} bytes, {result['raw_equal_bytes']} raw-equal, "
              f"{len(fields)} operands checked, 0 differences outside them")
    text = json.dumps({'target_sha256': SHA, 'compiler': 'rustc 1.95.0', 'records': records}, indent=1) + '\n'
    if '--write' in args:
        saved[0].write_bytes(bodies)
        saved[1].write_text(text)
    need(saved[0].read_bytes() == bodies and saved[1].read_text() == text, 'saved files differ')


if __name__ == '__main__':
    main(sys.argv[1:])
