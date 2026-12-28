#!/usr/bin/env python3
'''Extract the compiled connections.rs:571 spawn wrapper from a build.sh object and compare it with node #115.

  python3 -B rebuild.py --build OUT --write   refresh compiled.json, rebuilt.bin and comparison.json from build.sh OUT
  python3 -B rebuild.py --build OUT --check   require a fresh build to reproduce the committed files
  python3 -B rebuild.py --check               re-derive comparison.json from the committed compiled.json
The captured ELF is read as data only.
'''
import argparse
import hashlib
import importlib.util
import json
import re
import struct
import sys
from pathlib import Path

PACKET = Path(__file__).resolve().parent
ROOT = PACKET.parents[2]
sys.path.insert(0, str(ROOT / 'tools'))
import byte_progress  # noqa: E402

SPEC = importlib.util.spec_from_file_location('gossip_spawn_verify', PACKET / 'verify.py')
VERIFY = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(VERIFY)
SYMBOL = re.compile(r'(2hl11connections12spawn_gossip|_ZN2hl11connections12spawn_gossip17h[0-9a-f]{16}E)\Z')
NAMED = {r'drop_in_place': 0x5a3d8e0, r'bind_new_task': 0x5aa6ca0, r'current_thread.{0,16}Handle.{0,4}spawn': 0x5aa7320}
LOCATION = 0x64b8678  # node/src/connections.rs:571:5, checked by verify.py
KIND_NAMES = {2: 'PC32', 4: 'PLT32', 9: 'GOTPCREL', 22: 'GOTTPOFF', 41: 'GOTPCRELX', 42: 'REX_GOTPCRELX'}


def require(ok, message):
    if not ok:
        raise ValueError(message)


def extract(out):
    from elftools.elf.elffile import ELFFile
    from elftools.elf.relocation import RelocationSection
    found = []
    for path in sorted(Path(out).glob('target/release/deps/hl-*.rcgu.o')):
        with open(path, 'rb') as handle:
            elf = ELFFile(handle)
            symtab = elf.get_section_by_name('.symtab')
            if symtab is None:
                continue
            for sym in symtab.iter_symbols():
                if sym['st_info']['type'] != 'STT_FUNC' or not SYMBOL.search(sym.name):
                    continue
                section = elf.get_section(sym['st_shndx'])
                body = section.data()[sym['st_value']:sym['st_value'] + sym['st_size']]
                rows = []
                for rel in elf.iter_sections():
                    if isinstance(rel, RelocationSection) and rel['sh_info'] == sym['st_shndx']:
                        table = elf.get_section(rel['sh_link'])
                        for r in rel.iter_relocations():
                            offset = r['r_offset'] - sym['st_value']
                            if 0 <= offset < len(body):
                                target = table.get_symbol(r['r_info_sym'])
                                name = target.name or elf.get_section(target['st_shndx']).name
                                rows.append({'offset': offset, 'kind': r['r_info_type'], 'width': 4,
                                             'addend': r['r_addend'], 'symbol': name})
                found.append((body, sorted(rows, key=lambda row: row['offset'])))
    require(len(found) == 1, 'compiled wrapper not unique')
    body, rows = found[0]
    for row in rows:
        if row['kind'] == 22:
            row['relaxation'] = 'gottpoff-ie-le'
    return {'body': body.hex(), 'relocations': rows}


def label(symbol):
    if 'drop_in_place' in symbol:
        return 'drop_in_place'
    return re.sub(r'[.]llvm[.][0-9]+', '', symbol)


def bind(target, compiled):
    '''Resolve every PC-relative field in the target; one compiler symbol must give one address.'''
    addresses, rows, hits = {}, [], set()
    for row in compiled['relocations']:
        key = label(row['symbol'])
        if row['kind'] == 22:
            rows.append({'offset': row['offset'], 'kind': 'GOTTPOFF', 'symbol': key,
                         'target': 'relaxed to a thread-pointer immediate (link-time TLS layout)'})
            continue
        value, = struct.unpack_from('<i', target, row['offset'])
        destination = value + VERIFY.START + row['offset'] - row['addend']
        require(addresses.setdefault(row['symbol'], destination) == destination, 'operand moved: ' + key)
        for pattern, address in NAMED.items():
            if re.search(pattern, row['symbol']):
                require(destination == address, key + ' expected at ' + hex(address))
                hits.add(pattern)
        if row['kind'] == 2 and destination == LOCATION:
            hits.add('Location')
        where = ('GOT slot ' if row['kind'] in (9, 41, 42) else '') + hex(destination)
        rows.append({'offset': row['offset'], 'kind': KIND_NAMES.get(row['kind'], row['kind']), 'symbol': key,
                     'target': where})
    require(hits == set(NAMED) | {'Location'}, 'named operand missing: ' + repr(set(NAMED) | {'Location'} - hits))
    return rows


def document(compiled):
    data = VERIFY.TARGET.read_bytes()
    require(hashlib.sha256(data).hexdigest() == VERIFY.TARGET_SHA256, 'target SHA-256')
    target = VERIFY.Elf(data).read(VERIFY.START, VERIFY.END - VERIFY.START)
    source = bytes.fromhex(compiled['body'])
    result = byte_progress.compare(source, target, compiled['relocations'])
    keys = ('bytes', 'raw_equal_bytes', 'relocation_bytes', 'non_relocation_bytes', 'equal_non_relocation_bytes',
            'relocation_qualified')
    return {
        'target': {'start': hex(VERIFY.START), 'end': hex(VERIFY.END), 'bytes': len(target),
                   'body_sha256': hashlib.sha256(target).hexdigest()},
        'source_body_sha256': hashlib.sha256(source).hexdigest(),
        'comparison': {k: result[k] for k in keys},
        'operands': bind(target, compiled),
    }


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--build', type=Path)
    group = parser.add_mutually_exclusive_group(required=True)
    group.add_argument('--check', action='store_true')
    group.add_argument('--write', action='store_true')
    args = parser.parse_args()
    committed = json.loads((PACKET / 'compiled.json').read_text(encoding="utf-8")) if (PACKET / 'compiled.json').exists() else None
    compiled = extract(args.build) if args.build else committed
    if args.build and args.check:
        require(compiled == committed, 'fresh build differs from compiled.json')
    out = document(compiled)
    text = json.dumps(out, indent=1) + chr(10)
    if args.write:
        (PACKET / 'compiled.json').write_text(json.dumps(compiled, indent=1) + chr(10), encoding="utf-8")
        (PACKET / 'rebuilt.bin').write_bytes(bytes.fromhex(compiled['body']))
        (PACKET / 'comparison.json').write_text(text, encoding="utf-8")
    else:
        require((PACKET / 'comparison.json').read_text(encoding="utf-8") == text, 'comparison.json differs')
        require((PACKET / 'rebuilt.bin').read_bytes() == bytes.fromhex(compiled['body']), 'rebuilt.bin differs')
    print(json.dumps(out['comparison']))


if __name__ == '__main__':
    sys.exit(main())
