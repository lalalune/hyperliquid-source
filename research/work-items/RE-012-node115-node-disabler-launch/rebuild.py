#!/usr/bin/env python3
"""Compare the disable worker functions compiled from probe/ with node #115.

compiled.json holds complete compiler functions and their relocations. Code
bytes outside the relocation fields must be equal. Each field is then checked
for what it refers to: a registered body, literal, panic Location or vtable.
"""
import argparse
import collections
import importlib.util
import json
from pathlib import Path
import re
import struct
import sys

PACKET = Path(__file__).resolve().parent
ROOT = PACKET.parents[2]
REL = PACKET.relative_to(ROOT).as_posix()
SPEC = importlib.util.spec_from_file_location(
    'node_error_release', ROOT / 'research/work-items/RE-012-node115-node-error-release/rebuild.py')
BASE = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(BASE)
Elf, compare, masked_matches, object_functions, require, sha = (
    BASE.Elf, BASE.compare, BASE.masked_matches, BASE.object_functions, BASE.require, BASE.sha)

REGISTRY = BASE.REGISTRY
CLOSURE = 'node_rs..node_disabler..$u7b$$u7b$closure$u7d$$u7d$$GT$'
# key: compiler symbol text, label, dependency
FUNCTIONS = {
    'launch': ('4node7node_rs13node_disabler17h', 'Disable worker launch, node.rs:950', None),
    'future': ('drop_in_place$LT$node..' + CLOSURE, 'Disable worker future drop', None),
    'request': ('drop_in_place$LT$node..node_rs..Signer$GT$', 'Disable worker signer request drop', None),
    'state': ('Arc$LT$T$C$A$GT$9drop_slow', 'Arc::drop_slow of the 0xb28-byte locked state', 'rust-alloc'),
}
# The state release is told apart from other Arc instances by its allocation size.
STATE_SIZE = struct.pack('<I', 0xb38)
POLL = ('node_disabler28_$u7b$$u7b$closure$u7d$$u7d$17h', 0x5a6d200)
# Compiler symbol text: text in the label of the registered body behind the GOT slot.
IMPORTS = {'_rjem_malloc': '_rjem_malloc', '_rjem_sdallocx': '_rjem_sdallocx', 'expect_failed': 'expect_failed',
           'panic_in_cleanup': 'panic_in_cleanup', '5futex': '4Once4call', 'handle_alloc_error': 'handle_alloc_error'}


def name_of(symbol):
    return re.sub(r'17h[0-9a-f]{16}E', '', symbol).removeprefix('.text.')


def operand(symbol, addend, kind, heads, content, relocations):
    """Compiler-side description of one field."""
    name, kind_of, where, value, size = symbol
    flags = heads[where][2] if 0 < where < len(heads) else 4
    if kind != 2 or flags & 4 or not where:
        return {'symbol': name_of(name)}
    data, rows = content(heads[where]) if heads[where][1] != 8 else b'', relocations[where]
    at = value + addend + 4
    rows = sorted((r for r in rows if at <= r[0] < at + 64), key=lambda r: r[0])
    if not rows:
        return {'symbol': 'static'} if flags & 1 else {'literal': data[at:].hex()}
    if len(rows) >= 1 and rows[0][0] == at and flags & 1 == 1 and 'node_disabler' not in rows[0][2][0] \
            and struct.unpack_from('<Q', data, at + 8)[0] < 64 and rows[0][2][0].startswith('.rodata'):
        length, line, column = struct.unpack_from('<QII', data, at + 8)
        source = content(heads[rows[0][2][2]])[rows[0][2][3] + rows[0][3]:][:length]
        return {'location': [source.decode(), line, column]}
    size, align = struct.unpack_from('<QQ', data, at + 8)
    return {'vtable': [size, align], 'slots': {str(r[0] - at): name_of(r[2][0]) for r in rows if r[0] < at + 32}}


def objects(directory):
    for path in sorted(Path(directory).glob('target/release/deps/hl-*.node-*.rcgu.o')):
        yield from object_functions(path)


def extract(directory):
    found, poll = {}, None
    for name, body, rows, value, _, heads, content, relocations in objects(directory):
        if POLL[0] in name:
            poll = {'symbol_contains': POLL[0], 'body': body.hex(), 'relocations': [
                {'offset': r[0] - value, 'kind': r[1], 'width': 4, 'addend': r[3]} for r in sorted(rows, key=lambda r: r[0])]}
        key = next((k for k, v in FUNCTIONS.items() if v[0] in name), None)
        if key is None or key == 'state' and STATE_SIZE not in body:
            continue
        require(key not in found, 'Duplicate compiler function: ' + key)
        ids = {}
        found[key] = {'symbol_contains': FUNCTIONS[key][0], 'body': body.hex(), 'relocations': []}
        for offset, kind, symbol, addend in sorted(rows, key=lambda r: r[0]):
            # Separate symbols with one demangled name, such as Arc::drop_slow, stay separate.
            ids.setdefault(symbol, len(ids))
            found[key]['relocations'].append({
                'offset': offset - value, 'kind': kind, 'width': 4, 'addend': addend, 'id': ids[symbol],
                **operand(symbol, addend, kind, heads, content, relocations)})
    require(set(found) == set(FUNCTIONS) and poll, 'Missing compiler function')
    return {**{k: found[k] for k in FUNCTIONS}, 'poll': poll}


def glob_dat(elf):
    names, symbols = elf.content('.dynstr'), elf.content('.dynsym')
    rows = {}
    for slot, info, _ in struct.iter_unpack('<QQq', elf.content('.rela.dyn')):
        if info & 0xffffffff == 6:
            at = struct.unpack_from('<I', symbols, 24 * (info >> 32))[0]
            rows[slot] = names[at:names.index(b'\0', at)].decode()
    return rows


def check_operands(elf, labels, windows, compiled, code=None):
    """Resolve every field in the target and compare it with the compiler's operand."""
    dynamic, rows = glob_dat(elf), []
    own = {'request': FUNCTIONS['request'][0], 'future': FUNCTIONS['future'][0]}
    # Copies of one function belong to other units, so only the worker's own unit shares addresses.
    starts = {key: max(hits) for key, hits in windows.items()}
    shared = {}
    for key, start in [(k, hit) for k, hits in windows.items() for hit in hits]:
        function = compiled[key]
        native = code[start] if code and start in code else elf.read(start, len(function['body']) // 2)
        local = {}
        for row in function['relocations']:
            at = row['offset']
            field = start + at - row['addend'] + struct.unpack_from('<i', native, at)[0]
            destination = field
            if row['kind'] == 9:
                require(field in elf.relative or field in dynamic, f'{key}+{at:#x}: not a GOT slot')
                destination = elf.relative.get(field, dynamic.get(field))
            symbol = row.get('symbol', '')
            if 'literal' in row:
                text = bytes.fromhex(row['literal'])
                require(elf.read(destination, len(text)) == text, f'{key}+{at:#x}: literal differs')
            elif 'location' in row:
                length, line, column = struct.unpack('<QII', elf.read(destination + 8, 16))
                source = elf.read(elf.relative[destination], length).decode()
                expected = {'base': 'base/src/lu.rs', 'node': 'node/src/node.rs'}[row['location'][0].split('/')[0]]
                require(source == expected, f'{key}+{at:#x}: Location differs')
                row = {**row, 'target_location': [source, line, column]}
            elif 'vtable' in row:
                require(list(struct.unpack('<QQ', elf.read(destination + 8, 16))) == row['vtable'],
                        f'{key}+{at:#x}: vtable layout differs')
                for slot, text in row['slots'].items():
                    if own['future'] in text:
                        require(elf.relative[destination + int(slot)] == starts['future'], 'Vtable drop differs')
                    if POLL[0][:-3] in text:
                        require(elf.relative[destination + int(slot)] == POLL[1], 'Vtable poll differs')
            elif symbol == 'memcpy':
                require(destination == 'memcpy', f'{key}+{at:#x}: expected memcpy')
            elif symbol == '_Unwind_Resume':
                require(destination == elf.plt('_Unwind_Resume'), f'{key}+{at:#x}: expected _Unwind_Resume')
            for name, text in IMPORTS.items():
                if name in symbol:
                    require(text in labels.get(destination, ''), f'{key}+{at:#x}: expected {text}')
            for other, text in own.items():
                if text in symbol:
                    require(destination == starts[other], f'{key}+{at:#x}: expected {other}')
            # One compiler operand, one target address, and the reverse.
            operand_id = (row['id'], row['addend'] if row['kind'] == 2 else 0)
            require(local.setdefault(operand_id, destination) == destination, f'{key}+{at:#x}: operand moved')
            if start == starts[key] and symbol and 'drop_slow' not in symbol and symbol != 'static':
                require(shared.setdefault(symbol, destination) == destination, f'{symbol}: two targets')
            rows.append({'function': key, 'start': start, **{k: v for k, v in row.items() if k not in ('kind', 'width', 'addend', 'id')},
                         'destination': destination if isinstance(destination, str) else hex(destination)})
        require(len(set(local.values())) == len(local), f'{key}: two operands share a target')
    require(len(set(shared.values())) == len(shared), 'Two symbols share a target')
    state = {r['destination'] for r in rows if r['function'] in ('launch', 'future') and starts['state'] ==
             (int(r['destination'], 16) if r['destination'].startswith('0x') else 0)}
    require(state, 'The state release is not called')
    return rows


def build(compiled):
    data = (ROOT / BASE.TARGET).read_bytes()
    require(sha(data) == BASE.TARGET_SHA, 'Target SHA-256 mismatch')
    elf = Elf(data)
    labels = {w['start']: w['label'] for w in BASE.load_registry(ROOT)['windows']}
    windows = {key: masked_matches(elf, compiled[key]) for key in FUNCTIONS}
    require(all(windows.values()), 'A function has no match')
    operands = check_operands(elf, labels, windows, compiled)
    bodies, records, rejected = bytearray(), [], 0
    for key, start in [(k, hit) for k, hits in windows.items() for hit in hits]:
        rows = [{k: r[k] for k in ('offset', 'kind', 'width', 'addend')} for r in compiled[key]['relocations']]
        body = bytes.fromhex(compiled[key]['body'])
        native = elf.read(start, len(body))
        result = compare(body, native, rows)
        require(result['relocation_qualified'], 'Code differs')
        masked = {r['offset'] + i for r in rows for i in range(4)}
        for i in set(range(len(body))) - masked:
            changed = bytearray(body)
            changed[i] ^= 1
            require(not compare(bytes(changed), native, rows)['relocation_qualified'], 'Changed code matched')
            rejected += 1
        records.append({'function': key, 'start': start, 'end': start + len(body), 'bytes': len(body),
                        'source_offset': len(bodies), 'raw_equal_bytes': result['raw_equal_bytes'],
                        'compared_code_bytes': len(body) - len(masked), 'source_body_sha256': sha(body),
                        'target_body_sha256': sha(native), 'relocations': rows})
        bodies += body
    poll = compiled['poll']
    size = next(f['end'] - f['start'] for f in elf.fdes if f['start'] == POLL[1])
    require(len(poll['body']) // 2 != size, 'The poll now has the target size; compare it')
    summary = collections.OrderedDict(
        windows=len(records), bytes=len(bodies), compared_code_bytes=sum(r['compared_code_bytes'] for r in records),
        raw_equal_bytes=sum(r['raw_equal_bytes'] for r in records), operands=len(operands),
        first_party_windows=sum(FUNCTIONS[r['function']][2] is None for r in records),
        first_party_bytes=sum(r['bytes'] for r in records if FUNCTIONS[r['function']][2] is None),
        changed_code_bytes_rejected=rejected, poll_bytes_compiled=len(poll['body']) // 2, poll_bytes_target=size)
    return bytes(bodies), {'schema_version': 1, 'component': 'node-runtime', 'issue': 3927,
                           'target': {'path': BASE.TARGET, 'sha256': BASE.TARGET_SHA}, 'summary': summary,
                           'records': records, 'operands': operands}


def register(document):
    path = ROOT / REGISTRY
    registry = json.loads(path.read_bytes())
    kept = [w for w in registry['windows'] if w['evidence'] != f'{REL}/records.json']
    for index, record in enumerate(document['records']):
        _, label, dependency = FUNCTIONS[record['function']]
        kept.append({
            'id': f"node115-{'' if dependency else 'fp-'}node-disabler-{record['start']:x}",
            'label': f"{label} ({record['start']:#x})", 'component': 'node-runtime', 'target': 'node115',
            'start': record['start'], 'end': record['end'], 'target_body_sha256': record['target_body_sha256'],
            'source': {'path': f'{REL}/rebuilt.bin', 'encoding': 'binary', 'offset': record['source_offset'],
                       'body_sha256': record['source_body_sha256']},
            'source_kind': 'sysroot-crate rebuild' if dependency else 'first-party clean-room rebuild',
            'boundary_basis': 'Complete FDE equal to the compiler function outside its relocation fields',
            'evidence': f'{REL}/records.json',
            'relocations': {'path': f'{REL}/records.json', 'pointer': ['records', index, 'relocations']},
            **({'dependency': dependency} if dependency else {})})
    registry['windows'] = sorted(kept, key=lambda w: w['id'].startswith('node115-w20-'))
    for name in ('rebuilt.bin', 'records.json'):
        registry['evidence_sha256'][f'{REL}/{name}'] = sha((PACKET / name).read_bytes())
    path.write_text(json.dumps(registry, separators=(',', ':'), ensure_ascii=False, sort_keys=True) + '\n')


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--objects', type=Path, help='fresh build.sh output to compare with compiled.json')
    action = parser.add_mutually_exclusive_group(required=True)
    for name in ('check', 'write', 'register'):
        action.add_argument('--' + name, action='store_true')
    args = parser.parse_args()
    encode = lambda value: (json.dumps(value, indent=1, sort_keys=True) + '\n').encode()  # noqa: E731
    if args.objects:
        fresh = encode(extract(args.objects))
        if args.write:
            (PACKET / 'compiled.json').write_bytes(fresh)
        require((PACKET / 'compiled.json').read_bytes() == fresh, 'Fresh compiler functions differ')
    bodies, document = build(json.loads((PACKET / 'compiled.json').read_bytes()))
    if args.write:
        (PACKET / 'rebuilt.bin').write_bytes(bodies)
        (PACKET / 'records.json').write_bytes(encode(document))
    require((PACKET / 'rebuilt.bin').read_bytes() == bodies
            and (PACKET / 'records.json').read_bytes() == encode(document), 'Committed evidence differs')
    if args.register:
        register(document)
    print(json.dumps(document['summary'], sort_keys=True))


if __name__ == '__main__':
    main()
