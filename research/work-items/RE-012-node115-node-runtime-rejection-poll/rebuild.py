#!/usr/bin/env python3
"""Compare the poll of the rejection greeting task, and its stage change, with node #115.

Extraction and operand checks are those of the channel-forwarder-workers packet.
This file supplies the functions and what their operands must be.
"""
import argparse
import importlib.util
import json
from pathlib import Path
import struct

PACKET = Path(__file__).resolve().parent
ROOT = PACKET.parents[2]
SPEC = importlib.util.spec_from_file_location(
    'channel_forwarder_workers', ROOT / 'research/work-items/RE-012-node115-channel-forwarder-workers/rebuild.py')
FIRST = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(FIRST)
LINK, require, labels_of = FIRST.LINK, FIRST.require, FIRST.labels_of

REL = PACKET.relative_to(ROOT).as_posix()
ID = 'rejection-poll'
LINK.FUNCTIONS = {
    'poll': (0x5a645e0, 'Poll of the rejection greeting task, connections.rs:571', 'node-runtime', None),
    'stage': (0x5a99520, 'tokio 1.53.1 Core::set_stage of the rejection greeting task', 'foundation', 'vendored-crates')}
SHARDS = {'poll': 'fp-node-runtime', 'stage': 'dep-vendored-crates-05'}
TASK = 'drop_in_place$LT$node..connections..reject..'
LINK.NAMED = {
    'tcp5write6encode': 0x58619b0, 'asynchronous15Stream$LT$S$GT$11write_timed28_': 0x5ab6ce0,
    'asynchronous..Stream..write_body': 0x5a59590, 'ErrorImpl$GT$7display': 0x1456ae0, 'Writer6append': 0x4e3d890,
    'asynchronous..Stream$GT$': 0x5a50650, 'connections..Greeting$GT$': 0x5a50710, '9drop_slow': 0x5a8c110,
    'RawMutex9lock_slow': 0x5bb59d0, 'tcp..write..write_bincode': 0x5a40000, TASK: 0x5a3d8e0,
    'core..Stage$LT$node..connections..reject': 0x5a43d10, 'eager7destroy': 0x5cdf410}
LINK.IMPORTS = {name: name for name in (
    '_rjem_sdallocx', 'panic_in_cleanup', '6result13unwrap_failed', 'RawMutex11unlock_slow', 'linux_like8register',
    'panic_const34panic_const_async_fn_resumed_panic', 'panic_const28panic_const_async_fn_resumed',
    'TaskIdGuard', 'memcpy')}
# tokio's CONTEXT from the thread pointer. The spawn of this task loads the same offset.
CONTEXT, SPAWN_LOAD = -0x1130, 0x5a64410


def relative(found):
    """Start a Location path at its crate. Our net-utils directory is net_utils in the target."""
    raw, pointers = found = FIRST.relative(found)
    text = bytes.fromhex(pointers[0]['text']) if len(raw) == 24 and 'text' in pointers.get(0, {}) else b''
    at = text.find(b'/src/net-utils/src/')
    if at < 0:
        return found
    text = text[at + 5:].replace(b'net-utils/', b'net_utils/', 1)
    return struct.pack('<QQ', 0, len(text)) + raw[16:], {0: {'text': text.hex()}}


def extract(directory):
    functions, data = LINK.load(directory)
    picked = {'poll': next(f for f in functions if 'connections6reject28_' in f[0]),
              # One per kind of scheduler, with equal code. Other futures of this size have their own.
              'stage': next(f for f in functions if '9set_stage17h' in f[0] and any(TASK in r[2][0] for r in f[2]))}
    constants, tables = FIRST.contents(Path(directory), picked)
    result = LINK.describe(picked, {k: relative(v) for k, v in data.items()} | constants)
    for key, found in tables.items():
        for row in result[key]['relocations']:
            if found.get(row['offset']):
                row['symbol'], row['table'] = f'jump tables of {key}', found[row['offset']]
    for row in result['stage']['relocations']:
        if row['kind'] == 22:
            row['relaxation'] = 'gottpoff-ie-le'
    return result


def masks(function):
    return [{k: r[k] for k in ('offset', 'kind', 'width', 'addend', 'relaxation') if k in r}
            for r in function['relocations']]


def matches(elf, function):
    body = bytes.fromhex(function['body'])
    found = []
    for start in (f['start'] for f in elf.fdes if f['end'] - f['start'] == len(body)):
        try:
            if LINK.compare(body, elf.read(start, len(body)), masks(function))['relocation_qualified']:
                found.append(start)
        except ValueError:  # The relaxed load is another instruction there.
            pass
    return sorted(found)


def check(elf, labels, compiled, code=None):
    """Resolve every operand, jump table entry and thread-local offset."""
    plain, locals_ = {}, 0
    for key, function in compiled.items():
        start = LINK.FUNCTIONS[key][0]
        native = (code or {}).get(key) or elf.read(start, len(function['body']) // 2)
        plain[key] = {**function, 'relocations': [r for r in function['relocations'] if r['kind'] != 22]}
        for row in (r for r in function['relocations'] if r['kind'] == 22):
            require('7context7CONTEXT' in row['symbol'] and
                    struct.unpack_from('<i', native, row['offset'])[0] == CONTEXT, f'{key}: another thread-local')
            locals_ += 1
    require(elf.read(SPAWN_LOAD, 7) == b'\x49\xc7\xc6' + struct.pack('<i', CONTEXT), 'The spawn uses another thread-local')
    rows = LINK.check_operands(elf, labels, plain, code)
    return rows, FIRST.check_tables(elf, plain, rows), locals_


def build(compiled):
    data = (ROOT / LINK.BASE.TARGET).read_bytes()
    require(LINK.sha(data) == LINK.BASE.TARGET_SHA, 'Target SHA-256 mismatch')
    require(list(compiled) == list(LINK.FUNCTIONS), 'Unexpected function set')
    elf = LINK.Elf(data)
    operands, entries, locals_ = check(elf, labels_of(), compiled)
    bodies, records = bytearray(), []
    for key, (start, _, component, dependency) in LINK.FUNCTIONS.items():
        require(matches(elf, compiled[key]) == [start], f'{key} is not the only equal FDE')
        rows, body = masks(compiled[key]), bytes.fromhex(compiled[key]['body'])
        native = elf.read(start, len(body))
        result = LINK.compare(body, native, rows)
        # A relaxed load also has its three opcode bytes rewritten by the linker.
        masked = {r['offset'] + i for r in rows for i in range(-3 if 'relaxation' in r else 0, 4)}
        for i in set(range(len(body))) - masked:
            changed = bytearray(body)
            changed[i] ^= 1
            require(not LINK.compare(bytes(changed), native, rows)['relocation_qualified'], 'Changed code matched')
        records.append({'function': key, 'start': start, 'end': start + len(body), 'bytes': len(body),
                        'component': component, 'dependency': dependency, 'source_offset': len(bodies),
                        'raw_equal_bytes': result['raw_equal_bytes'], 'compared_code_bytes': len(body) - len(masked),
                        'source_body_sha256': LINK.sha(body), 'target_body_sha256': LINK.sha(native), 'relocations': rows})
        bodies += body
    summary = {'windows': len(records), 'bytes': len(bodies),
               'first_party_bytes': sum(r['bytes'] for r in records if r['dependency'] is None),
               'compared_code_bytes': sum(r['compared_code_bytes'] for r in records),
               'operands': len(operands) + locals_, 'jump_table_entries': entries}
    return bytes(bodies), {'schema_version': 1, 'issue': 3927,
                           'target': {'path': LINK.BASE.TARGET, 'sha256': LINK.BASE.TARGET_SHA},
                           'summary': summary, 'records': records, 'operands': operands}


def register(document):
    """Put the rows in their shards and the evidence digests in the index."""
    evidence = f'{REL}/records.json'
    for w in LINK.BASE.load_registry(ROOT)['windows']:
        for r in document['records']:
            require(w['target'] != 'node115' or w['evidence'] == evidence
                    or w['end'] <= r['start'] or w['start'] >= r['end'], 'Window overlap')
    write = lambda path, value, raw: path.write_text(  # noqa: E731
        json.dumps(value, separators=(',', ':'), ensure_ascii=False) + ('\n' if raw.endswith('\n') else ''), encoding="utf-8")
    for i, r in enumerate(document['records']):
        path = ROOT / f"research/byte-windows/{SHARDS[r['function']]}.json"
        raw = path.read_text(encoding="utf-8")
        value = json.loads(raw)
        value['windows'] = [w for w in value['windows'] if w['evidence'] != evidence] + [{
            'id': f"node115-{'' if r['dependency'] else 'fp-'}{ID}-{r['start']:x}",
            'label': f"{LINK.FUNCTIONS[r['function']][1]} ({r['start']:#x})",
            'component': r['component'], 'target': 'node115', 'start': r['start'], 'end': r['end'],
            'target_body_sha256': r['target_body_sha256'],
            'source': {'path': f'{REL}/rebuilt.bin', 'encoding': 'binary', 'offset': r['source_offset'],
                       'body_sha256': r['source_body_sha256']},
            'source_kind': 'vendored crate rebuild' if r['dependency'] else 'first-party clean-room rebuild',
            'boundary_basis': 'Complete FDE equal to the compiler function outside its relocation fields',
            'evidence': evidence, 'relocations': {'path': evidence, 'pointer': ['records', i, 'relocations']},
            **({'dependency': r['dependency']} if r['dependency'] else {})}]
        write(path, value, raw)
    path = ROOT / 'research/byte-windows.json'
    raw = path.read_text(encoding="utf-8")
    value = json.loads(raw)
    for name in ('rebuilt.bin', 'records.json'):
        value['evidence_sha256'][f'{REL}/{name}'] = LINK.sha((PACKET / name).read_bytes())
    write(path, value, raw)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--objects', type=Path, help='fresh build.sh output to compare with compiled.json')
    action = parser.add_mutually_exclusive_group(required=True)
    for name in ('check', 'write', 'register'):
        action.add_argument('--' + name, action='store_true')
    args = parser.parse_args()
    encode = lambda value: (json.dumps(value, indent=1) + '\n').encode()  # noqa: E731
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
    print(json.dumps(document['summary']))


if __name__ == '__main__':
    main()
