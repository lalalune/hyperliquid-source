#!/usr/bin/env python3
"""Compare the visor-state save thread compiled from probe/ with node #115.

compiled.json holds complete compiler functions, their relocations and the data
those relocations name. Code bytes outside the fields must be equal. Each field
is then resolved in the target and compared with what the compiler refers to.
Shared helpers come from the checkpoint worker and node error release packets.
"""
import argparse
import collections
import importlib.util
import json
from pathlib import Path
import re
import struct

PACKET = Path(__file__).resolve().parent
ROOT = PACKET.parents[2]
REL = PACKET.relative_to(ROOT).as_posix()
SPEC = importlib.util.spec_from_file_location(
    'node_checkpoint_worker', ROOT / 'research/work-items/RE-012-node115-node-checkpoint-worker/rebuild.py')
CHECKPOINT = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(CHECKPOINT)
BASE = CHECKPOINT.BASE
Elf, compare, masked_matches, object_functions, require, sha = (
    BASE.Elf, BASE.compare, BASE.masked_matches, BASE.object_functions, BASE.require, BASE.sha)
symbols, pointed, glob_dat, check_data = CHECKPOINT.symbols, CHECKPOINT.pointed, CHECKPOINT.glob_dat, CHECKPOINT.check_data
REGISTRY = BASE.REGISTRY

# key: address, label, component, dependency
FUNCTIONS = {
    'worker': (0x5a39630, 'Visor-state save thread, node.rs:914', 'node-runtime', None),
    'drop': (0x5a5a230, 'Drop of the visor-state save closure', 'node-runtime', 'rust-core'),
}
# Compiler symbol text: text in the label of the registered body, or the dynamic symbol.
IMPORTS = {'_rjem_sdallocx': '_rjem_sdallocx', 'unwrap_failed': 'unwrap_failed', 'panic_in_cleanup': 'panic_in_cleanup',
           'assert_failed': 'assert_fa', 'clock_nanosleep': 'clock_nanosleep'}
# Unregistered or differently labelled targets. RE-008-visor-abci-states-log-115 and
# RE-008-hyperliquid-data-files-115 name each of them from strings and call shapes.
NAMED = {'10DailyLiner3new': 0x1546700, '10DailyLiner11into_hourly': 0x1546000,
         '6Runner15get_visor_state': 0x5648400, '9data_path': 0x5942870, '4node5write': 0x50de010,
         '10write_line': 0x4e3fe00, 'drop_in_place$LT$base..DailyLiner': 0x5a4d200,
         'drop_slow': 0x5a8c9f0}
CLOSURE_VTABLE = 0x64b8b18
# Compared here but registered earlier by another packet; not registered again.
ALREADY = {'drop': 'node115-upper-twin-5a5a230'}
SPAWN_NAME = (0x93b0b6, b'node save visor_abci_state')
STATE_NAME = (0x64b7f70, b'visor_abci_state')  # the &&str passed to data_path


def name_of(symbol):
    return re.sub(r'17h[0-9a-f]{16}E|\.llvm\.\d+', '', symbol).removeprefix('.text.')


def extract(directory):
    """Select the two functions and describe every data operand, across all objects."""
    functions, data = [], {}
    for path in sorted(Path(directory).glob('target/release/deps/hl-*.rcgu.o')):
        first = True
        for name, body, rows, value, _, heads, content, relocations in object_functions(path):
            if first:
                first = False
                for text, kind, where, at, size in symbols(path, heads, content):
                    if 'anon.' in text and 0 < where < len(heads) and heads[where][1] == 1 and not heads[where][2] & 4:
                        raw = content(heads[where])[at:at + size if size else None]
                        data.setdefault(text, (raw, {r[0] - at: pointed(r, heads, content)
                                                     for r in relocations[where] if at <= r[0] < at + len(raw)}))
            if '.node-' in path.name or '.node.' in path.name:
                functions.append((name, body, [(r[0] - value, *r[1:]) for r in sorted(rows, key=lambda r: r[0])]))
    calls = lambda f, text: any(text in r[2][0] for r in f[2])  # noqa: E731
    one = lambda test: next(iter({f[0]: f for f in functions if test(f)}.values()))  # noqa: E731
    picked = {'worker': one(lambda f: 'vtable.shim' in f[0] and calls(f, 'get_visor_state')),
              'drop': one(lambda f: 'drop_in_place' in f[0] and 'save_visor_state' in f[0])}
    result = {}
    for key, (name, body, rows) in picked.items():
        ids, out = {}, []
        for offset, kind, symbol, addend in rows:
            row = {'offset': offset, 'kind': kind, 'width': 4, 'addend': addend, 'id': ids.setdefault(symbol, len(ids))}
            row['symbol'] = name_of(symbol[0])
            found = data.get(symbol[0])
            if found:
                row['symbol'] = 'data'
                row['data'] = found[0].hex()
                row['pointers'] = {str(k): v for k, v in sorted(found[1].items())}
            out.append(row)
        result[key] = {'body': body.hex(), 'relocations': out}
    return result


def check_operands(elf, labels, compiled, code=None):
    """Resolve every field in the target and compare it with the compiler's operand."""
    dynamic, rows, shared = glob_dat(elf), [], {}
    for key, function in compiled.items():
        start = FUNCTIONS[key][0]
        native = (code or {}).get(key) or elf.read(start, len(function['body']) // 2)
        local = {}
        for row in function['relocations']:
            where, symbol = f"{key}+{row['offset']:#x}", row['symbol']
            value, = struct.unpack_from('<i', native, row['offset'])
            # S = field + P - A, so every use of one symbol gives one address.
            destination = value + start + row['offset'] - row['addend']
            if row['kind'] == 9:
                slot = destination
                require(slot in elf.relative or slot in dynamic, f'{where}: not a GOT slot')
                destination = elf.relative.get(slot, dynamic.get(slot))
            detail = check_data(elf, row, destination, where) if 'data' in row else {}
            known = [address for text, address in NAMED.items() if text in symbol]
            for address in known:
                require(destination == address, f'{where}: expected {symbol} at {address:#x}')
            imported = [label for text, label in IMPORTS.items() if text in symbol]
            for label in imported:
                actual = destination if isinstance(destination, str) else labels.get(destination, '')
                require(label in actual, f'{where}: expected {label}, found {actual!r}')
            if symbol == '_Unwind_Resume':
                require(destination == elf.plt('_Unwind_Resume'), f'{where}: expected _Unwind_Resume')
            else:
                require(known or imported or 'data' in row, f'{where}: operand {symbol} is not bound')
            # One compiler operand, one target address, and the reverse.
            require(local.setdefault(row['id'], destination) == destination, f'{where}: operand moved')
            if symbol != 'data':
                require(shared.setdefault(symbol, destination) == destination, f'{where}: {symbol} has two targets')
            rows.append({'function': key, 'offset': row['offset'], 'symbol': symbol, **detail,
                         'destination': destination if isinstance(destination, str) else hex(destination)})
        require(len(set(local.values())) == len(local), f'{key}: two operands share a target')
    require(len(set(shared.values())) == len(shared), 'Two symbols share a target')
    return rows


def check_thread(elf):
    """The spawn site names the thread and installs a vtable with this drop, size and entry."""
    require(elf.read(SPAWN_NAME[0], len(SPAWN_NAME[1])) == SPAWN_NAME[1], 'Thread name differs')
    require(elf.relative[CLOSURE_VTABLE] == FUNCTIONS['drop'][0], 'Closure drop differs')
    require(struct.unpack('<QQ', elf.read(CLOSURE_VTABLE + 8, 16)) == (8, 8), 'Closure layout differs')
    require(elf.relative[CLOSURE_VTABLE + 24] == FUNCTIONS['worker'][0], 'Closure entry differs')
    slot, text = STATE_NAME
    require(elf.read(elf.relative[slot], len(text)) == text and elf.read(slot + 8, 8) == struct.pack('<Q', len(text)),
            'Data file name differs')


def build(compiled):
    data = (ROOT / BASE.TARGET).read_bytes()
    require(sha(data) == BASE.TARGET_SHA, 'Target SHA-256 mismatch')
    require(list(compiled) == list(FUNCTIONS), 'Unexpected function set')
    elf = Elf(data)
    labels = {w['start']: w['label'] for w in BASE.load_registry(ROOT)['windows']}
    operands = check_operands(elf, labels, compiled)
    check_thread(elf)
    bodies, records, rejected = bytearray(), [], 0
    for key, (start, _, component, dependency) in FUNCTIONS.items():
        hits = masked_matches(elf, compiled[key])
        require(start in hits, f'{key} does not match a complete FDE')
        rows = [{k: r[k] for k in ('offset', 'kind', 'width', 'addend')} for r in compiled[key]['relocations']]
        body = bytes.fromhex(compiled[key]['body'])
        native = elf.read(start, len(body))
        result = compare(body, native, rows)
        require(result['relocation_qualified'], f'{key}: code differs')
        masked = {r['offset'] + i for r in rows for i in range(4)}
        for i in set(range(len(body))) - masked:
            changed = bytearray(body)
            changed[i] ^= 1
            require(not compare(bytes(changed), native, rows)['relocation_qualified'], 'Changed code matched')
            rejected += 1
        records.append({'function': key, 'start': start, 'end': start + len(body), 'bytes': len(body),
                        'component': component, 'dependency': dependency, 'equal_fdes': [hex(h) for h in hits],
                        'source_offset': len(bodies), 'raw_equal_bytes': result['raw_equal_bytes'],
                        'compared_code_bytes': len(body) - len(masked), 'source_body_sha256': sha(body),
                        'target_body_sha256': sha(native), 'relocations': rows})
        bodies += body
    first = [r for r in records if r['dependency'] is None]
    summary = collections.OrderedDict(
        windows=len(records), bytes=len(bodies), compared_code_bytes=sum(r['compared_code_bytes'] for r in records),
        raw_equal_bytes=sum(r['raw_equal_bytes'] for r in records), operands=len(operands),
        first_party_windows=len(first), first_party_bytes=sum(r['bytes'] for r in first),
        node_runtime_first_party_bytes=sum(r['bytes'] for r in first if r['component'] == 'node-runtime'),
        changed_code_bytes_rejected=rejected)
    return bytes(bodies), {'schema_version': 1, 'issue': 3927, 'target': {'path': BASE.TARGET, 'sha256': BASE.TARGET_SHA},
                           'summary': summary, 'records': records, 'operands': operands}


def register(document):
    path = ROOT / REGISTRY
    registry = json.loads(path.read_bytes())
    kept = [w for w in registry['windows'] if w['evidence'] != f'{REL}/records.json']
    taken = {(w['start'], w['end']) for w in BASE.load_registry(ROOT)['windows']
             if w['evidence'] != f'{REL}/records.json'}
    for index, record in enumerate(document['records']):
        _, label, component, dependency = FUNCTIONS[record['function']]
        if record['function'] in ALREADY:
            continue
        require((record['start'], record['end']) not in taken, f"{record['start']:#x} is already registered")
        kept.append({
            'id': f"node115-{'' if dependency else 'fp-'}node-visor-save-{record['start']:x}",
            'label': f"{label} ({record['start']:#x})", 'component': component, 'target': 'node115',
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


def trial(directory):
    """Report, for a variant build, each function's size and whether it equals the target."""
    elf = Elf((ROOT / BASE.TARGET).read_bytes())
    out = {}
    for key, function in extract(directory).items():
        start = FUNCTIONS[key][0]
        body = bytes.fromhex(function['body'])
        rows = [{k: r[k] for k in ('offset', 'kind', 'width', 'addend')} for r in function['relocations']]
        native = elf.read(start, len(body))
        out[key] = {'bytes': len(body), 'equal': compare(body, native, rows)['relocation_qualified']}
    return out


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--objects', type=Path, help='fresh build.sh output to compare with compiled.json')
    parser.add_argument('--trial', type=Path, help='report whether a variant build matches, then stop')
    action = parser.add_mutually_exclusive_group(required=True)
    for name in ('check', 'write', 'register'):
        action.add_argument('--' + name, action='store_true')
    action.add_argument('--trial-only', dest='trial_only', action='store_true', help='use with --trial')
    args = parser.parse_args()
    if args.trial:
        print(json.dumps(trial(args.trial), sort_keys=True))
        return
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
