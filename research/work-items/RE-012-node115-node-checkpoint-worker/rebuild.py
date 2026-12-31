#!/usr/bin/env python3
"""Compare the startup checkpoint worker compiled from probe/ with node #115.

compiled.json holds complete compiler functions, their relocations and the data
those relocations name. Code bytes outside the fields must be equal. Each field
is then resolved in the target and compared with what the compiler refers to.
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
    'node_error_release', ROOT / 'research/work-items/RE-012-node115-node-error-release/rebuild.py')
BASE = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(BASE)
Elf, compare, masked_matches, object_functions, require, sha = (
    BASE.Elf, BASE.compare, BASE.masked_matches, BASE.object_functions, BASE.require, BASE.sha)
REGISTRY = BASE.REGISTRY

# key: address, label, component, dependency
FUNCTIONS = {
    'worker': (0x4d98f80, 'Startup checkpoint compression and upload thread, node.rs:595', 'node-runtime', None),
    'retry': (0x1560ff0, 'sleep_retry of zip_inner', 'foundation', None),
    'mapper': (0x1501af0, 'zip_inner_retry error context', 'foundation', None),
    'entry': (0x561fed0, 'Thread entry of the checkpoint worker', 'node-runtime', 'rust-std'),
    'drop': (0x562abd0, 'Drop of the unstarted checkpoint thread', 'node-runtime', 'rust-core'),
    'hooks': (0x4d99160, 'Spawn hooks of the checkpoint thread', 'node-runtime', 'rust-std'),
}
OWN = {'base5retry11sleep_retry': 'retry', 'fu8zip_with28_': 'mapper'}
# Compiler symbol text: text in the label of the registered body, or the dynamic symbol.
IMPORTS = {'_rjem_sdallocx': '_rjem_sdallocx', 'unwrap_failed': 'unwrap_failed', 'panic_in_cleanup': 'panic_in_cleanup',
           '5futexNtB5_4Once4call': '4Once4call', '6format12format_inner': 'format_inner',
           'assert_failed': 'assert_failed', '___rust_panic_cleanup': '___rust_panic_cleanup',
           'ChildSpawnHooks3run': 'ChildSpawnHooks3run', 'drop_slow': 'drop_slow',
           'ChildSpawnHooks$GT$': 'ChildSpawnHooks', '__private10format_err': 'format_err',
           'ZipInnerArgs': 'ZipInnerArgs', 'clock_nanosleep': 'clock_nanosleep'}
# Unregistered or differently labelled targets, with the packet that names each one.
NAMED = {'fu9zip_inner': 0x1505f90, 'aws6upload': 0x154a8a0, 'time7seconds': 0x15ed960}
CLOSURE_VTABLE = 0x64aa7a8
ID = 'node-checkpoint'  # Prefix of the registry ids.


def name_of(symbol):
    return re.sub(r'17h[0-9a-f]{16}E|\.llvm\.\d+', '', symbol).removeprefix('.text.')


def load(directory):
    """Every probe function, and every data symbol of all linked objects."""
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
            if '.node-' in path.name or '.node.' in path.name or '.base-' in path.name or '.base.' in path.name:
                functions.append((name, body, [(r[0] - value, *r[1:]) for r in sorted(rows, key=lambda r: r[0])]))
    return functions, data


def extract(directory):
    """Select the six functions and describe every data operand."""
    functions, data = load(directory)
    calls = lambda f, text: any(text in r[2][0] for r in f[2])  # noqa: E731
    one = lambda test: next(iter({f[0]: f for f in functions if test(f)}.values()))  # noqa: E731
    picked = {'worker': one(lambda f: 'short_backtrace' in f[0] and calls(f, 'sleep_retry'))}
    picked['retry'] = one(lambda f: 'sleep_retry' in f[0])
    picked['mapper'] = one(lambda f: 'zip_with28_' in f[0])
    picked['entry'] = one(lambda f: 'vtable.shim' in f[0] and calls(f, picked['worker'][0]))
    picked['drop'] = one(lambda f: 'drop_in_place' in f[0] and 'spawn_unchecked' in f[0] and 'checkpoint' in f[0])
    hook = next(r[2][0] for r in picked['entry'][2] if 'short_backtrace' in r[2][0] and r[2][0] != picked['worker'][0])
    picked['hooks'] = one(lambda f: f[0] == hook)
    return describe(picked, data, {picked['worker'][0]: 'worker', hook: 'hooks'})


def describe(picked, data, own=()):
    """Compiled bodies with each relocation's symbol or data."""
    result = {}
    for key, (name, body, rows) in picked.items():
        ids, out = {}, []
        for offset, kind, symbol, addend in rows:
            row = {'offset': offset, 'kind': kind, 'width': 4, 'addend': addend, 'id': ids.setdefault(symbol, len(ids))}
            row['symbol'] = own[symbol[0]] if symbol[0] in own else name_of(symbol[0])
            found = data.get(symbol[0])
            if found:
                row['symbol'] = 'data'
                row['data'] = found[0].hex()
                row['pointers'] = {str(k): v for k, v in sorted(found[1].items())}
            out.append(row)
        result[key] = {'body': body.hex(), 'relocations': out}
    return result


def symbols(path, heads, content):
    """Every symbol of an object, naming a section symbol by its section."""
    raw = Path(path).read_bytes()
    names = content(heads[struct.unpack_from('<H', raw, 62)[0]])
    table = next(h for h in heads if h[1] == 2)
    strings = content(heads[table[6]])
    for name, info, _, where, value, size in struct.iter_unpack('<IBBHQQ', content(table)):
        text = strings[name:strings.index(b'\0', name)]
        if info & 15 == 3:
            at = heads[where][0]
            text = names[at:names.index(b'\0', at)]
        yield text.decode(), info & 15, where, value, size


def pointed(row, heads, content):
    """A pointer inside a data operand: its text if it leads to a string, else its symbol."""
    _, _, (name, _, where, value, _), addend = row
    if 0 < where < len(heads) and not heads[where][2] & 4:
        return {'text': content(heads[where])[value + addend:].hex()}
    return {'symbol': name_of(name)}


def glob_dat(elf):
    names, table = elf.content('.dynstr'), elf.content('.dynsym')
    rows = {}
    for slot, info, _ in struct.iter_unpack('<QQq', elf.content('.rela.dyn')):
        if info & 0xffffffff == 6:
            at = struct.unpack_from('<I', table, 24 * (info >> 32))[0]
            rows[slot] = names[at:names.index(b'\0', at)].decode()
    return rows


def check_data(elf, row, destination, where):
    """Plain bytes must be equal. A Location may differ only in line and column."""
    raw, pointers = bytes.fromhex(row['data']), {int(k): v for k, v in row['pointers'].items()}
    native = elf.read(destination, len(raw))
    if len(raw) == 24 and list(pointers) == [0] and 'text' in pointers[0] and struct.unpack_from('<Q', raw, 8)[0] < 128:
        length, line, column = struct.unpack_from('<QII', raw, 8)
        require(struct.unpack_from('<Q', native, 8)[0] == length, f'{where}: Location path length differs')
        path = bytes.fromhex(pointers[0]['text'])[:length]
        require(elf.read(elf.relative[destination], length) == path, f'{where}: Location path differs')
        return {'location': path.decode(), 'compiled': [line, column], 'target': list(struct.unpack_from('<II', native, 16))}
    for at in range(len(raw)):
        if not any(p <= at < p + 8 for p in pointers):
            require(raw[at] == native[at], f'{where}: data differs')
    for at in pointers:
        require(destination + at in elf.relative, f'{where}: data pointer missing')
    return {'data_bytes': len(raw)} if pointers else {'literal': raw.decode('latin1')}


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
            if row['kind'] == 23:
                destination = f"tls{value - row['addend']:+#x}"
                require('LOCAL_PANIC_COUNT' in symbol, f'{where}: unexpected thread-local field')
            else:
                # S = field + P - A, so every use of one symbol gives one address.
                destination = value + start + row['offset'] - row['addend']
                if row['kind'] == 9:
                    slot = destination
                    require(slot in elf.relative or slot in dynamic, f'{where}: not a GOT slot')
                    destination = elf.relative.get(slot, dynamic.get(slot))
            detail = check_data(elf, row, destination, where) if 'data' in row else {}
            if symbol in FUNCTIONS:
                require(destination == FUNCTIONS[symbol][0], f'{where}: expected {symbol}')
            for text, other in OWN.items():
                if text in symbol:
                    require(destination == FUNCTIONS[other][0], f'{where}: expected {other}')
            for text, address in NAMED.items():
                if text in symbol:
                    require(destination == address, f'{where}: expected {text}')
            for text, label in IMPORTS.items():
                if text in symbol:
                    actual = destination if isinstance(destination, str) else labels.get(destination, '')
                    require(label in actual, f'{where}: expected {label}, found {actual!r}')
            if symbol == '_Unwind_Resume':
                require(destination == elf.plt('_Unwind_Resume'), f'{where}: expected _Unwind_Resume')
            # One compiler operand, one target address, and the reverse.
            require(local.setdefault(row['id'], destination) == destination, f'{where}: operand moved')
            if symbol != 'data' and 'drop_slow' not in symbol:
                require(shared.setdefault(symbol, destination) == destination, f'{where}: {symbol} has two targets')
            rows.append({'function': key, 'offset': row['offset'], 'symbol': symbol, **detail,
                         'destination': destination if isinstance(destination, str) else hex(destination)})
        require(len(set(local.values())) == len(local), f'{key}: two operands share a target')
    require(len(set(shared.values())) == len(shared), 'Two symbols share a target')
    return rows


def check_thread(elf):
    """The spawner installs a vtable with this drop glue, closure size and entry."""
    require(elf.relative[CLOSURE_VTABLE] == FUNCTIONS['drop'][0], 'Closure drop differs')
    require(struct.unpack('<QQ', elf.read(CLOSURE_VTABLE + 8, 16)) == (0x50, 8), 'Closure layout differs')
    require(elf.relative[CLOSURE_VTABLE + 24] == FUNCTIONS['entry'][0], 'Closure entry differs')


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
    for index, record in enumerate(document['records']):
        _, label, component, dependency = FUNCTIONS[record['function']]
        kept.append({
            'id': f"node115-{'' if dependency else 'fp-'}{ID}-{record['start']:x}",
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
