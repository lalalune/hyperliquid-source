#!/usr/bin/env python3
"""Compare L1Map::pop_first for a 4-byte nonzero key and u64 value with node #115 (0x4de3d10).

The probe is the client-cache-map probe plus one crate, n32, whose caller selects the instance.
Operand checks are those of the channel-forwarder-workers packet.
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
ID = 'l1map-pop-first-k32'
CORE, ALLOC = 'rust-core', 'rust-alloc'
# Function, its address and credit, and the caller and symbol text that lead to it. The driver is the
# never-inlined n32 caller; it only selects the 4-byte-key instance and is not compared.
CHAIN = {
    'driver': (None, None, None, None, '3n327other32'),
    'pop first': (0x4de3d10, 'L1Map<4-byte nonzero key, u64>::pop_first [layout stand-in types]', None, 'driver',
                  'L1Map$LT$K$C$V$GT$9pop_first'),
}
LINK.FUNCTIONS = {key: (start, label, 'foundation', dependency)
                  for key, (start, label, dependency, _, _) in CHAIN.items() if start}
# Callees that are registered by other packets; each must be the destination the target calls.
NOT_COMPARED = {'tree pop': 0x51d9930, 'rows of deque': 0x5b86270, 'tree dying next': 0x51e0e30}
LINK.NAMED = dict(NOT_COMPARED)
LINK.IMPORTS = {name: name for name in (
    '_rjem_sdallocx', 'panic_in_cleanup', '6option13unwrap_failed', '6option13expect_failed',
    '9panicking5panic', 'handle_alloc_error', '7raw_vec12handle_error')} | {'_rjem_malloc': 'jemalloc'}


def load(directory):
    """As the checkpoint worker packet's load, but the n32 crate's objects also supply functions."""
    functions, data = [], {}
    for path in sorted(Path(directory).glob('target/release/deps/hl-*.rcgu.o')):
        first = True
        for name, body, rows, value, _, heads, content, relocations in LINK.object_functions(path):
            if first:
                first = False
                for text, kind, where, at, size in LINK.symbols(path, heads, content):
                    if 'anon.' in text and 0 < where < len(heads) and heads[where][1] == 1 and not heads[where][2] & 4:
                        raw = content(heads[where])[at:at + size if size else None]
                        data.setdefault(text, (raw, {r[0] - at: LINK.pointed(r, heads, content)
                                                     for r in relocations[where] if at <= r[0] < at + len(raw)}))
            if any(f'.{crate}-' in path.name or f'.{crate}.' in path.name for crate in ('node', 'base', 'n32')):
                functions.append((name, body, [(r[0] - value, *r[1:]) for r in sorted(rows, key=lambda r: r[0])]))
    return functions, data


LINK.load = load


def extract(directory):
    """The chain's functions, and the body of every other probe function they call."""
    functions, data = LINK.load(directory)
    by_name = {prefix + f[0]: f for f in reversed(functions) for prefix in ('', '.text.')}
    called = lambda function: [by_name[r[2][0]] for r in function[2] if r[2][0] in by_name]  # noqa: E731
    picked = {}
    for key, (_, _, _, parent, text) in CHAIN.items():
        picked[key], = {f[0]: f for f in (called(picked[parent]) if parent else functions) if text in f[0]}.values()
    picked.pop('driver')
    own = {f[0]: key for key, f in picked.items()}
    helpers = {}
    for key, function in picked.items():
        for callee in called(function):
            if callee[0] in own:
                continue
            name = LINK.name_of(callee[0])
            if '9pop_first' in name:
                name = 'tree pop'
            elif 'spec_from_iter' in name:
                name = 'rows of deque'
            elif '10dying_next' in name:
                name = 'tree dying next'
            else:
                name = f'{name} #{len(helpers)}'
                helpers[name] = callee
            own[callee[0]] = name
    own |= {'.text.' + name: key for name, key in own.items()}
    constants, tables = FIRST.contents(directory, picked)
    require(not constants and not any(t for v in tables.values() for t in v.values()), 'Unexpected constants')
    return {'functions': LINK.describe(picked, data, own),
            'helpers': {k: {'body': f[1].hex(), 'relocations': [[r[0], r[1], r[3]] for r in f[2]]}
                        for k, f in helpers.items()}}


def matches(elf, function):
    body = bytes.fromhex(function['body'])
    return sorted(f['start'] for f in elf.fdes if f['end'] - f['start'] == len(body)
                  and LINK.compare(body, elf.read(f['start'], len(body)), function['relocations'])['relocation_qualified'])


def check(elf, labels, compiled, code=None):
    """Resolve every operand. Compare the body of each helper at the address the target calls."""
    rows, ends = [], {f['start']: f['end'] for f in elf.fdes}
    functions = {k: f for k, f in compiled['functions'].items() if code is None or k in code}
    for key in functions:
        # One call per function, as each one numbers its symbols apart.
        rows += LINK.check_operands(elf, labels, {key: functions[key]}, code)
    places = {}
    for row in rows:
        helper = compiled['helpers'].get(row['symbol'])
        # Copies of one helper in other units are alike, so functions may call different ones.
        require(helper or row['symbol'] == 'data' or places.setdefault(row['symbol'], row['destination'])
                == row['destination'], f"{row['symbol']} has two targets")
        if helper:
            start, body = int(row['destination'], 16), bytes.fromhex(helper['body'])
            fields = [{'offset': o, 'kind': k, 'width': 4, 'addend': a} for o, k, a in helper['relocations']]
            require(ends.get(start) == start + len(body) and LINK.compare(
                body, elf.read(start, len(body)), fields)['relocation_qualified'], f"{row['symbol']} differs")
    return rows


def build(compiled):
    data = (ROOT / LINK.BASE.TARGET).read_bytes()
    require(LINK.sha(data) == LINK.BASE.TARGET_SHA, 'Target SHA-256 mismatch')
    require(list(compiled['functions']) == list(LINK.FUNCTIONS), 'Unexpected function set')
    elf = LINK.Elf(data)
    operands = check(elf, labels_of(), compiled)
    functions = compiled['functions']
    bodies, records = bytearray(), []
    for key, (start, _, component, dependency) in LINK.FUNCTIONS.items():
        require(matches(elf, functions[key]) == [start], f'{key} is not the only equal FDE')
        rows = [{k: r[k] for k in ('offset', 'kind', 'width', 'addend')}
                for r in functions[key]['relocations']]
        body = bytes.fromhex(functions[key]['body'])
        native = elf.read(start, len(body))
        result = LINK.compare(body, native, rows)
        masked = {r['offset'] + i for r in rows for i in range(4)}
        for i in set(range(len(body))) - masked:
            changed = bytearray(body)
            changed[i] ^= 1
            require(not LINK.compare(bytes(changed), native, rows)['relocation_qualified'], 'Changed code matched')
        records.append({'function': key, 'start': start, 'end': start + len(body), 'bytes': len(body),
                        'component': component, 'dependency': dependency, 'source_offset': len(bodies),
                        'raw_equal_bytes': result['raw_equal_bytes'], 'compared_code_bytes': len(body) - len(masked),
                        'source_body_sha256': LINK.sha(body), 'target_body_sha256': LINK.sha(native), 'relocations': rows})
        bodies += body
    first = [r for r in records if r['dependency'] is None]
    summary = {'windows': len(records), 'bytes': len(bodies), 'first_party_bytes': sum(r['bytes'] for r in first),
               'compared_code_bytes': sum(r['compared_code_bytes'] for r in records), 'operands': len(operands),
               'helper_bodies': len(compiled['helpers'])}
    return bytes(bodies), {'schema_version': 1, 'issue': 3906,
                           'target': {'path': LINK.BASE.TARGET, 'sha256': LINK.BASE.TARGET_SHA},
                           'summary': summary, 'records': records, 'operands': operands}


def register(document):
    """Put the rows in their shards and the evidence digests in the index."""
    evidence = f'{REL}/records.json'
    for w in LINK.BASE.load_registry(ROOT)['windows']:
        for r in document['records']:
            require(w['target'] != 'node115' or w['evidence'] == evidence
                    or w['end'] <= r['start'] or w['start'] >= r['end'], 'Window overlap')
    for shard, dependency in (('fp-foundation', None), ('dep-rust-core-02', CORE), ('dep-rust-alloc-02', ALLOC)):
        path = ROOT / f'research/byte-windows/{shard}.json'
        raw = path.read_text(encoding="utf-8")
        value = json.loads(raw)
        value['windows'] = [w for w in value['windows'] if w['evidence'] != evidence] + [{
            'id': f"node115-{'fp-' if r['dependency'] is None else ''}{ID}-{r['start']:x}",
            'label': f"{LINK.FUNCTIONS[r['function']][1]} ({r['start']:#x})",
            'component': r['component'], 'target': 'node115', 'start': r['start'], 'end': r['end'],
            'target_body_sha256': r['target_body_sha256'],
            'source': {'path': f'{REL}/rebuilt.bin', 'encoding': 'binary', 'offset': r['source_offset'],
                       'body_sha256': r['source_body_sha256']},
            'source_kind': 'Rust sysroot monomorphization' if r['dependency'] else 'first-party clean-room rebuild',
            'boundary_basis': 'Complete FDE equal to the compiler function outside its relocation fields',
            'evidence': evidence, 'relocations': {'path': evidence, 'pointer': ['records', i, 'relocations']},
            **({'dependency': r['dependency']} if r['dependency'] else {})}
            for i, r in enumerate(document['records']) if r['dependency'] == dependency]
        path.write_text(json.dumps(value, separators=(',', ':'), ensure_ascii=False) + ('\n' if raw.endswith('\n') else ''), encoding="utf-8")
    path = ROOT / 'research/byte-windows.json'
    raw = path.read_text(encoding="utf-8")
    value = json.loads(raw)
    for name in ('rebuilt.bin', 'records.json'):
        value['evidence_sha256'][f'{REL}/{name}'] = LINK.sha((PACKET / name).read_bytes())
    path.write_text(json.dumps(value, separators=(',', ':'), ensure_ascii=False) + ('\n' if raw.endswith('\n') else ''), encoding="utf-8")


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
