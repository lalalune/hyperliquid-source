#!/usr/bin/env python3
"""Compare the third delayed channel worker and the tokio code it uses with node #115.

Extraction and operand checks are those of the channel-forwarder-workers packet. This
file adds the thread-local fields, which the linker rewrites from a load to a constant.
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
ID = 'channel-forwarder'
LINK.FUNCTIONS = {
    'worker': (0x5a71040, 'Delayed channel worker with inlined send and receive, node/src/channel.rs', 'node-runtime', None),
    'push': (0x581b4b0, 'tokio 1.53.1 mpsc::list::Tx::push, one-pointer item', 'foundation', 'vendored-crates'),
    'receive poll X': (0x2cddeb0, 'tokio 1.53.1 mpsc receive poll, timed one-pointer item', 'foundation', 'vendored-crates'),
    'receive poll Pair': (0x2ce0f40, 'tokio 1.53.1 mpsc receive poll, timed two-pointer item', 'foundation', 'vendored-crates'),
}
CONTEXT = -0x1130  # tokio's thread-local context, relative to the thread pointer
GOTTPOFF = 22
LINK.NAMED = {
    # The destructor has several equal copies in the target; each build unit uses its own first one.
    'context destructor 1 of worker': 0x4e39140, 'context destructor 2 of worker': 0x5cdf410,
    'context destructor 1 of pair/workers': 0x26a05f0, 'context destructor 2 of pair/workers': 0x5cdf410,
    'pop X': 0x2ccf070, 'pop Pair': 0x2cce430, '4list11Rx$LT$T$GT$3pop': 0x5819b20,
    'drop_in_place$LT$base..sleep_seconds': 0x5a52790, '_ZN4base13sleep_seconds28_': 0x5a2f550,
    'tokio..runtime..Timer': 0x5a52490, 'unbounded..UnboundedReceiver': 0x5a406d0,
    'drop_in_place$LT$net_utils..channel..Receiver': 0x5a3bd30, 'drop_in_place$LT$net_utils..channel..Sender': 0x5a55620,
    'destructors10linux_like8register': 0x5ca0d20}
LINK.IMPORTS |= {'_rjem_malloc': 'jemalloc', 'handle_alloc_error': 'handle_alloc_error', 'panic_const_add_overflow': 'add',
                 'AtomicWaker15register_by_ref': 'AtomicWaker15register_by_ref', 'context5defer': 'context5defer',
                 'RestoreOnPending': 'RestoreOnPending'}
# Arc releases in code order: the delay's timer handle (two kinds), the item and the queue counter.
CURRENT, MULTI, ITEM, COUNT = 0x5ce8da0, 0x5ce86d0, 0x5a8e7c0, 0x5a8c0f0
RELEASES = {'worker': [CURRENT, MULTI, ITEM, COUNT, COUNT, COUNT, COUNT, ITEM], 'push': [ITEM]}


def extract(directory):
    result, directory = {}, Path(directory)
    for layout, names in (('worker', ['worker']), ('list', ['push']),
                          ('pair/workers', ['receive poll X', 'receive poll Pair'])):
        functions, data = LINK.load(directory / layout)
        worker = lambda item: next(  # noqa: E731
            f for f in functions if 'node7channel7delayed28_' in f[0] and 'core3ptr' not in f[0]
            and any(f'Sender$LT${item}' in r[2][0] for r in f[2]))
        arc, picked, own = 'alloc..sync..Arc$LT$node..users..X', {}, {}
        if layout == 'worker':
            picked['worker'] = worker(arc)
            own.update({r[2][0]: 'push' for r in picked['worker'][2] if '4list11Tx$LT$T$GT$4push' in r[2][0]})
        elif layout == 'list':
            push, = {r[2][0] for r in worker(arc)[2] if '4list11Tx$LT$T$GT$4push' in r[2][0]}
            picked['push'] = next(f for f in functions if f[0] == push)
        else:
            for item, text in (('X', arc), ('Pair', 'node..users..Pair')):
                poll, = {r[2][0] for r in worker(text)[2] if 'PollFn' in r[2][0]}
                picked[f'receive poll {item}'] = next(f for f in functions if f[0] == poll)
                own.update({r[2][0]: f'pop {item}' for r in picked[f'receive poll {item}'][2]
                            if '4list11Rx$LT$T$GT$3pop' in r[2][0]})
        for function in picked.values():
            # Two copies of the destructor exist in both builds. Name them in the order of use.
            copies = dict.fromkeys(r[2][0] for r in function[2] if 'thread_local6native5eager7destroy' in r[2][0])
            own.update({name: f'context destructor {i} of {layout}' for i, name in enumerate(copies, 1)})
        constants, tables = FIRST.contents(directory / layout, picked)
        described = LINK.describe(picked, {k: FIRST.relative(v) for k, v in data.items()} | constants, own)
        for key, function in described.items():
            for row in function['relocations']:
                if row['offset'] in tables.get(key, {}):
                    row['symbol'], row['table'] = f'jump tables of {key}', tables[key][row['offset']]
                if row['kind'] == GOTTPOFF:
                    row['relaxation'] = 'gottpoff-ie-le'
        result.update(described)
    return {key: result[key] for key in LINK.FUNCTIONS}


def compare(body, native, rows):
    """As the registry compares them, but a place without the linker's rewrite is no match, not an error."""
    try:
        return LINK.compare(body, native, rows)
    except ValueError as error:
        require('psABI rewrite' in str(error), str(error))
        return {'relocation_qualified': False}


def matches(elf, function):
    body = bytes.fromhex(function['body'])
    return sorted(f['start'] for f in elf.fdes if f['end'] - f['start'] == len(body)
                  and compare(body, elf.read(f['start'], len(body)), function['relocations'])['relocation_qualified'])


def check(elf, labels, compiled, code=None):
    """Resolve every operand, jump table entry, Arc release and thread-local field of the given functions."""
    plain = {}
    for key, function in compiled.items():
        rows = function['relocations']
        native = (code or {}).get(key) or elf.read(LINK.FUNCTIONS[key][0], len(function['body']) // 2)
        for row in (r for r in rows if r['kind'] == GOTTPOFF):
            require('tokio7runtime7context7CONTEXT' in row['symbol'], f'{key}: unexpected thread-local')
            require(struct.unpack_from('<i', native, row['offset'])[0] == CONTEXT, f'{key}: thread-local moved')
        plain[key] = {**function, 'relocations': [r for r in rows if r['kind'] != GOTTPOFF]}
    # The functions come from three builds, so symbols are compared within each function.
    rows = [row for key in plain for row in LINK.check_operands(elf, labels, {key: plain[key]}, code)]
    entries, found = FIRST.check_tables(elf, plain, rows), {}
    for row in rows:
        if 'drop_slow' in row['symbol']:
            found.setdefault(row['function'], []).append(int(row['destination'], 16))
    require(found == {k: v for k, v in RELEASES.items() if k in compiled}, 'A release leads elsewhere')
    return rows, entries


def build(compiled):
    data = (ROOT / LINK.BASE.TARGET).read_bytes()
    require(LINK.sha(data) == LINK.BASE.TARGET_SHA, 'Target SHA-256 mismatch')
    require(list(compiled) == list(LINK.FUNCTIONS), 'Unexpected function set')
    elf = LINK.Elf(data)
    operands, entries = check(elf, labels_of(), compiled)
    bodies, records = bytearray(), []
    for key, (start, _, component, dependency) in LINK.FUNCTIONS.items():
        require(matches(elf, compiled[key]) == [start], f'{key} is not the only equal FDE')
        rows = [{k: r[k] for k in ('offset', 'kind', 'width', 'addend', 'relaxation') if k in r}
                for r in compiled[key]['relocations']]
        body = bytes.fromhex(compiled[key]['body'])
        native = elf.read(start, len(body))
        result = compare(body, native, rows)
        masked = {r['offset'] + i for r in rows for i in range(-3 if 'relaxation' in r else 0, 4)}
        for i in set(range(len(body))) - masked:
            changed = bytearray(body)
            changed[i] ^= 1
            require(not compare(bytes(changed), native, rows)['relocation_qualified'], 'Changed code matched')
        records.append({'function': key, 'start': start, 'end': start + len(body), 'bytes': len(body),
                        'component': component, 'dependency': dependency, 'source_offset': len(bodies),
                        'raw_equal_bytes': result['raw_equal_bytes'], 'compared_code_bytes': len(body) - len(masked),
                        'source_body_sha256': LINK.sha(body), 'target_body_sha256': LINK.sha(native), 'relocations': rows})
        bodies += body
    first = [r for r in records if r['dependency'] is None]
    summary = {'windows': len(records), 'bytes': len(bodies), 'first_party_bytes': sum(r['bytes'] for r in first),
               'compared_code_bytes': sum(r['compared_code_bytes'] for r in records), 'operands': len(operands),
               'thread_local_fields': sum('relaxation' in x for r in records for x in r['relocations']),
               'jump_table_entries': entries}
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
    for shard, dependency in (('fp-node-runtime', None), ('dep-vendored-crates-06', 'vendored-crates')):
        path = ROOT / f'research/byte-windows/{shard}.json'
        raw = path.read_text(encoding="utf-8")
        value = json.loads(raw)
        value['windows'] = [w for w in value['windows'] if w['evidence'] != evidence] + [{
            'id': f"node115-{'' if dependency else 'fp-'}{ID}-{r['start']:x}",
            'label': f"{LINK.FUNCTIONS[r['function']][1]} ({r['start']:#x})",
            'component': r['component'], 'target': 'node115', 'start': r['start'], 'end': r['end'],
            'target_body_sha256': r['target_body_sha256'],
            'source': {'path': f'{REL}/rebuilt.bin', 'encoding': 'binary', 'offset': r['source_offset'],
                       'body_sha256': r['source_body_sha256']},
            'source_kind': 'vendored-crate rebuild' if dependency else 'first-party clean-room rebuild',
            'boundary_basis': 'Complete FDE equal to the compiler function outside its relocation fields',
            'evidence': evidence, 'relocations': {'path': evidence, 'pointer': ['records', i, 'relocations']},
            **({'dependency': dependency} if dependency else {})}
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
