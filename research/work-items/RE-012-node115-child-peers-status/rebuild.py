#!/usr/bin/env python3
"""Compare the child peers status task and what it uses with node #115.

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
ID = 'child-peers'
LINK.FUNCTIONS = {
    'task': (0x5a61e40, 'Child peers status log task, node/src/gossip_rpc.rs', 'node-runtime', None),
    'task drop': (0x5a56fa0, 'Child peers status log task future drop', 'node-runtime', None),
    'child peers': (0x4fac310, 'Copy of the child peers map under its read lock', 'node-runtime', None),
    'last drop': (0x5a57ba0, 'Drop of the optional child peers map', 'node-runtime', 'rust-core'),
    'state release': (0x5a8e3c0, 'Arc::drop_slow of the locked child peers map', 'node-runtime', 'rust-alloc'),
    'compare': (0x4e56dc0, 'Iterator::eq_by of two child peers maps', 'foundation', 'rust-core'),
}
DYING_NEXT = 0x51e8720  # Of the B-tree map with a four-byte key and a 16-byte value.
LINK.NAMED = {
    'dying_next': DYING_NEXT, 'L1Map$LT$K$C$V$GT$$u20$as': 0x4e06b40, 'drop_in_place$LT$base..L1Map': 0x5a50060,
    'gossip_rpc3Log5write': 0x4e3f760, '5clone13clone_subtree': 0x5213860, 'VecDeque$LT$T$C$A$GT$$u20$as': 0x58571d0,
    'drop_in_place$LT$base..sleep_seconds': 0x5a52790, '_ZN4base13sleep_seconds28_': 0x5a2f550,
    'tokio..runtime..Timer': 0x5a52490, 'RawMutex9lock_slow': 0x5bb59d0}
LINK.IMPORTS = {name: name for name in (
    '_rjem_sdallocx', 'panic_in_cleanup', 'panic_const_async_fn_resumed_panic', '6option13unwrap_failed',
    'RawMutex11unlock_slow', 'RawRwLock16lock_shared_slow', 'RawRwLock18unlock_shared_slow')}
# Arc releases in code order: the delay's timer handle (two kinds), the map and the log.
CURRENT, MULTI, STATE, LOG = 0x5ce8da0, 0x5ce86d0, 0x5a8e3c0, 0x5a8c110
RELEASES = {'task': [CURRENT, MULTI, STATE, LOG],
            'task drop': [CURRENT, STATE, MULTI, STATE, LOG, LOG, LOG, STATE, LOG]}


def extract(directory):
    result, directory = {}, Path(directory)
    for layout in ('task', 'compare'):
        functions, data = LINK.load(directory / layout)
        one = lambda *texts: next(f for f in functions if all(t in f[0] for t in texts))  # noqa: E731
        if layout == 'compare':
            picked, own = {'compare': one('Iterator5eq_by')}, {}
        else:
            drop = one('drop_in_place$LT$node..gossip_rpc..spawn_status_log')
            picked = {'task': one('gossip_rpc16spawn_status_log28_'), 'task drop': drop,
                      'child peers': one('gossip_rpc11child_peers'),
                      'last drop': one('drop_in_place$LT$core..option..Option$LT$base..L1Map')}
            # The two Arcs of the task have release functions with one name. The map's calls `dying_next`.
            names = {r[2][0] for r in drop[2] if 'drop_slow' in r[2][0]}
            picked['state release'] = next(f for f in functions if f[0] in names
                                           and any('dying_next' in r[2][0] for r in f[2]))
            own = {prefix + f[0]: key for key, f in picked.items() for prefix in ('', '.text.')}
        constants, tables = FIRST.contents(directory / layout, picked)
        require(not any(t for v in tables.values() for t in v.values()), 'Unexpected jump table')
        result.update(LINK.describe(picked, {k: FIRST.relative(v) for k, v in data.items()} | constants, own))
    return {key: result[key] for key in LINK.FUNCTIONS}


def matches(elf, function):
    body = bytes.fromhex(function['body'])
    return sorted(f['start'] for f in elf.fdes if f['end'] - f['start'] == len(body)
                  and LINK.compare(body, elf.read(f['start'], len(body)), function['relocations'])['relocation_qualified'])


def same_map(elf, function, start):
    """Two more drops have equal code, but they walk a map of another type."""
    return all(struct.unpack('<i', elf.read(start + r['offset'], 4))[0] + start + r['offset'] - r['addend'] == DYING_NEXT
               for r in function['relocations'] if 'dying_next' in r['symbol'])


def check(elf, labels, compiled, code=None):
    """Resolve every operand, and compare the Arc releases in code order."""
    # The functions come from two builds, so symbols are compared within each function.
    rows, found = [], {}
    for key in compiled:
        rows += LINK.check_operands(elf, labels, {key: compiled[key]}, code)
    for row in rows:
        if 'drop_slow' in row['symbol'] or row['symbol'] == 'state release':
            found.setdefault(row['function'], []).append(int(row['destination'], 16))
    require(found == {k: v for k, v in RELEASES.items() if k in compiled}, f'A release leads elsewhere: {found}')
    return rows


def build(compiled):
    data = (ROOT / LINK.BASE.TARGET).read_bytes()
    require(LINK.sha(data) == LINK.BASE.TARGET_SHA, 'Target SHA-256 mismatch')
    require(list(compiled) == list(LINK.FUNCTIONS), 'Unexpected function set')
    elf = LINK.Elf(data)
    operands = check(elf, labels_of(), compiled)
    bodies, records = bytearray(), []
    for key, (start, _, component, dependency) in LINK.FUNCTIONS.items():
        found = matches(elf, compiled[key])
        require(start in found and [a for a in found if same_map(elf, compiled[key], a)] == [start],
                f'{key} is not the only equal FDE')
        rows = [{k: r[k] for k in ('offset', 'kind', 'width', 'addend')}
                for r in compiled[key]['relocations']]
        body = bytes.fromhex(compiled[key]['body'])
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
               'compared_code_bytes': sum(r['compared_code_bytes'] for r in records), 'operands': len(operands)}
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
    for shard, component in (('fp-node-runtime', 'node-runtime'), ('dep-rust-core-02', 'foundation')):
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
            for i, r in enumerate(document['records']) if r['component'] == component]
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
