#!/usr/bin/env python3
"""Compare the library helpers of the startup height scan with node #115.

The compiler output is that of the end-height-rebuild packet's probe. Extraction,
operand checks and controls are those of the checkpoint worker packet; the copy
walk is that of the ABCI latency packet. This file supplies the functions, what
their operands must be, and what may differ between copies of one generic.
"""
import argparse
import importlib.util
import json
from pathlib import Path

PACKET = Path(__file__).resolve().parent
ROOT = PACKET.parents[2]
SPEC = importlib.util.spec_from_file_location(
    'abci_latency_record', ROOT / 'research/work-items/RE-012-node115-abci-latency-record/rebuild.py')
COPIES = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(COPIES)
LINK = COPIES.LINK
require = LINK.require
SHARDS = {'rust-alloc': 'dep-rust-alloc-02', 'rust-core': 'dep-rust-core-02', 'vendored-crates': 'dep-vendored-crates-06'}

LINK.PACKET, LINK.REL = PACKET, PACKET.relative_to(ROOT).as_posix()
LINK.FUNCTIONS = {
    'back': (0x5152d00, 'alloc BTreeMap IntoIter::next_back, cursor of the startup height scan', 'foundation', 'rust-alloc'),
    'heights': (0x5958cb0, 'core drop of Vec<Result<u64, anyhow::Error>>', 'foundation', 'rust-core'),
    'collect': (0x15b58c0, 'alloc BTreeSet::from_iter over 24-byte elements', 'foundation', 'rust-alloc'),
    'error': (0x14cc300, 'anyhow Error::construct', 'foundation', 'vendored-crates'),
    'error_far': (0x2a022a0, 'anyhow Error::construct, backtrace drop out of line', 'foundation', 'vendored-crates')}
# Compiler symbol text and body size.
SYMBOLS = {'back': ('IntoIter$LT$K$C$V$C$A$GT$$u20$as$u20$core..iter..traits..double_ended..DoubleEndedIterator$GT$9next_back', 1082),
           'heights': ('drop_in_place$LT$alloc..vec..Vec$LT$core..result..Result$LT$u64$C$anyhow..Error$GT$$GT$$GT$', 210),
           'collect': ('BTreeSet$LT$T$GT$$u20$as$u20$core..iter..traits..collect..FromIterator$LT$T$GT$$GT$9from_iter', 274),
           'error': ('anyhow..Error$GT$9construct', 155), 'error_far': ('anyhow..Error$GT$9construct', 157)}
LINK.OWN, LINK.ID = {}, 'end-height-helper'
LINK.IMPORTS = {'_rjem_sdallocx': '_rjem_sdallocx', '_rjem_malloc': '_rjem_malloc', 'unwrap_failed': 'unwrap_failed',
                'panic_in_cleanup': 'panic_in_cleanup', 'handle_alloc_error': 'handle_alloc_error',
                'bulk_build_from_sorted_iter': 'sorted bulk build', 'insertion_sort_shift_left': 'insertion_sort_shift_left',
                'driftsort_main': 'driftsort_main', 'Vec$LT$alloc..string..String': 'drop_in_place'}
LINK.NAMED = {}
LINK.check_thread = lambda elf: None  # No thread starts here.


def extract(directory):
    functions, data = LINK.load(directory)
    return LINK.describe({key: next(f for f in functions if text in f[0] and len(f[1]) == size)
                          for key, (text, size) in SYMBOLS.items()}, data)


def rules_of(elf, compiled):
    """Per type: the error's vtable and the element collector. Per crate: the LazyLock drop glue."""
    labels = {w['start']: w['label'] for w in LINK.BASE.load_registry(ROOT)['windows']}
    extents = {f['start'] for f in elf.fdes}

    def vtable(key):
        row = next(r for r in compiled[key]['relocations'] if r['symbol'] == 'data')
        slots = [int(k) for k in row['pointers']]
        return lambda a: (all(elf.relative.get(a + s) in extents for s in slots)
                          and len(bytes.fromhex(row['data'])) == 8 * len(slots))
    lazy = lambda a: 'LazyLock' in labels.get(a, '') or 'lazy_lock' in labels.get(a, '')  # noqa: E731
    return {'heights': {}, 'collect': {'SpecFromIter': lambda a: a in extents},
            'error': {'data': vtable('error'), 'LazyLock': lazy}, 'error_far': {'data': vtable('error_far')}}


def build(compiled, code=None):
    elf = LINK.Elf((ROOT / LINK.BASE.TARGET).read_bytes())
    bodies, document = LINK.build(compiled)
    for row in document['operands']:
        if 'location' in row:
            require(row['compiled'] == row['target'], 'A Location has another line or column')
    rules = rules_of(elf, compiled)
    for key in ('error', 'error_far'):
        row = next(o for o in document['operands'] if o['function'] == key and o['symbol'] == 'data')
        require(rules[key]['data'](int(row['destination'], 16)), f'{key}: not an error vtable')
    more = COPIES.copies(compiled, document, rules, ['SpecFromIter', 'data'], code)
    document['records'] += more
    document['summary'].update(copies=len(more), copy_bytes=sum(r['bytes'] for r in more))
    return bodies, document


def register(document):
    """Append one row per record to its dependency shard, and the evidence digests to the index.

    A function that another packet already registers in full keeps that row.
    """
    registry = LINK.BASE.load_registry(ROOT)['windows']
    evidence = f'{LINK.REL}/records.json'
    others = [w for w in registry if w['target'] == 'node115' and w['evidence'] != evidence]
    taken = {(w['start'], w['end']) for w in others}
    for shard in sorted(set(SHARDS.values())):
        path = ROOT / f'research/byte-windows/{shard}.json'
        raw = path.read_text(encoding="utf-8")
        value = json.loads(raw)
        value['windows'] = [w for w in value['windows'] if w['evidence'] != evidence]
        for index, record in enumerate(document['records']):
            _, label, component, dependency = LINK.FUNCTIONS[record['function']]
            if SHARDS[dependency] != shard or (record['start'], record['end']) in taken:
                continue
            require(not any(w['start'] < record['end'] and w['end'] > record['start'] for w in others), 'Window overlap')
            value['windows'].append({
                'id': f"node115-{LINK.ID}-{record['start']:x}", 'label': f"{label} ({record['start']:#x})",
                'component': component, 'target': 'node115', 'start': record['start'], 'end': record['end'],
                'target_body_sha256': record['target_body_sha256'],
                'source': {'path': f'{LINK.REL}/rebuilt.bin', 'encoding': 'binary', 'offset': record['source_offset'],
                           'body_sha256': record['source_body_sha256']},
                'source_kind': 'published-crate rebuild' if dependency == 'vendored-crates' else 'sysroot-crate rebuild',
                'boundary_basis': 'Complete FDE equal to the compiler function outside its relocation fields',
                'evidence': evidence, 'dependency': dependency,
                'relocations': {'path': evidence, 'pointer': ['records', index, 'relocations']}})
        path.write_text(json.dumps(value, separators=(',', ':'), ensure_ascii=False) + ('\n' if raw.endswith('\n') else ''), encoding="utf-8")
    path = ROOT / 'research/byte-windows.json'
    raw = path.read_text(encoding="utf-8")
    value = json.loads(raw)
    for name in ('rebuilt.bin', 'records.json'):
        value['evidence_sha256'][f'{LINK.REL}/{name}'] = LINK.sha((PACKET / name).read_bytes())
    path.write_text(json.dumps(value, separators=(',', ':'), ensure_ascii=False) + ('\n' if raw.endswith('\n') else ''), encoding="utf-8")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--objects', type=Path, help='fresh output of ../RE-012-node115-startup-end-height-rebuild/build.sh')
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
