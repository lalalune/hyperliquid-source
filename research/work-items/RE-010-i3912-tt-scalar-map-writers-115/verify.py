"""The three node #115 writers of the `TT` scalar map: replay, rebuild and controls. Static comparison only.

verify.py               replay records.json and bodies.bin against the node, check every callee destination
verify.py --build DIR   compile the Action serializer harness of RE-010-alt-action-serializers twice (15 codegen units)
                        against a patched copy of the model crate: with scalar.rs and map_iter.rs, which must give the
                        recorded bodies for all three targets, and with scalar.rs alone, which must give none (the control)
verify.py --build DIR --write   store the result of the first build
verify.py --controls    replay with corrupted inputs, each of which must be rejected

The acceptance rules are those of RE-010-alt-action-serializers/rebuild.py (`search`, `measure`): equal length, equal
bytes outside relocation fields, every literal operand equal to the node's bytes, and the function identified by its
literals. On top of that the build binds every called symbol to one node address and records whether the same build's
function of that symbol equals the node function there (`callees` in records.json); the replay rereads the addresses.
"""
import argparse
import importlib.util
import json
from pathlib import Path
import struct
import sys

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
spec = importlib.util.spec_from_file_location('alt_action_rebuild', HERE.parent / 'RE-010-alt-action-serializers/rebuild.py')
rb = importlib.util.module_from_spec(spec)
spec.loader.exec_module(rb)
sys.path.insert(0, str(ROOT / 'tools'))
from elf_index import sections  # noqa: E402

TARGETS = (0x2541380, 0x461D2A0, 0x5028680)
CRATE_DIR = 'node115-alt-trading-action-serialize'
UNITS = 15
GOT = 9
STORED = {r['start']: r['symbol'] for r in json.loads((HERE.parent / 'RE-010-alt-action-serializers/comparison.json').read_text())['records']}


def slots(data):
    """Value of every 8-byte slot filled by an R_X86_64_RELATIVE record of .rela.dyn."""
    table = {s['name']: s for s in sections(data)}['.rela.dyn']
    raw = data[table['offset']:table['offset'] + table['size']]
    return {where: addend for where, info, addend in struct.iter_unpack('<QQq', raw) if info & 0xffffffff == 8}


def destination(image, relative, start, field):
    place = image.operand(start, field['offset'])
    if field['kind'] == GOT:
        rb.require(place in relative, f"{start:#x}+{field['offset']}: not a relocated slot")
        place = relative[place]
    return place


def callees(image, relative, record):
    """Node destination of every symbol field, in field order (through the relocated slot for GOT loads)."""
    return [destination(image, relative, record['start'], field)
            for field, (kind, _) in zip(record['relocations'], record['refers']) if kind == 'symbol']


def bound(image, relative, start, fields, accepted):
    """One row per called symbol of the build, under its full name: its node address and why that address is this symbol.

    'equal body': the same build's function of exactly this symbol equals the node function at that address under
    RE-010's rules. 'equal body of the same name': as before for another instance that differs only in its hash.
    'record of RE-010-alt-action-serializers': that packet's comparison.json holds this address under this symbol.
    'address only': the destination is recorded, its identity is not shown here.
    """
    rows = {}
    for field, (kind, symbol) in fields:
        if kind != 'symbol':
            continue
        place = destination(image, relative, start, field)
        rb.require(rows.setdefault(symbol, place) == place, f'{start:#x}: {symbol} has two addresses')
    result = []
    for symbol, place in sorted(rows.items()):
        name = accepted[place][0][0] if place in accepted else None
        basis = ('equal body' if name == symbol else
                 'equal body of the same name' if name and rb.short(name) == rb.short(symbol) else
                 'record of RE-010-alt-action-serializers' if STORED.get(place) == rb.short(symbol) else 'address only')
        result.append(dict(symbol=symbol, node=f'{place:#x}', basis=basis))
    return result


def replay(image, relative, document, data):
    stored = document['records']
    rb.require(document['target_sha256'] == rb.SHA and rb.digest(rb.NODE.read_bytes()) == rb.SHA, 'target digest')
    rb.require(tuple(r['start'] for r in stored) == TARGETS, 'records are not the three targets')
    total = rb.measure(image, stored, data)
    rb.require(total['by_literals'] == len(TARGETS), 'a target is not identified by its literals')
    for record in stored:
        names = {bytes.fromhex(v).decode() for k, v in record['refers'] if k == 'bytes'}
        rb.require({'ReferenceOracleScalar', 'usdtUsdcPx', 'nativePx'} <= names, 'enum and variant names')
        rows = document['callees'][f"{record['start']:#x}"]
        want = {rb.short(row['symbol']): set() for row in rows}
        for row in rows:
            want[rb.short(row['symbol'])].add(int(row['node'], 16))
        seen = {}
        for (kind, symbol), place in zip([r for r in record['refers'] if r[0] == 'symbol'], callees(image, relative, record)):
            seen.setdefault(symbol, set()).add(place)
        rb.require(seen == want, f"{record['start']:#x}: callee destinations differ from the record")
        for row in rows:
            rb.require(row['basis'] in ('equal body', 'equal body of the same name', 'address only') or
                       (row['basis'] == 'record of RE-010-alt-action-serializers'
                        and STORED.get(int(row['node'], 16)) == rb.short(row['symbol'])), 'callee basis')
    return total


KEY = ('s: UnvalidatedMap<Index, UnvalidatedReferenceOracleConfigChange>,',
       's: UnvalidatedMap<ReferenceOracleScalar, UnvalidatedReferenceOracleConfigChange>,')
ITER_START, ITER_END = 'impl<K, V> L1Map<K, V> {\n    pub fn iter(&self)', 'impl<K: Serialize, V: Serialize> Serialize for L1Map'


def patch(crate, key, iterator):
    """Edit a copy of the model crate: the key type of `TT.s` (scalar.rs) and the map iterator (map_iter.rs)."""
    if key:
        path = crate / 'src/vote_global.rs'
        text = path.read_text()
        rb.require(text.count(KEY[0]) == 1, 'key anchor moved')
        path.write_text(text.replace(*KEY) + (HERE / 'scalar.rs').read_text())
    if iterator:
        path = crate / 'src/types.rs'
        text = path.read_text()
        rb.require(text.count(ITER_START) == 1 and text.count(ITER_END) == 1, 'iterator anchor moved')
        a, b = text.index(ITER_START), text.index(ITER_END)
        path.write_text(text[:a] + (HERE / 'map_iter.rs').read_text() + text[b:])


def build(directory, key, iterator):
    """Build the RE-010 harness against a patched copy of the model crate.

    The repository is mirrored with links at the fixed path RE-010 builds from, so every path the compiler sees is the
    same as in an RE-010 build; only the model crate is a real copy. Nothing under src/ is changed.
    """
    import shutil
    rb.FIXED.mkdir()  # fails if another build is using it
    try:
        for entry in rb.ROOT.iterdir():
            if entry.name != 'src':
                (rb.FIXED / entry.name).symlink_to(entry)
        (rb.FIXED / 'src').mkdir()
        for entry in (rb.ROOT / 'src').iterdir():
            if entry.name != CRATE_DIR:
                (rb.FIXED / 'src' / entry.name).symlink_to(entry)
        shutil.copytree(rb.ROOT / 'src' / CRATE_DIR, rb.FIXED / 'src' / CRATE_DIR, ignore=shutil.ignore_patterns('target'))
        patch(rb.FIXED / 'src' / CRATE_DIR, key, iterator)
        return rb.build(directory, '', UNITS)
    finally:
        shutil.rmtree(rb.FIXED)


def controls(image, relative, document, data):
    def rejected(change):
        doc, blob = json.loads(json.dumps(document, sort_keys=True)), bytearray(data)
        change(doc, blob)
        try:
            replay(image, relative, doc, bytes(blob))
        except (ValueError, SystemExit, KeyError, IndexError):
            return True
        return False

    first = document['records'][0]
    fixed = next(i for i in range(64, 1443) if not any(f['offset'] <= i < f['offset'] + 4 for f in first['relocations']))
    literal = next(i for i, (k, v) in enumerate(first['refers']) if k == 'bytes' and bytes.fromhex(v) == b'usdtUsdcPx')
    symbol = document['callees'][f"{first['start']:#x}"][0]['symbol']

    def flip(doc, blob):
        blob[first['source_offset'] + fixed] ^= 1

    def flip_recorded(doc, blob):
        blob[first['source_offset'] + fixed] ^= 1
        doc['records'][0]['source_body_sha256'] = rb.digest(bytes(blob[first['source_offset']:first['source_offset'] + 1443]))

    def other_literal(doc, blob):
        doc['records'][0]['refers'][literal][1] = b'usdtUsdcPy'.hex()

    def numeric_key(doc, blob):  # the model before this packet: no variant names at all
        doc['records'][0]['refers'] = [r for r in doc['records'][0]['refers'] if r[0] != 'bytes']
        doc['records'][0]['relocations'] = doc['records'][0]['relocations'][:len(doc['records'][0]['refers'])]

    def missing_field(doc, blob):
        del doc['records'][0]['relocations'][0], doc['records'][0]['refers'][0]

    def short_body(doc, blob):
        doc['records'][0]['end'] -= 1

    def other_callee(doc, blob):
        doc['callees'][f"{first['start']:#x}"][0]['node'] = '0x2541380'

    def swapped_copy(doc, blob):
        key = [f"{t:#x}" for t in TARGETS]
        doc['callees'][key[0]], doc['callees'][key[1]] = doc['callees'][key[1]], doc['callees'][key[0]]

    def other_target(doc, blob):
        doc['target_sha256'] = '0' * 64

    tests = dict(flip=flip, flip_recorded=flip_recorded, other_literal=other_literal, numeric_key=numeric_key,
                 missing_field=missing_field, short_body=short_body, other_callee=other_callee, swapped_copy=swapped_copy,
                 other_target=other_target)
    failed = [name for name, change in tests.items() if not rejected(change)]
    rb.require(not failed, f'controls accepted: {failed}')
    print(f'controls rejected: {len(tests)} of {len(tests)} (callee swapped for {rb.short(symbol)[:40]}...)')


def main():
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument('--build', type=Path, metavar='DIR')
    parser.add_argument('--write', action='store_true')
    parser.add_argument('--controls', action='store_true')
    args = parser.parse_args()
    raw = rb.NODE.read_bytes()
    image, relative = rb.Image(raw), slots(raw)
    document, bodies = HERE / 'records.json', HERE / 'bodies.bin'
    if args.build:
        accepted = rb.search(image, build(args.build / 'patched', True, True))
        rb.require(all(t in accepted and accepted[t][1] == 'literals' for t in TARGETS), 'a target is not accepted with both edits')
        found, data = rb.records(image, {t: accepted[t] for t in TARGETS}, b'')
        listed = {f'{t:#x}': bound(image, relative, t, accepted[t][0][2], accepted) for t in TARGETS}
        text = json.dumps(dict(target_sha256=rb.SHA, build=dict(edits=['scalar.rs', 'map_iter.rs'], codegen_units=UNITS), records=found,
                               callees=listed), indent=1, sort_keys=True) + '\n'
        plain = rb.search(image, build(args.build / 'key-only', True, False))
        rb.require(not any(t in plain for t in TARGETS), 'the model\'s own iterator form gives a target too')
        print(f'both edits: {len(TARGETS)} of {len(TARGETS)} targets accepted by literals; key edit alone: 0 of {len(TARGETS)}')
        if args.write:
            document.write_text(text)
            bodies.write_bytes(data)
        rb.require(text == document.read_text() and data == bodies.read_bytes(), 'build differs from the stored record')
        print('build equals records.json and bodies.bin')
    stored = json.loads(document.read_text())
    total = replay(image, relative, stored, bodies.read_bytes())
    print(json.dumps(total, sort_keys=True))
    for record in stored['records']:
        print(f"{record['start']:#x} {record['end'] - record['start']} bytes, {len(record['relocations'])} fields, "
              f"{len(stored['callees'][format(record['start'], '#x')])} called symbols, "
              f"{sum(r['basis'] != 'address only' for r in stored['callees'][format(record['start'], '#x')])} identified by a body")
    if args.controls:
        controls(image, relative, stored, bodies.read_bytes())


if __name__ == '__main__':
    main()
