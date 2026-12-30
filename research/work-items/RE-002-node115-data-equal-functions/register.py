#!/usr/bin/env python3
"""Register node #115 functions whose code and whose data both equal a rebuild of a committed harness.

The candidates are the 570 functions of ../RE-002-node115-data-objects/unregistered.tsv. Its build.py rebuilt the
harnesses with DOBJ_KEEP naming them, and its compare.py kept each compiled body that pairs with the node function
and whose relocated data objects all equal the node's.

    register.py --write      bodies.bin and windows.json from the kept bodies, minus functions registered since
    register.py --register   research/byte-windows/data-equal-functions.json and the evidence digests in the index
    register.py --verify     offline: every body against the target, with a corruption control
"""
import argparse
import collections
import csv
import gzip
import hashlib
import json
from pathlib import Path
import pickle
import re
import struct
import sys

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.path.insert(0, str(ROOT / 'tools'))
sys.path.insert(0, str(ROOT / 'research/work-items/RE-002-node115-data-objects'))
import byte_progress  # noqa: E402
import scan  # noqa: E402

PREFIX, SHARD = 'data-equal-', 'research/byte-windows/data-equal-functions.json'
LIST = ROOT / 'research/work-items/RE-002-node115-data-objects/unregistered.tsv'
OWNERS = ROOT / 'research/work-items/RE-001-node115-function-owners/owners.tsv.gz'
SYSROOT = {'core': 'rust-core', 'alloc': 'rust-alloc', 'std': 'rust-std'}
CODE, GOT = (2, 4), (9, 41, 42)
CRATES = set(json.loads((ROOT / 'research/work-items/RE-002-node115-data-objects/crate-releases.json').read_text(encoding="utf-8"))['directories'])


def sha(data):
    return hashlib.sha256(data).hexdigest()


def registry():
    index = json.loads((ROOT / 'research/byte-windows.json').read_text(encoding="utf-8"))
    out = list(index.get('windows', []))
    for shard in index.get('shards', []):
        out += json.loads((ROOT / shard).read_text(encoding="utf-8"))['windows']
    return [w for w in out if w.get('target') == 'node115']


def crate_of(symbol):
    """Vendored crate directory named by the first path segment of a mangled symbol, if #115 has panic locations there."""
    found = re.match(r'_ZN(\d+)', symbol)
    if not found:
        return None
    name = symbol[len(found.group(0)):][:int(found.group(1))].replace('_', '-')
    return name if name in CRATES else None


def owner(row, symbol):
    """Owner table first (proved or lead), else the vendored crate that the compiled symbol belongs to."""
    if row and row['owner']:
        kind, name = row['owner'].split(':', 1)
        if kind == 'component':
            return name, None, f"{row['class']} {row['rule']}"
        if kind == 'sysroot':
            return 'foundation', SYSROOT.get(name, 'rust-core'), f"{row['class']} {row['rule']}"
        return 'foundation', 'vendored-crates', f"{row['class']} {row['rule']}"
    crate = crate_of(symbol)
    if crate:
        return 'foundation', 'vendored-crates', f'compiled symbol of {crate}, which has panic locations in #115'
    return None


def relocations(rows, body, target):
    """Every relocation field of the compiled function; a rewritten instruction gets its named psABI relaxation."""
    out = []
    for off, typ, add in rows:
        row = {'offset': off, 'type': typ, 'addend': add}
        if typ == 22:
            row['relaxation'] = 'gottpoff-ie-le'
        elif typ in (41, 42) and body[off - 2:off] != target[off - 2:off]:
            row['relaxation'] = next(name for name, (at, old, new) in byte_progress.RELAXATIONS.items()
                                     if body[off + at:off + at + len(old)] == old
                                     and target[off + at:off + at + len(new)] == new)
        out.append(row)
    return out


def operands(node, functions, va, body, rows):
    """Code fields must lead to FDE starts and GOT fields to a slot; data fields were compared by compare.py."""
    got = node.by['.got']
    for off, typ, add in rows:
        disp = struct.unpack_from('<i', node.read(va + off, 4))[0]
        place = va + off + 4 + disp
        if typ in GOT and body[off - 2:off] == node.read(va + off - 2, 2):
            if not got['address'] <= place < got['address'] + got['size']:
                return f'{off}: GOT field outside .got'
        elif typ in CODE and node.section(place) == '.text' and place not in functions and typ == 4:
            return f'{off}: call to {place:#x}, not an FDE start'
    return None


def write():
    node = scan.Node()
    functions = dict(node.functions())
    listed = {int(r['address'], 16): r for r in csv.DictReader(LIST.open(), delimiter='\t')}
    kept = {}
    for path in sorted((scan.CACHE / 'compare').glob('*.pickle')):
        for va, row in pickle.loads(path.read_bytes()).get('kept', {}).items():
            kept.setdefault(va, (path.stem, *row))
    windows = registry()
    starts = sorted((w['start'], w['end']) for w in windows)
    with gzip.open(OWNERS, 'rt') as handle:
        owners = {int(r['start_va'], 16): r for r in csv.DictReader(handle, delimiter='\t')}
    pool, rows, skipped = bytearray(), [], collections.defaultdict(list)
    for va in sorted(listed):
        end = functions[va]
        end = end if end > va else va + end
        if any(a < end and va < b for a, b in starts):
            skipped['registered or overlapping since the list was made'].append(f'{va:#x}')
            continue
        if va not in kept:
            skipped['no kept body in this rebuild'].append(f'{va:#x}')
            continue
        tag, symbol, body, rels = kept[va]
        target = node.read(va, end - va)
        try:
            relocs = relocations(rels, body, target)
            result = byte_progress.compare(body, target, relocs)
        except (StopIteration, ValueError) as error:
            skipped[f'relocation not supported: {type(error).__name__}'].append(f'{va:#x}')
            continue
        bad = operands(node, functions, va, body, [(r['offset'], r['type'], r['addend']) for r in relocs])
        if not result['relocation_qualified'] or bad:
            skipped['code differs outside relocation fields' if not result['relocation_qualified'] else 'operand check'].append(f'{va:#x}')
            continue
        found = owner(owners.get(va), symbol)
        if found is None:
            skipped['no owner'].append(f'{va:#x}')
            continue
        component, dependency, basis = found
        rows.append({'start': va, 'end': end, 'symbol': symbol, 'build': tag, 'component': component,
                     'dependency': dependency, 'owner_basis': basis, 'offset': len(pool),
                     'body_sha256': sha(body), 'target_body_sha256': sha(target),
                     'raw_equal_bytes': result['raw_equal_bytes'], 'relocations': relocs})
        pool += body
    (HERE / 'bodies.bin').write_bytes(bytes(pool))
    doc = {'target_sha256': scan.SHA256, 'listed': len(listed), 'windows_total': len(rows),
           'bytes_total': sum(w['end'] - w['start'] for w in rows),
           'raw_equal_bytes': sum(w['raw_equal_bytes'] for w in rows), 'skipped': {k: len(v) for k, v in sorted(skipped.items())},
           'skipped_addresses': dict(sorted(skipped.items())), 'windows': rows}
    (HERE / 'windows.json').write_text(json.dumps(doc, indent=0) + '\n', encoding="utf-8")
    print({k: v for k, v in doc.items() if k not in ('windows', 'skipped_addresses')})


def register():
    doc = json.loads((HERE / 'windows.json').read_text(encoding="utf-8"))
    rel = HERE.relative_to(ROOT).as_posix()
    rows = []
    for i, w in enumerate(doc['windows']):
        row = {'id': f"{PREFIX}{w['start']:x}", 'label': f"{w['symbol'][:180]} (0x{w['start']:x}) [harness symbol; code and data equal to the {w['build']} rebuild]",
               'component': w['component']}
        if w['dependency']:
            row['dependency'] = w['dependency']
        row.update({'target': 'node115', 'start': w['start'], 'end': w['end'], 'target_body_sha256': w['target_body_sha256'],
                    'source': {'path': rel + '/bodies.bin', 'encoding': 'binary', 'offset': w['offset'],
                               'length': w['end'] - w['start'], 'body_sha256': w['body_sha256']},
                    'source_kind': 'committed-harness rebuild with equal data objects',
                    'boundary_basis': 'Complete #115 .eh_frame FDE and compiled STT_FUNC of equal length',
                    'evidence': rel + '/windows.json',
                    'relocations': {'path': rel + '/windows.json', 'pointer': ['windows', i, 'relocations']}})
        rows.append(row)

    def dump(path, value):
        path.write_text(json.dumps(value, separators=(',', ':'), ensure_ascii=False) + '\n', encoding='utf-8')
    dump(ROOT / SHARD, {'schema_version': 1, 'windows': rows})
    path = ROOT / 'research/byte-windows.json'
    text = path.read_text(encoding="utf-8")
    index = json.loads(text)
    if SHARD not in index['shards']:      # change nothing else in the index
        index['shards'].append(SHARD)
    for name in ('bodies.bin', 'windows.json'):
        index['evidence_sha256'][f'{rel}/{name}'] = sha((HERE / name).read_bytes())
    if text.startswith('{\n'):           # keep the index's current layout
        path.write_text(json.dumps(index, indent=2, ensure_ascii=False) + '\n', encoding='utf-8')
    else:
        dump(path, index)
    print('registered', SHARD, len(rows), 'windows')


def verify():
    node = scan.Node()
    functions = dict(node.functions())
    doc, pool = json.loads((HERE / 'windows.json').read_text(encoding="utf-8")), (HERE / 'bodies.bin').read_bytes()
    last = 0
    for w in doc['windows']:
        va, end = w['start'], w['end']
        fde = functions[va]
        assert (fde if fde > va else va + fde) == end and va >= last, hex(va)
        last = end
        body, target = pool[w['offset']:w['offset'] + end - va], node.read(va, end - va)
        assert sha(body) == w['body_sha256'] and sha(target) == w['target_body_sha256'], hex(va)
        result = byte_progress.compare(body, target, w['relocations'])
        assert result['relocation_qualified'] and result['raw_equal_bytes'] == w['raw_equal_bytes'], hex(va)
        masked = {r['offset'] + i for r in w['relocations'] for i in range(4)}
        i = next(i for i in range(len(body)) if i not in masked)
        flipped = body[:i] + bytes([body[i] ^ 1]) + body[i + 1:]
        assert not byte_progress.compare(flipped, target, w['relocations'])['relocation_qualified'], hex(va)
    assert len(doc['windows']) == doc['windows_total']
    print('verified', doc['windows_total'], 'windows', doc['bytes_total'], 'bytes', doc['raw_equal_bytes'], 'raw-equal')


if __name__ == '__main__':
    parser = argparse.ArgumentParser()
    parser.add_argument('--write', action='store_true')
    parser.add_argument('--register', action='store_true')
    parser.add_argument('--verify', action='store_true')
    args = parser.parse_args()
    if args.write:
        write()
    if args.register:
        register()
    if args.verify:
        verify()
