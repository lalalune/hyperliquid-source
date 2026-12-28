"""RE-005 #3912. Verify two serde::de::Error::custom specializations."""
import argparse
import importlib.util
import json
from pathlib import Path

ROOT = Path.cwd().resolve()
PACKETS = ROOT / 'research/work-items'
HERE = Path(__file__).resolve().parent
PEER = PACKETS / 'RE-005-i3912-twap-convert'
spec = importlib.util.spec_from_file_location('twap_pair', PEER / 'check.py')
P = importlib.util.module_from_spec(spec)
spec.loader.exec_module(P)
R, require = P.R, P.require
R.CRATE = 'twap..Twap'

# TWAP caller, PLT operand, callee extent, library control, drop, panic text.
CASES = {
    0x2e325b0: (0x292b300, 346, 228, 221, 0x2df6730, 0x616dd3),
    0x30461f0: (0x3c4b690, 331, 218, 211, 0x3025070, 0x7978d0),
}
SLOTS = {
    0x64e28a0: (0x46ef710, 'Display$GT$3fmt'),
    0x64e14f0: (0x5c53f00, 'make_error'),
    0x64df6a0: (0x1680c30, 'unwrap_failed'),
    0x64df4a0: (0x635de30, '_rjem_sdallocx'),
    0x64df4c0: (0x1680cab, 'panic_in_cleanup'),
}


def objects(directory):
    found = {}
    for p in sorted(directory.glob('node115_error_drop*.node115_error_drop.*.o')):
        for name, body, fields in R.read_object(p)[0]:
            if 'serde_core..de..Error$GT$6custom' not in name:
                continue
            require('serde_json' in name or 'rmp_serde' in name, 'unexpected type')
            addr = 0x2e325b0 if 'serde_json' in name else 0x30461f0
            require(addr not in found, 'duplicate custom')
            found[addr] = p, (name, body, fields)
    require(found.keys() == CASES.keys(), 'missing custom')
    return found


def collect(image, directory):
    funcs, control = (objects(directory / mode) for mode in ('staticlib', 'lib'))
    rows, data = R.records(image, {a: (f, CASES[a][0]) for a, (_, f) in funcs.items()}, b'')
    doc = R.pack(rows)
    doc['details'] = []
    for r in rows:
        a = r['start']
        path, (_, x, _) = funcs[a]
        neg = control[a][1][1]
        require(len(neg) == CASES[a][3], 'control extent')
        doc['details'].append(dict(target=R.digest(image.body(a)),
                                   comparison=R.compare(x, image.body(a), r['relocations']),
                                   cfi=P.cfi(path, a, len(x)),
                                   destinations=[image.operand(a, f['offset']) for f in r['relocations']],
                                   control=[len(neg), R.digest(neg)]))
    drops = [(x, refs) for p in sorted((directory / 'staticlib').glob('node115_error_drop*.node115_error_drop.*.o'))
             for name, x, refs in R.read_object(p)[0] if 'drop_in_place$LT$model..Error$GT$' in name]
    require(drops and all(x == drops[0] for x in drops), 'conflicting error drops')
    body, refs = drops[0]
    rels = [r for r, _ in refs]
    result = R.compare(body, image.body(0x3025070), rels)
    require(len(body) == 842 and len(image.body(0x2df6730)) == 488 and
            result['non_relocation_difference_offsets'] == [300, 301, 381, 382, 449], 'drop control')
    doc['unmatched_drop'] = dict(source=R.digest(body), relocations=rels, comparison=result,
                                 targets=[R.digest(image.body(a)) for a in (0x2df6730, 0x3025070)])
    print('488 vs 842 at 0x2df6730, 842 vs 842 with five fixed differences at 0x3025070')
    return doc, data


def check(image, doc, data):
    require(doc['target_sha256'] == R.SHA and len(data) == 446, 'identity')
    callers = R.unpack(json.loads((PEER / 'comparison.json').read_text(encoding="utf-8")))
    parent_bytes = (PEER / 'bodies.bin').read_bytes()
    rows = R.unpack(doc)
    require([r['start'] for r in rows] == list(CASES), 'targets')
    # Append already compared parents only for the RE-010 symbol and caller test.
    parents = [dict(r, source_offset=r['source_offset'] + len(data)) for r in callers]
    print(R.SHA, 'including parents', R.measure(image, rows + parents, data + parent_bytes))
    require(R.reached(image, rows + parents) == set(CASES), 'symbol-linked callees')
    for row, info in zip(rows, doc['details'], strict=True):
        a = row['start']
        caller, site, size, neg, drop, text = CASES[a]
        require(row['basis'] == caller and image.operand(caller, site) == a and
                image.at(caller + site - 1, 1) == b'\xe8', 'parent edge')
        x = data[row['source_offset']:row['source_offset'] + size]
        target, fields = image.body(a), row['relocations']
        require(len(target) == size and R.digest(target) == info['target'], 'callee extent')
        require(info['control'][0] == neg != size and R.compare(x, target, fields) == info['comparison'],
                'comparison and control')
        require(len(fields) == (12 if size == 228 else 11) and
                all(r['kind'] in (2, 4, 9) and r['addend'] == -4 and r['width'] == 4
                    for r in fields), 'operand mask')
        slots, direct, opaque, literals = set(), [], [], []
        for r, ref, dst in zip(fields, row['refers'], info['destinations'], strict=True):
            require(image.operand(a, r['offset']) == dst, 'destination')
            if r['kind'] == 9:
                slots.add(dst)
                ptr, symbol = SLOTS[dst]
                require(image.pointers[dst] == ptr and ref[0] == 'symbol' and symbol in ref[1], 'GOT')
            elif r['kind'] == 4:
                direct.append(dst)
                require(ref[0] == 'symbol' and ('drop_in_place' if dst == drop else '_Unwind_Resume') in ref[1],
                        'drop or unwind')
            elif ref[0] == 'bytes':
                literals.append(dst)
                require(R.refers(image, a, r['offset'], ref) and len(bytes.fromhex(ref[1])) == 55, 'panic literal')
            else:
                opaque.append(dst)
        require(slots == (set(SLOTS) if size == 228 else set(SLOTS) - {0x64e14f0}) and
                direct == [drop, drop, 0x63f0a50] and literals == [text] and len(opaque) == 3, 'operand classes')
        for off in (0, fields[1]['offset'] - 1, size - 5):
            broken = bytearray(x)
            broken[off] ^= 1
            require(not R.compare(broken, target, fields)['relocation_qualified'], 'fixed-byte mutation')
        print(hex(caller), '+', site, '->', hex(a), 'size', size, 'fixed',
              info['comparison']['equal_non_relocation_bytes'], 'CFI', len(info['cfi']) - 1,
              'control', neg, 'drop', hex(drop), 'opaque', list(map(hex, opaque)))
    return rows + parents


def register(image, records):
    require(HERE.parent == PACKETS, 'packet path')
    R.REL = HERE.relative_to(ROOT).as_posix()
    R.PREFIX = 'node115-aw-twap-custom-'
    shard = json.loads(R.SHARD.read_text(encoding="utf-8"))['windows']
    require(all(any(w['start'] == parent['start'] and w['target_body_sha256'] ==
                    R.digest(image.body(parent['start'])) for w in shard) for parent in records[2:]),
            'both parents must already be registered')
    require(R.register(image, records) == (2, 446), 'overlap')
    fresh = [w for w in json.loads(R.SHARD.read_text(encoding="utf-8"))['windows'] if w['id'].startswith(R.PREFIX)]
    require({w['start'] for w in fresh} == set(CASES) and
            all(w['component'] == 'action-wire' and w['dependency'] == 'vendored-crates'
                for w in fresh), 'dependency attribution')
    pins = json.loads((ROOT / 'research/byte-windows.json').read_text(encoding="utf-8"))['evidence_sha256']
    for f in ('comparison.json', 'bodies.bin'):
        pins[R.REL + '/' + f] = R.digest((HERE / f).read_bytes())
    P.replace_windows(ROOT, {}, pins)


if __name__ == '__main__':
    parser = argparse.ArgumentParser()
    parser.add_argument('--objects', type=Path)
    parser.add_argument('--write', action='store_true')
    parser.add_argument('--register', action='store_true')
    args = parser.parse_args()
    image = R.Image(R.NODE.read_bytes())
    meta, bodies = HERE / 'comparison.json', HERE / 'bodies.bin'
    if args.objects:
        doc, data = collect(image, args.objects)
        records = check(image, doc, data)
        if args.write:
            meta.write_text(json.dumps(doc, indent=2) + '\n', encoding="utf-8")
            bodies.write_bytes(data)
        require(doc == json.loads(meta.read_text(encoding="utf-8")) and data == bodies.read_bytes(), 'rebuild')
        print('object replay equal')
    else:
        records = check(image, json.loads(meta.read_text(encoding="utf-8")), bodies.read_bytes())
    if args.register:
        register(image, records)
