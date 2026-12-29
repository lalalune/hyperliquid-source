"""RE-002 #11364. Join complete Rust symbols to the node #115 Foundation map frames."""
import argparse
from collections import Counter, defaultdict
import csv
import hashlib
import json
from pathlib import Path
import sys

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.path.insert(0, str(ROOT / 'tools'))
import unwind_registry as ledger  # noqa: E402

uc = ledger.uc
INVENTORY = HERE.parent / 'RE-001-node115-foundation-binary-inventory/inventory.tsv'


def require(test, why):
    if not test:
        raise ValueError(why)


def plan():
    with INVENTORY.open() as handle:
        owned = {int(row['start'], 16): int(row['end'], 16) - int(row['start'], 16)
                 for row in csv.DictReader(handle, delimiter='\t') if row['decision'] == 'foundation'}
    with (HERE / 'plan.tsv').open() as handle:
        rows = list(csv.DictReader(handle, delimiter='\t'))
    targets = {int(row['start'], 16): int(row['bytes']) for row in rows}
    require(len(targets) == len(rows) == 44, 'expected 44 unique targets')
    require(all(owned.get(a) == n for a, n in targets.items()), 'inventory boundary')
    return targets


def extract(directory, target, targets):
    sizes = defaultdict(list)
    for a, n in targets.items():
        sizes[n].append(a)
    selected = {}
    for path in sorted(directory.glob('RE-*/**/*.o')):
        obj = uc.Object(path.read_bytes())
        for symbols, section, pos, n in obj.functions():
            if n not in sizes:
                continue
            raw, fields = obj.body(section, pos, n)
            for a in sizes[n]:
                code = target.body(a, n)
                if not uc.same_code(raw, fields, code) or not obj.relaxed(section, pos, raw, code):
                    continue
                frame = obj.frame(section, pos)
                if not frame or uc.differences(frame, target.frame(a)):
                    continue
                rels = sorted([offset - pos, kind] for offset, (kind, _, _) in obj.relocations(section).items()
                              if pos <= offset < pos + n)
                encoded = {k: v.hex() if isinstance(v, bytes) else v
                           for k, v in frame.items() if k in uc.FIELDS}
                selected.setdefault(a, dict(start=a, packet=path.parent.relative_to(directory).as_posix(),
                                            symbol=symbols[0], body=raw.hex(), relocations=rels,
                                            frame=encoded, record=ledger.frame_digest(frame)))
    gap = set(targets) - set(selected)
    require(not gap, f'missing exact object matches: {sorted(map(hex, gap))}')
    return [selected[a] for a in sorted(selected)]


def decode(fields):
    frame = dict(fields)
    for k in ('cie', 'cfa', 'lsda'):
        if frame[k] is not None:
            frame[k] = bytes.fromhex(frame[k])
    if frame['types'] is not None:
        frame['types'] = tuple(frame['types'])
    return frame


def check(records, target, targets):
    require([r['start'] for r in records] == sorted(targets), 'missing, repeated or unordered start')
    lines = ['start\tpacket\tresult\trecord\tsymbol']
    for row in records:
        a = row['start']
        n = targets[a]
        raw = bytes.fromhex(row['body'])
        linked = target.frame(a)
        require(n == len(raw) == linked['range'], 'full function extent')
        code = target.body(a, n)
        mask = []
        end = 0
        for offset, kind in row['relocations']:
            require(kind in (2, 4, 9, 22, 41, 42), 'relocation kind')
            prefix = uc.RELAXABLE.get(kind, (0, 0))[0]
            lo = offset - prefix
            require(end <= lo and offset + 4 <= n and raw[offset:offset+4] == bytes(4), 'field bounds')
            if raw[lo:offset] != code[lo:offset]:
                require(any(uc.relaxation_bytes(raw, code, offset, kind, name)
                            for name in uc.RELAXATIONS_BY_KIND[kind]), 'invalid relaxation')
            mask.append((lo, prefix + 4))
            end = offset + 4
        require(uc.same_code(raw, mask, code), 'code differs')
        frame = decode(row['frame'])
        require(ledger.frame_digest(frame) == row['record'], 'record digest')
        require(not uc.differences(frame, linked), 'frame differs')
        lines.append(f"{a:x}\t{row['packet']}\tequal\t{row['record']}\t{row['symbol']}")
    return '\n'.join(lines) + '\n'


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('--objects', type=Path)
    parser.add_argument('--write', action='store_true')
    args = parser.parse_args()
    require(not args.write or args.objects, 'writing requires actual objects')
    target, targets = uc.load_target(), plan()
    data = HERE / 'records.json'
    results = HERE / 'results.tsv'
    if args.objects:
        records = extract(args.objects, target, targets)
        doc = json.dumps(dict(target_sha256=uc.SHA256, records=records), separators=(',', ':')) + '\n'
        text = check(records, target, targets)
        if args.write:
            data.write_text(doc, encoding="utf-8")
            results.write_text(text, encoding="utf-8")
        require(doc == data.read_text(encoding="utf-8"), 'compiler output changed')
    doc = json.loads(data.read_bytes())
    require(doc['target_sha256'] == uc.SHA256, 'input digest')
    rows = doc['records']
    require(check(rows, target, targets) == results.read_text(encoding="utf-8"), 'unwind ledger changed')
    print('Linux x86-64 node #115', uc.SHA256)
    print(len(rows), 'exact frames;', sum(targets.values()), 'code bytes')
    print('relocations', sorted(Counter(k for r in rows for _, k in r['relocations']).items()))
    print('exception tables', sum(r['frame']['lsda'] is not None for r in rows))
    print('ledger sha256', hashlib.sha256(results.read_bytes()).hexdigest())


if __name__ == '__main__':
    main()
