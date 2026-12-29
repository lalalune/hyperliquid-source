"""RE-002 #11364. Verify six prior padding cases and 22 Foundation map and blocking frames."""
import argparse
from collections import Counter
import csv
import hashlib
import json
from pathlib import Path
import runpy
import re
import subprocess

HERE = Path(__file__).resolve().parent
shared = runpy.run_path(str(HERE.with_name('RE-002-i11364-unwind-sweep-foundation-readers') / 'replay.py'))
uc, require = shared['uc'], shared['require']
PADDING = {0x27ffea0: 929, 0x2822400: 929, 0x2dad9d0: 502, 0x3c6df60: 383,
           0x4dafb10: 502, 0x4dd0010: 1289}


BUILDERS = ('RE-001-node115-compact-builders-2da4e70', 'RE-001-node115-text-builders-2dacee0',
            'RE-001-node115-map-builders-2da6f50')
BLOCKING = 'RE-001-node115-nested-blocking-captures'


def models():
    # Several layouts have identical instructions. Keep the caller-qualified
    # instantiation from each original source census, even on exact byte ties.
    result = {}
    for packet in (*BUILDERS, BLOCKING):
        blocking = packet == BLOCKING
        name = 'comparison.json' if blocking else 'census.json'
        doc = json.loads((HERE.with_name(packet) / name).read_bytes())
        require(doc['target_sha256'] == uc.SHA256, 'census target')
        for row in doc['records' if blocking else 'windows']:
            a = row['start']
            require(a not in result and a not in PADDING, 'overlapping plan')
            if blocking:
                source = packet + '/' + row['profile']
                symbol = 'blocking::outer_' + row['family']
            else:
                source = packet + ('/link' if packet == BUILDERS[2] else '')
                symbol = row['rust_symbol']
            result[a] = (row['end'] - a, source, symbol)
    require(len(result) == 22, 'expected 22 new frames')
    return result


MODELS = models()
TARGETS = {**PADDING, **{a: item[0] for a, item in MODELS.items()}}


def demangle(symbol):
    name = subprocess.check_output(['c++filt', '-s', 'rust', symbol], text=True).strip()
    return re.sub(r'::h[0-9a-f]{16}$|\[[0-9a-f]{16}\]', '', name)


def extract(directory, target):
    selected = {}
    for path in sorted(directory.glob('RE-*/**/*.o')):
        packet = path.parent.relative_to(directory).as_posix()
        if packet.startswith(BLOCKING) and not path.name.startswith('driver.blocking.'):
            continue
        obj = uc.Object(path.read_bytes())
        for symbols, section, pos, n in obj.functions():
            for a, size in TARGETS.items():
                if n != size or a in selected:
                    continue
                symbol = symbols[0]
                if a in MODELS:
                    _, source, model = MODELS[a]
                    if packet != source:
                        continue
                    symbol = next((s for s in symbols if demangle(s) == model), None)
                    if not symbol:
                        continue
                raw, fields = obj.body(section, pos, n)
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
                selected[a] = dict(start=a, packet=packet, symbol=symbol, body=raw.hex(), relocations=rels,
                                   frame=encoded, record=shared['ledger'].frame_digest(frame))
    gap = set(TARGETS) - set(selected)
    require(not gap, f'missing matches {sorted(map(hex, gap))}')
    return [selected[a] for a in sorted(selected)]


def sources():
    with shared['INVENTORY'].open() as handle:
        owned = {int(r['start'], 16): int(r['end'], 16) - int(r['start'], 16)
                 for r in csv.DictReader(handle, delimiter='\t') if r['decision'] == 'foundation'}
    require(all(owned.get(a) == size for a, size in TARGETS.items()), 'inventory boundary')
    prior = {}
    for wave in ('w1', 'w3'):
        path = HERE.with_name('RE-002-i11364-unwind-sweep-' + wave) / 'results.tsv'
        with path.open() as handle:
            for row in csv.DictReader(handle, delimiter='\t'):
                a = int(row['start'], 16)
                if a in PADDING and row['result'] == 'padding':
                    prior[a] = Path(row['build'].split()[0]).name
    require(prior.keys() == PADDING.keys(), 'missing original padding verdict')
    return prior


def check(rows, target):
    text = shared['check'](rows, target, TARGETS)
    prior = sources()
    for row in rows:
        if row['start'] in MODELS:
            _, packet, symbol = MODELS[row['start']]
            require(packet == row['packet'] and demangle(row['symbol']) == symbol, 'wrong source model')
            continue
        packet = Path(row['packet']).parts[0]
        require(packet.removeprefix('RE-007-') == prior[row['start']], 'wrong source packet')
    return text
def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('--objects', type=Path)
    parser.add_argument('--write', action='store_true')
    args = parser.parse_args()
    require(not args.write or args.objects, 'writing requires actual objects')
    target, targets = uc.load_target(), TARGETS
    data = HERE / 'records.json'
    results = HERE / 'results.tsv'
    if args.objects:
        records = extract(args.objects, target)
        doc = json.dumps(dict(target_sha256=uc.SHA256, records=records), separators=(',', ':')) + '\n'
        text = check(records, target)
        if args.write:
            data.write_text(doc, encoding="utf-8")
            results.write_text(text, encoding="utf-8")
        require(doc == data.read_text(encoding="utf-8"), 'compiler output changed')
    doc = json.loads(data.read_bytes())
    require(doc['target_sha256'] == uc.SHA256, 'input digest')
    rows = doc['records']
    require(check(rows, target) == results.read_text(encoding="utf-8"), 'unwind ledger changed')
    print('Linux x86-64 node #115', uc.SHA256)
    print(len(rows), 'exact frames;', sum(targets.values()), 'code bytes')
    print('relocations', sorted(Counter(k for r in rows for _, k in r['relocations']).items()))
    print('exception tables', sum(r['frame']['lsda'] is not None for r in rows))
    print('ledger sha256', hashlib.sha256(results.read_bytes()).hexdigest())


if __name__ == '__main__':
    main()
