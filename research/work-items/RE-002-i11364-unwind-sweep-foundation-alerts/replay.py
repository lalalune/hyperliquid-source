"""RE-002 #11364. Compare five #115 Foundation alert unwind records."""
import argparse
from collections import Counter
import csv
import hashlib
import json
from pathlib import Path
import runpy

HERE = Path(__file__).resolve().parent
shared = runpy.run_path(str(HERE.with_name('RE-002-i11364-unwind-sweep-foundation-readers') / 'replay.py'))
uc, require = shared['uc'], shared['require']
PLAN = {0x155fa10: 67, 0x1585050: 2360, 0x15a0890: 2628, 0x15d6fd0: 5239, 0x15d88a0: 713}


def sources():
    with shared['INVENTORY'].open() as handle:
        owned = {int(r['start'], 16): int(r['bytes']) for r in csv.DictReader(handle, delimiter='\t')
                 if r['decision'] == 'foundation'}
    source = {}
    for kind in ('request', 'block-on'):
        p = HERE.with_name('RE-001-node115-foundation-slack-alert-' + kind)
        d = json.loads((p / 'records.json').read_bytes())
        require(d['target_sha256'] == uc.SHA256, 'prior digest')
        for r in d['records']:
            a = r['start']
            require(a in PLAN and a not in source and PLAN[a] == owned[a] == r['end']-a, 'inventory extent')
            source[a] = (p.name + '/' + r['configuration'], r)
    require(source.keys() == PLAN.keys(), 'source set')
    return source


def extract(directory, target):
    saved = sources()
    out = []
    for a, (packet, prior) in sorted(saved.items()):
        hits = []
        for path in sorted((directory / packet).glob('*.o')):
            obj = uc.Object(path.read_bytes())
            for names, section, pos, n in obj.functions():
                if PLAN[a] != n:
                    continue
                raw, fields = obj.body(section, pos, n)
                if hashlib.sha256(raw).hexdigest() != prior['source_body_sha256']:
                    continue
                linked = target.body(a, n)
                require(uc.same_code(raw, fields, linked) and obj.relaxed(section, pos, raw, linked),
                        'code or relaxation')
                frame = obj.frame(section, pos)
                require(frame and not uc.differences(frame, target.frame(a)), 'compiler unwind')
                rels = sorted([offset - pos, kind] for offset, (kind, _, _) in obj.relocations(section).items()
                              if pos <= offset < pos + n)
                encoded = {k: v.hex() if isinstance(v, bytes) else v
                           for k, v in frame.items() if k in uc.FIELDS}
                hits.append(dict(start=a, packet=packet, symbol=names[0], body=raw.hex(), relocations=rels,
                                 frame=encoded, record=shared['ledger'].frame_digest(frame)))
        require(len(hits) == 1, f'{a:#x} expected one full symbol, got {len(hits)}')
        out.extend(hits)
    return out


def check(rows, target):
    text = shared['check'](rows, target, PLAN)
    saved = sources()
    for row in rows:
        packet, prior = saved[row['start']]
        require(row['packet'] == packet and row['symbol'].startswith(prior['symbol']), 'wrong build or symbol')
        require(hashlib.sha256(bytes.fromhex(row['body'])).hexdigest() == prior['source_body_sha256'],
                'original object bytes')
        require(row['relocations'] == [[r['offset'], r['kind']] for r in prior['relocations']],
                'original RELA sites')
    return text


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('--objects', type=Path)
    parser.add_argument('--write', action='store_true')
    args = parser.parse_args()
    require(not args.write or args.objects, 'writing requires actual objects')
    target = uc.load_target()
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
    print(len(rows), 'exact frames;', sum(PLAN.values()), 'code bytes')
    print('relocations', sorted(Counter(k for r in rows for _, k in r['relocations']).items()))
    print('exception tables', sum(r['frame']['lsda'] is not None for r in rows))
    print('ledger sha256', hashlib.sha256(results.read_bytes()).hexdigest())


if __name__ == '__main__':
    main()
