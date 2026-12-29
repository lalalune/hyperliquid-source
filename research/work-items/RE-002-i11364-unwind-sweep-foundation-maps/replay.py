"""Compare Rust object frames with the Foundation #115 inventory, including exception tables."""
import argparse
from collections import Counter, defaultdict
import csv
import json
from pathlib import Path
import sys

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.path.insert(0, str(ROOT / 'tools'))
import unwind_registry as ledger  # noqa: E402
uc = ledger.uc
INVENTORY = HERE.parent / 'RE-001-node115-foundation-binary-inventory/unwind.tsv'


def require(condition, message):
    if not condition:
        raise ValueError(message)


def snapshot():
    with INVENTORY.open() as stream:
        rows = csv.DictReader(stream, delimiter='\t')
        return {int(r['start'], 16): int(r['bytes']) for r in rows if r['verdict'] != 'equal'}


def from_object(folder, target, wanted):
    sizes = defaultdict(list)
    for va, n in wanted.items():
        sizes[n].append(va)
    best = {}
    for path in sorted(folder.glob('RE-*/**/*.rcgu.o')):
        if path.name.startswith(('driver.std.', 'driver.core.', 'driver.alloc.')):
            continue
        obj = uc.Object(path.read_bytes())
        for names, section, offset, n in obj.functions():
            if n not in sizes:
                continue
            body, mask = obj.body(section, offset, n)
            for start in sizes[n]:
                code = target.body(start, n)
                if not uc.same_code(body, mask, code) or not obj.relaxed(section, offset, body, code):
                    continue
                compiled = obj.frame(section, offset)
                if not compiled:
                    continue
                why = uc.cause(compiled, target.frame(start))
                if why not in ('equal', 'padding'):
                    print(hex(start), why, names[0])
                    continue
                item = dict(start=start, packet=path.relative_to(folder).parent.as_posix(), symbol=names[0], body=body.hex(),
                            relocations=sorted((a-offset, t) for a, (t, _, _) in obj.relocations(section).items()
                                               if offset <= a < offset+n), result=why, record=ledger.frame_digest(compiled),
                            frame={k: (v.hex() if isinstance(v, bytes) else v)
                                   for k, v in compiled.items() if k in uc.FIELDS})
                if start not in best or best[start]['result'] != 'equal':
                    best[start] = item
    # The JSON reader already exports a complete compiler frame alongside raw text.
    reader = HERE.parent / 'RE-001-i3906-bug-alert-reader'
    doc = json.loads((reader / 'records.json').read_bytes())
    require(doc['target_sha256'] == uc.SHA256, 'reader digest')
    frame = {k: doc['frame'][k] for k in uc.FIELDS}
    best[doc['start']] = dict(start=doc['start'], packet=reader.name, symbol=doc['symbol'],
                              body=(reader / 'raw.bin').read_bytes().hex(),
                              relocations=[(f['offset'], f['kind']) for f in doc['fields']],
                              result='equal', record=ledger.frame_digest(decode(frame)), frame=frame)
    return [best[a] for a in sorted(best)]


def decode(raw):
    frame = dict(raw)
    for k in ('cfa', 'cie', 'lsda'):
        if frame[k] is not None:
            frame[k] = bytes.fromhex(frame[k])
    if frame['types'] is not None:
        frame['types'] = tuple(frame['types'])
    return frame


def check(records, target, wanted):
    lines = ['start\tpacket\tresult\trecord\tsymbol']
    require(len(records) == 101, "incomplete sweep")
    previous = 0
    for r in records:
        start = r['start']
        body = bytes.fromhex(r['body'])
        n = len(body)
        require(previous <= start and wanted[start] == n, 'extent, duplicate or order')
        previous = start + n
        linked = target.frame(start)
        require(linked['range'] == n, 'not a full FDE')
        mask = []
        code = target.body(start, n)
        last = 0
        for offset, kind in r['relocations']:
            require(kind in (2, 4, 9, 22, 41, 42), 'unexpected relocation')
            require(last <= offset and body[offset:offset+4] == bytes(4), 'relocation extent')
            before, _ = uc.RELAXABLE.get(kind, (0, 0))
            lo = offset-before
            require(last <= lo, 'overlapping relaxation')
            if body[lo:offset] != code[lo:offset]:
                require(any(uc.relaxation_bytes(body, code, offset, kind, name)
                            for name in uc.RELAXATIONS_BY_KIND[kind]), 'relaxation')
            mask.append((lo, before+4))
            last = offset+4
        require(uc.same_code(body, mask, code), 'compiled code differs')
        frame = decode(r['frame'])
        require(ledger.frame_digest(frame) == r['record'], 'record digest')
        diff = uc.differences(frame, linked)
        if r['result'] == 'padding':
            require(diff == ['cfa'] and uc.trimmed(frame['cfa']) == uc.trimmed(linked['cfa']), 'padding')
        else:
            require(r['result'] == 'equal' and not diff, 'unwind difference')
        lines.append(f"{start:x}\t{r['packet']}\t{r['result']}\t{r['record']}\t{r['symbol']}")
    return '\n'.join(lines)+'\n'


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('--objects', type=Path)
    parser.add_argument('--write', action='store_true')
    args = parser.parse_args()
    target = uc.load_target()
    wanted = snapshot()
    doc, results = HERE / 'records.json', HERE / 'results.tsv'
    if args.objects:
        rows = from_object(args.objects, target, wanted)
        print(Counter((r['packet'], r['result']) for r in rows))
        print(Counter(w for r in rows for _, w in r['relocations']))
        encoded = json.dumps(dict(target_sha256=uc.SHA256, records=rows), separators=(',', ':'))+'\n'
        if args.write:
            doc.write_text(encoded, encoding="utf-8")
        require(doc.read_text(encoding="utf-8") == encoded, 'compiler evidence drift')
    data = json.loads(doc.read_bytes())
    require(data['target_sha256'] == uc.SHA256, 'target digest')
    rows = data['records']
    tsv = check(rows, target, wanted)
    if args.write and args.objects:
        results.write_text(tsv, encoding="utf-8")
    require(results.read_text(encoding="utf-8") == tsv, 'ledger drift')
    print('node #115', uc.SHA256)
    print(len(rows), 'functions', sum(len(r['body'])//2 for r in rows), 'bytes',
          Counter(r['result'] for r in rows))


if __name__ == '__main__':
    main()
