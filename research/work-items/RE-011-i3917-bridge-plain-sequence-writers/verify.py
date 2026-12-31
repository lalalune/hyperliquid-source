#!/usr/bin/env python3
"""Two bridge writers of node #115 from the published rmp-serde 1.3.0 (issue #3917).

  --check          compiled.json against #115: code outside relocation fields, unwind record, placed.bin, records.json
  --self-test      corrupted inputs must be refused
  --objects DIR    the objects of build.sh DIR must give the bodies and unwind records of compiled.json
  --write DIR      write compiled.json, placed.bin and records.json from such objects
  --apply          point the two registry rows at placed.bin; the row that stood before is kept in prior_candidate

#115 is parsed as data and never run. extract.py and placing.py are those of RE-002-i11364-unwind-sweep-bridge-rest.
"""
from collections import Counter
import copy
import hashlib
import json
from pathlib import Path
import sys

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.path.insert(0, str(ROOT / 'research/work-items/RE-002-i11364-unwind-sweep-bridge-rest'))
import extract  # noqa: E402
import placing  # noqa: E402

need = placing.need
REL = 'research/work-items/' + HERE.name
STARTS = [0x5305ca0, 0x53067a0]
SHARD, INDEX = 'research/byte-windows/state-sequence-writers.json', 'research/byte-windows.json'


def _strict_object_pairs_223_0204(pairs):
    obj = {}
    for key, value in pairs:
        if key in obj:
            raise ValueError(f"duplicate JSON key in records.json: {key}")
        obj[key] = value
    return obj


def sha(data):
    return hashlib.sha256(data).hexdigest()


def load():
    return placing.Node(ROOT / 'artifacts/node/115/hl-node'), extract.uc.Image((ROOT / extract.uc.TARGET).read_bytes(), extract.uc.TARGET_NAMES)


def result(compiled, node, image):
    need([int(r['start'], 16) for r in compiled] == STARTS, 'another list of functions')
    blob, records = b'', []
    for r in compiled:
        a = int(r['start'], 16)
        need(image.fdes[a]['end'] - a == r['size'], r['start'] + ': extent')
        body, lines, outside, equal = placing.place(node, {**r, 'start': a})
        need(not outside and equal, r['start'] + ': code differs')
        need(extract.verdict(r, image.frame(a)) == 'equal', r['start'] + ': unwind record is not equal')
        records.append(dict(start=r['start'], size=r['size'], offset=len(blob), symbol=r['symbol'], unwind='equal', unwind_record=r['record'],
                            compiled_body_sha256=sha(bytes.fromhex(r['body'])), body_sha256=sha(body), grounds=dict(sorted(Counter(x[6] for x in lines).items())),
                            fields=[dict(offset=x[1], type=x[2], addend=x[3], destination=x[4], shows=x[5], ground=x[6], symbol=x[7]) for x in lines]))
        blob += body
    return blob, dict(target_sha256=placing.SHA, records=records)


def check(compiled, given):
    blob, records = result(compiled, *given)
    need((HERE / 'placed.bin').read_bytes() == blob, 'placed.bin differs')
    need(json.loads((HERE / 'records.json').read_text(), object_pairs_hook=_strict_object_pairs_223_0204) == records, 'records.json differs')
    return records['records']


def self_test(compiled, given):
    n = 0
    for i, r in enumerate(compiled):
        fields = {p for off, kind, *_ in r['relocations'] for p in range(off, off + placing.WIDTH[kind])}
        for p in range(r['size']):
            if p not in fields:
                body = bytearray.fromhex(r['body'])
                body[p] ^= 1
                _, _, outside, _ = placing.place(given[0], {**r, 'start': int(r['start'], 16), 'body': body.hex()})
                need(outside == [p], 'a changed byte was not found')
                n += 1
        for change in [{'record': r['record'][::-1]}, {'unwind': ['cfa'], 'cfa': '00'}] + [{'relocations': r['relocations'][:k] + r['relocations'][k + 1:]} for k in range(len(r['relocations']))]:
            bad = copy.deepcopy(compiled)
            bad[i].update(change)
            try:
                check(bad, given)
            except (ValueError, KeyError):
                n += 1
                continue
            raise SystemExit('accepted a corrupted input: %s %s' % (r['start'], list(change)))
    print('self-test: %d corrupted inputs refused' % n)


def style(doc, text):
    return next(s for s in (dict(indent=2), dict(indent=1), dict(separators=(',', ':'))) if json.dumps(doc, ensure_ascii=text.isascii(), **s) == text.rstrip('\n'))


def write(path, doc, text):
    new = json.dumps(doc, ensure_ascii=text.isascii(), **style(json.loads(text), text)) + ('\n' if text.endswith('\n') else '')
    (ROOT / path).write_text(new)
    return sha(new.encode())


def apply():
    need(HERE == ROOT / REL, 'apply only from ' + REL)
    records = {int(r['start'], 16): r for r in check(json.loads((HERE / 'compiled.json').read_text()), load())}
    text, top = (ROOT / SHARD).read_text(), (ROOT / INDEX).read_text()
    shard, index, n = json.loads(text), json.loads(top), 0
    need(index['evidence_sha256'].get(SHARD, sha(text.encode())) == sha(text.encode()), 'the shard is not the pinned one')
    for i, w in enumerate(shard['windows']):
        r = records.get(w['start'])
        if r is None or w['source']['path'].startswith(REL + '/'):
            continue
        need(w['target_body_sha256'] == r['body_sha256'] and w['end'] - w['start'] == r['size'], 'the row has another body')
        shard['windows'][i] = {**{k: v for k, v in w.items() if k != 'prior_candidate'},
                               'source': dict(path=REL + '/placed.bin', encoding='binary', offset=r['offset'], length=r['size'], body_sha256=r['body_sha256']),
                               'source_kind': 'Rust 1.95.0 ThinLTO rebuild of a committed harness with the published rmp-serde 1.3.0; relocation fields read from #115',
                               'evidence': REL + '/records.json', 'prior_candidate': w}
        n += 1
    digest = write(SHARD, shard, text)
    if SHARD in index['evidence_sha256']:
        index['evidence_sha256'][SHARD] = digest
    for name in ('placed.bin', 'records.json'):
        index['evidence_sha256'][REL + '/' + name] = sha((HERE / name).read_bytes())
    write(INDEX, index, top)
    print('registry: %d rows' % n)


def main(argv):
    path, mode = HERE / 'compiled.json', argv[0] if argv else ''
    if mode == '--check':
        for r in check(json.loads(path.read_text()), load()):
            print('%s %d bytes equal, unwind record equal, %d fields: %s' % (r['start'], r['size'], len(r['fields']), r['grounds']))
    elif mode == '--self-test':
        self_test(json.loads(path.read_text()), load())
    elif mode in ('--write', '--objects') and len(argv) == 2:
        got = extract.functions(list(extract.files(argv[1])), STARTS)
        if mode == '--write':
            blob, records = result(got, *load())
            path.write_text(json.dumps(got, indent=1) + '\n')
            (HERE / 'placed.bin').write_bytes(blob)
            (HERE / 'records.json').write_text(json.dumps(records, indent=1) + '\n')
        else:
            want = json.loads(path.read_text())
            need([(r['start'], r['body'], r['record'], [x[:2] + x[3:4] for x in r['relocations']]) for r in got]
                 == [(r['start'], r['body'], r['record'], [x[:2] + x[3:4] for x in r['relocations']]) for r in want], 'the build differs from compiled.json')
            print('objects: %d functions, all as in compiled.json' % len(got))
    elif mode == '--apply':
        apply()
    else:
        raise SystemExit(__doc__)


if __name__ == '__main__':
    main(sys.argv[1:])
