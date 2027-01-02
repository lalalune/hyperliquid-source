#!/usr/bin/env python3
"""Unwind records of bridge functions that no ledger had compared, and two texts, against node #115.

  --check          compiled.json against #115: code outside relocation fields, unwind record, results.tsv, texts.bin, texts.json
  --self-test      corrupted inputs must be refused
  --objects DIR..  objects of finished builds (steps.tsv) must give the bodies, unwind records and texts of compiled.json
  --write DIR..    write the four result files from such objects
  --apply          register the two texts as data windows (inside work/four/land.sh)
"""
from collections import Counter
import copy
import hashlib
import json
from pathlib import Path
import sys

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
import extract  # noqa: E402
import placing  # noqa: E402

ROOT, need = extract.ROOT, placing.need
REL = 'research/work-items/' + HERE.name
SHARD, INDEX = 'research/data-windows/bridge-rest-texts.json', 'research/data-windows.json'
# address of the text: (function, offset of the operand, text)
TEXTS = {0x450630: (0x292d8d0, 'enum UsdcRouting'), 0x93eb06: (0x5afe850, 'destination')}
HEAD = ('start', 'packet', 'prior', 'result', 'record', 'seen', 'literal', 'build', 'symbol')


def sha(data):
    return hashlib.sha256(data).hexdigest()


def steps():
    lines = (HERE / 'steps.tsv').read_text().splitlines()[1:]
    rows = [(int(a, 16), packet, step) for a, packet, step, _ in (line.split('\t') for line in lines)]
    assert len({a for a, _, _ in rows}) == len(rows), 'duplicate step address'
    return {a: (packet, step) for a, packet, step in rows}


def load():
    node = placing.Node(ROOT / 'artifacts/node/115/hl-node')
    image = extract.uc.Image((ROOT / extract.uc.TARGET).read_bytes(), extract.uc.TARGET_NAMES)
    return node, image


def result(compiled, node, image):
    known, rows, texts = steps(), [], {}
    need(sorted(known) == sorted(int(r['start'], 16) for r in compiled), 'functions and steps.tsv differ')
    for r in compiled:
        a = int(r['start'], 16)
        need(image.fdes[a]['end'] - a == r['size'], r['start'] + ': extent')
        body, lines, outside, equal = placing.place(node, {**r, 'start': a})
        need(not outside and equal, r['start'] + ': code differs')
        unwind = extract.verdict(r, image.frame(a))
        packet, step = known[a]
        if a != 0x292d8d0:  # its unwind record is in the ledger already
            rows.append((r['start'][2:], packet, '-', unwind, r['record'], '1', str(r['size']), REL + '#' + step, r['symbol']))
        for x, line in zip(r['relocations'], lines):
            at = int(line[4], 16) + line[3] + 4
            if at in TEXTS and TEXTS[at][0] == a:
                need(line[6] == 'content' and bytes.fromhex(x[4][0]).decode() == TEXTS[at][1], hex(at) + ': another text')
                texts[at] = bytes.fromhex(x[4][0])
    need(sorted(texts) == sorted(TEXTS), 'a text is missing')
    blob, records = b'', []
    for at in sorted(texts):
        need(node.read(at, len(texts[at])) == texts[at], hex(at) + ': #115 has another text')
        records.append(dict(address=hex(at), size=len(texts[at]), text=texts[at].decode(), read_by=hex(TEXTS[at][0]), source_offset=len(blob),
                            source_body_sha256=sha(texts[at]), target_body_sha256=sha(node.read(at, len(texts[at]))), relocations=[]))
        blob += texts[at]
    return '\n'.join('\t'.join(r) for r in [HEAD] + rows) + '\n', blob, dict(target_sha256=placing.SHA, records=records)


def check(compiled, given):
    tsv, blob, texts = result(compiled, *given)
    need((HERE / 'results.tsv').read_text() == tsv, 'results.tsv differs')
    need((HERE / 'texts.bin').read_bytes() == blob, 'texts.bin differs')
    need(json.loads((HERE / 'texts.json').read_text()) == texts, 'texts.json differs')
    return len(tsv.splitlines()) - 1


def verdicts():
    return Counter(line.split('\t')[3] for line in (HERE / 'results.tsv').read_text().splitlines()[1:])


def self_test(compiled, given):
    n = 0

    def change(edit):
        nonlocal n
        bad = copy.deepcopy(compiled)
        edit(bad)
        try:
            check(bad, given)
        except (ValueError, KeyError, UnicodeDecodeError):
            n += 1
            return
        raise SystemExit('accepted a corrupted input')
    for i, r in enumerate(compiled):
        fields = {p for off, kind, *_ in r['relocations'] for p in range(off, off + placing.WIDTH[kind])}
        free = next(p for p in range(r['size'] // 2, r['size']) if p not in fields)

        def flip(bad, i=i, free=free):
            body = bytearray.fromhex(bad[i]['body'])
            body[free] ^= 1
            bad[i]['body'] = body.hex()
        change(flip)
        change(lambda bad, i=i: bad[i].update(record=bad[i]['record'][::-1]))
        change(lambda bad, i=i: bad[i].update(unwind=['cfa']))
    change(lambda bad: bad.pop())
    for a, (reader, text) in TEXTS.items():
        def other(bad, reader=reader, text=text):
            row = next(r for r in bad if int(r['start'], 16) == reader)
            for x in row['relocations']:
                if x[4] and x[4][0] == text.encode().hex():
                    x[4][0] = text.swapcase().encode().hex()
        change(other)
    print('self-test: %d corrupted inputs refused' % n)


def compare(got, compiled):
    want = {r['start']: r for r in compiled}
    for r in got:
        w = want[r['start']]
        need((r['body'], r['unwind'], r['record']) == (w['body'], w['unwind'], w['record']), r['start'] + ': the build differs')
        need([(x[0], x[1], x[3], x[4] and x[4][0]) for x in r['relocations']] == [(x[0], x[1], x[3], x[4] and x[4][0]) for x in w['relocations']],
             r['start'] + ': the build has other operands')
    print('objects: %d of %d functions, all as in compiled.json%s' % (len(got), len(want), '' if len(got) == len(want) else '; not in these builds: '
          + ' '.join(sorted(set(want) - {r['start'] for r in got}))))


def apply():
    need(HERE == ROOT / REL, 'apply only from ' + REL)
    texts = json.loads((HERE / 'texts.json').read_text())['records']
    rows = [dict(id='node115-bridge-text-' + t['address'][2:], target='node115', component='bridge', label='text "%s", read by %s (%s)' % (t['text'], t['read_by'], t['address']),
                 section='.rodata', address=int(t['address'], 16), size=t['size'], target_body_sha256=t['target_body_sha256'],
                 source=dict(path=REL + '/texts.bin', encoding='binary', offset=t['source_offset'], length=t['size'], body_sha256=t['source_body_sha256']),
                 source_kind='rustc 1.95.0 constant behind the operand of the compiled function that reads it',
                 boundary_basis='Complete compiled string constant, at the address that the operand of #115 gives',
                 evidence=REL + '/texts.json', relocations=None) for t in texts]
    need(not (ROOT / SHARD).exists(), SHARD + ' exists')
    (ROOT / SHARD).write_text(json.dumps(dict(schema_version=1, windows=[], data_windows=rows), indent=2) + '\n')
    text = (ROOT / INDEX).read_text()
    index = json.loads(text)
    index['shards'].append(SHARD)
    for name in ('texts.bin', 'texts.json'):
        index['evidence_sha256'][REL + '/' + name] = sha((HERE / name).read_bytes())
    new = json.dumps(index, indent=2, ensure_ascii=False) + '\n'
    (ROOT / INDEX).write_text(new)
    print('registry: %d data windows in %s' % (len(rows), SHARD))


def main(argv):
    mode, rest = argv[0] if argv else '', argv[1:]
    path = HERE / 'compiled.json'
    if mode in ('--check', '--self-test'):
        compiled, given = json.loads(path.read_text()), load()
        if mode == '--check':
            print('check: %d unwind records compared (%s), 2 texts equal' % (check(compiled, given), ', '.join('%s %s' % (n, v) for v, n in sorted(verdicts().items()))))
        else:
            self_test(compiled, given)
    elif mode in ('--objects', '--write') and rest:
        got = extract.functions([p for d in rest for p in extract.files(d)], sorted(steps()))
        if mode == '--write':
            path.write_text(json.dumps(got, indent=1) + '\n')
            tsv, blob, texts = result(got, *load())
            (HERE / 'results.tsv').write_text(tsv)
            (HERE / 'texts.bin').write_bytes(blob)
            (HERE / 'texts.json').write_text(json.dumps(texts, indent=1) + '\n')
        else:
            compare(got, json.loads(path.read_text()))
    elif mode == '--apply':
        apply()
    else:
        raise SystemExit(__doc__)


if __name__ == '__main__':
    main(sys.argv[1:])
