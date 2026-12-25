#!/usr/bin/env python3
"""The panic Locations in the project's own files that eleven matched bridge functions load, from the functions' own builds.

  --check          compiled.json against #115: code, unwind record and the Location behind each operand of sources.SITES
  --self-test      corrupted inputs must be refused
  --sources        stage every case and show the statement that stands at each line and column
  --objects DIR..  objects of finished builds must give compiled.json
  --write DIR..    write compiled.json, locations.bin, texts.bin and locations.json from such objects
  --apply          register the three path texts that no data window has (inside work/four/land.sh)
"""
import copy
import hashlib
import json
from pathlib import Path
import struct
import sys
import tempfile

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
import extract  # noqa: E402
import placing  # noqa: E402
import sources  # noqa: E402

ROOT, need = extract.ROOT, placing.need
REL = 'research/work-items/' + HERE.name
SHARD, INDEX = 'research/data-windows/bridge-own-location-texts.json', 'research/data-windows.json'
# path texts without a data window before this packet, and the component that owns the file
TEXTS = {'l1/src/bridge2.rs': 'bridge', 'l1/src/bridge_request.rs': 'bridge', 'base/src/cid.rs': 'foundation'}


def sha(data):
    return hashlib.sha256(data).hexdigest()


def load():
    image = extract.uc.Image((ROOT / extract.uc.TARGET).read_bytes(), extract.uc.TARGET_NAMES)
    return placing.Node(ROOT / 'artifacts/node/115/hl-node'), image


def location(content):
    """(path, line, column) of a compiled constant."""
    raw, pointers = bytes.fromhex(content[0]), content[1]
    need(len(raw) >= 24 and len(pointers) >= 1 and pointers[0][0] == 0 and pointers[0][1], 'no Location')
    need(struct.unpack_from('<Q', raw, 8)[0] == len(pointers[0][1]), 'length of the path')
    return (pointers[0][1],) + struct.unpack_from('<II', raw, 16)


def result(compiled, node, image):
    need(sorted(int(r['start'], 16) for r in compiled) == sorted(sources.SITES), 'functions and SITES differ')
    found, functions = {}, []
    for r in compiled:
        a = int(r['start'], 16)
        need(image.fdes[a]['end'] - a == r['size'], r['start'] + ': extent')
        body, lines, outside, equal = placing.place(node, {**r, 'start': a})
        need(not outside and equal, r['start'] + ': code differs')
        unwind = extract.verdict(r, image.frame(a))
        for at, want in sources.SITES[a].items():
            hits = [(x, line) for x, line in zip(r['relocations'], lines) if at < x[0] < at + 8]
            need(len(hits) == 1 and hits[0][0][4], '%s+%d: no operand' % (r['start'], at))
            x, line = hits[0]
            need(location(x[4]) == tuple(want), '%s+%d: compiled %s' % (r['start'], at, location(x[4])))
            va = int(line[4], 16) + line[3] + 4
            there, name = node.read(va, 24), node.pointer(va)
            need(line[6] == 'content' and there[8:] == bytes.fromhex(x[4][0])[8:24] and node.read(name, len(want[0])).decode() == want[0], hex(va) + ': #115 differs')
            row = found.setdefault(va, dict(address=hex(va), file=want[0], line=want[1], column=want[2], read_by=[], name_address=hex(name),
                                            relocations=[dict(offset=0, width=8, kind=8, addend=name)]))
            row['read_by'].append('%s+%d' % (r['start'], at))
        functions.append(dict(start=r['start'], size=r['size'], symbol=r['symbol'], unwind=unwind))
    need(len(found) == 15, '%d Locations' % len(found))
    blob, records = b'', []
    for va in sorted(found):
        row = found[va]
        data = struct.pack('<QQII', 0, len(row['file']), row['line'], row['column'])
        need(data == node.read(va, 24), hex(va) + ': bytes')
        records.append(dict(row, source_offset=len(blob), source_body_sha256=sha(data), target_body_sha256=sha(node.read(va, 24))))
        blob += data
    names, texts = b'', []
    for file in TEXTS:
        at, = {r['name_address'] for r in records if r['file'] == file}
        raw = file.encode()
        need(node.read(int(at, 16), len(raw)) == raw, at + ': text')
        texts.append(dict(address=at, text=file, size=len(raw), source_offset=len(names), body_sha256=sha(raw), named_by=[r['address'] for r in records if r['file'] == file]))
        names += raw
    return blob, names, dict(target_sha256=placing.SHA, functions=functions, records=records, texts=texts)


def check(compiled, given):
    blob, names, doc = result(compiled, *given)
    need((HERE / 'texts.bin').read_bytes() == names, 'texts.bin differs')
    need((HERE / 'locations.bin').read_bytes() == blob, 'locations.bin differs')
    need(json.loads((HERE / 'locations.json').read_text()) == json.loads(json.dumps(doc)), 'locations.json differs')
    return doc


def self_test(compiled, given):
    n = 0

    def change(edit):
        nonlocal n
        bad = copy.deepcopy(compiled)
        edit(bad)
        try:
            check(bad, given)
        except (ValueError, KeyError):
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
        change(lambda bad, i=i: bad[i].update(record='0' * 16))
        for at in sources.SITES[int(r['start'], 16)]:
            k = next(k for k, x in enumerate(r['relocations']) if at < x[0] < at + 8)
            for byte in (16, 20):  # line, column

                def moved(bad, i=i, k=k, byte=byte):
                    raw = bytearray.fromhex(bad[i]['relocations'][k][4][0])
                    raw[byte] ^= 1
                    bad[i]['relocations'][k][4][0] = raw.hex()
                change(moved)

            def path(bad, i=i, k=k):
                text = bad[i]['relocations'][k][4][1][0]
                text[1] = 'x' + text[1][1:]
            change(path)
    print('self-test: %d corrupted inputs refused' % n)


def show():
    with tempfile.TemporaryDirectory(dir=ROOT / 'work') as tmp:
        for case in sources.CASES:
            sources.stage(case, Path(tmp) / case)
            for f in sorted((Path(tmp) / case / 'at').rglob('*.rs')):
                name, lines = str(f.relative_to(Path(tmp) / case / 'at')), f.read_text().split('\n')
                for line, column in sorted({w[1:] for s in sources.SITES.values() for w in s.values() if w[0] == name}):
                    if line <= len(lines) and lines[line - 1][column - 1:].strip():
                        print('%s %s:%d:%d %s' % (case, name, line, column, lines[line - 1][column - 1:][:60]))


def compare(got, compiled):
    want = {r['start']: r for r in compiled}

    def key(r):
        return r['body'], r['unwind'], r['record'], [(x[0], x[1], x[3], x[4] and x[4][0]) for x in r['relocations']]
    for r in got:
        need(key(r) == key(want[r['start']]), r['start'] + ': the build differs')
    print('objects: %d of %d functions, all as in compiled.json' % (len(got), len(want)))


def apply():
    need(HERE == ROOT / REL, 'apply only from ' + REL)
    texts = json.loads((HERE / 'locations.json').read_text())['texts']
    rows = [dict(id='node115-bridge-own-location-text-' + t['address'][2:], target='node115', component=TEXTS[t['text']],
                 label='text "%(text)s", the path of panic Locations (%(address)s)' % t, section='.rodata', address=int(t['address'], 16), size=t['size'],
                 target_body_sha256=t['body_sha256'],
                 source=dict(path=REL + '/texts.bin', encoding='binary', offset=t['source_offset'], length=t['size'], body_sha256=t['body_sha256']),
                 source_kind='rustc 1.95.0 path constant that the compiled Locations point to', boundary_basis='Address and length in the Location objects of #115',
                 evidence=REL + '/locations.json', relocations=None) for t in texts]
    need(not (ROOT / SHARD).exists(), SHARD + ' exists')
    (ROOT / SHARD).write_text(json.dumps(dict(schema_version=1, windows=[], data_windows=rows), indent=2) + '\n')
    index = json.loads((ROOT / INDEX).read_text())
    index['shards'].append(SHARD)
    for name in ('texts.bin', 'locations.json'):
        index['evidence_sha256'][REL + '/' + name] = sha((HERE / name).read_bytes())
    (ROOT / INDEX).write_text(json.dumps(index, indent=2, ensure_ascii=False) + '\n')
    print('registry: %d data windows in %s' % (len(rows), SHARD))


def main(argv):
    mode, rest = argv[0] if argv else '', argv[1:]
    path = HERE / 'compiled.json'
    if mode in ('--check', '--self-test'):
        compiled, given = json.loads(path.read_text()), load()
        if mode == '--check':
            for t in check(compiled, given)['records']:
                print(t['address'], '%(file)s:%(line)d:%(column)d' % t, *t['read_by'])
        else:
            self_test(compiled, given)
    elif mode == '--apply':
        apply()
    elif mode == '--sources':
        show()
    elif mode in ('--objects', '--write') and rest:
        got = extract.functions([p for d in rest for p in extract.files(d)], sorted(sources.SITES))
        if mode == '--write':
            path.write_text(json.dumps(got, indent=1) + '\n')
            blob, names, doc = result(got, *load())
            (HERE / 'texts.bin').write_bytes(names)
            (HERE / 'locations.bin').write_bytes(blob)
            (HERE / 'locations.json').write_text(json.dumps(doc, indent=1) + '\n')
        else:
            compare(got, json.loads(path.read_text()))
    else:
        raise SystemExit(__doc__)


if __name__ == '__main__':
    main(sys.argv[1:])
