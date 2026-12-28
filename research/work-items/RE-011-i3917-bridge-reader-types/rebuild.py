#!/usr/bin/env python3
"""Compiled functions of this packet against node #115.

  --check          fill the relocation fields of compiled.json again, compare with placed.bin, comparison.json and #115
  --self-test      corrupted inputs must be refused
  --build [DIR]    compile the harnesses of builds.json (offline, rustc 1.95.0, below DIR) and require the bodies of compiled.json
  --objects DIR    the same with the objects of a finished build
  --write DIR...   write compiled.json, placed.bin and comparison.json from the objects of a finished build
  --apply          point the registry at this packet (inside work/four/land.sh)
"""
import copy
import hashlib
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import sys
import tempfile

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
import extract  # noqa: E402
import placing  # noqa: E402

ROOT, NODE = extract.ROOT, None
REL = 'research/work-items/' + HERE.name
INDEX = 'research/byte-windows.json'


def sha(data):
    return hashlib.sha256(data).hexdigest()


def rows():
    return json.loads((HERE / 'rows.json').read_text(encoding="utf-8"))


def result(compiled):
    """placed.bin and comparison.json from the compiled bodies."""
    global NODE
    NODE = NODE or placing.Node(ROOT / 'artifacts/node/115/hl-node')
    blob, records, known = b'', [], {r['start']: r for r in rows()}
    placing.need(sorted(known) == sorted(r['start'] for r in compiled), 'functions and rows.json differ')
    for r in compiled:
        start = int(r['start'], 16)
        body, lines, outside, equal = placing.place(NODE, {**r, 'start': start})
        placing.need(len(body) == r['size'] and not outside, r['start'] + ': differs outside its relocation fields')
        placing.need(equal, r['start'] + ': not equal after filling')
        records.append(dict(start=r['start'], size=r['size'], symbol=r['symbol'], object=r['object'], unwind=r['unwind'] or 'equal',
                            source_offset=len(blob), body_sha256=sha(body), raw_equal=True, relocations=[],
                            fields=[dict(zip(('offset', 'kind', 'addend', 'target', 'leads_to', 'ground', 'symbol'), l[1:])) for l in lines]))
        blob += body
    return blob, dict(target_sha256=placing.SHA, records=records)


def dump(value):
    return json.dumps(value, indent=1) + '\n'


def check(compiled=None, blob=None, comparison=None):
    compiled = compiled or json.loads((HERE / 'compiled.json').read_text(encoding="utf-8"))
    b, c = result(compiled)
    placing.need((blob if blob is not None else (HERE / 'placed.bin').read_bytes()) == b, 'placed.bin differs')
    placing.need((comparison or json.loads((HERE / 'comparison.json').read_text(encoding="utf-8"))) == c, 'comparison.json differs')
    return c


def report(c):
    for r in c['records']:
        n = {}
        for f in r['fields']:
            n[f['ground']] = n.get(f['ground'], 0) + 1
        print(r['start'], r['size'], 'bytes, raw-equal; unwind', r['unwind'], '; fields', n, r['symbol'][-60:])


def self_test():
    good, n = json.loads((HERE / 'compiled.json').read_text(encoding="utf-8")), 0

    def refused(change):
        nonlocal n
        bad = copy.deepcopy(good)
        change(bad)
        try:
            check(bad)
        except (ValueError, KeyError, TypeError):
            n += 1
            return
        raise SystemExit('accepted a corrupted input')
    for i, r in enumerate(good):
        fields = {p for off, kind, *_ in r['relocations'] for p in range(off, off + placing.WIDTH[kind])}
        free = next(p for p in range(r['size'] // 2, r['size']) if p not in fields)

        def flip(bad, i=i, at=free):
            body = bytearray.fromhex(bad[i]['body'])
            body[at] ^= 1
            bad[i]['body'] = body.hex()
        refused(flip)
        refused(lambda bad, i=i: bad[i]['relocations'].pop())
        refused(lambda bad, i=i: bad[i].update(start=hex(int(bad[i]['start'], 16) + 16)))
    refused(lambda bad: bad.pop())
    blob = bytearray((HERE / 'placed.bin').read_bytes())
    blob[7] ^= 1
    try:
        check(blob=bytes(blob))
    except ValueError:
        n += 1
    else:
        raise SystemExit('accepted a changed placed.bin')
    print('self-test: %d corrupted inputs refused' % n)


def compare(got):
    """The build must give the committed bodies, relocations and constants; symbol hashes and object digests may differ."""
    def plain(name):
        i = name.rfind('17h')
        return name[:i] if i > 0 else 'constant' if 'anon' in name or name.startswith('.') or 'rel.ro' in name else name.split('.llvm')[0]

    def key(r):
        return (r['start'], r['body'], r['unwind'], [(x[0], x[1], x[3], plain(x[2]), x[4] and x[4][0]) for x in r['relocations']])
    want = json.loads((HERE / 'compiled.json').read_text(encoding="utf-8"))
    a, b = [key(r) for r in got], [key(r) for r in want]
    placing.need([x[0] for x in a] == [x[0] for x in b], 'the build has %d of %d functions' % (len(a), len(b)))
    for x, y in zip(a, b):
        placing.need(x == y, x[0] + ': the build differs')
    print('build: the %d functions, their relocations and constants are those of compiled.json' % len(a))


def build(top):
    out, collected = [], os.environ.get('OBJOUT')  # OBJOUT: folder of a linker stand-in that only keeps the objects it is given
    for b in json.loads((HERE / 'builds.json').read_text(encoding="utf-8")):
        folder = Path(top) / b['name']
        manifest = ROOT / b['manifest']
        if b.get('replace'):
            stage = Path(top) / 'stage' / b['name']
            shutil.copytree(manifest.parent, stage)
            for toml in stage.rglob('Cargo.toml'):  # a path that leaves the packet becomes absolute
                home = manifest.parent / toml.parent.relative_to(stage)

                def absolute(m):
                    there = (home / m[1]).resolve()
                    return m[0] if there.is_relative_to(manifest.parent.resolve()) else 'path = "%s"' % there
                toml.write_text(re.sub(r'path = "([^"]*)"', absolute, toml.read_text(encoding="utf-8")), encoding="utf-8")
            for name, old, new, count in b['replace']:
                text = (stage / name).read_text(encoding="utf-8")
                placing.need(text.count(old) == count, '%s: %d times %s' % (name, text.count(old), old))
                (stage / name).write_text(text.replace(old, new), encoding="utf-8")
            manifest = stage / 'Cargo.toml'
        env = dict(os.environ, CARGO_TARGET_DIR=str(folder), CARGO_INCREMENTAL='0', 
                   RUSTFLAGS='--remap-path-prefix=%s=/src%s' % (ROOT, '' if collected else ' -Csave-temps -Clinker=true'))
        if b['units']:
            env['CARGO_PROFILE_RELEASE_CODEGEN_UNITS'] = str(b['units'])
        subprocess.run(['cargo', '+1.95.0', 'build', '--release', '--offline', '--locked', '--target', 'x86_64-unknown-linux-gnu',
                        '--manifest-path', str(manifest)], env=env, check=True, cwd=ROOT)
        out += extract.files(collected or folder)
    return out


def apply():
    placing.need(HERE.resolve() == (ROOT / REL).resolve(), 'apply only from ' + REL)
    c = check()
    records, docs = {r['start']: (i, r) for i, r in enumerate(c['records'])}, {}
    index_text = (ROOT / INDEX).read_text(encoding="utf-8")
    index = json.loads(index_text)
    pins = index['evidence_sha256']
    for row in rows():
        path = ROOT / row['shard']
        if row['shard'] not in docs:
            old = path.read_text(encoding="utf-8") if path.is_file() else None
            docs[row['shard']] = [json.loads(old) if old else dict(schema_version=1, windows=[]), old]
        doc = docs[row['shard']][0]
        i, r = records[row['start']]
        start = int(row['start'], 16)
        there = NODE.read(start, r['size'])
        new = dict(id=row['id'], label=row['label'], component=row['component'], **({'dependency': row['dependency']} if row.get('dependency') else {}),
                   target='node115', start=start, end=start + r['size'], target_body_sha256=sha(there),
                   source=dict(path=REL + '/placed.bin', encoding='binary', offset=r['source_offset'], length=r['size'], body_sha256=r['body_sha256']),
                   source_kind=row['source_kind'], boundary_basis='Complete .eh_frame .text FDE and complete compiler function; relocation fields filled',
                   evidence=REL + '/comparison.json')
        at = [k for k, w in enumerate(doc['windows']) if w['start'] == start and w['target'] == 'node115']
        if row.get('replaces'):
            placing.need(len(at) == 1 and doc['windows'][at[0]]['id'] == row['replaces'], row['start'] + ': the registry row changed')
            prior = doc['windows'][at[0]]
            for k in ('component', 'dependency'):
                placing.need(prior.get(k) == new.get(k), row['start'] + ': owner differs')
            doc['windows'][at[0]] = {**new, 'prior_candidate': prior}
        else:
            placing.need(not at, row['start'] + ': already registered')
            doc['windows'].append(new)
    for name in ('placed.bin', 'comparison.json'):
        pins[REL + '/' + name] = sha((HERE / name).read_bytes())
    for name, (doc, old) in docs.items():
        placing.need(name not in pins or old and pins[name] == sha(old.encode()), name + ': the index pins other bytes')
        text = json.dumps(doc, indent=2, ensure_ascii=old.isascii() if old else True) + '\n'
        (ROOT / name).write_text(text, encoding="utf-8")
        if name in pins:
            pins[name] = sha(text.encode())
        if name not in index['shards']:
            index['shards'].append(name)
    compact = '\n' not in index_text.strip()
    text = json.dumps(index, ensure_ascii=index_text.isascii(), **(dict(separators=(',', ':')) if compact else dict(indent=2)))
    (ROOT / INDEX).write_text(text + ('\n' if index_text.endswith('\n') else ''), encoding="utf-8")
    print('registry: %d rows in %s' % (len(records), ', '.join(docs)))


def main(argv):
    mode, rest = argv[0] if argv else '', argv[1:]
    if mode == '--check':
        report(check())
        print('check: ok')
    elif mode == '--self-test':
        self_test()
    elif mode == '--write':
        got = extract.functions([p for d in rest for p in extract.files(d)], [int(r['start'], 16) for r in rows()])
        (HERE / 'compiled.json').write_text(dump(got), encoding="utf-8")
        blob, c = result(got)
        (HERE / 'placed.bin').write_bytes(blob)
        (HERE / 'comparison.json').write_text(dump(c), encoding="utf-8")
        report(c)
    elif mode in ('--build', '--objects'):
        with tempfile.TemporaryDirectory(dir=os.environ.get('CARGO_TARGET_DIR') if os.environ.get('OBJOUT') else None) as tmp:
            paths = build(rest[0] if rest else tmp) if mode == '--build' else [p for d in rest for p in extract.files(d)]
            compare(extract.functions(paths, [int(r['start'], 16) for r in rows()]))
    elif mode == '--apply':
        apply()
    else:
        raise SystemExit(__doc__)


if __name__ == '__main__':
    main(sys.argv[1:])
