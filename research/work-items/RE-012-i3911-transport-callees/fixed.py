#!/usr/bin/env python3
"""The three functions whose older source calls another function than #115: bodies compiled from corrected sources.

  fixed.py --collect WORK    compiled.json from WORK/objs/fix-*.pkl.xz (rebuild/build.py)
  fixed.py --write | --check comparison.json and placed.bin from compiled.json and #115; --check compares
  fixed.py --self-test       corruption controls
  fixed.py --apply           points the three rows at this packet (inside work/four/land.sh only)

#115 is read as data, never run. The relocation fields are filled with the destinations read from #115 (the owner's decision of
2026-12-17). Independently of that the compiled content behind every operand is compared with what #115 has at the destination, by
release.py of RE-012-i3911-transport-json-release, whose functions are used here.
"""
import collections
import json
import lzma
from pathlib import Path
import pickle
import re
import struct
import sys
import tempfile

sys.dont_write_bytecode = True
HERE = Path(__file__).resolve().parent
ITEMS = HERE.parent
sys.path.insert(0, str(ITEMS / 'RE-012-i3911-transport-json-release'))
import release  # noqa: E402

engine, node, uc, need, sha = release.engine, release.node, release.uc, release.need, release.sha
NAME = 'RE-012-i3911-transport-callees'
WINDOWS = {0x47744e0: 'fix-delay', 0x4770c90: 'fix-minute', 0x5a2ead0: 'fix-result-debug'}
KIND = 'rustc 1.95.0 build of an independently written source whose callees are those of #115; relocation fields filled with the destinations of #115'
TLS = 22
# The old label and boundary text of this row describe the copied body; both stay in prior_candidate.
TEXT = {0x5a2ead0: {'label': 'Debug of &Result<SocketAddr, anyhow::Error> (0x5a2ead0); #115 has the same body at 0x2772da0',
                    'boundary_basis': 'Complete #115 .eh_frame FDE'}}
# This packet's manifest also lists the digest of its registry file.
PINNED = 'research/work-items/RE-012-i3911-a-delay/MANIFEST.sha256', 'research/byte-windows/transport-a-delay.json'
EQUAL = node.EQUAL, release.SAME


def collect(work):
    release.HERE, release.WINDOWS = HERE, WINDOWS
    with tempfile.TemporaryDirectory(dir=work) as folder:
        for build in WINDOWS.values():
            out = Path(folder) / build
            out.mkdir()
            last = {}  # fix-delay holds two builds one after the other; the second one is wanted, so the last object of a name counts
            for name, data in pickle.loads(lzma.decompress((work / 'objs' / f'{build}.pkl.xz').read_bytes())):
                last[name] = data
            for i, (name, data) in enumerate(last.items()):
                (out / f'{i:04}-{name}').write_bytes(data)
        release.collect(folder)


def compiled():
    return json.loads((HERE / 'compiled.json').read_text())


def place(nd, row):
    """release.place, which knows no thread-local operands; those (R_X86_64_GOTTPOFF) are relaxed as the psABI says and filled here."""
    start, code, tls = int(row['start'], 16), bytearray.fromhex(row['code']), []
    operands, listing = engine.decode(nd.i.read(start, len(code)), start)
    for off, kind, addend, name, _ in row['fields']:
        if kind != TLS:
            continue
        x = {'offset': off, 'kind': kind, 'relaxation': 'gottpoff-ie-le', 'addend': addend, 'symbol': name}
        form, after, mnemonic = operands.get(off, ('none', off + 4, ''))
        need(addend == -4 and engine.allowed(x, form, mnemonic), f"{row['start']}+{off}: the operand cannot hold this type")
        for i, byte in engine.rewrite(code, x).items():
            code[i] = byte
        code[off:off + 4] = nd.i.read(start + off, 4)
        got = engine.judge(nd.i, start, listing, x, form, after - off, {at for at, *_ in listing})
        need(not isinstance(got, str), f"{row['start']}+{off}: {got}")
        tls.append(dict(x, destination=hex(got[0]), final=hex(got[1]), **{'class': 'thread-local offset', 'note': 'taken from #115'}))
    body, fields = release.place(nd, dict(row, code=code.hex(), fields=[f for f in row['fields'] if f[1] != TLS]))
    for x in fields:
        if x.get('location') and x['class'] not in EQUAL:
            at = int(x['destination'], 16)
            size, line, column = struct.unpack('<QII', nd.i.read(at + 8, 16))
            path = nd.i.read(nd.i.relative(at), size).decode()
            x['location'][0] = re.sub(r'^/.*?/(?=src/[^/]+/vendor/)', '', x['location'][0])  # without the place of the checkout
            same = [line, column] == x['location'][1:] and path.split('/src/', 1)[1] == x['location'][0].rsplit('/src/', 1)[1]
            x['note'] = f"Location {path}:{line}:{column} in #115; {'the build differs in the folder only' if same else 'another place'}"
    return body, sorted(fields + tls, key=lambda x: x['offset'])


def outputs():
    nd, target = node.Node(engine.Image()), uc.load_target()
    records, placed = [], b''
    for row in compiled():
        start, code = int(row['start'], 16), bytes.fromhex(row['code'])
        body, fields = place(nd, row)
        bad, digest, sizes = release.unwind(row, target)
        records.append({
            'start': row['start'], 'end': hex(start + len(body)), 'build': row['build'], 'symbol': row['symbol'], 'offset': len(placed),
            'body_sha256': sha(body), 'compiled_sha256': sha(code), 'raw_equal_bytes_before_placement': sum(a == b for a, b in zip(code, body)),
            'fields': len(fields), 'fields_by_class': dict(sorted(collections.Counter(x['class'] for x in fields).items())),
            'unwind': {'result': ' '.join(bad) or 'equal', 'record': digest, 'fde_bytes': sizes[0], 'lsda_bytes': sizes[1]}, 'relocations': fields})
        placed += body
    doc = {'target_sha256': engine.SHA256, 'records': records}
    return {'placed.bin': placed, 'comparison.json': (json.dumps(doc, indent=1, sort_keys=True) + '\n').encode()}


def report(files):
    for r in json.loads(files['comparison.json'])['records']:
        print(f"{r['start']} {r['build']}: {int(r['end'], 16) - int(r['start'], 16)} bytes, {r['raw_equal_bytes_before_placement']} equal before the "
              f"{r['fields']} fields were filled, all after; {r['fields_by_class']}; unwind record {r['unwind']['result']}")
        for x in r['relocations']:
            if x['class'] not in EQUAL:
                print(f"   +{x['offset']} {x['class']}: {x['symbol'][:100]} {x['note']}")


def self_test():
    nd, target, n = node.Node(engine.Image()), uc.load_target(), collections.Counter()
    for row in compiled():
        start, code = int(row['start'], 16), bytes.fromhex(row['code'])
        held = {i for f in row['fields'] for i in range(*release.span(f[1], f[0]))}

        def refused(name, **change):
            try:
                place(nd, dict(row, **change))
            except (ValueError, KeyError):
                n[name] += 1
                return
            raise SystemExit(f"control accepted: {name} in {row['start']}")
        for i in set(range(len(code))) - held:
            refused('a changed byte outside the fields', code=(code[:i] + bytes([code[i] ^ 1]) + code[i + 1:]).hex())
        refused('a body one byte short', code=code[:-1].hex())
        for k, (off, *rest) in enumerate(row['fields']):
            refused('a field one byte off its operand', fields=[*row['fields'][:k], [off + 1, *rest], *row['fields'][k + 1:]])
            refused('a missing relocation record', fields=row['fields'][:k] + row['fields'][k + 1:])
        forms = engine.decode(nd.i.read(start, len(code)), start)[0]
        for off, kind, _, _, d in row['fields']:
            if kind == TLS:
                continue
            va = start + forms[off][1] + struct.unpack('<i', nd.i.read(start + off, 4))[0]
            if release.judge(nd, d, va, start)[0] in EQUAL:
                for what, bad in release.changed(d):
                    need(release.judge(nd, bad, va, start)[0] not in EQUAL, f"control accepted: {what} at {row['start']}+{off}")
                    n[what] += 1
        old = row['unwind']['cfa']
        bad = f'{int(old[:2], 16) ^ 1:02x}{old[2:]}'
        need(release.unwind(dict(row, unwind=dict(row['unwind'], cfa=bad)), target)[0], 'control accepted: another call frame program')
        n['an unwind record with another call frame program'] += 1
    for name, count in sorted(n.items()):
        print(f'refused {count:5} times: {name}')


def apply():
    root = ITEMS.parents[1]
    rel = 'research/work-items/' + NAME
    need(HERE == root / rel, 'apply only from ' + rel)
    records = {int(r['start'], 16): r for r in json.loads((HERE / 'comparison.json').read_text())['records']}
    index, done = json.loads((root / engine.INDEX).read_text()), set()
    for path in index['shards']:
        text = (root / path).read_text()
        if not any(str(start) in text for start in records):
            continue
        doc, changed = json.loads(text), False
        for i, w in enumerate(doc.get('windows', [])):
            r = records.get(w['start']) if w['target'] == 'node115' else None
            if not r:
                continue
            need(w['end'] == int(r['end'], 16) and w['target_body_sha256'] == r['body_sha256'], w['id'] + ': another window')
            done.add(w['start'])
            if w['source']['path'].startswith(rel + '/'):
                continue
            new = {k: v for k, v in w.items() if k not in ('relocations', 'prior_candidate')}
            new['source'] = {'path': rel + '/placed.bin', 'encoding': 'binary', 'offset': r['offset'], 'length': w['end'] - w['start'],
                             'body_sha256': r['body_sha256']}
            new.update(source_kind=KIND, evidence=rel + '/comparison.json', prior_candidate=w, **TEXT.get(w['start'], {}))
            doc['windows'][i], changed = new, True
        if changed:
            release.write(path, text, doc)
            if path in index.get('evidence_sha256', {}):
                index['evidence_sha256'][path] = sha((root / path).read_bytes())
    need(done == set(records), f'{len(done)} of {len(records)} rows found')
    for name in ('placed.bin', 'comparison.json'):
        index['evidence_sha256'][f'{rel}/{name}'] = sha((HERE / name).read_bytes())
    release.write(engine.INDEX, (root / engine.INDEX).read_text(), index)
    manifest, (start, end) = root / PINNED[0], (64, '  ../../byte-windows/' + Path(PINNED[1]).name)
    lines = manifest.read_text().splitlines()
    need(sum(x[start:] == end for x in lines) == 1, PINNED[0] + ' does not list ' + PINNED[1])
    manifest.write_text('\n'.join(sha((root / PINNED[1]).read_bytes()) + end if x[start:] == end else x for x in lines) + '\n')
    print(len(done), 'rows point at', rel)


def main(args):
    if args[:1] == ['--collect'] and len(args) == 2:
        return collect(Path(args[1]).resolve())
    if args == ['--apply']:
        return apply()
    if args == ['--self-test']:
        return self_test()
    if args not in (['--write'], ['--check']):
        raise SystemExit(__doc__)
    files = outputs()
    report(files)
    for name, data in files.items():
        if args == ['--write']:
            (HERE / name).write_bytes(data)
        else:
            need((HERE / name).read_bytes() == data, name + ' is not what compiled.json and #115 give')


if __name__ == '__main__':
    main(sys.argv[1:])
