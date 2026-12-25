#!/usr/bin/env python3
"""Bridge functions of node #115 rebuilt with the published serde_json 1.0.152, and complete unwind records of rebuilt bridge functions.

  run.sh OUT                    builds every step of steps.tsv and steps-unwind.tsv (OUT/<step>.json.gz holds what equals #115)
  release.py --collect OUT...   chooses one compiled copy per function: compiled.json, unwind.jsonl
  release.py --write | --check  comparison.json, placed.bin, unwind.tsv from the two files above, the replaced rows and #115; --check compares
  release.py --self-test        corruption controls
  release.py --apply            points the registry rows at this packet (inside work/four/land.sh only)

The node is read as data and never run. A relocation field is filled with the destination read from #115 (the owner's decision of 2026-12-17). What
the compiled operand refers to is compared with that destination, and the result is written down per field."""
import collections
import csv
import gzip
import hashlib
import json
import re
import struct
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = next(p for p in HERE.parents if (p / 'research/byte-windows.json').is_file())
ITEMS = ROOT / 'research/work-items'
sys.path[:0] = [str(ITEMS / 'RE-001-node115-relocation-engine'), str(ROOT / 'tools')]
import engine  # noqa: E402
import unwind_compare_115 as uc  # noqa: E402
import unwind_registry  # noqa: E402

need, sha = engine.need, engine.sha
EQUAL, BODY, NAME, PATH, DIFFERS = 'compiled content equal', 'other code', 'name only', 'location, other path', 'DIFFERS'
RANK = {EQUAL: 0, NAME: 1, BODY: 2, PATH: 3, DIFFERS: 4}
KIND = 'rustc 1.95.0 build of an independently written harness with the published serde_json 1.0.152; relocation fields filled with the destinations of #115'
RELEASE = 'serde_json/src/'


def table(path):
    with path.open() as f:
        return list(csv.DictReader(f, delimiter='\t', quoting=csv.QUOTE_NONE))


def spans(kind, off):
    return {19: (off - 4, off + 12), 22: (off - 3, off + 4), 41: (off - 2, off + 4), 42: (off - 3, off + 4)}.get(kind, (off, off + 4))


def digest(body, holes):
    return sha(engine.masked(body, holes))[:24]


class Judge:
    """Compare what a compiled operand refers to with what the operand of #115 reaches."""

    def __init__(self, image):
        self.image = image

    def location(self, va):
        text = self.image.relative(va)
        size, line, column = struct.unpack('<QII', self.image.read(va + 8, 16))
        path = self.image.read(text, size) if text is not None and 3 < size < 400 else b''
        return (path.decode('utf-8', 'replace'), line, column) if path.endswith(b'.rs') else None

    def judge(self, d, va, start):
        """(class, note)"""
        kind, i = d[0], self.image
        try:
            slot = i.got.get(va) if i.section(va) == '.got' else i.plt.get(va, va)
            if kind == 'got':
                return self.judge(d[1], slot, start) if isinstance(slot, int) else (DIFFERS, 'import against a compiled object')
            if kind == 'ext':
                if isinstance(slot, str):
                    return (EQUAL, slot) if slot == 'import:' + d[1] else (DIFFERS, '%s, compiled %s' % (slot, d[1]))
                return NAME, d[1]
            if kind == 'fn':
                _, name, size, holes, code = d
                if slot not in i.starts:
                    return DIFFERS, 'no function'
                same = i.starts[slot] == size and digest(i.read(slot, size), holes) == code
                return (EQUAL, name) if same else (BODY, '%s: %d bytes compiled, %d in #115' % (name, size, i.starts[slot]))
            if kind in ('bss', 'tls'):
                return (EQUAL, '') if i.section(va) in ('.bss', '.tbss') else (DIFFERS, 'section')
            if kind == 'bytes':
                raw = bytes.fromhex(d[1])
                return (EQUAL, '') if i.read(va, len(raw)) == raw else (DIFFERS, repr(raw[:40]))
            if kind == 'table':
                cells = struct.unpack('<%di' % len(d[1]), i.read(va, 4 * len(d[1])))
                return (EQUAL, 'jump table') if [va + c - start for c in cells] == d[1] else (DIFFERS, 'jump table')
            raw = bytes.fromhex(d[1])
            if len(raw) == 24 and [o for o, _ in d[2]] == [0] and d[2][0][1][0] == 'bytes':
                size, line, column = struct.unpack('<QII', raw[8:])
                path = bytes.fromhex(d[2][0][1][1])[:size]
                if line and column and path.endswith(b'.rs'):
                    have, want = self.location(va), (path.decode(), line, column)
                    if have == want:
                        return EQUAL, 'location %s:%d:%d' % want
                    if have and have[1:] == want[1:] and have[0].split('/')[-1] == want[0].split('/')[-1]:
                        return PATH, '%s:%d:%d, compiled %s' % (*have, want[0])
                    return DIFFERS, 'location %s, compiled %s' % (have, want)
            have, holes, worst = i.read(va, len(raw)), {o for o, _ in d[2]}, (EQUAL, '')
            for o in range(0, len(raw) & ~7, 8):
                if o not in holes and (i.relative(va + o) is not None or have[o:o + 8] != raw[o:o + 8]):
                    return DIFFERS, 'word at +%d' % o
            for idx in range(len(raw) & ~7, len(raw)):
                if idx not in {p for o, _ in d[2] for p in range(o, o + 8)} and (i.relative(va + idx) is not None or have[idx] != raw[idx]):
                    return DIFFERS, 'tail byte at +%d' % idx
            for o, sub in d[2]:
                to = i.relative(va + o)
                if to is None:
                    return DIFFERS, 'no pointer at +%d' % o
                if sub[0] == 'bytes' and o + 16 <= len(raw) and o + 8 not in holes:
                    sub = ['bytes', sub[1][:2 * struct.unpack_from('<Q', raw, o + 8)[0]] or sub[1]]
                got = self.judge(sub, to, start)
                if RANK[got[0]] > RANK[worst[0]]:
                    worst = got[0], '+%d: %s' % (o, got[1])
            return worst
        except (ValueError, KeyError, struct.error) as e:
            return DIFFERS, 'not mapped: %s' % e


def place(image, judge, start, row):
    """Fill one compiled body: (body, fields as in the packets of the relocation engine, relocation records)."""
    size, code = image.starts[start], bytes.fromhex(row['code'])
    need(len(code) == size, '%#x: another size' % start)
    target = image.read(start, size)
    holes = [spans(k, off) for off, k, *_ in row['fields']]
    need(engine.masked(code, holes) == engine.masked(target, holes), '%#x: differs from #115 outside its relocation fields' % start)
    operands, listing = engine.decode(target, start)
    blocks, out, relocations, body = {at for at, *_ in listing}, [], [], bytearray(code)
    for off, kind, addend, name, to in row['fields']:
        x = {'offset': off, 'kind': kind, 'addend': addend, 'symbol': name}
        need(off in operands, '%#x+%d: not an operand' % (start, off))
        form, after, mnemonic = operands[off]
        if kind in (41, 42) and mnemonic == 'lea':
            x['relaxation'] = 'gotpcrelx-mov-lea'
        elif kind == 41 and form == 'branch':
            x['relaxation'] = 'gotpcrelx-call'
        need(engine.allowed(x, form, mnemonic), '%#x+%d: the operand cannot hold this type' % (start, off))
        got = engine.judge(image, start, listing, x, form, after - off, blocks)
        need(not isinstance(got, str), '%#x+%d: %s' % (start, off, got))
        what, note = judge.judge(to, got[0], start)
        a, b = spans(kind, off)
        body[a:b] = target[a:b]
        out.append([off, kind, addend, got[0], got[1], got[2], 'read', what, note])
        relocations.append([off, kind, addend, name])
    need(bytes(body) == target, '%#x: not equal after the fields were filled' % start)
    return bytes(body), out, relocations


def score(row, judged, unwind):
    c = collections.Counter(f[7] for f in judged)
    return unwind != [], c[DIFFERS], c[BODY], c[PATH], c[NAME]


def compiled(row):
    """A record of unwind.jsonl in the form of tools/unwind_compare_115.py."""
    out = {k: bytes.fromhex(row[k]) if k in ('cfa', 'cie', 'lsda') and row[k] is not None else row[k] for k in (*uc.FIELDS, 'sites', 'filters')}
    out['types'] = None if out['types'] is None else tuple(out['types'])
    out['sites'] = out['sites'] and [tuple(x) for x in out['sites']]
    return out


def difference(row, frame):
    """Fields of the unwind record that differ from #115: range, cfa, cie, personality, lsda, types."""
    if row is None:
        return ['no record']
    mine = compiled(row)
    bad = uc.differences(mine, frame)
    return ['padding'] if bad and uc.cause(mine, frame) == 'padding' else bad


def wanted():
    return [int(x, 16) for x in (HERE / 'windows.txt').read_text().split()]


def release_rows():
    """The functions whose registered packet pins a serde_json release that #115 contradicts, or does not say which."""
    return {int(r['start'], 16): r for r in table(HERE / 'release.tsv') if r['result'] != 'fits'}


def collect(folders):
    image, target = engine.Image(), uc.load_target()
    judge, best, tried = Judge(image), {}, collections.defaultdict(list)
    release, steps = release_rows(), {r['step']: r['manifest'] for r in table(HERE / 'steps.tsv')}
    for path in sorted(p for f in folders for p in Path(f).glob('*.json.gz')):
        doc = json.loads(gzip.decompress(path.read_bytes()))
        for a, rows in doc['found'].items():
            start = int(a, 16)
            for row in rows:
                try:
                    judged = place(image, judge, start, row)[1]
                except ValueError as e:
                    print(e)
                    continue
                unwind = difference(row['unwind'], target.frame(start))
                key = score(row, judged, unwind)
                if start in release and doc['step'] in steps:   # the harness of the registered body first
                    key = key[:2] + ('/%s/' % release[start]['packet'] not in steps[doc['step']],) + key[2:]
                tried[start].append((doc['step'], key))
                for use in ('release', 'unwind'):
                    if use == 'release' and (start not in release or doc['step'] not in steps):
                        continue
                    if (use, start) not in best or key < best[use, start][0]:
                        best[use, start] = key, doc['step'], row
    body = [{'start': '%#x' % a, 'step': step, 'object': row['object'], 'symbol': row['symbol'], 'code': row['code'], 'fields': row['fields']}
            for (use, a), (_, step, row) in sorted(best.items(), key=lambda x: x[0][1]) if use == 'release']
    (HERE / 'compiled.json').write_text('[\n' + ',\n'.join(json.dumps(r, separators=(',', ':')) for r in body) + '\n]\n')
    lines = []
    for (use, a), (_, step, row) in sorted(best.items(), key=lambda x: x[0][1]):
        if use == 'unwind' and row['unwind']:
            lines.append(json.dumps({'start': '%#x' % a, 'step': step, 'symbol': row['symbol'], **row['unwind']}, separators=(',', ':')))
    (HERE / 'unwind.jsonl').write_text('\n'.join(lines) + '\n')
    for a in sorted(release):
        if ('release', a) not in best:
            print('no body with serde_json 1.0.152: %#x' % a)


def compute(image=None):
    image, target = image or engine.Image(), uc.load_target()
    judge, records, bodies, release = Judge(image), [], [], release_rows()
    for row in json.loads((HERE / 'compiled.json').read_text()):
        start = int(row['start'], 16)
        need(start in release, row['start'] + ': not listed in release.tsv')
        body, fields, relocations = place(image, judge, start, row)
        serde = [f for f in fields if RELEASE in f[8]]
        records.append({'start': start, 'end': start + len(body), 'step': row['step'], 'symbol': row['symbol'], 'offset': sum(map(len, bodies)),
                        'body_sha256': sha(body), 'compiled_sha256': sha(bytes.fromhex(row['code'])),
                        'raw_equal_bytes_before_placement': sum(x == y for x, y in zip(bytes.fromhex(row['code']), body)),
                        'serde_json_locations': sorted({f[8] for f in serde if f[7] == EQUAL}), 'result': dict(sorted(collections.Counter(f[7] for f in fields).items())),
                        'fields': fields, 'relocations': relocations})
        bodies.append(body)
    unwind = []
    for line in (HERE / 'unwind.jsonl').read_text().splitlines():
        row = json.loads(line)
        start = int(row['start'], 16)
        frame = target.frame(start)
        bad = difference(row, frame)
        n = unwind_registry.frame_sizes(frame)
        # `record` is the digest of the compiled record; it is that of #115 only if every part is equal
        ident = unwind_registry.frame_digest(compiled(row)) if not bad else 'differs'
        unwind.append([row['start'], frame['range'], 'equal' if not bad else ' '.join(bad), ident, n[0], n[1], row['step'], row['symbol']])
    return b''.join(bodies), records, unwind


def callees(image, records):
    """build and compiled callee name -> the functions of #115 that the fields with this name reach. One name should lead to one body."""
    out = collections.defaultdict(set)
    for r in records:
        for f, (off, kind, addend, name) in zip(r['fields'], r['relocations']):
            if isinstance(f[4], int) and image.section(f[4]) == '.text':
                name = re.sub(r'\.llvm\.\d+$', '', name.removeprefix('.text.unlikely.').removeprefix('.text.'))   # with its hash: one build
                out[r['step'] + ' ' + name].add(min(image.copies(f[4])))
    return out


def outputs(image=None):
    image = image or engine.Image()
    placed, records, unwind = compute(image)
    total = collections.Counter()
    for r in records:
        total.update(r['result'])
    names = callees(image, records)
    several = {k: ['%#x' % a for a in sorted(v)] for k, v in sorted(names.items()) if len(v) > 1}
    doc = {'target_sha256': engine.SHA256, 'summary': {'windows': len(records), 'bytes': len(placed), 'fields': sum(len(r['fields']) for r in records),
                                                       'fields_by_result': dict(sorted(total.items())),
                                                       'windows_with_an_equal_serde_json_location': sum(bool(r['serde_json_locations']) for r in records),
                                                       'callee_names': len(names), 'callee_names_that_lead_to_several_bodies': several}}
    text = json.dumps(doc)[:-1] + ', "records": [\n' + ',\n'.join(json.dumps(r, separators=(',', ':')) for r in records) + '\n]}\n'
    tsv = '\t'.join('start bytes result record fde_bytes lsda_bytes step symbol'.split()) + '\n' + ''.join('\t'.join(map(str, r)) + '\n' for r in unwind)
    return {'placed.bin': placed, 'comparison.json': text.encode(), 'unwind.tsv': tsv.encode()}


def report(files):
    doc = json.loads(files['comparison.json'])
    print('serde_json 1.0.152:', json.dumps(doc['summary']))
    for r in doc['records']:
        bad = [(f[0], f[7], f[8]) for f in r['fields'] if f[7] in (DIFFERS, PATH)]
        print('%#x %6d %-14s %s%s' % (r['start'], r['end'] - r['start'], r['step'], r['result'], ''.join('\n      +%d %s: %s' % x for x in bad)))
    rows = [r.split('\t') for r in files['unwind.tsv'].decode().splitlines()[1:]]
    print('unwind records: %d compared, %d equal, %d with an exception table' % (len(rows), sum(r[2] == 'equal' for r in rows), sum(r[5] != '0' for r in rows)))
    for r in rows:
        if r[2] != 'equal':
            print('   ', r[0], r[2], r[6])


def apply():
    rel = 'research/work-items/' + HERE.name
    need(HERE == ROOT / rel, 'apply only from ' + rel)
    records = {r['start']: r for r in json.loads((HERE / 'comparison.json').read_text())['records']}
    docs, seen, pins = {}, set(), None
    names = json.loads((ROOT / engine.INDEX).read_text())['shards']
    for path in [*names, engine.INDEX]:
        text = (ROOT / path).read_text()
        doc, touched = json.loads(text), False
        for i, w in enumerate(doc.get('windows', [])):
            r = records.get(w['start']) if w['target'] == 'node115' else None
            if r is None:
                continue
            need(w['end'] == r['end'] and w['start'] not in seen, w['id'] + ': another extent or a second row')
            seen.add(w['start'])
            if w['source']['path'].startswith(rel + '/'):
                continue
            new = {k: v for k, v in w.items() if k not in ('relocations', 'prior_candidate')}
            new['source'] = {'path': rel + '/placed.bin', 'encoding': 'binary', 'offset': r['offset'], 'length': r['end'] - r['start'], 'body_sha256': r['body_sha256']}
            need(r['body_sha256'] == w['target_body_sha256'], w['id'] + ': not the bytes of #115')
            new.update(source_kind=KIND, evidence=rel + '/comparison.json', prior_candidate=w)
            doc['windows'][i], touched = new, True
        if touched or path == engine.INDEX:
            docs[path] = doc, text
    need(seen == set(records), 'windows without a row: %s' % sorted(map(hex, set(records) - seen)))
    pins = docs[engine.INDEX][0]['evidence_sha256']
    for name in ('placed.bin', 'comparison.json'):
        pins[rel + '/' + name] = sha((HERE / name).read_bytes())
    for path, (_, text) in docs.items():
        need(path not in pins or pins[path] == sha(text.encode()), path + ': the index pins other bytes of this shard')
    for path in sorted(docs, key=lambda p: p == engine.INDEX):
        doc, text = docs[path]
        lines = text.strip().split('\n')
        indent = len(lines[1]) - len(lines[1].lstrip()) if len(lines) > 1 else None
        style = dict(indent=indent) if indent else dict(separators=(',', ':'))
        new = json.dumps(doc, ensure_ascii=text.isascii(), **style) + ('\n' if text.endswith('\n') else '')
        (ROOT / path).write_text(new)
        if path in pins:
            pins[path] = sha(new.encode())
    print('registry: %d rows in %d files' % (len(seen), len(docs)))


def self_test():
    image = engine.Image()
    judge, target = Judge(image), uc.load_target()
    rows, count = json.loads((HERE / 'compiled.json').read_text()), collections.Counter()

    def refused(start, row, name):
        try:
            place(image, judge, start, row)
        except ValueError:
            count[name] += 1
            return
        raise SystemExit('control accepted: %s at %#x' % (name, start))
    for row in rows:
        start, code = int(row['start'], 16), bytes.fromhex(row['code'])
        held = {j for off, k, *_ in row['fields'] for j in range(*spans(k, off))}
        free = [j for j in range(len(code)) if j not in held]
        for j in (free[0], free[len(free) // 2], free[-1]):
            refused(start, dict(row, code=(code[:j] + bytes([code[j] ^ 1]) + code[j + 1:]).hex()), 'a changed byte outside the fields')
        off, *rest = row['fields'][0] if row['fields'] else (None,)
        if rest:
            refused(start, dict(row, fields=[[off + 1, *rest], *row['fields'][1:]]), 'a field one byte off its operand')
        for at, (off, kind, addend, name, to) in enumerate(row['fields']):   # one bit in every compiled object that is compared
            form = engine.decode(image.read(start, len(code)), start)[0]
            va = start + form[off][1] + struct.unpack('<i', image.read(start + off, 4))[0]
            if judge.judge(to, va, start)[0] != EQUAL or to[0] not in ('bytes', 'obj', 'table'):
                continue
            bad = [to[0], [to[1][0] + 1, *to[1][1:]]] if to[0] == 'table' else [to[0], ('%02x' % (int(to[1][:2], 16) ^ 1)) + to[1][2:], *to[2:]]
            if to[0] == 'obj' and 0 in {o for o, _ in to[2]}:   # the first word is a pointer: change the last byte before the padding instead
                raw = bytearray.fromhex(to[1])
                raw[8] ^= 1
                bad = ['obj', raw.hex(), to[2]] if len(raw) > 8 and 8 not in {o for o, _ in to[2]} else None
            if bad is None:
                continue
            if judge.judge(bad, va, start)[0] == EQUAL:
                raise SystemExit('control accepted: compiled data at %#x+%d' % (start, off))
            count['a changed bit in compiled data'] += 1
    for line in (HERE / 'unwind.jsonl').read_text().splitlines():
        row = json.loads(line)
        frame = target.frame(int(row['start'], 16))
        if difference(row, frame):
            continue
        for field in uc.FIELDS:
            old = row[field]
            if old is None or old == []:
                continue
            if isinstance(old, str) and field != 'personality':
                at = len(old) // 4 * 2
                bad = old[:at] + '%02x' % (int(old[at:at + 2], 16) ^ 1) + old[at + 2:]
            else:
                bad = old + 1 if isinstance(old, int) else old + 'x' if isinstance(old, str) else [*old, 'x']
            try:
                same = not difference(dict(row, **{field: bad}), frame)
            except ValueError:   # not a record at all
                same = False
            if same:
                raise SystemExit('control accepted: %s of the unwind record %s' % (field, row['start']))
            count['an unwind record with another ' + field] += 1
    for name, n in sorted(count.items()):
        print('refused %6d times: %s' % (n, name))


def main(args):
    if args[:1] == ['--collect'] and len(args) > 1:
        return collect(args[1:])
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
        elif (HERE / name).read_bytes() != data:
            raise SystemExit(name + ' is not what the compiled objects and #115 give')
    if args == ['--check']:
        print('check passed')


if __name__ == '__main__':
    main(sys.argv[1:])
