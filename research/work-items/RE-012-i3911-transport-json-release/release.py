#!/usr/bin/env python3
"""The two JSON readers of the IP limiter configuration of node #115, compiled with the published serde_json 1.0.152.

  build.sh OUT                  compiles both; keeps the objects in OUT/reload and OUT/initial
  release.py --collect OUT      compiled.json: code, relocations, what every operand refers to, unwind record
  release.py --write | --check  comparison.json and placed.bin from compiled.json and #115; --check compares
  release.py --self-test        corruption controls
  release.py --apply            points the row of 0x526d450 at this packet (inside work/four/land.sh only)

The node is read as data and never run. The relocation fields are filled with the destinations read from #115 (the owner's decision of 2026-12-17).
Independently of that, the compiled content behind every operand is compared with what #115 has at that destination."""
import collections
import hashlib
import json
import struct
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = next(p for p in HERE.parents if (p / 'research/byte-windows.json').is_file())
ITEMS = ROOT / 'research/work-items'
sys.path[:0] = [str(ITEMS / 'RE-001-node115-operand-content-audit'), str(ITEMS / 'RE-001-node115-relocation-engine'), str(ROOT / 'tools')]
import engine  # noqa: E402
import lib  # noqa: E402
import node  # noqa: E402
import unwind_compare_115 as uc  # noqa: E402
import unwind_registry  # noqa: E402
from lib import objects  # noqa: E402

need, sha = engine.need, engine.sha
NAME = 'RE-012-i3911-transport-json-release'
WINDOWS = {0x526d450: 'reload', 0x477ad40: 'initial'}
PLACED = 0x526d450                                                # the other row already rests on a 1.0.152 build
SAME, OTHER, ONLY = 'equal code', 'other code', 'name only'       # operands that lead to a function
KIND = 'rustc 1.95.0 build of an independently written harness with the published serde_json 1.0.152; relocation fields filled with the destinations of #115'
OLD = 'RE-002-node115-elf-json-struct-readers'                    # the build with 1.0.154, used as the negative control
BLIND = 'RE-006-node115-transport-4of4-dec24-read-fields-wave1'   # destinations of the same fields derived without reading the window


def span(kind, off):
    return lib.spans(kind, off)


def collect(out):
    image, rows = engine.Image(), []
    for start, build in sorted(WINDOWS.items()):
        size = image.starts[start]
        target, objs, hits = image.read(start, size), [], {}
        for path in sorted((Path(out) / build).glob('*.o')):
            data = path.read_bytes()
            if data[:4] == b'\x7fELF':
                objs.append(objects.Object(path.name, data))
        compiled = lib.Compiled(objs)
        for o in objs:
            for _, f in o.funcs:
                if f[5] != size:
                    continue
                code = o.body(f[3])[f[4]:f[4] + size]
                rel = [r for r in o.rela(f[3]) if f[4] <= r[0] < f[4] + size]
                holes = [span(k, at - f[4]) for at, k, _, _ in rel]
                if lib.mask(code, holes) != lib.mask(target, holes):
                    continue
                tails = {off: end - off for off, (form, end, _) in engine.decode(code, 0)[0].items() if form == 'rip'}
                what, fields = {at: d for at, _, d in compiled.fields(o, f, tails)}, []
                for at, kind, sym, add in rel:
                    h, s = compiled.home(o, sym)
                    name, d = s[0] or (h.secs[s[3]][0] if h else ''), what.get(at - f[4])
                    if h and d and d[0] == 'call' and d[2] is None:      # a local function, named by its section
                        g = compiled.code(h, s[3], s[4])
                        d = ['call', g[0], compiled.function(h, g)] if g else d
                    fields.append([at - f[4], kind, add, name, d])
                frame = uc.Object(o.data).frame(f[3], f[4])
                keep = {k: v.hex() if isinstance(v, bytes) else v for k, v in frame.items() if k in uc.FIELDS + ('sites', 'filters')}
                keep['filters'] = keep['filters'] and sorted(keep['filters'].items())
                row = {'start': '%#x' % start, 'build': build, 'symbol': f[0], 'code': code.hex(), 'fields': fields, 'unwind': keep}
                hits.setdefault(json.dumps(row), (row, o.name))
        print('%#x: %d objects, %d compiled functions of %d bytes equal outside the relocation fields' % (start, len(objs), len(hits), size))
        need(len(hits) == 1, '%#x: %d different candidates' % (start, len(hits)))
        rows += [r for r, _ in hits.values()]
    (HERE / 'compiled.json').write_text('[\n' + ',\n'.join(json.dumps(r, separators=(',', ':')) for r in rows) + '\n]\n')


def judge(nd, d, va, start):
    """(class, note) of one operand that leads to address va."""
    slot = nd.i.got.get(va) if nd.i.section(va) == '.got' else nd.i.plt.get(va, va)
    if d is None:
        return node.OPEN, 'nothing followed'
    if d[0] == 'call' or d[0] == 'fn':
        body, name = (d[2], d[1]) if d[0] == 'call' else (d, d[1])
        if isinstance(slot, str):
            return (SAME, 'import') if slot == 'import:' + name else (node.DIFFERS, '%s for %s' % (name, slot))
        if slot not in nd.i.starts:
            return node.DIFFERS, 'no function'
        if body is None:
            return ONLY, 'no body in the build'
        return (SAME, '') if nd.fn_same(body, slot) else (OTHER, '%d bytes compiled, %d in #115' % (body[2], nd.i.starts[slot]))
    return nd.judge(d, va, start)


def place(nd, row):
    """The body with its fields filled, and one record per field."""
    start, code = int(row['start'], 16), bytes.fromhex(row['code'])
    target = nd.i.read(start, nd.i.starts[start])
    need(len(code) == len(target), row['start'] + ': another size')
    holes = [span(f[1], f[0]) for f in row['fields']]
    need(lib.mask(code, holes) == lib.mask(target, holes), row['start'] + ': differs from #115 outside the relocation fields')
    operands, listing = engine.decode(target, start)
    leave = {o for o, (form, end, _) in operands.items() if form == 'rip' or form == 'branch' and not start <= start + end + struct.unpack_from('<i', target, o)[0] < start + len(target)}
    need(leave <= {f[0] for f in row['fields']}, row['start'] + ': an operand leaves the function without a relocation record')
    body, out, blocks = bytearray(code), [], {at for at, *_ in listing}
    for off, kind, addend, name, d in row['fields']:
        need(kind in (2, 4, 9) and addend == -4 and off in operands, '%s+%d: relocation' % (row['start'], off))
        form, after, mnemonic = operands[off]
        x = {'offset': off, 'kind': kind, 'addend': addend, 'symbol': name}
        need(engine.allowed(x, form, mnemonic), '%s+%d: the operand cannot hold this type' % (row['start'], off))
        got = engine.judge(nd.i, start, listing, x, form, after - off, blocks)
        need(not isinstance(got, str), '%s+%d: %s' % (row['start'], off, got))
        cls, note = judge(nd, d, got[0], start)
        body[off:off + 4] = target[off:off + 4]
        x.update(destination='%#x' % got[0], final=got[1] if isinstance(got[1], str) else '%#x' % got[1], **{'class': cls, 'note': note}, **content(d))
        out.append(x)
    need(bytes(body) == target, row['start'] + ': not equal after the fields were filled')
    return bytes(body), out


def content(d):
    """The compiled content in the keys that records.py of the content audit reads."""
    if d[0] == 'bytes':
        return {'bytes': d[1]}
    if d[0] == 'table':
        return {'table': d[1]}
    if d[0] == 'obj':
        at = lib.location(d)
        if at:
            return {'location': list(at)}
        return {'object': d[1], 'pointers': [[o, {'bytes': s[1]} if s[0] == 'bytes' else '%s, %d bytes' % (s[1], s[2]) if s[0] == 'fn' else str(s)] for o, s in d[2]]}
    return {}


def compiled_frame(row):
    u = dict(row['unwind'])
    for k in ('cfa', 'cie', 'lsda'):
        u[k] = u[k] if u[k] is None else bytes.fromhex(u[k])
    u['types'] = u['types'] if u['types'] is None else tuple(u['types'])
    u['sites'] = u['sites'] and [tuple(x) for x in u['sites']]
    return u


def unwind(row, target):
    """Differences of the unwind record: range, call frame program, CIE, personality, exception table, types; and its digest when equal."""
    mine, frame = compiled_frame(row), target.frame(int(row['start'], 16))
    bad = uc.differences(mine, frame)
    return ['padding'] if bad and uc.cause(mine, frame) == 'padding' else bad, unwind_registry.frame_digest(frame), unwind_registry.frame_sizes(frame)


def blind():
    """{window: {offset: address}} that wave 1 of the read-fields packets derived without reading the window's own fields."""
    doc = json.loads((ITEMS / BLIND / 'records.json').read_text())
    return {int(w['start'], 16): {f['offset']: f['value'] + 4 for f in w['fields'] if f['equal'] and f['rule']} for w in doc['windows'] if int(w['start'], 16) in WINDOWS}


def control(nd):
    """The same operands of the older build with serde_json 1.0.154, as its packet recorded them: which Locations contradict #115."""
    doc = json.loads((ITEMS / 'RE-006-node115-transport-4of4-dec24-operand-content/records.json').read_text())
    w, = (w for w in doc['windows'] if int(w['start'], 16) == PLACED)
    code, out = nd.i.read(PLACED, w['bytes']), []
    forms = engine.decode(code, PLACED)[0]
    for f in w['fields']:
        at = lib.location(f['content'])
        if at:
            off = f['offset']
            have = nd.loc(PLACED + forms[off][1] + struct.unpack_from('<i', code, off)[0])
            out.append([off, at[0].split('/')[-1], *at[1:], have[0].split('/')[-1], *have[1:]])
    return out


def outputs():
    nd, target, guess = node.Node(engine.Image()), uc.load_target(), blind()
    records, placed = [], b''
    for row in json.loads((HERE / 'compiled.json').read_text()):
        start = int(row['start'], 16)
        body, fields = place(nd, row)
        code = bytes.fromhex(row['code'])
        bad, digest, sizes = unwind(row, target)
        hit = {x['offset'] for x in fields if guess.get(start, {}).get(x['offset']) == int(x['destination'], 16)}
        rec = {'start': row['start'], 'end': '%#x' % (start + len(body)), 'build': row['build'], 'symbol': row['symbol'], 'body_sha256': sha(body), 'compiled_sha256': sha(code),
               'raw_equal_bytes_before_placement': sum(a == b for a, b in zip(code, body)), 'fields': len(fields),
               'fields_by_class': dict(sorted(collections.Counter(x['class'] for x in fields).items())),
               'data_operands': sum(nd.i.section(int(x['destination'], 16)) not in ('.text', '.plt', '.got') for x in fields),
               'locations': sorted({'%s:%d:%d' % tuple(x['location']) for x in fields if 'location' in x and x['class'] == node.EQUAL}),
               'destinations_also_derived_blind': len(hit), 'unwind': {'result': 'equal' if not bad else ' '.join(bad), 'record': digest, 'fde_bytes': sizes[0], 'lsda_bytes': sizes[1]},
               'relocations': fields}
        if start == PLACED:
            rec['offset'], placed = len(placed), placed + body
        records.append(rec)
    doc = {'target_sha256': engine.SHA256, 'serde_json': '1.0.152', 'locations_of_the_1.0.154_build': control(nd), 'records': records}
    return {'placed.bin': placed, 'comparison.json': (json.dumps(doc, indent=1) + '\n').encode()}


def report(files):
    doc = json.loads(files['comparison.json'])
    for r in doc['records']:
        print('%s %s: %d bytes, %d equal before the %d fields were filled, all after; classes %s' %
              (r['start'], r['build'], int(r['end'], 16) - int(r['start'], 16), r['raw_equal_bytes_before_placement'], r['fields'], json.dumps(r['fields_by_class'])))
        for x in r['relocations']:
            if x['class'] not in (node.EQUAL, SAME):
                print('   +%d %s: %s %s' % (x['offset'], x['class'], x['symbol'][:110], x['note']))
        print('   data operands %d; Locations: %s' % (r['data_operands'], ', '.join(x.split('/z_vendor/')[-1] for x in r['locations'])))
        print('   unwind record %(result)s (%(fde_bytes)d bytes, exception table %(lsda_bytes)d bytes), digest %(record)s' % r['unwind'])
        print('   destinations that the read-fields packet derived without reading the window: %d of %d' % (r['destinations_also_derived_blind'], r['fields']))
    old = doc['locations_of_the_1.0.154_build']
    print('build with 1.0.154, %#x: %d Locations, contradicted by #115: %s' % (PLACED, len(old), ['+%d %s:%d:%d for %s:%d:%d' % tuple(x) for x in old if x[1:4] != x[4:]]))


def self_test():
    nd, target, n = node.Node(engine.Image()), uc.load_target(), collections.Counter()
    for row in json.loads((HERE / 'compiled.json').read_text()):
        start, code = int(row['start'], 16), bytes.fromhex(row['code'])
        held = {i for f in row['fields'] for i in range(*span(f[1], f[0]))}

        def refused(name, **change):
            try:
                place(nd, dict(row, **change))
            except (ValueError, KeyError):
                n[name] += 1
                return
            raise SystemExit('control accepted: %s in %s' % (name, row['start']))
        for i in range(len(code)):
            if i not in held:
                refused('a changed byte outside the fields', code=(code[:i] + bytes([code[i] ^ 1]) + code[i + 1:]).hex())
        refused('a body one byte short', code=code[:-1].hex())
        for k, (off, *rest) in enumerate(row['fields']):
            refused('a field one byte off its operand', fields=[*row['fields'][:k], [off + 1, *rest], *row['fields'][k + 1:]])
            refused('a missing relocation record', fields=row['fields'][:k] + row['fields'][k + 1:])
        forms = engine.decode(nd.i.read(start, len(code)), start)[0]
        for off, kind, addend, name, d in row['fields']:
            va = start + forms[off][1] + struct.unpack('<i', nd.i.read(start + off, 4))[0]
            if judge(nd, d, va, start)[0] not in (node.EQUAL, SAME):
                continue
            for what, bad in changed(d):
                if judge(nd, bad, va, start)[0] in (node.EQUAL, SAME):
                    raise SystemExit('control accepted: %s at %s+%d' % (what, row['start'], off))
                n[what] += 1
        for key in uc.FIELDS:
            old = row['unwind'][key]
            if old is None or old == [] or old == ():
                continue
            new = old + 1 if isinstance(old, int) else [*old, 'x'] if isinstance(old, (list, tuple)) else old + 'x' if key == 'personality' else \
                old[:len(old) // 4 * 2] + '%02x' % (int(old[len(old) // 4 * 2:len(old) // 4 * 2 + 2], 16) ^ 1) + old[len(old) // 4 * 2 + 2:]
            if not unwind(dict(row, unwind=dict(row['unwind'], **{key: new})), target)[0]:
                raise SystemExit('control accepted: %s of the unwind record of %s' % (key, row['start']))
            n['an unwind record with another ' + key] += 1
    old = control(nd)
    need([x[0] for x in old if x[1:4] != x[4:]] == [1302] and len(old) == 5, 'the build with 1.0.154 is not told apart')
    n['the Location of serde_json 1.0.154 at +1302'] += 1
    for name, count in sorted(n.items()):
        print('refused %5d times: %s' % (count, name))
    print('self-test passed')


def changed(d):
    """Corrupted copies of a compiled referent."""
    if d[0] == 'bytes':
        yield 'a changed byte in compiled data', ['bytes', '%02x' % (int(d[1][:2], 16) ^ 1) + d[1][2:]]
    elif d[0] == 'table':
        yield 'a moved entry of a jump table', ['table', [*d[1][:-1], d[1][-1] + 1]]
    elif d[0] == 'obj':
        at = lib.location(d)
        if at:
            for what, k in (('a Location with another line', 16), ('a Location with another column', 20)):
                raw = bytearray.fromhex(d[1])
                raw[k] ^= 1
                yield what, ['obj', raw.hex(), d[2]]
            path = bytearray.fromhex(d[2][0][1][1])
            path[-4] ^= 1
            yield 'a Location with another path', ['obj', d[1], [[0, ['bytes', path.hex()]]]]
        else:
            raw = bytearray.fromhex(d[1])
            raw[8] ^= 1
            yield 'an object with another word', ['obj', raw.hex(), d[2]]
    elif d[0] in ('call', 'fn'):
        body = d[2] if d[0] == 'call' else d
        if body:
            bad = [*body[:4], body[4][:-1] + ('0' if body[4][-1] != '0' else '1')]
            yield 'a callee with another body', ['call', d[1], bad]
        else:
            yield 'an import with another name', ['call', d[1] + 'x', None]


def apply():
    rel = 'research/work-items/' + NAME
    need(HERE == ROOT / rel, 'apply only from ' + rel)
    r, = (r for r in json.loads((HERE / 'comparison.json').read_text())['records'] if int(r['start'], 16) == PLACED)
    index = json.loads((ROOT / engine.INDEX).read_text())
    done = 0
    for path in index['shards']:
        text = (ROOT / path).read_text()
        if str(PLACED) not in text:
            continue
        doc = json.loads(text)
        for i, w in enumerate(doc.get('windows', [])):
            if w['target'] != 'node115' or w['start'] != PLACED:
                continue
            need(w['end'] == int(r['end'], 16) and w['target_body_sha256'] == r['body_sha256'], w['id'] + ': another window')
            done += 1
            if w['source']['path'].startswith(rel + '/'):
                continue
            new = {k: v for k, v in w.items() if k not in ('relocations', 'prior_candidate')}
            new['source'] = {'path': rel + '/placed.bin', 'encoding': 'binary', 'offset': r['offset'], 'length': w['end'] - w['start'], 'body_sha256': r['body_sha256']}
            new.update(source_kind=KIND, evidence=rel + '/comparison.json', prior_candidate=w)
            doc['windows'][i] = new
            write(path, text, doc)
            if path in index.get('evidence_sha256', {}):
                index['evidence_sha256'][path] = sha((ROOT / path).read_bytes())
    need(done == 1, '%d rows for %#x' % (done, PLACED))
    for name in ('placed.bin', 'comparison.json'):
        index['evidence_sha256'][rel + '/' + name] = sha((HERE / name).read_bytes())
    write(engine.INDEX, (ROOT / engine.INDEX).read_text(), index)
    print('registry: the row of %#x points at %s' % (PLACED, rel))


def write(path, text, doc):
    lines = text.strip().split('\n')
    indent = len(lines[1]) - len(lines[1].lstrip()) if len(lines) > 1 else None
    style = dict(indent=indent) if indent else dict(separators=(',', ':'))
    (ROOT / path).write_text(json.dumps(doc, ensure_ascii=text.isascii(), **style) + ('\n' if text.endswith('\n') else ''))


def main(args):
    if args[:1] == ['--collect'] and len(args) == 2:
        return collect(args[1])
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
            raise SystemExit(name + ' is not what compiled.json and #115 give')
    if args == ['--check']:
        print('check passed')


if __name__ == '__main__':
    main(sys.argv[1:])
