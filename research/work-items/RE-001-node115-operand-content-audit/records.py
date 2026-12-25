"""Contents of compiled referents that packets recorded when they compared their objects: {window: {offset: [(packet, symbol, descriptor)]}}.
Only formats that a packet writes from its own objects are read; addresses, rules and names decoded from #115 are not contents."""
import collections, gzip, hashlib, json, lzma, re, struct
import lib
from origin import F, rows, origin, exact, pk, NEW

STARTS = ('start', 'start_hex', 'va', 'address', 'target_start', 'fde')


def num(x):
    if isinstance(x, bool): return None
    if isinstance(x, int): return x
    if isinstance(x, str) and x.startswith('0x'):
        try: return int(x, 16)
        except ValueError: return None


def hexed(s): return isinstance(s, str) and s and len(s) % 2 == 0 and all(c in '0123456789abcdef' for c in s)


def loc(path, line, col):
    raw = path.encode(); return ['obj', (bytes(8) + struct.pack('<QII', len(raw), line, col)).hex(), [[0, ['bytes', raw.hex()]]]]


def partly(d):
    """A Location whose path pointer a packet dropped or left zero: only its length, line and column were recorded."""
    if d and d[0] == 'bytes' and len(d[1]) in (32, 48):
        raw = bytes.fromhex(d[1])
        if len(raw) == 24 and raw[:8] == bytes(8): raw = raw[8:]
        if len(raw) == 16:
            n, line, col = struct.unpack('<QII', raw)
            if 3 < n < 400 and 0 < line < 100000 and 0 < col < 400: return ['tail', '', line, col]
    return d


SAID = re.compile(r'data: (equal|differs)$|data (equal) \(|(?:rodata-literal|location|jump-table)-(equal):|constant bytes (equal)$|location content (differs)')


def field(x):
    d = partly(field_(x))
    if d is None:       # the packet compared the contents and kept only the answer
        for k in ('basis', 'check', 'verdict'):
            m = SAID.search(x[k]) if isinstance(x.get(k), str) else None
            if m: return ['said', next(g for g in m.groups() if g), x[k]]
    return d


def field_(x):
    """Descriptor of one relocation row, or None."""
    for k in ('bytes', 'data_hex', 'literal_hex', 'pool'):
        if hexed(x.get(k)): return ['bytes', x[k]]
    if hexed(x.get('data')): return ['bytes', x['data']]
    d = x.get('data')
    if isinstance(d, dict) and hexed(d.get('bytes_hex')) and not d.get('pointers'): return ['bytes', d['bytes_hex']]
    if isinstance(d, dict) and d.get('kind') == 'location' and d.get('file'): return ['tail', d['file'], d['line'], d['column']]
    if isinstance(x.get('words'), list) and all(isinstance(w, dict) and len(w) == 1 for w in x['words']):
        raw, links = bytearray(), []
        for i, w in enumerate(x['words']):
            (k, v), = w.items()
            if k == 'value': raw += struct.pack('<Q', v & (1 << 64) - 1)
            else: raw += bytes(8); links.append([8 * i, ['bytes', v] if k == 'bytes' else ['role', str(v)]])
        return ['obj', bytes(raw).hex(), links]
    if isinstance(x.get('location'), list) and len(x['location']) == 3 and isinstance(x['location'][0], str): return ['tail', *x['location']]
    t = x.get('table')
    if isinstance(t, list) and t and all(isinstance(e, int) for e in t): return ['table', t]
    if isinstance(x.get('jump'), list): return ['table', [e[1] for e in x['jump']]]
    if isinstance(x.get('referent'), list): return refer(x['referent'])
    if isinstance(x.get('literal'), str) and x.get('symbol') and hexed(x['literal']): return ['bytes', x['literal']]
    if x.get('role') == 'string' and isinstance(x.get('value'), str): return ['bytes', x['value'].encode().hex()]
    if isinstance(x.get('object'), dict) and x['object'].get('kind') == 'text': return ['strings', [x['object']['text'].encode().hex()]]
    if isinstance(x.get('object'), str) and isinstance(x.get('pointers'), list):
        return ['obj', x['object'], [[o, ['bytes', p['bytes']] if isinstance(p, dict) and hexed(p.get('bytes')) else ['ext', str(p)[:60]]] for o, p in x['pointers']]]


def refer(r): return partly(refer_(r))


def refer_(r):
    if isinstance(r, list) and len(r) == 2:
        if r[0] == 'bytes' and hexed(r[1]): return ['bytes', r[1]]
        if r[0] == 'table' and r[1]: return ['table', r[1]]
        if r[0] == 'strings': return ['strings', r[1]]


def bodies(doc):
    """{role: [(size, holes, digest)]} of a packet that keeps every compiled body beside the role it plays."""
    out = collections.defaultdict(list)
    for m in doc.get('models', ()):
        if isinstance(m, dict) and hexed(m.get('body')) and isinstance(m.get('fields'), list):
            b = bytes.fromhex(m['body']); holes = [lib.spans(x['kind'], x['offset']) for x in m['fields'] if 'kind' in x]
            out[m['role']].append([len(b), holes, hashlib.sha256(lib.mask(b, holes)).hexdigest()[:24]])
    return out


def bind(d, roles):
    """Replace the role names in a descriptor by the compiled bodies that carry them."""
    if d[0] == 'obj': return [d[0], d[1], [[o, bind(x, roles)] for o, x in d[2]]]
    if d[0] == 'role': return ['fnset', d[1], roles[d[1]]] if d[1] in roles else ['ext', d[1]]
    return d


def harvest(W):
    known = {w['start'] for w in W}; ids = {w['id']: w['start'] for w in W}
    want = collections.defaultdict(set)
    for w in W:
        for p in origin(w)[1]: want[p].add(w['start'])
        for r in () if w['start'] in NEW else F.chain(w):
            for k in ('relocations', 'evidence', 'source'):
                v = r.get(k); v = v.get('path') if isinstance(v, dict) else v
                if isinstance(v, str) and v.startswith('research/work-items/'): want[pk(v)].add(w['start'])
    out = collections.defaultdict(lambda: collections.defaultdict(list)); roles = {}

    def take(start, x, d, p, sym):
        d = bind(d, roles) if d else d
        if d and start in want[p]: out[start][x['offset']].append((p, sym, d, x['addend'] if isinstance(x.get('addend'), int) else -4))

    def rowset(o, start, p):
        """One function record: its relocation rows, with refers beside them."""
        sym = o.get('symbol') if isinstance(o.get('symbol'), str) else None
        rel = o.get('relocations')
        if isinstance(rel, list) and isinstance(o.get('refers'), list) and len(rel) == len(o['refers']):
            for x, r in zip(rel, o['refers']):
                if isinstance(x, dict) and isinstance(x.get('offset'), int): take(start, x, refer(r), p, sym)
        for k, v in o.items():
            if isinstance(v, list) and k not in ('refers', 'windows', 'records', 'models', 'sources'):
                for x in v:
                    if isinstance(x, dict) and isinstance(x.get('offset'), int) and not any(k in x for k in STARTS): take(start, x, field(x), p, sym)

    def walk(o, p, sources):
        if isinstance(o, dict):
            s = next((n for k in STARTS if (n := num(o.get(k))) in known), None)
            if s is None and isinstance(o.get('id'), str): s = ids.get(o['id'])
            if s is not None:
                rowset(o, s, p)
                for k in ('source', 'model'):
                    if isinstance(o.get(k), int) and not isinstance(o[k], bool) and o[k] < len(sources.get(k, ())): rowset(sources[k][o[k]], s, p)
                if isinstance(o.get('options'), list) and len(o['options']) == 1: rowset(o['options'][0], s, p)
            for v in o.values():
                if isinstance(v, (dict, list)): walk(v, p, sources)
        elif isinstance(o, list):
            for v in o:
                if isinstance(v, (dict, list)): walk(v, p, sources)

    for p in sorted(want):
        d = lib.ROOT / 'research/work-items' / p
        if not d.is_dir(): continue
        for f in sorted(d.rglob('*.json*')):
            if f.stat().st_size > 60e6 or f.name in ('previous.json', 'witnesses.json'): continue
            try:
                b = f.read_bytes(); b = gzip.decompress(b) if f.suffix == '.gz' else lzma.decompress(b) if f.suffix == '.xz' else b
                doc = json.loads(b)
            except (ValueError, OSError): continue
            roles = bodies(doc) if isinstance(doc, dict) else {}
            walk(doc, p, {k: doc[k + 's'] for k in ('source', 'model') if isinstance(doc, dict) and isinstance(doc.get(k + 's'), list)})
    return out


def placed(nd, operands):
    """{window: {offset: (packet, descriptor)}} from packets that rebuilt a harness to place data objects and kept, for each compiled
    object, the paired function and field that reaches it. They keep only objects that equal #115, so they can show agreement
    and never a difference. operands(start) gives {offset: address}."""
    out = collections.defaultdict(dict); W = lib.ROOT / 'research/work-items'

    def put(p, fn, off, lo, raw):
        va = operands(fn).get(off)
        if va is not None and lo <= va < lo + len(raw): out[fn][off] = p, ['bytes', raw[va - lo:][:lib.LIMIT].hex()]

    p = 'RE-005-node115-action-wire-rodata-low'; at = 0; blob = (W / p / 'linked.bin').read_bytes()
    for o in json.loads((W / p / 'objects.json').read_text())['objects']:
        raw = blob[at:at + o['size']]; at += o['size']
        for u in o['users']: put(p, int(u[0], 16), u[1], int(o['start'], 16), raw)
    if at != len(blob): raise SystemExit('records: linked.bin has another size')
    p = 'RE-010-i3912-action-wire-data-upper'
    for o in json.loads((W / p / 'compiled.json').read_text())['objects']:
        if not o['cells'] and not o['links']:
            for u in o['users']: put(p, u[0], u[1], o['start'], bytes.fromhex(o['raw']))
    p = 'RE-004-i3913-fees-data-objects'; blob = (W / p / 'data.bin').read_bytes()
    for o in json.loads((W / p / 'records.json').read_text())['records']:
        if o['relocations'] or not o.get('read_at'): continue
        fn, lo = int(o['read_at']['function'], 16), int(o['address'], 16)
        for off, va in operands(fn).items():
            if lo <= va < lo + o['size']: put(p, fn, off, lo, blob[o['offset']:o['offset'] + o['size']])
    p = 'RE-002-i11363-data-objects-harnesses-w1'; blob = (W / p / 'objects.bin').read_bytes()
    for o in json.loads((W / p / 'records.json').read_text())['objects']:
        fn, lo = int(o['paired_fn_va'], 16), o['address']
        if o['relocations'] or o['section'] != '.rodata': continue
        for off, va in operands(fn).items():
            if lo <= va < lo + o['size']: put(p, fn, off, lo, blob[o['offset']:o['offset'] + o['size']])
    p = 'RE-002-node115-data-objects-recipes'; blob = (W / p / 'data.bin').read_bytes()
    for o in json.loads((W / p / 'records.json').read_text())['records']:
        fn, lo = (o.get('reached_by') or {}).get('function'), o['address']
        if fn is None or o['relocations'] or o['section'] != '.rodata': continue
        for off, va in operands(fn).items():
            if lo <= va < lo + o['size']: put(p, fn, off, lo, blob[o['offset']:o['offset'] + o['size']])
    return out


CONTENT = 'RE-006-node115-transport-4of4-dec24-operand-content'


def content(nd):
    """{window: {offset: (packet, symbol, descriptor)}} from the packet that rebuilt the harnesses of transport and stored what every compiled
    operand reaches, read with lib.py of this folder. A window counts only while its code outside the relocated fields is still the stored one.
    Operands of the build-mode cell get the cell that the packet compiled from its own source; the harnesses have an older initializer."""
    f = lib.ROOT / 'research/work-items' / CONTENT / 'records.json'; out = collections.defaultdict(dict)
    if not f.exists(): return out
    doc = json.loads(f.read_text()); cell = doc['cell']; ends = nd.i.starts
    if doc['target_sha256'] != 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301': raise SystemExit('records: %s: another node' % CONTENT)
    for w in doc['windows']:
        a = int(w['start'], 16); code = nd.i.read(a, w['bytes'])
        if ends.get(a) != w['bytes'] or hashlib.sha256(lib.mask(code, w['relocated'])).hexdigest() != w['code']: raise SystemExit('records: %#x: another code' % a)
        for x in w['fields']: out[a][x['offset']] = CONTENT, w['symbol'], x['content']
    out['cell'] = int(cell['address'], 16), cell['packet'], cell['content']
    return out


if __name__ == '__main__':
    W, _ = rows(); H = harvest(W)
    c = collections.Counter(x[0] for w in H.values() for f in w.values() for x in f)
    print(len(H), 'windows', sum(len(v) for v in H.values()), 'fields'); print(c.most_common(60))
