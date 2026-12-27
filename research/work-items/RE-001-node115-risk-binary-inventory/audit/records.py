"""Contents of compiled referents that packets recorded when they compared their objects: {window: {offset: [(packet, symbol, descriptor)]}}.
Only formats that a packet writes from its own objects are read; addresses, rules and names decoded from #115 are not contents."""
import collections, gzip, hashlib, json, lzma, re, struct
import lib
from origin import F, rows, origin, exact, pk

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


TABLE = re.compile(r'jump table (\d+)/\1$')
SAID = re.compile(r'data: (equal|differs)$|data (equal) \(|(?:rodata-literal|location|jump-table)-(equal):|constant bytes (equal)$|location content (differs)')


def field(x):
    d = partly(field_(x))
    if d is None:       # the packet compared the contents and kept only the answer
        for k in ('basis', 'check', 'verdict'):
            m = SAID.search(x[k]) if isinstance(x.get(k), str) else None
            if m: return ['said', next(g for g in m.groups() if g), x[k]]
            if isinstance(x.get(k), str) and TABLE.match(x[k]): return ['said', 'equal', x[k]]
    return d


PLAIN = {'RE-008-i3928-stake-writers-115', 'RE-008-i3928-staking-rmp-low', 'RE-008-i3928-staking-user-times', 'RE-008-i3928-staking-validator-rmp',
         'RE-004-node115-perp-asset-rmp', 'RE-001-node115-token-info-writers-dual', 'RE-001-node115-token-info-pretty', 'RE-001-node115-token-info-pretty-2926800',
         'RE-004-node115-token-info-shared-fields', 'RE-001-node115-annotation-pretty', 'RE-001-node115-action-tracker-writers', 'RE-001-node115-foundation-map-removal',
         'RE-001-node115-residual-map-debug'}     # packets whose script takes "literal" out of its object file (each script was read)
AT_TEXT = {'RE-008-staking-cstaking-bytes', 'RE-008-staking-vote-map-bytes', 'RE-008-staking-epoch-bytes', 'RE-008-staking-proposal-bin-480c840'}   # the operand reaches a &str


def place(v):
    """A Location written as [file, line, column] or "file:line:column"."""
    if isinstance(v, str) and v.count(':') >= 2:
        f, l, c = v.rsplit(':', 2)
        if l.isdigit() and c.isdigit(): return ['tail', f, int(l), int(c)]
    if isinstance(v, list) and len(v) == 3 and isinstance(v[0], str) and all(isinstance(e, int) for e in v[1:]): return ['tail', *v]


def nested(v):
    """[hex, [[offset, nested content], ...]] with every pointer followed."""
    if isinstance(v, list) and len(v) == 2 and hexed(v[0]) and isinstance(v[1], list):
        if not v[1]: return ['bytes', v[0]]
        links = [[o, nested(c)] for o, c in v[1]]
        return ['obj', v[0], [[o, c or ['ext', 'a function']] for o, c in links]]


def more(x, p):
    """Descriptors that need the name of the packet, or a field that only few packets write."""
    if isinstance(x.get('literal'), str) and isinstance(x.get('symbol'), str):
        if p in PLAIN and 'at' not in x and 'literal_va' not in x: return ['bytes', x['literal'].encode().hex()]
        if p in AT_TEXT and 'at' in x and 'method' not in x: return ['strings', [x['literal'].encode().hex()]]
    if x.get('kind') in ('bytes', 'data') and hexed(x.get('value')): return ['bytes', x['value']]
    if x.get('kind') == 'table' and isinstance(x.get('value'), list): return ['table', x['value']]
    c = x.get('constant'); c = c.get('bytes') if isinstance(c, dict) else c
    if hexed(c): return ['bytes', c]
    if p == 'RE-007-node115-serde-field-visitors' and isinstance(x.get('jump_table'), list): return ['table', x['jump_table']]
    if nested(x.get('data')): return nested(x['data'])
    if hexed(x.get('source_data')): return partly(['bytes', x['source_data']]) if 'pointer' not in x else None
    s = x.get('symbol')
    if isinstance(s, str) and s.startswith('const:') and hexed(s[6:]): return ['bytes', s[6:]]
    if isinstance(s, str) and s.startswith('location:'): return place(s[9:])
    l = x.get('location')
    if isinstance(l, dict) and place(l.get('source')): return place(l['source'])
    if place(x.get('source_location')): return place(x['source_location'])
    o = x.get('object')
    if isinstance(o, dict) and o.get('kind') == 'location' and isinstance(o.get('file'), str):
        # an io::Error constant has the same shape: text, length, kind
        return ['tail', o['file'], o['line'], o['column']] if o['file'].endswith('.rs') else loc(o['file'], o['line'], o['column'])
    if isinstance(x.get('file_suffix'), str) and x.get('full_path_equal') is False: return ['said', 'differs', 'same end of the path, line and column; another path in front']
    if isinstance(x.get('check'), str) and re.fullmatch(r'constant, \d+ bytes equal', x['check']): return ['said', 'equal', x['check']]
    if x.get('outcome') == 'equal' and str(x.get('detail')).startswith("data b"): return ['said', 'equal', x['detail'][:80]]
    if isinstance(x.get('equal_data_bytes'), int): return ['said', 'equal', '%d data bytes equal' % x['equal_data_bytes']]


def field_(x):
    """Descriptor of one relocation row, or None."""
    for k in ('bytes', 'data_hex', 'literal_hex', 'rodata_bytes', 'pool'):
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
    if 'what' in x and 'source' in x:       # {what, source: the compiled content, target}
        t = x['source']
        if isinstance(t, list) and t and all(isinstance(e, int) for e in t) and 'table' in x['what']: return ['table', t]
        if isinstance(t, str) and re.match(r'\d+-byte .*constant', x['what']): return ['bytes', t] if hexed(t) else None
        if isinstance(t, str) and not isinstance(x.get('target'), dict): return ['bytes', t.encode().hex()]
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
        if isinstance(m, dict) and isinstance(m.get('role'), str) and hexed(m.get('body')) and isinstance(m.get('fields'), list):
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
        for r in F.chain(w):
            for k in ('relocations', 'evidence', 'source'):
                v = r.get(k); v = v.get('path') if isinstance(v, dict) else v
                if isinstance(v, str) and v.startswith('research/work-items/'): want[pk(v)].add(w['start'])
    out = collections.defaultdict(lambda: collections.defaultdict(list)); roles = {}; adds = {}

    def take(start, x, d, p, sym):
        d = bind(d, roles) if d else d
        if isinstance(x.get('addend'), int) and not isinstance(x['addend'], bool): adds[p, start, x['offset']] = x['addend']
        if d and start in want[p]: out[start][x['offset']].append((p, sym, d, x['addend'] if isinstance(x.get('addend'), int) else None))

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
                    if isinstance(x, dict) and isinstance(x.get('offset'), int) and not any(k in x for k in STARTS): take(start, x, field(x) or more(x, p), p, sym)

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
    return {a: {o: [(p, sym, d, adds.get((p, a, o), -4) if add is None else add) for p, sym, d, add in v] for o, v in f.items()} for a, f in out.items()}


def placed(nd, operands):
    """{window: {offset: (packet, descriptor)}} from packets that rebuilt a harness to place data objects and kept, for each compiled
    object, the paired function and field that reaches it. They keep only objects that equal #115, so they can show agreement
    and never a difference. Packets that only name one reader of the object, and not the paired function, are not used. operands(start) gives {offset: address}."""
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
    p = 'RE-002-i11363-data-objects-harnesses-w1'; blob = (W / p / 'objects.bin').read_bytes()
    for o in json.loads((W / p / 'records.json').read_text())['objects']:
        fn, lo = int(o['paired_fn_va'], 16), o['address']
        if o['relocations'] or o['section'] != '.rodata': continue
        for off, va in operands(fn).items():
            if lo <= va < lo + o['size']: put(p, fn, off, lo, blob[o['offset']:o['offset'] + o['size']])
    return out


PLACEHOLDER = 'RE-001-node115-first-party-debug-wave1-census'


# Packets that compiled the real text of such windows later: file, key of the text.
TEXTS = {'RE-001-node115-visitor-diagnostics': ('comparison.json', 'text'), 'RE-008-alt-chain-diagnostics': ('records.json', 'description'),
         'RE-001-node115-l1shared-high-visitors': ('records.json', 'text'), 'RE-001-node115-operand-content-audit': ('comparison.json', 'text'),
         'RE-001-node115-five-expecting-texts': ('comparison.json', 'text')}


def sourced(W):
    """{window: (offset, descriptor, basis)}: the text of the Visitor::expecting windows whose first harness is a run of x. No build: main.rs
    gives the literal of each function, windows.json names the compiled function of each window, and its one operand is that literal. If a
    later packet of the row compiled another text, that text counts."""
    d = lib.ROOT / 'research/work-items' / PLACEHOLDER; out = {}; later = {}
    text = dict(re.findall(r'pub fn (fp_expecting_len_\d+)\([^)]*\) -> fmt::Result \{ f\.write_str\("(x+)"\) \}', (d / 'main.rs').read_text()))
    if len(text) != 54: raise SystemExit('records: main.rs has %d placeholder texts' % len(text))
    for p, (name, key) in TEXTS.items():
        if (d.parent / p / name).exists(): later[p] = {num(r['start']): r[key] for r in json.loads((d.parent / p / name).read_text())['records']}
    rec = {num(r['start']): r for r in json.loads((d / 'windows.json').read_text())['windows'] if r['kind'] == 'visitor_expecting'}
    for w in W:
        org, chain, _ = origin(w); a = w['start']
        p = next((p for p in chain if a in later.get(p, ())), None)
        if p is None and (a not in rec or org != PLACEHOLDER): continue
        off = rec[a]['relocations'][0]['offset'] if a in rec else 14
        t = later[p][a] if p else text[re.search(r'fp_expecting_len_\d\d', rec[a]['compiled_symbol']).group()]
        out[a] = off, ['bytes', t.encode().hex()], 'record: ' + p if p else 'source: ' + PLACEHOLDER
    return out


def by_source():
    """{window: {offset: (descriptor, basis, note)}} of by_source.tsv: the text was read in the harness source by hand or by a rule named in the
    file; it was not compiled for this audit."""
    out = collections.defaultdict(dict)
    for l in (lib.Path(__file__).resolve().parent / 'by_source.tsv').read_text().splitlines()[1:]:
        a, off, kind, text, src, why = l.split('\t')
        out[int(a, 16)][int(off)] = ['named', kind, text.split('|')], 'source: ' + src, why
    return out


CHECKER = re.compile(r'RE-(?:008-alt-state-decoders|010-alt-trading-state-json-decoders|010-alt-trading-state-json-trackers-and-value|002-node115-serde-family-b|'
                     r'005-node115-serialization-(?:keyed-map-visitors|unit-partitions)|008-node115-json-second-band)')


def refuses(d, doc):
    """Does this packet's census keep a window only when its operand check found no difference? Its own tally of refused windows, its own
    script or the checker it names says so."""
    if 'operand or attribution check' in (doc.get('not_selected') or {}): return 'its census counts the windows refused by the operand check'
    code = ''.join(f.read_text() for f in sorted(d.glob('*.py')))
    if 'operand_check' in code and re.search(r'if (not )?bad\b|operands or attribution|not census.operand_check', code): return 'its script refuses a window with another operand'
    if CHECKER.search(code + ''.join(f.read_text() for f in [*sorted(d.glob('*.md')), *sorted(d.glob('*.sh'))])): return 'it names the checker of another packet'
    return None


def verdicts(nd, W, operands):
    """{window: {offset: packet}}: constants and jump tables that a census compared with #115 and did not write down.
    The common checker (operand_check of RE-008-alt-state-decoders) counts the operands of each class and refuses a window in which a constant or a
    jump table differs. Vtables, Locations and tables of texts it only requires to be relocated data: those stay open. A window counts only if the
    number of its constants and jump tables is the number of its operands that reach .rodata, so none of them was left to another class."""
    out, docs = {}, {}; asked = collections.defaultdict(set)
    for w in W:
        for p in origin(w)[1]: asked[p].add(w['start'])
    said = {}
    for p, starts in sorted(asked.items()):
        f = lib.ROOT / 'research/work-items' / p / 'census.json'
        if not f.is_file() or f.stat().st_size > 60e6: continue
        doc = json.loads(f.read_bytes()); rows_ = doc.get('windows') if isinstance(doc, dict) else None
        if not isinstance(rows_, list) or not any(isinstance(r, dict) and isinstance(r.get('operands'), dict) for r in rows_): continue
        why = refuses(f.parent, doc)
        if not why: continue
        said[p] = why
        for r in rows_:
            n, a = r.get('operands'), num(r.get('start')) 
            if a not in starts or not isinstance(n, dict) or a in out: continue
            at = {x['offset'] for x in r['relocations'] if x.get('type', x.get('kind')) == 2}
            ro = [o for o, va in operands(a).items() if nd.i.section(va) == '.rodata' and o in at]
            if ro and len(ro) == n.get('constant', 0) + n.get('jump-table', 0): out[a] = {o: p for o in ro}
    return out, said


if __name__ == '__main__':
    W, _ = rows(); H = harvest(W)
    c = collections.Counter(x[0] for w in H.values() for f in w.values() for x in f)
    print(len(H), 'windows', sum(len(v) for v in H.values()), 'fields'); print(c.most_common(60))
