"""RE-001 node 115: unregistered FDEs that are exact duplicates of a registered foundation window.

A duplicate must (1) be a complete .text FDE no window covers, of the canonical's length, (2) compare
relocation-qualified with the canonical's own compiled source body (not with the canonical's target bytes),
using the canonical's relocation list, and (3) resolve every relocation field to the same destination as the
canonical does (rule (h): same callees, jump tables and referenced data). Canonicals must have a binary
compiled source that is not a placed (predicted-operand) body.
--match writes windows.json; --register also writes the registry shard. Candidates come from the
immediate-masked shape census input census.json (FDE start lists per canonical shape).
Static only: the captured node binary is read, never executed.
"""
import bisect, csv, hashlib, json, struct, sys
from pathlib import Path
sys.path.insert(0, 'tools')
from byte_progress import compare, load_registry

HERE = Path('research/work-items/RE-001-node115-foundation-same-destination-duplicates')
ELF = 'artifacts/node/115/hl-node'
SHA = 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
SHARD = 'research/byte-windows/foundation-same-destination-duplicates.json'
PREFIX = 'node115-fdup-'


def relocs(w):
    r = w.get('relocations')
    if isinstance(r, dict):
        d = json.loads(Path(r['path']).read_text(encoding="utf-8"))
        for k in r['pointer']: d = d[k]
        return d
    return r or []


def source_body(w):
    s = w.get('source')
    if not isinstance(s, dict) or s.get('encoding') != 'binary' or s['path'].endswith('placed.bin'): return None
    n = s.get('length', w['end'] - w['start'])
    b = Path(s['path']).read_bytes()[s['offset']:s['offset'] + n]
    if s.get('body_sha256') and hashlib.sha256(b).hexdigest() != s['body_sha256']: return None
    return b


def qualified(src, t, rl):
    try:
        res = compare(src, t, rl)
    except ValueError:
        return None
    return res if res['relocation_qualified'] else None


def match(register):
    B = Path(ELF).read_bytes(); assert hashlib.sha256(B).hexdigest() == SHA
    def rd(va, n): return B[va - 0x1000:va - 0x1000 + n]
    reg = json.loads(Path('research/byte-windows.json').read_text(encoding="utf-8"))
    node = [w for w in load_registry('.')['windows'] if w['target'] == 'node115' and not w['id'].startswith(PREFIX)]
    byid = {w['id']: w for w in node}
    iv = sorted((w['start'], w['end']) for w in node); ivs = [s for s, e in iv]
    def covered(s, e):
        i = bisect.bisect_left(ivs, e); return any(iv[j][1] > s for j in range(max(0, i - 64), i))
    rows = csv.DictReader(open('work/index/node-115-fde.tsv'), delimiter=chr(9))
    fde = {int(r['start_va'], 16): int(r['end_va'], 16) for r in rows if r['section'] == '.text'}
    census = json.loads((HERE / 'census.json').read_text(encoding="utf-8"))
    records, seen, skipped = [], set(), {}
    for fam in census['families']:
        for cid in fam['canonicals']:
            w = byid.get(cid)
            if w is None or w.get('component') != 'foundation': continue
            if 'twin' in cid or 'twin' in w.get('source_kind', '').lower(): skipped[cid] = 'canonical is itself a twin window'; continue
            src = source_body(w)
            if src is None: skipped[cid] = 'no binary compiled source (or placed body)'; continue
            rl = [r for r in relocs(w) if r.get('width', 4) == 4]
            n = w['end'] - w['start']
            if len(src) != n or not rl: continue
            def dests(s): return [s + r['offset'] + struct.unpack('<i', rd(s + r['offset'], 4))[0] - r['addend'] for r in rl]
            cd = dests(w['start'])
            if not qualified(src, rd(w['start'], n), rl): skipped[cid] = 'canonical source does not compare'; continue
            for s in fam['starts']:
                if s in seen or fde.get(s) != s + n or covered(s, s + n): continue
                if dests(s) != cd: continue
                t = rd(s, n); res = qualified(src, t, rl)
                if not res: continue
                seen.add(s)
                comp = {k: res[k] for k in ('bytes', 'raw_equal_bytes', 'relocation_bytes', 'non_relocation_bytes',
                                            'equal_non_relocation_bytes', 'raw_equal', 'relocation_qualified')}
                records.append({'id': PREFIX + '%x' % s, 'start': s, 'end': s + n, 'canonical': cid,
                                'canonical_start': w['start'], 'dependency': w.get('dependency'), 'canonical_label': w['label'],
                                'source': dict(w['source'], length=n, body_sha256=hashlib.sha256(src).hexdigest()),
                                'source_offset': w['source'].get('offset', 0), 'source_body_sha256': hashlib.sha256(src).hexdigest(), 'target_body_sha256': hashlib.sha256(t).hexdigest(), 'comparison': comp,
                                'relocations': [{'offset': r['offset'], 'kind': r.get('kind', r.get('type')), 'width': r.get('width', 4), 'addend': r['addend']} for r in rl],
                                'destinations': [hex(d) for d in cd]})
    records.sort(key=lambda r: r['start'])
    summary = {'windows': len(records), 'bytes': sum(r['end'] - r['start'] for r in records),
               'raw_equal_bytes': sum(r['comparison']['raw_equal_bytes'] for r in records),
               'canonicals': len({r['canonical'] for r in records}), 'skipped_canonicals': len(skipped)}
    out = {'schema_version': 1, 'work_item': 'RE-001', 'target': ELF, 'target_sha256': SHA, 'summary': summary,
           'records': records, 'skipped_canonicals': skipped, 'captured_binary_executed': False}
    (HERE / 'windows.json').write_text(json.dumps(out, indent=1) + chr(10), encoding="utf-8")
    if register:
        ev = str(HERE / 'windows.json'); ws = []
        for i, r in enumerate(records):
            ws.append({'id': r['id'], 'label': 'same-destination duplicate of %s: %s' % (r['canonical'], r['canonical_label'][:160]),
                       'component': 'foundation', 'dependency': r['dependency'], 'target': 'node115', 'start': r['start'], 'end': r['end'],
                       'target_body_sha256': r['target_body_sha256'], 'source': r['source'],
                       'source_kind': 'compiled source body of the canonical window (identical relocation destinations)',
                       'boundary_basis': 'Complete .eh_frame .text FDE; canonical source compares relocation-qualified and every relocation field resolves to the canonical destination',
                       'evidence': ev, 'relocations': {'path': ev, 'pointer': ['records', i, 'relocations']}})
            if ws[-1]['dependency'] is None: del ws[-1]['dependency']
        Path(SHARD).write_text(json.dumps({'schema_version': 1, 'windows': ws}, separators=(',', ':'), ensure_ascii=False) + chr(10), encoding="utf-8")
        if SHARD not in reg['shards']: reg['shards'].append(SHARD)
        reg['evidence_sha256'][ev] = hashlib.sha256((HERE / 'windows.json').read_bytes()).hexdigest()
        Path('research/byte-windows.json').write_text(json.dumps(reg, separators=(',', ':'), ensure_ascii=False) + chr(10), encoding="utf-8")
    print(json.dumps(summary, indent=1))


def census():
    """Shape census: unregistered complete FDEs whose immediate-masked instruction sequence equals a registered
    offset-aligned node115 window of at most 400 bytes. Keeps families with at least one foundation canonical."""
    import collections, re
    from capstone import Cs, CS_ARCH_X86, CS_MODE_64
    B = Path(ELF).read_bytes(); assert hashlib.sha256(B).hexdigest() == SHA
    md = Cs(CS_ARCH_X86, CS_MODE_64)
    def shape(va, n):
        return tuple(i.mnemonic + ' ' + re.sub(r'0x[0-9a-f]+|\b\d+\b', 'N', i.op_str) for i in md.disasm(B[va - 0x1000:va - 0x1000 + n], va))
    allw = [w for w in load_registry('.')['windows'] if w['target'] == 'node115' and not w['id'].startswith(PREFIX)]
    small = [w for w in allw if w['end'] - w['start'] <= 400 and w.get('comparison_mode', 'offset-aligned') == 'offset-aligned']
    shapes = collections.defaultdict(list)
    for w in small: shapes[(w['end'] - w['start'], shape(w['start'], w['end'] - w['start']))].append(w)
    lens = {k[0] for k in shapes}
    iv = sorted((w['start'], w['end']) for w in allw); ivs = [a for a, b in iv]
    def covered(s, e):
        i = bisect.bisect_left(ivs, e); return any(iv[j][1] > s for j in range(max(0, i - 64), i))
    rows = csv.DictReader(open('work/index/node-115-fde.tsv'), delimiter=chr(9))
    hits = collections.defaultdict(list)
    for r in rows:
        if r['section'] != '.text': continue
        s, e = int(r['start_va'], 16), int(r['end_va'], 16)
        if e - s in lens and not covered(s, e):
            k = (e - s, shape(s, e - s))
            if k in shapes: hits[k].append(s)
    fams = []
    for k, v in hits.items():
        ws = shapes[k]
        if any(w.get('component') == 'foundation' for w in ws):
            fams.append({'length': k[0], 'starts': sorted(v), 'canonicals': [w['id'] for w in ws]})
    by_len = collections.defaultdict(list)
    for r in csv.DictReader(open('work/index/node-115-fde.tsv'), delimiter=chr(9)):
        if r['section'] != '.text': continue
        s, e = int(r['start_va'], 16), int(r['end_va'], 16)
        if e - s > 400 and not covered(s, e): by_len[e - s].append(s)
    large = collections.defaultdict(list)
    for w in allw:
        n = w['end'] - w['start']
        if n > 400 and w.get('component') == 'foundation' and by_len.get(n): large[n].append(w['id'])
    for n, ids in large.items():
        fams.append({'length': n, 'starts': sorted(by_len[n]), 'canonicals': sorted(ids), 'kind': 'equal-length (> 400 bytes, no shape filter)'})
    fams.sort(key=lambda f: (-f['length'] * len(f['starts']), f['starts'][0]))
    (HERE / 'census.json').write_text(json.dumps({'families': fams}, indent=0) + chr(10), encoding="utf-8")
    print('families', len(fams), 'candidate FDEs', sum(len(f['starts']) for f in fams), 'of which equal-length large families', sum(1 for f in fams if f.get('kind')))


if '--census' in sys.argv: census()
if '--match' in sys.argv or '--register' in sys.argv: match('--register' in sys.argv)
