#!/usr/bin/env python3
"""Compare the harness's post-ThinLTO serde readers with the node #115 functions listed in functions.tsv.

census.py --write OBJDIR[,OBJDIR...]   add matches to bodies.bin and census.json (earlier matches are kept)
census.py --register                   write research/byte-windows/serde-family-b.json and pin the evidence digests
census.py --verify [OBJDIR[,...]]      recheck the saved packet, optionally against fresh objects
"""
import argparse, bisect, collections, glob, itertools, hashlib, importlib.util, json, re, struct, subprocess
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = next(p for p in HERE.parents if (p / 'tools/byte_progress.py').is_file())
_spec = importlib.util.spec_from_file_location(
    'census_base', ROOT / 'research/work-items/RE-010-alt-trading-state-json-decoders/census.py')
base = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(base)               # object/ELF readers and the operand check of the earlier decoder packet
byte_progress = base.byte_progress
CRATE, PREFIX, SHARD = 'family_b', 'serde-family-b-', 'research/byte-windows/serde-family-b.json'
SOURCE_KIND = 'first-party clean-room rebuild'
GOTTPOFF = 22


def sha(b):
    return hashlib.sha256(b).hexdigest()


def functions():
    """{start: (type, component, dependency)} of functions.tsv and, if present, extra.tsv (see discover.py)"""
    rows = [x.split('\t') + [''] for x in (HERE / 'functions.tsv').read_text().splitlines()[1:]]
    if (HERE / 'extra.tsv').exists():
        rows += [x.split('\t') for x in (HERE / 'extra.tsv').read_text().splitlines()[1:]]
    return {int(a, 16): (t, c, d) for a, t, c, d in rows}


def relocations(fn):
    out = []
    for o, k, sym, add in fn[2]:
        row = {'offset': o, 'type': k, 'addend': add}
        if k == GOTTPOFF:                    # initial-exec load in the object, local-exec immediate in the linked node
            row['relaxation'] = 'gottpoff-ie-le'
        out.append(row)
    return out


def candidates(t, objdirs, wanted):
    """{target start: [(object, function, comparison)]} for every body equal outside its recorded fields"""
    bylen = collections.defaultdict(list)
    for a in wanted:
        bylen[t.fde[a] - a].append(a)
    out = collections.defaultdict(list)
    for d in objdirs.split(','):
        for p in sorted(glob.glob(f'{d}/{CRATE}_bin-*.rcgu.o.rcgu.o')):
            if not (set(bylen) & sizes(p)):
                continue
            obj = base.Obj(p)
            for fn in obj.funcs:
                if len(fn[1]) not in bylen or any(k not in base.PC + base.GOT + (GOTTPOFF,) for _, k, _, _ in fn[2]):
                    continue
                mask = masked(fn[1], fn[2])
                for a in bylen[len(fn[1])]:
                    if masked(t.read(a, len(fn[1])), fn[2]) != mask:
                        continue
                    try:
                        r = byte_progress.compare(fn[1], t.read(a, len(fn[1])), relocations(fn))
                    except ValueError:
                        continue
                    if r['relocation_qualified']:
                        out[a].append((obj, fn, r))
    return out


def masked(body, rel):
    """the body with every relocation field (and a relaxed TLS load) set to zero: a quick filter before compare"""
    b = bytearray(body)
    for o, k, _, _ in rel:
        lo = o - 3 if k == GOTTPOFF else o
        b[lo:o + 4] = bytes(o + 4 - lo)
    return bytes(b)


def sizes(path):
    with open(path, 'rb') as f:
        st = base.ELFFile(f).get_section_by_name('.symtab')
        return {s['st_size'] for s in st.iter_symbols() if s['st_info']['type'] == 'STT_FUNC'} if st else set()


def operands(t, obj, fn, a):
    """Operand check of the earlier packet; a thread-local offset is only required to be negative (below %fs)."""
    rel = [r for r in fn[2] if r[1] != GOTTPOFF]
    counts, bad, _ = base.operand_check(t, obj, (fn[0], fn[1], rel, *fn[3:]), a)
    for o, k, *_ in fn[2]:
        if k == GOTTPOFF:
            counts['tls-local-exec'] += 1
            if struct.unpack('<i', t.read(a + o, 4))[0] >= 0:
                bad.append((o, 'thread-local offset'))
    return counts, bad


def demangle(name):
    s = subprocess.run(['c++filt', name], capture_output=True, text=True, check=True).stdout.strip()
    return re.sub(r'\[[0-9a-f]{1,16}\]', '', s)


def write(objdirs):
    t, fam = base.Target(), functions()
    if not (all(a in t.fde for a in fam)):
        raise AssertionError()
    old = json.loads((HERE / 'census.json').read_text())['windows'] if (HERE / 'census.json').exists() else []
    pool0 = (HERE / 'bodies.bin').read_bytes() if old else b''
    keep = {w['start']: (w, pool0[w['offset']:w['offset'] + w['end'] - w['start']]) for w in old}
    hit = occupied()
    wanted = [a for a in fam if a not in keep and not hit(a, t.fde[a])]
    for a, found in sorted(candidates(t, objdirs, wanted).items()):
        typ, comp, dep = fam[a]
        for obj, fn, r in found:
            name = demangle(fn[0])
            if not re.search(r'\b' + typ + r'\b', name):
                print('other type', hex(a), typ, name[:160])
                continue
            counts, bad = operands(t, obj, fn, a)
            if bad:
                print('operand', hex(a), typ, bad[:4])
                continue
            body, n = fn[1], len(fn[1])
            keep[a] = ({'start': a, 'end': a + n, 'type': typ, 'component': comp, **({'dependency': dep} if dep else {}),
                        'symbol': name[:400], 'body_sha256': sha(body),
                        'target_body_sha256': sha(t.read(a, n)), 'raw_equal_bytes': r['raw_equal_bytes'],
                        'operands': dict(sorted(counts.items())), 'relocations': relocations(fn)}, body)
            break
    pool, where, windows = bytearray(), {}, []
    for a in sorted(keep):
        w, body = keep[a]
        if body not in where:
            where[body] = len(pool)
            pool += body
        windows.append({**w, 'offset': where[body]})
    doc = {'target_sha256': base.SHA, 'crate': CRATE, 'windows_total': len(windows),
           'bytes_total': sum(w['end'] - w['start'] for w in windows),
           'raw_equal_bytes': sum(w['raw_equal_bytes'] for w in windows), 'unique_bodies': len(where), 'windows': windows}
    (HERE / 'bodies.bin').write_bytes(pool)
    (HERE / 'census.json').write_text(json.dumps(doc, separators=(',', ':')) + '\n')
    print(doc['windows_total'], 'windows', doc['bytes_total'], 'bytes', doc['raw_equal_bytes'], 'raw-equal', len(keep) - len(old), 'new')


def occupied(all_windows=False):
    iv = sorted((w['start'], w['end']) for w in byte_progress.load_registry(ROOT)['windows']
                if all_windows or not w['id'].startswith(PREFIX))
    starts, ends = [x for x, _ in iv], list(itertools.accumulate((y for _, y in iv), max))

    def hit(a, e):
        """does any window overlap [a, e)? windows are sorted by start; ends holds the running maximum"""
        i = bisect.bisect_left(starts, e)
        return i > 0 and ends[i - 1] > a
    return hit


def register():
    doc = json.loads((HERE / 'census.json').read_text())
    rel, path = HERE.relative_to(ROOT).as_posix(), ROOT / 'research/byte-windows.json'
    rows = [{'id': f"{PREFIX}{w['start']:x}", 'label': f"{w['symbol'][:180]} (0x{w['start']:x})", 'component': w['component'],
             **({'dependency': w['dependency']} if 'dependency' in w else {}),
             'target': 'node115', 'start': w['start'], 'end': w['end'], 'target_body_sha256': w['target_body_sha256'],
             'source': {'path': rel + '/bodies.bin', 'encoding': 'binary', 'offset': w['offset'],
                        'length': w['end'] - w['start'], 'body_sha256': w['body_sha256']},
             'source_kind': SOURCE_KIND, 'boundary_basis': 'Complete #115 .eh_frame FDE and post-ThinLTO STT_FUNC of equal length',
             'evidence': rel + '/census.json',
             'relocations': {'path': rel + '/census.json', 'pointer': ['windows', i, 'relocations']}}
            for i, w in enumerate(doc['windows'])]

    def dump(p, v):
        p.write_text(json.dumps(v, separators=(',', ':')) + '\n', encoding='utf-8')
    dump(ROOT / SHARD, {'schema_version': 1, 'windows': rows})
    index = json.loads(path.read_text())
    index['shards'] = sorted({*index['shards'], SHARD})
    for name in ('bodies.bin', 'census.json'):
        index['evidence_sha256'][f'{rel}/{name}'] = sha((HERE / name).read_bytes())
    index['evidence_sha256'] = dict(sorted(index['evidence_sha256'].items()))
    dump(path, index)
    print('registered', SHARD, len(rows), 'windows')


def verify(objdirs):
    t, fam = base.Target(), functions()
    doc, pool = json.loads((HERE / 'census.json').read_text()), (HERE / 'bodies.bin').read_bytes()
    fresh = candidates(t, objdirs, [w['start'] for w in doc['windows']]) if objdirs else None
    last = 0
    for w in doc['windows']:
        a, e = w['start'], w['end']
        if not (t.fde.get(a) == e and a >= last and fam[a] == (w['type'], w['component'], w.get('dependency', ''))):
            raise AssertionError(hex(a))
        last = e
        body, target = pool[w['offset']:w['offset'] + e - a], t.read(a, e - a)
        if not (sha(body) == w['body_sha256'] and sha(target) == w['target_body_sha256']):
            raise AssertionError(hex(a))
        r = byte_progress.compare(body, target, w['relocations'])
        if not (r['relocation_qualified'] and r['raw_equal_bytes'] == w['raw_equal_bytes']):
            raise AssertionError(hex(a))
        masked = {x['offset'] + i for x in w['relocations'] for i in range(-3 if 'relaxation' in x else 0, 4)}
        i = next(i for i in range(len(body)) if i not in masked)
        if not (not byte_progress.compare(body[:i] + bytes([body[i] ^ 1]) + body[i + 1:], target, w['relocations'])['relocation_qualified']):
            raise AssertionError(hex(a))
        if fresh is not None:
            if not (any(sha(f[1]) == w['body_sha256'] and not operands(t, o, f, a)[1] for o, f, _ in fresh.get(a, ()))):
                raise AssertionError('rebuild does not reproduce ' + hex(a))
    if not (len(doc['windows']) == doc['windows_total']):
        raise AssertionError()
    print('verified', doc['windows_total'], 'windows', doc['bytes_total'], 'bytes', doc['raw_equal_bytes'], 'raw-equal',
          'against fresh objects' if objdirs else '')


if __name__ == '__main__':
    p = argparse.ArgumentParser()
    p.add_argument('--write', metavar='OBJDIRS')
    p.add_argument('--register', action='store_true')
    p.add_argument('--verify', nargs='?', const='', metavar='OBJDIRS')
    a = p.parse_args()
    if a.write:
        write(a.write)
    if a.register:
        register()
    if a.verify is not None:
        verify(a.verify)
