#!/usr/bin/env python3
"""Compare rebuilt serde decoders of 31 named node types with their #115 unwind ranges.

census.py --write LABEL=OBJDIR ...     compare the objects of each build, write bodies.bin and census.json
census.py --add LABEL=OBJDIR ...       the same, but keep the windows already in census.json (one build on disk at a time)
census.py --register                   write this packet's byte-window shard
census.py --verify [LABEL=OBJDIR ...]  recheck the saved packet (optionally against fresh objects)

Only the functions listed in types.tsv are considered. The object reader, the target reader and the operand check come
from RE-010-alt-trading-state-json-decoders/census.py; this script adds the list of addresses, the two harnesses and
the initial-exec to local-exec thread-local relaxation.
"""
import bisect, collections, glob, hashlib, importlib.util, json, re, struct, sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = next(p for p in HERE.parents if (p / 'tools/byte_progress.py').is_file())
spec = importlib.util.spec_from_file_location('census_base', HERE.parent / 'RE-010-alt-trading-state-json-decoders/census.py')
base = importlib.util.module_from_spec(spec)
spec.loader.exec_module(base)
byte_progress = base.byte_progress
PREFIX = 'alt-state-type-'
SHARD = 'research/byte-windows/alt-state-type-decoders.json'
KINDS = base.PC + base.GOT + (22,)


def types():
    """{function start: (type, component, dependency, strings the decoder must refer to)}"""
    out = {}
    for line in (HERE / 'types.tsv').read_text(encoding="utf-8").splitlines()[1:]:
        name, component, dependency, strings, addresses = line.split('\t')
        for a in addresses.split():
            out[int(a, 16)] = (name, component, None if dependency == '-' else dependency, strings.split('|'))
    return out


def rows_for(fn):
    out = []
    for o, k, s, a in fn[2]:
        row = {'offset': o, 'type': k, 'addend': a}
        if k == 22:
            row['relaxation'] = 'gottpoff-ie-le'
        out.append(row)
    return out


def objects(objdir):
    return [Path(p) for p in sorted(glob.glob(f'{objdir}/*.rcgu.o.rcgu.o'))
            if re.search(r'/(\w+\.)?\w*(state_decode|evm_decode|node_artifacts|serde_json)\w*-', p)]


def candidates(t, objdir, wanted):
    """Every (function, target start) pair of equal length whose bytes are equal outside the recorded fields."""
    seen = {}
    size = collections.defaultdict(list)
    for a in wanted:
        size[t.fde[a] - a].append(a)
    for p in objects(objdir):
        obj = base.Obj(p)
        for fn in obj.funcs:
            if len(fn[1]) not in size or any(k not in KINDS for _, k, _, _ in fn[2]):
                continue
            for a in size[len(fn[1])]:
                try:
                    r = byte_progress.compare(fn[1], t.read(a, len(fn[1])), rows_for(fn))
                except Exception:              # a thread-local access that is not the named rewrite
                    continue
                if r['relocation_qualified']:
                    seen.setdefault(a, []).append((obj, fn, r))
    return seen


def operands(t, obj, fn, start):
    plain = (fn[0], fn[1], [x for x in fn[2] if x[1] != 22], fn[3], fn[4])
    counts, bad, text = base.operand_check(t, obj, plain, start)
    n = len(fn[2]) - len(plain[2])
    if n:
        counts['thread-local'] += n
    return counts, bad, text + base.helper_texts(t, plain, start) + near_strings(t, fn, start)


def near_strings(t, fn, start):
    """Text of every read-only operand and of every `&str` the target's relocated-data operands point to."""
    ro, out = t.sec['.rodata'], []
    for o, k, _, a in fn[2]:
        if k not in base.PC:
            continue
        dest = start + o + struct.unpack('<i', t.read(start + o, 4))[0] - a if a < -4 else start + o + 4 + struct.unpack('<i', t.read(start + o, 4))[0]
        if dest in t.rel:
            dest = t.rel[dest]
        if ro[0] <= dest < ro[0] + ro[2] - 80:
            out.append(t.read(dest, 80))
    return out


def occupied():
    iv = sorted((w['start'], w['end']) for w in byte_progress.load_registry(ROOT)['windows'] if not w['id'].startswith(PREFIX))
    starts = [a for a, _ in iv]
    return lambda a, e: any(y > a for _, y in iv[max(0, bisect.bisect_left(starts, e) - 2):bisect.bisect_left(starts, e)])


def sha(b):
    return hashlib.sha256(b).hexdigest()


def write(builds, keep=False):
    t, wanted, hit = base.Target(), types(), occupied()
    best, rejected = {}, collections.Counter()
    old, old_pool = {'builds': [], 'windows': []}, b''
    if keep and (HERE / 'census.json').is_file():
        old, old_pool = json.loads((HERE / 'census.json').read_text(encoding="utf-8")), (HERE / 'bodies.bin').read_bytes()
    kept = {w['start']: w for w in old['windows']}
    for label, objdir in builds:
        for a, found in candidates(t, objdir, wanted).items():
            if a in best or a in kept:
                continue
            name, component, dependency, strings = wanted[a]
            for obj, fn, r in found:
                counts, bad, text = operands(t, obj, fn, a)
                symbol = base.demangle([fn[0]])[0]
                own = re.search(r'\b' + name + r' as serde_core::de::Deserialize>', symbol)
                if bad or not own or not any(s.encode() in x for s in strings for x in text):
                    rejected[f'{a:x} {bad[:2]} {bool(own)}'] += 1
                    continue
                best[a] = (label, symbol, fn, r, counts)
                break
    pool, windows, where = bytearray(), [], {}
    for a in sorted({*best, *kept}):
        if a in kept and hit(a, t.fde[a]):
            rejected['already registered'] += 1
            continue
        if a in kept:
            w = kept[a]
            body = old_pool[w['offset']:w['offset'] + w['end'] - a]
            if body not in where:
                where[body] = len(pool)
                pool += body
            windows.append({**w, 'offset': where[body]})
            continue
        label, symbol, fn, r, counts = best[a]
        if hit(a, t.fde[a]):
            rejected['already registered'] += 1
            continue
        body, target = fn[1], t.read(a, len(fn[1]))
        if body not in where:
            where[body] = len(pool)
            pool += body
        windows.append({'start': a, 'end': t.fde[a], 'type': wanted[a][0], 'component': wanted[a][1], 'dependency': wanted[a][2],
                        'build': label, 'symbol': symbol[:400], 'offset': where[body], 'body_sha256': sha(body),
                        'target_body_sha256': sha(target), 'raw_equal_bytes': r['raw_equal_bytes'],
                        'operands': dict(sorted(counts.items())), 'relocations': rows_for(fn)})
    (HERE / 'bodies.bin').write_bytes(pool)
    total = sum(w['end'] - w['start'] for w in windows)
    doc = {'target_sha256': base.SHA, 'builds': list(dict.fromkeys(old['builds'] + [x for x, _ in builds])), 'windows_total': len(windows), 'bytes_total': total,
           'raw_equal_bytes': sum(w['raw_equal_bytes'] for w in windows), 'unique_bodies': len(where), 'windows': windows}
    (HERE / 'census.json').write_text(json.dumps(doc, separators=(',', ':')) + '\n', encoding="utf-8")
    by = collections.defaultdict(list)
    for w in windows:
        by[w['type']].append(w)
    for name in dict.fromkeys(v[0] for v in wanted.values()):
        want = [a for a, v in wanted.items() if v[0] == name]
        ws = by[name]
        print(f"{name}: {len(ws)}/{len(want)} functions, {sum(w['end'] - w['start'] for w in ws)}/{sum(t.fde[a] - a for a in want)} bytes")
    print('windows', len(windows), 'bytes', total, 'raw-equal', doc['raw_equal_bytes'], 'bodies', len(where), dict(rejected))


def register():
    doc = json.loads((HERE / 'census.json').read_text(encoding="utf-8"))
    rel = HERE.relative_to(ROOT).as_posix()
    index_path = ROOT / 'research/byte-windows.json'
    index = json.loads(index_path.read_text(encoding="utf-8"))
    rows = []
    for i, w in enumerate(doc['windows']):
        row = {'id': f"{PREFIX}{w['start']:x}", 'label': f"{w['symbol'][:180]} (0x{w['start']:x})", 'component': w['component']}
        if w['dependency']:
            row['dependency'] = w['dependency']
        row.update(target='node115', start=w['start'], end=w['end'], target_body_sha256=w['target_body_sha256'],
                   source={'path': rel + '/bodies.bin', 'encoding': 'binary', 'offset': w['offset'],
                           'length': w['end'] - w['start'], 'body_sha256': w['body_sha256']},
                   source_kind='published-crate rebuild' if w['dependency'] else 'first-party clean-room rebuild',
                   boundary_basis='Complete #115 .eh_frame FDE and post-ThinLTO STT_FUNC of equal length',
                   evidence=rel + '/census.json',
                   relocations={'path': rel + '/census.json', 'pointer': ['windows', i, 'relocations']})
        rows.append(row)
    dump = lambda path, v: path.write_text(json.dumps(v, separators=(',', ':')) + '\n', encoding='utf-8')
    dump(ROOT / SHARD, {'schema_version': 1, 'windows': rows})
    index['shards'] = sorted({*index['shards'], SHARD})
    for name in ('bodies.bin', 'census.json'):
        index['evidence_sha256'][f'{rel}/{name}'] = sha((HERE / name).read_bytes())
    index['evidence_sha256'] = dict(sorted(index['evidence_sha256'].items()))
    dump(index_path, index)
    print('registered', SHARD, len(rows), 'windows')


def verify(builds):
    t, wanted = base.Target(), types()
    doc = json.loads((HERE / 'census.json').read_text(encoding="utf-8"))
    pool = (HERE / 'bodies.bin').read_bytes()
    last = 0
    for w in doc['windows']:
        a, e = w['start'], w['end']
        assert t.fde.get(a) == e and a >= last and wanted[a][:2] == (w['type'], w['component']), hex(a)
        last = e
        body, target = pool[w['offset']:w['offset'] + e - a], t.read(a, e - a)
        assert sha(body) == w['body_sha256'] and sha(target) == w['target_body_sha256'], hex(a)
        r = byte_progress.compare(body, target, w['relocations'])
        assert r['relocation_qualified'] and r['raw_equal_bytes'] == w['raw_equal_bytes'], hex(a)
        masked = {x['offset'] + i for x in w['relocations'] for i in range(-3 if x['type'] == 22 else 0, 4)}
        i = next(i for i in range(len(body)) if i not in masked)
        flipped = body[:i] + bytes([body[i] ^ 1]) + body[i + 1:]
        assert not byte_progress.compare(flipped, target, w['relocations'])['relocation_qualified'], hex(a)
    assert len(doc['windows']) == doc['windows_total'] and sum(w['end'] - w['start'] for w in doc['windows']) == doc['bytes_total']
    for label, objdir in builds:
        fresh = candidates(t, objdir, wanted)
        mine = [w for w in doc['windows'] if w['build'] == label]
        for w in mine:
            assert any(sha(f[1]) == w['body_sha256'] and not operands(t, o, f, w['start'])[1] for o, f, _ in fresh.get(w['start'], ())), \
                f"build {label} does not reproduce {w['start']:#x}"
        print('rebuilt', label, len(mine), 'windows')
    print('verified', doc['windows_total'], 'windows', doc['bytes_total'], 'bytes', doc['raw_equal_bytes'], 'raw-equal')


if __name__ == '__main__':
    mode, rest = sys.argv[1], [x.split('=', 1) for x in sys.argv[2:]]
    {'--write': write, '--add': lambda b: write(b, True), '--verify': verify, '--register': lambda _: register()}[mode](rest)
