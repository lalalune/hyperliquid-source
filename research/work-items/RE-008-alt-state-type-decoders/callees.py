#!/usr/bin/env python3
"""Callees of matched callers: #115 functions identified through a call site of a rebuilt function that equals its
#115 counterpart (third unit of this packet).

callees.py --add LABEL=OBJDIR ...      pair callees of one build; keep earlier records
callees.py --register                  write the callee shard
callees.py --verify [LABEL=OBJDIR ...] recheck callees.json and callees.bin (optionally against fresh objects)

A caller is a compiled function of a census.py build that has the length of a #115 function, is equal to it outside
its recorded relocation fields, and passes census.py's operand check. For every `call rel32` of the caller whose
relocation names a function of the same build, the #115 destination of the call at the same offset is paired with
that function. Only destinations listed in lane-c.txt that no other window covers are kept.

The pairing identifies the generic instance (reader, visitor and payload type of our build) that the #115 call site
reaches. It does not say that our payload type has the node's layout. When the two extents are equal the bodies are
compared offset-aligned with the callee's own relocations; otherwise the window is an extent mismatch, which the
registry records without any byte metric.
"""
import bisect, collections, json, re, struct, subprocess, sys
import importlib.util
from pathlib import Path

HERE = Path(__file__).resolve().parent
spec = importlib.util.spec_from_file_location('census', HERE / 'census.py')
C = importlib.util.module_from_spec(spec)
spec.loader.exec_module(C)
spec = importlib.util.spec_from_file_location('extras', HERE / 'extras.py')
X = importlib.util.module_from_spec(spec)
spec.loader.exec_module(X)
base, byte_progress, ROOT = C.base, C.byte_progress, C.ROOT
PREFIX = 'alt-state-callee-'
SHARD = 'research/byte-windows/alt-state-type-callees.json'
OWNER = dict(X.OWNER)
# SpotUserState is l1/src/spot_clearinghouse/user_state.rs (fp-risk names SpotUserState::balance there); the
# perpetual UserState is read by the same clearinghouse code. CStaking is staking; Exchange is exchange.
OWNER.update({'SpotUserState': 'risk', 'PerpUserState': 'risk', 'CStaking': 'staking', 'Exchange': 'exchange'})
TYPE = r'(?:alt_\w+|fam_a_decode|node_artifacts)::(?:\w+::)*(\w+)(?:<[^>]*>)? as serde_core::de::Deserialize>::deserialize::__Visitor'


def occupied():
    """windows of every registered shard except this unit's own (read without the evidence checks of
    byte_progress.load_registry, so that a sparse checkout without the other packets also works)"""
    index = json.loads((ROOT / 'research/byte-windows.json').read_text())
    iv = []
    for shard in index['shards']:
        if shard != SHARD:
            p = ROOT / shard
            text = p.read_text() if p.is_file() else subprocess.run(['git', 'show', f'HEAD:{shard}'], cwd=ROOT, check=True,
                                                                     capture_output=True, text=True).stdout
            iv += [(w['start'], w['end']) for w in json.loads(text)['windows'] if 'start' in w]
    iv.sort()
    starts = [a for a, _ in iv]
    return lambda a, e: any(y > a for _, y in iv[max(0, bisect.bisect_left(starts, e) - 3):bisect.bisect_left(starts, e)])


def lane():
    return {int(x.split()[0], 16) for x in (HERE / 'lane-c.txt').read_text().splitlines() if x.strip()}


def attribution(symbol):
    """(type, component, dependency) or None"""
    head = re.sub(r'^[<&]*(mut )?', '', symbol)
    library = re.match(r'(serde_json|rmp_serde|serde_core|serde)::', head)
    m = re.search(TYPE, symbol)
    if not m:
        # library code without a harness type (`<serde_json::value::Value as Deserialize>`): serde_json's own code
        return ('-', 'foundation', 'vendored-crates') if library and not re.search(r'alt_\w+::|fam_a_decode::|node_artifacts::', symbol) else None
    if m[1] not in OWNER:
        return None
    return m[1], OWNER[m[1]], 'vendored-crates' if library else None


def calling(t, want):
    """{#115 function start: length} of every function with a `call rel32` to an address in want"""
    va, off, size, _ = t.sec['.text']
    text = t.raw[off:off + size]
    out = {}
    for m in re.finditer(b'\xe8', text):
        i = m.start()
        if i + 5 <= len(text) and va + i + 5 + struct.unpack_from('<i', text, i + 1)[0] in want:
            k = bisect.bisect_right(t.starts, va + i) - 1
            if k >= 0 and va + i < t.fde[t.starts[k]]:
                out[t.starts[k]] = t.fde[t.starts[k]] - t.starts[k]
    return out


def callers(t, objdir, want):
    """[(obj, fn, #115 start)] for every compiled function equal to a #115 function that calls an address in want"""
    bylen = collections.defaultdict(list)
    for a, n in calling(t, want).items():
        bylen[n].append(a)
    out = []
    for p in C.objects(objdir):
        obj = base.Obj(p)
        for fn in obj.funcs:
            n = len(fn[1])
            if n not in bylen or any(k not in C.KINDS for _, k, _, _ in fn[2]):
                continue
            for a in bylen[n]:
                try:
                    r = byte_progress.compare(fn[1], t.read(a, n), C.rows_for(fn))
                except Exception:
                    continue
                if r['relocation_qualified'] and not C.operands(t, obj, fn, a)[1]:
                    out.append((obj, fn, a))
    return out


def callee(obj, fn, off, sym, addend):
    """the compiled function a call relocation names, or None"""
    i = sym['st_shndx']
    if not isinstance(i, int):
        return None
    at = sym['st_value'] + (addend + 4 if sym['st_info']['type'] == 'STT_SECTION' else 0)
    return next((g for g in obj.funcs if g[3] == i and g[4] == at), None)


def pairs(t, objdir, want):
    found = {}
    for obj, fn, a in callers(t, objdir, want):
        for off, kind, sym, addend in fn[2]:
            if kind != 4 or off < 1 or fn[1][off - 1] != 0xe8:
                continue
            dest = a + off + 4 + struct.unpack('<i', t.read(a + off, 4))[0]
            if dest not in want or dest in found:
                continue
            g = callee(obj, fn, off, sym, addend)
            if g is not None:
                found[dest] = (obj, fn, a, off, g)
    return found


def add(builds):
    t, hit, want = base.Target(), occupied(), lane()
    old, old_pool = {'builds': [], 'windows': []}, b''
    if (HERE / 'callees.json').is_file():
        old, old_pool = json.loads((HERE / 'callees.json').read_text()), (HERE / 'callees.bin').read_bytes()
    kept = {w['start']: w for w in old['windows']}
    free = {a for a in want if a in t.fde and a not in kept and not hit(a, t.fde[a])}
    best, rejected = {}, collections.Counter()
    for label, objdir in builds:
        for a, (obj, fn, ca, off, g) in sorted(pairs(t, objdir, free - set(best)).items()):
            symbol, caller_symbol = base.demangle([g[0], fn[0]])[:2]
            who = attribution(symbol)
            if who is None:
                rejected['attribution'] += 1
                print('  no owner', hex(a), symbol[:160])
                continue
            best[a] = (label, symbol, caller_symbol, obj, fn, ca, off, g, who)
    pool, windows, where = bytearray(), [], {}

    def put(body):
        if body not in where:
            where[body] = len(pool)
            pool.extend(body)
        return where[body]

    for a in sorted({*best, *kept}):
        if hit(a, t.fde[a]):
            rejected['already registered'] += 1
            continue
        if a in kept:
            w = dict(kept[a])
            w['offset'] = put(old_pool[w['offset']:w['offset'] + w['length']])
            w['caller_offset'] = put(old_pool[w['caller_offset']:w['caller_offset'] + w['caller_end'] - w['caller']])
            windows.append(w)
            continue
        label, symbol, caller_symbol, obj, fn, ca, off, g, (name, component, dependency) = best[a]
        body, target = g[1], t.read(a, t.fde[a] - a)
        w = {'start': a, 'end': t.fde[a], 'type': name, 'component': component, 'dependency': dependency, 'build': label,
             'symbol': symbol[:400], 'length': len(body), 'body_sha256': C.sha(body), 'target_body_sha256': C.sha(target),
             'caller': ca, 'caller_end': t.fde[ca], 'call_offset': off, 'caller_symbol': caller_symbol[:400],
             'caller_body_sha256': C.sha(fn[1]), 'caller_relocations': C.rows_for(fn)}
        if len(body) == len(target):
            w['relocations'] = C.rows_for(g)
            w['raw_equal_bytes'] = byte_progress.compare(body, target, w['relocations'])['raw_equal_bytes']
        w['offset'] = put(body)
        w['caller_offset'] = put(fn[1])
        windows.append(w)
    (HERE / 'callees.bin').write_bytes(bytes(pool))
    doc = {'target_sha256': base.SHA, 'builds': list(dict.fromkeys(old['builds'] + [x for x, _ in builds])),
           'windows_total': len(windows), 'bytes_total': sum(w['end'] - w['start'] for w in windows),
           'aligned_windows': sum('relocations' in w for w in windows), 'windows': windows}
    (HERE / 'callees.json').write_text(json.dumps(doc, separators=(',', ':')) + '\n')
    print('windows', len(windows), 'bytes', doc['bytes_total'], 'aligned', doc['aligned_windows'], dict(rejected))
    for w in windows:
        print(f"  {w['start']:#x} {w['end'] - w['start']} rebuilt {w['length']} {w['component']}/{w['dependency']} {w['build']} via {w['caller']:#x}+{w['call_offset']:#x}")


def register():
    doc = json.loads((HERE / 'callees.json').read_text())
    rel = HERE.relative_to(ROOT).as_posix()
    rows = []
    for i, w in enumerate(doc['windows']):
        row = {'id': f"{PREFIX}{w['start']:x}",
               'label': f"{w['symbol'][:160]}, reached from the matched caller 0x{w['caller']:x}+0x{w['call_offset']:x} (0x{w['start']:x})",
               'component': w['component']}
        if w['dependency']:
            row['dependency'] = w['dependency']
        row.update(target='node115', start=w['start'], end=w['end'], target_body_sha256=w['target_body_sha256'],
                   source={'path': rel + '/callees.bin', 'encoding': 'binary', 'offset': w['offset'],
                           'length': w['length'], 'body_sha256': w['body_sha256']},
                   source_kind='published-crate rebuild' if w['dependency'] else 'first-party clean-room rebuild',
                   boundary_basis='Complete #115 .eh_frame FDE; post-ThinLTO STT_FUNC named by the call relocation of a matched caller',
                   evidence=rel + '/callees.json')
        if 'relocations' in w:
            row['relocations'] = {'path': rel + '/callees.json', 'pointer': ['windows', i, 'relocations']}
        else:
            row['comparison_mode'] = 'extent-mismatch'
        rows.append(row)
    (ROOT / SHARD).write_text(json.dumps({'schema_version': 1, 'windows': rows}, separators=(',', ':')) + '\n', encoding='utf-8')
    print('registered', SHARD, len(rows), 'windows; add the shard and the sha256 of callees.json and callees.bin to research/byte-windows.json')


def verify(builds):
    t, want = base.Target(), lane()
    doc = json.loads((HERE / 'callees.json').read_text())
    pool = (HERE / 'callees.bin').read_bytes()
    last = 0
    for w in doc['windows']:
        a, e = w['start'], w['end']
        assert t.fde.get(a) == e and a >= last and a in want, hex(a)
        last = e
        body, target = pool[w['offset']:w['offset'] + w['length']], t.read(a, e - a)
        assert C.sha(body) == w['body_sha256'] and C.sha(target) == w['target_body_sha256'], hex(a)
        ca, ce, off = w['caller'], w['caller_end'], w['call_offset']
        cbody = pool[w['caller_offset']:w['caller_offset'] + ce - ca]
        assert t.fde.get(ca) == ce and C.sha(cbody) == w['caller_body_sha256'], hex(a)
        assert byte_progress.compare(cbody, t.read(ca, ce - ca), w['caller_relocations'])['relocation_qualified'], hex(a)
        masked = {x['offset'] + i for x in w['caller_relocations'] for i in range(-3 if x['type'] == 22 else 0, 4)}
        i = next(i for i in range(len(cbody)) if i not in masked)          # corruption control
        flipped = cbody[:i] + bytes([cbody[i] ^ 1]) + cbody[i + 1:]
        assert not byte_progress.compare(flipped, t.read(ca, ce - ca), w['caller_relocations'])['relocation_qualified'], hex(a)
        assert any(x['offset'] == off and x['type'] == 4 for x in w['caller_relocations']) and cbody[off - 1] == 0xe8, hex(a)
        assert ca + off + 4 + struct.unpack('<i', t.read(ca + off, 4))[0] == a, hex(a)
        assert attribution(w['symbol']) == (w['type'], w['component'], w['dependency']), hex(a)
        if 'relocations' in w:
            assert len(body) == e - a
            assert byte_progress.compare(body, target, w['relocations'])['raw_equal_bytes'] == w['raw_equal_bytes'], hex(a)
        else:
            assert len(body) != e - a, hex(a)
    assert len(doc['windows']) == doc['windows_total'] and sum(w['end'] - w['start'] for w in doc['windows']) == doc['bytes_total']
    for label, objdir in builds:
        mine = [w for w in doc['windows'] if w['build'] == label]
        fresh = pairs(t, objdir, {w['start'] for w in mine})
        for w in mine:
            obj, fn, ca, off, g = fresh[w['start']]
            assert C.sha(g[1]) == w['body_sha256'] and C.sha(fn[1]) == w['caller_body_sha256'], f"build {label} does not reproduce {w['start']:#x}"
        print('rebuilt', label, len(mine), 'windows')
    print('verified', doc['windows_total'], 'windows', doc['bytes_total'], 'bytes', doc['aligned_windows'], 'aligned')


if __name__ == '__main__':
    mode, rest = sys.argv[1], [x.split('=', 1) for x in sys.argv[2:]]
    {'--add': add, '--verify': verify, '--register': lambda _: register()}[mode](rest)
