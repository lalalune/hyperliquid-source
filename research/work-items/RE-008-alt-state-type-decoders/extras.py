#!/usr/bin/env python3
"""#115 functions the same harness builds reproduce outside the 31 named types (separate unit of this packet).

extras.py --add LABEL=OBJDIR ...      compare one build against every unregistered #115 function; keep earlier windows
extras.py --register                  write the extras shard
extras.py --verify [LABEL=OBJDIR ...] recheck extras.json and extras.bin (optionally against fresh objects)

The objects, the comparison and the operand check are those of census.py. A window is kept only if the compiled
function and the #115 function have the same length, are equal outside the recorded relocation fields, and every
relocated operand passes the operand check. Attribution:

- a `Deserialize` body of a type written in a harness needs the type's name in the operand texts and an owner
  listed in OWNER (otherwise it is left out);
- code of the standard library (core::, alloc::, std::) is `foundation` with dependency rust-core, rust-alloc or rust-std;
- code of serde, serde_json, rmp-serde and the serde impls of tuples, Vec, VecDeque and Option is `foundation`
  with dependency vendored-crates;
- generic library code needs 128 bytes or more.

The type named in a library window's label is the type of our build. Copies of one body with other callees in the
target are kept, as the owner decision of 2026-12-17 allows; the name of a library window therefore says what our
build instantiated, not what the target's copy reads.
"""
import bisect, collections, hashlib, importlib.util, json, re, sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
spec = importlib.util.spec_from_file_location('census', HERE / 'census.py')
C = importlib.util.module_from_spec(spec)
spec.loader.exec_module(C)
base, byte_progress, ROOT = C.base, C.byte_progress, C.ROOT
PREFIX = 'alt-state-extra-'
SHARD = 'research/byte-windows/alt-state-type-extras.json'
OWNER = {v[0]: v[1] for v in C.types().values()}
OWNER.update({'ReceiptWire': 'evm', 'EvmBlock': 'evm', 'ReadPrecompileResult': 'evm', 'ReadPrecompileInput': 'evm',
              'L1ToEvmNativeTokenTransfer': 'evm', 'LogUnflattenDeserializer': 'evm', 'TransactionSigned': 'evm',
              'SettleOutcomeArgs': 'action-wire', 'SettleQuestionArgs': 'action-wire', 'RegisterTemplateGroupArgs': 'action-wire',
              'OutcomeDeployOperation': 'action-wire', 'RegisterTokensAndQuestionArgs': 'action-wire',
              'UnvalidatedTemplateInstance': 'action-wire'})
LIBRARY_MIN = 128


def occupied():
    iv = [(w['start'], w['end']) for w in byte_progress.load_registry(ROOT)['windows'] if not w['id'].startswith(PREFIX)]
    iv = sorted(iv + [(w['start'], w['end']) for w in json.loads((HERE / 'census.json').read_text())['windows']])  # the first unit
    starts = [a for a, _ in iv]
    return lambda a, e: any(y > a for _, y in iv[max(0, bisect.bisect_left(starts, e) - 3):bisect.bisect_left(starts, e)])


def attribution(symbol, text, size):
    """(component, dependency) or None"""
    m = re.match(r'^<*(?:&mut )?(?:alt_\w+|node_artifacts)::(?:\w+::)*(\w+)(?:<[^>]*>)? as serde_core::de::Deserialize>', symbol)
    if m:
        name = m[1]
        if name in OWNER and any(name.encode() in x for x in text):
            return OWNER[name], None
        return None
    if size < LIBRARY_MIN:
        return None
    head = re.sub(r'^[<&]*(mut )?', '', symbol)
    # serde's impls for standard types (`<Option<T> as Deserialize>`, `<PhantomData<T> as DeserializeSeed>`, tuples)
    serde_impl = re.match(r'(\(_(, _)*\)|(core|alloc|std)::[\w:]+(<.*?>)?) as serde_core::de::', head)
    for prefix, dep in (('core::', 'rust-core'), ('alloc::', 'rust-alloc'), ('std::', 'rust-std')):
        if head.startswith(prefix) and not serde_impl:
            return 'foundation', dep
    if re.match(r'(serde_json|rmp_serde|serde_core|serde|rmp)::', head) or serde_impl:
        # library code that reads one record of a harness: the owner of the record if the target names it
        inner = re.search(r'<+(?:alt_\w+|node_artifacts)::(?:\w+::)*(\w+)(?:<[^>]*>)? as serde_core::de::Deserialize>::deserialize::__Visitor', symbol)
        if inner and inner[1] in OWNER and any(inner[1].encode() in x for x in text):
            return OWNER[inner[1]], 'vendored-crates'
        return 'foundation', 'vendored-crates'
    return None


def add(builds):
    t, hit = base.Target(), occupied()
    old, old_pool = {'builds': [], 'windows': []}, b''
    if (HERE / 'extras.json').is_file():
        old, old_pool = json.loads((HERE / 'extras.json').read_text()), (HERE / 'extras.bin').read_bytes()
    kept = {w['start']: w for w in old['windows']}
    free = {a: None for a, e in t.fde.items() if a not in kept and e - a >= 96 and not hit(a, e)}
    best, rejected = {}, collections.Counter()
    for label, objdir in builds:
        for a, found in sorted(C.candidates(t, objdir, free).items()):
            if a in best:
                continue
            for obj, fn, r in found:
                counts, bad, text = C.operands(t, obj, fn, a)
                symbol = base.demangle([fn[0]])[0]
                who = None if bad else attribution(symbol, text, len(fn[1]))
                if who is None:
                    rejected['operands' if bad else 'attribution'] += 1
                    continue
                best[a] = (label, symbol, fn, r, counts, who)
                break
    pool, windows, where = bytearray(), [], {}
    for a in sorted({*best, *kept}):
        if hit(a, t.fde[a]):
            rejected['already registered'] += 1
            continue
        if a in kept:
            w = kept[a]
            body = old_pool[w['offset']:w['offset'] + w['end'] - a]
        else:
            label, symbol, fn, r, counts, (component, dependency) = best[a]
            body = fn[1]
            w = {'start': a, 'end': t.fde[a], 'component': component, 'dependency': dependency, 'build': label,
                 'symbol': symbol[:400], 'body_sha256': C.sha(body), 'target_body_sha256': C.sha(t.read(a, len(body))),
                 'raw_equal_bytes': r['raw_equal_bytes'], 'operands': dict(sorted(counts.items())), 'relocations': C.rows_for(fn)}
        if body not in where:
            where[body] = len(pool)
            pool += body
        windows.append({**w, 'offset': where[body]})
    (HERE / 'extras.bin').write_bytes(pool)
    total = sum(w['end'] - w['start'] for w in windows)
    doc = {'target_sha256': base.SHA, 'builds': list(dict.fromkeys(old['builds'] + [x for x, _ in builds])), 'windows_total': len(windows),
           'bytes_total': total, 'raw_equal_bytes': sum(w['raw_equal_bytes'] for w in windows), 'unique_bodies': len(where), 'windows': windows}
    (HERE / 'extras.json').write_text(json.dumps(doc, separators=(',', ':')) + '\n')
    by = collections.Counter((w['component'], w['dependency']) for w in windows)
    print('windows', len(windows), 'bytes', total, 'raw-equal', doc['raw_equal_bytes'], 'bodies', len(where), dict(rejected))
    for k, n in sorted(by.items(), key=str):
        print(' ', k, n, sum(w['end'] - w['start'] for w in windows if (w['component'], w['dependency']) == k))


def register():
    doc = json.loads((HERE / 'extras.json').read_text())
    rel = HERE.relative_to(ROOT).as_posix()
    rows = []
    for i, w in enumerate(doc['windows']):
        row = {'id': f"{PREFIX}{w['start']:x}", 'label': f"{w['symbol'][:180]} (0x{w['start']:x})", 'component': w['component']}
        if w['dependency']:
            row['dependency'] = w['dependency']
        row.update(target='node115', start=w['start'], end=w['end'], target_body_sha256=w['target_body_sha256'],
                   source={'path': rel + '/extras.bin', 'encoding': 'binary', 'offset': w['offset'],
                           'length': w['end'] - w['start'], 'body_sha256': w['body_sha256']},
                   source_kind='published-crate rebuild' if w['dependency'] else 'first-party clean-room rebuild',
                   boundary_basis='Complete #115 .eh_frame FDE and post-ThinLTO STT_FUNC of equal length',
                   evidence=rel + '/extras.json',
                   relocations={'path': rel + '/extras.json', 'pointer': ['windows', i, 'relocations']})
        rows.append(row)
    (ROOT / SHARD).write_text(json.dumps({'schema_version': 1, 'windows': rows}, separators=(',', ':')) + '\n', encoding='utf-8')
    print('registered', SHARD, len(rows), 'windows; add the shard and the sha256 of extras.json and extras.bin to research/byte-windows.json')


def verify(builds):
    t = base.Target()
    doc = json.loads((HERE / 'extras.json').read_text())
    pool = (HERE / 'extras.bin').read_bytes()
    last = 0
    for w in doc['windows']:
        a, e = w['start'], w['end']
        assert t.fde.get(a) == e and a >= last, hex(a)
        last = e
        body, target = pool[w['offset']:w['offset'] + e - a], t.read(a, e - a)
        assert C.sha(body) == w['body_sha256'] and C.sha(target) == w['target_body_sha256'], hex(a)
        r = byte_progress.compare(body, target, w['relocations'])
        assert r['relocation_qualified'] and r['raw_equal_bytes'] == w['raw_equal_bytes'], hex(a)
        masked = {x['offset'] + i for x in w['relocations'] for i in range(-3 if x['type'] == 22 else 0, 4)}
        i = next(i for i in range(len(body)) if i not in masked)
        flipped = body[:i] + bytes([body[i] ^ 1]) + body[i + 1:]
        assert not byte_progress.compare(flipped, target, w['relocations'])['relocation_qualified'], hex(a)
    assert len(doc['windows']) == doc['windows_total'] and sum(w['end'] - w['start'] for w in doc['windows']) == doc['bytes_total']
    for label, objdir in builds:
        mine = [w for w in doc['windows'] if w['build'] == label]
        fresh = C.candidates(t, objdir, {w['start']: None for w in mine})
        for w in mine:
            assert any(C.sha(f[1]) == w['body_sha256'] and not C.operands(t, o, f, w['start'])[1] for o, f, _ in fresh.get(w['start'], ())), \
                f"build {label} does not reproduce {w['start']:#x}"
        print('rebuilt', label, len(mine), 'windows')
    print('verified', doc['windows_total'], 'windows', doc['bytes_total'], 'bytes', doc['raw_equal_bytes'], 'raw-equal')


if __name__ == '__main__':
    mode, rest = sys.argv[1], [x.split('=', 1) for x in sys.argv[2:]]
    {'--add': add, '--verify': verify, '--register': lambda _: register()}[mode](rest)
