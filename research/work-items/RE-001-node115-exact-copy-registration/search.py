"""RE-001 #11355: unregistered node #115 functions whose body equals a registered window's body.

  --search          scan every .text FDE against the registry without this packet's own windows
  --remaining       the same scan against the whole registry: what is still unregistered
  --register GROUP  write GROUP.json and its registry shard from the last --search ('strict' or 'differing')
  --place GROUP     place the registered copies again after a change to owners.py
  --withheld        status of the RE-010 rule_h_withheld entries in the last --search
  --fill GROUP      fill the operand fields of the registered copies (see placed()) without a new search
  --check GROUP     recompute every record of GROUP.json from the ELF and the pinned compiled sources

A candidate is a complete .text FDE that overlaps no aligned registered window and has the size and masked
bytes (rel32 and RIP-relative disp32 fields zeroed) of a relocation-qualified, complete-FDE window.
It is 'strict' when every field also reaches an equivalent referent (equiv.py), else 'differing'.
The compiled source body of the registered window is reused. Outside operand fields nothing changes; a field
whose copy referent is the source window's own referent is filled from the source window's linked operand
(placed()). No byte is taken from the candidate.
"""
from bisect import bisect_left
from collections import Counter, defaultdict
import hashlib
import json
from pathlib import Path
import re
import struct
import sys

from equiv import DEPTH, HERE, ROOT, SHA, Compare, Image
from owners import NAMED as OWN_NAMED, REVIEWED, Owners, recorded_moves  # noqa: E402
from byte_progress import compare, load_registry

REL = HERE.relative_to(ROOT).as_posix()
REG = ROOT / 'research/byte-windows.json'
# Copies whose own differing referent names them: a string that only one Rust function prints.
NAMED = {0x41d5000: ('<core::array::TryFromSliceError as core::fmt::Display>::fmt; its own differing referent 0x457780 '
                     'is the string "could not convert slice to array" (the twin prints "RefCell already mutably borrowed")'),
         0x16d44c0: ('anyhow object_ref::<hyper::error::Error> 0x16d44c0 (slot 1 of ErrorVTable 0x640a500; its dyn Error vtable 0x640a088 carries the registered '
                     'hyper::error::Error Debug/Display methods; RE-002-i11389-anyhow-errorvtable-types)'),
         0x16d44d0: ('anyhow object_ref::<http::error::Error> 0x16d44d0 (slot 1 of ErrorVTable 0x640a530; its dyn Error vtable 0x640a100 carries the registered '
                     'http::error::Error Debug/Display methods; RE-002-i11389-anyhow-errorvtable-types)'),
         0x16d44f0: ('anyhow object_ref::<url::parser::ParseError> 0x16d44f0 (slot 1 of ErrorVTable 0x640a560; its dyn Error vtable 0x640a1f0 carries the registered '
                     'url::parser::ParseError Debug/Display methods; RE-002-i11389-anyhow-errorvtable-types)'),
         0x3c43780: "l1::spot_meta::SpotInfo rmp Serialize through another rmp writer instance (field and newtype strings tokens, SideMap, deploy_time, Time equal the source's; RE-004-i3908-rmp-dcopy-types)",
         0x5a27f30: "l1::spot_meta::SpotInfo rmp Serialize through another rmp writer instance (field and newtype strings tokens, SideMap, deploy_time, Time equal the source's; RE-004-i3908-rmp-dcopy-types)",
         0x44a5da0: "l1::perp_meta::PerpAssetInfo rmp Serialize through another rmp writer instance (field and newtype strings szDecimals, name, marginTableId, marginMode equal the source's; RE-004-i3908-rmp-dcopy-types)",
         0x537f8a0: "l1::perp_meta::PerpAssetInfo rmp Serialize through another rmp writer instance (field and newtype strings szDecimals, name, marginTableId, marginMode equal the source's; RE-004-i3908-rmp-dcopy-types)",
         0x5a268c0: "l1::perp_meta::PerpMeta rmp Serialize through another rmp writer instance (field and newtype strings universe, pdi, marginTableIdToMarginTable, collateralToken, collateralTokenName equal the source's; RE-004-i3908-rmp-dcopy-types)",
         0x5b68120: 'SpotClearinghouse::evm_transfer_escrows L1Map field serializer, CGU3 instance (loads the same key string as the source; called by the SpotClearinghouse writer 0x5aefeb0; RE-004-i3908-rmp-dcopy-types)',
         0x5b683d0: 'SpotClearinghouse::token_to_pending_evm_contract L1Map field serializer, CGU3 instance (loads the same key string as the source; called by the SpotClearinghouse writer 0x5aefeb0; RE-004-i3908-rmp-dcopy-types)'}
PREFIX = {'strict': 'node115-xcopy-', 'differing': 'node115-dcopy-'}
SHARDS = {'strict': 'research/byte-windows/exact-copies.json',
          'differing': 'research/byte-windows/exact-copies-differing-callees.json'}
KIND = {'strict': 'compiled body of the source window, reused for an exact copy (equivalent callees and data)',
        'differing': 'compiled body of the source window, reused for a copy whose callees or data differ'}
FILLED = ('; operand fields that reach the source window\'s own referent are filled from that window\'s linked '
          'operand in #115 (placed-operand method)')
PLACED = {'strict': 'placed-strict.bin', 'differing': 'placed-differing.bin'}
# Copies whose window, compiled source and byte counts another packet freezes in its own checks. They keep the
# compiled body until that packet accepts the filled one.
FROZEN = {0x5afb3b0: 'RE-004-node115-qty-aggregate-ratio', 0x54c8980: 'RE-004-i3908-b16-token-flag-maps',
          0x5a00b00: 'RE-004-i3908-b5-prices-at-precision', 0x5a00cc0: 'RE-004-i3908-b5-prices-at-precision',
          0x55debb0: 'RE-004-node115-wei-two-leg-settle', 0x5bd0470: 'tests/test_collections_peer_relocations_115.py',
          0x4529a30: 'tests/test_collections_peer_relocations_115.py'}


def own_ids():
    """Ids of the windows this packet registered: those in its two shards, whatever other packets call theirs.

    Another packet may register a copy under the same id prefix (RE-001-node115-i11355-a does)."""
    paths = [ROOT / s for s in SHARDS.values()]
    # Key on identity + ctime as well as mtime: a shard rewritten with
    # its mtime restored (cp -p, rsync -t, archive extract) must not
    # keep serving the previous registration ids from cache.
    key = tuple((st.st_ino, st.st_size, st.st_mtime_ns, st.st_ctime_ns)
                if p.exists() and (st := p.stat()) else None for p in paths)
    if own_ids.cache[0] != key:
        own_ids.cache = key, {w['id'] for p in paths if p.exists() for w in json.loads(p.read_text())['windows']}
    return own_ids.cache[1]


own_ids.cache = None, set()


def pinned(r):
    """Sort key that puts the FROZEN records first, by address, and keeps the search order of the others.

    Those packets point at their record by its index in GROUP.json, so the index must not move on a rerun."""
    return (0, r['start']) if r['start'] in FROZEN else (1, 0)


def settled(old, rows, kept=()):
    """rows at the index they had in old, new ones after them.

    A packet that replaces a copy archives its row, which names the record by index and the filled body by offset. So no
    record moves: one that is no longer a live copy of this group stays where it was, marked 'replaced', without a window.
    A record in kept (see refreshed()) stays live and as it was, because the archived row reads it. That holds even if the
    search now lists the function in the other group or not at all: dropping it would drop the other packet's window."""
    new, out = {r['start']: r for r in rows}, []
    for r in old:
        now = new.pop(r['start'], None)
        out.append(r if r['start'] in kept else {**r, 'replaced': True} if now is None else now)
    return out + list(new.values())


def live(rows):
    return [r for r in rows if not r.get('replaced')]


def recorded(group):
    path = HERE / f'{group}.json'
    return json.loads(path.read_text())['records'] if path.exists() else []


REUSED = re.compile(r'twin|duplicate|\bcop(?:y|ies)\b|reused|xcopy|dcopy', re.I)
COMPARED = ('offset', 'width', 'kind', 'type', 'addend', 'relaxation', 'tls_offset')
MIN = 12
CANDIDATES = ROOT / 'work/exact-copy-candidates.json'
STATS = ('bytes', 'raw_equal_bytes', 'relocation_bytes', 'non_relocation_bytes', 'equal_non_relocation_bytes',
         'raw_equal', 'relocation_qualified')


def sha(b):
    return hashlib.sha256(b).hexdigest()


class Sources:
    def __init__(self):
        self.blobs, self.docs = {}, {}

    def body(self, w, gone=False):
        """The source body of a window or record; None if it may be gone and its file has other bytes there now."""
        s = w['source']
        if gone and not (ROOT / s['path']).exists():
            return None
        if s['path'] not in self.blobs:
            b = (ROOT / s['path']).read_bytes()
            self.blobs[s['path']] = bytes.fromhex(b.decode('ascii')) if s['encoding'] == 'hex' else b
        o = s.get('offset', 0)
        length = s['length'] if 'length' in s else w['end'] - w['start']
        b = self.blobs[s['path']][o:o + length]
        if gone and sha(b) != s['body_sha256']:
            return None
        if not (sha(b) == s['body_sha256']):
            raise AssertionError(w['id'])
        return b

    def relocations(self, w):
        ref = w.get('relocations')
        if not ref:
            return []
        if ref['path'] not in self.docs:
            self.docs[ref['path']] = json.loads((ROOT / ref['path']).read_text())
        v = self.docs[ref['path']]
        for k in ref['pointer']:
            v = v[k]
        return [v] if isinstance(v, dict) else v


def fields(im, start, rows):
    """Source relocation rows plus the decoded operand fields they do not cover.

    Extra rows are fields the source window's packet had already filled for that window's own address.
    """
    # Keep what byte_progress.compare reads; notes such as a resolved address belong to the source window.
    out = [{k: r[k] for k in COMPARED if k in r} for r in rows]
    used = set()
    for r in rows:
        lo, hi = (r['offset'] - 4, r['offset'] + 12) if 'relaxation' in r else (r['offset'], r['offset'] + 4)
        used.update(range(lo, hi))
    n = im.frames[start] - start
    body = im.read(start, n)
    for o, kind, dst, _ in im.refs(start)[1]:
        if used.isdisjoint(range(o, o + 4)):
            disp = struct.unpack_from('<i', body, o)[0]
            got = kind == 'd' and (im.section(dst) or {}).get('name') == '.got'
            out.append({'offset': o, 'kind': 4 if kind == 'c' else 9 if got else 2, 'width': 4,
                        'addend': start + o + disp - dst, 'filled_in_source': True})
    return sorted(out, key=lambda r: r['offset'])


def qualifies(src, im, start, rows):
    t = im.read(start, im.frames[start] - start)
    try:
        c = compare(src, t, rows)
    except ValueError as e:
        return None, str(e)
    if not c['relocation_qualified']:
        return None, 'source body differs outside operand fields'
    return c, None


def placed(im, r, body):
    """The compiled body with each operand field filled whose copy referent is the source window's own referent.

    The value is the source window's operand as linked in #115 (the twin, not the copy): moved by the distance
    between the two windows when both name the same address, unchanged when both name the same offset inside their
    own function. Fields whose referents differ, equivalent or not, and relaxed fields keep the compiled bytes.
    Returns the body and the offsets of the fields that changed."""
    a, s, n = r['twin_start'], r['start'], r['end'] - r['start']
    twin = im.read(a, n)
    rows = {x['offset']: x for x in r['relocations']}
    out, filled = bytearray(body), []
    for o, _, x, y in r['referents']:
        if x == y:
            v = struct.unpack_from('<i', twin, o)[0] + a - s
        elif a <= x < im.frames[a] and x - a == y - s:
            v = struct.unpack_from('<i', twin, o)[0]
        else:
            continue
        row = rows.get(o)
        # Only a recorded four-byte field without an instruction rewrite is filled.
        if row is None or 'relaxation' in row or row.get('width', 4) != 4 or row.get('kind', row.get('type')) not in (2, 4, 9, 41, 42):
            continue
        f = struct.pack('<i', v)
        if out[o:o + 4] != f:
            out[o:o + 4] = f
            filled.append(o)
    return bytes(out), filled


def fill(group, rows, im, kept):
    """Point each record whose body placed() changes at its filled body in PLACED[group]; recount its bytes.

    A record whose window another packet refreshed in place (kept) stays as it was, because the row that packet archived
    names its body and relocations. One that another packet freezes (FROZEN) keeps the compiled body.
    PLACED[group] only grows, so an archived row finds its body at the offset it recorded."""
    so, path = Sources(), HERE / PLACED[group]
    blob = bytearray(path.read_bytes() if path.exists() else b'')
    rel = f'{REL}/{PLACED[group]}'
    for r in live(rows):
        if r['start'] in kept:
            continue
        compiled = r.pop('compiled_source', None) or r['source']
        r.pop('filled_fields', None)
        n = r['end'] - r['start']
        body, filled = placed(im, r, so.body({'id': hex(r['start']), 'source': compiled, 'start': r['start'], 'end': r['end']}))
        if r['start'] in FROZEN:
            body, filled = so.body({'id': hex(r['start']), 'source': compiled, 'start': r['start'], 'end': r['end']}), []
        target = im.read(r['start'], n)
        if not (all(body[o:o + 4] == target[o:o + 4] for o in filled)):
            raise AssertionError(hex(r['start']))
        source = compiled
        if filled:
            offset = blob.find(body)
            if offset < 0:
                offset = len(blob)
                blob += body
            source = {'path': rel, 'encoding': 'binary', 'offset': offset, 'length': n, 'body_sha256': sha(body)}
            r['compiled_source'], r['filled_fields'] = compiled, filled
        r['source'], r['source_offset'], r['source_body_sha256'] = source, source.get('offset', 0), source['body_sha256']
        c = compare(body, target, r['relocations'])
        if not (c['relocation_qualified']):
            raise AssertionError(hex(r['start']))
        r.update({k: c[k] for k in STATS})
    path.write_bytes(bytes(blob))


def search(whole):
    im, so = Image(), Sources()
    cmp = Compare(im)
    windows = [w for w in load_registry(ROOT)['windows'] if w['target'] == 'node115'
               and (whole or w['id'] not in own_ids())]
    # An extent-mismatch window holds no aligned bytes, so a copy of a matched body may replace it.
    mismatch = {w['start']: w['id'] for w in windows if w.get('comparison_mode') == 'extent-mismatch'}
    spans = sorted((w['start'], w['end']) for w in windows if w['start'] not in mismatch)
    starts = [a for a, _ in spans]

    def covered(s, e):
        i = bisect_left(starts, e)
        return i > 0 and spans[i - 1][1] > s

    free = defaultdict(list)
    for s, e in im.frames.items():
        if e - s >= MIN and not covered(s, e):
            free[e - s].append(s)
    peers = defaultdict(list)
    for w in windows:
        n = w['end'] - w['start']
        if n in free and im.frames.get(w['start']) == w['end'] and w.get('comparison_mode', 'offset-aligned') == 'offset-aligned':
            peers[n].append(w)
    strict, differing, rejected = [], [], []
    for n in sorted(free, reverse=True):
        if not peers[n]:
            continue
        by_key = defaultdict(list)
        for w in peers[n]:
            r = im.refs(w['start'])
            by_key[r[0], tuple(x[:2] for x in r[1])].append(w)
        for s in sorted(free[n]):
            r = im.refs(s)
            hits = by_key.get((r[0], tuple(x[:2] for x in r[1])))
            if not hits:
                continue
            ok, why = [], Counter()
            for w in hits:
                src, rows = so.body(w), fields(im, w['start'], so.relocations(w))
                c, err = qualifies(src, im, w['start'], rows)
                if c is None:
                    why['registered twin: ' + err] += 1
                    continue
                c, err = qualifies(src, im, s, rows)
                if c is None:
                    why['copy: ' + err] += 1
                    continue
                ok.append((w, cmp.same(w['start'], s), c, rows))
            if not ok:
                rejected.append({'start': s, 'end': s + n, 'twins': sorted(w['id'] for w in hits)[:4], 'reasons': sorted(why)})
                continue
            # Equivalent referents first, then an original build over a reused one, then the most equal
            # bytes, then the nearest window.
            def rank(x):
                w, diff, c, _ = x
                return (diff is not None, reused(w), -c['raw_equal_bytes'], abs(w['start'] - s), w['start'])
            w, diff, c, rows = min(ok, key=rank)
            row = describe(im, hits, w, s, c, rows)
            if s in mismatch:
                row['replaces_mismatch'] = mismatch[s]
            if diff is None:
                strict.append(row)
            else:
                row['difference'] = diff[2]
                row['differing_fields'] = differences(im, cmp, w['start'], s)
                differing.append(row)
    doc = {'target_sha256': SHA, 'registry_windows': len(windows), 'unregistered_fdes': sum(map(len, free.values())),
           'strict': strict, 'differing': differing, 'rejected': rejected}
    (ROOT / 'work').mkdir(exist_ok=True)
    if not whole:
        CANDIDATES.write_text(json.dumps(doc) + '\n')
    for k in ('strict', 'differing', 'rejected'):
        print(k, len(doc[k]), sum(r['end'] - r['start'] for r in doc[k]))
    print('registry windows', len(windows), 'unregistered FDEs of at least', MIN, 'bytes', doc['unregistered_fdes'])


def reused(w):
    return any(REUSED.search(str(w.get(k, ''))) is not None for k in ('id', 'label', 'source_kind'))


def differences(im, cmp, a, b):
    """Every field whose referent is not equivalent: [field offset, source referent, copy referent]."""
    out = []
    for (o, k, x, size), (_, _, y, _) in zip(im.refs(a)[1], im.refs(b)[1]):
        if cmp.field(a, b, k, x, y, size):
            out.append([o, x, y])
    return out


def describe(im, hits, w, s, c, rows):
    n = w['end'] - w['start']
    origin = w
    if reused(w):
        olds = [h for h in hits if h['source']['body_sha256'] == w['source']['body_sha256'] and not reused(h)]
        if olds:
            origin = min(olds, key=lambda h: h['start'])
    return {'start': s, 'end': s + n, 'twin': w['id'], 'twin_start': w['start'], 'origin': origin['id'],
            'origin_start': origin['start'], 'origin_reused': reused(origin), 'twin_label': w['label'],
            'component': w['component'], **{k: w[k] for k in ('dependency', 'dependency_identity') if k in w},
            'source': {**origin['source'], 'length': n}, 'source_kind': origin.get('source_kind', ''),
            'source_offset': origin['source'].get('offset', 0), 'source_body_sha256': origin['source']['body_sha256'],
            'target_body_sha256': sha(im.read(s, n)), **{k: c[k] for k in STATS},
            'relocations': rows,
            'referents': [[o, k, x, y] for (o, k, x, _), (_, _, y, _) in zip(im.refs(w['start'])[1], im.refs(s)[1])]}


def typed(r):
    if r['owner_rule'] != 'own-name' or r['owner_evidence']['kind'] == 'twin-dependency':
        return 'Concrete type not established'
    e = r['owner_evidence']
    if e['kind'] == 'newtype':
        return f"Loads the newtype name {e['name']!r}"
    if e['kind'] == 'decoded-variants':
        return f"Decodes the unit enum {e['name']}"
    return f"Debug of a fieldless enum whose first variant name is {e['name']!r}"


def label(r, group):
    own = '' if r['owner_rule'] in ('inherited', 'dependency') else f". Owner from this copy's own {r['owner_rule']}"
    if r['owner_rule'] == 'recorded-move':
        own = '. Owner from the reviewed move in RE-001-node115-function-owners'
    origin = '' if r['origin'] == r['twin'] else f", compiled body from {r['origin']}"
    if group == 'strict':
        return (f"exact copy of {r['twin']} ({r['twin_start']:#x}){origin}; every callee and data referent is "
                f"equivalent{own}. Source window: {r['twin_label'][:160]}")
    diff = r['differing_fields']
    named = ', '.join(f'+{o:#x} {x:#x}->{y:#x}' for o, x, y in diff[:8])
    more = f' and {len(diff) - 8} more' if len(diff) > 8 else ''
    if r['start'] in NAMED:
        return (f"{NAMED[r['start']]}. Same compiled body as {r['twin']} ({r['twin_start']:#x}){origin}, but {len(diff)} of "
                f"{len(r['referents'])} callee/data referents differ: {named}{more}{own}")
    return (f"same compiled body as {r['twin']} ({r['twin_start']:#x}){origin}, but {len(diff)} of "
            f"{len(r['referents'])} callee/data referents differ: {named}{more}{own}. {typed(r)}")


def taken_by_others(own=None):
    """free(record): no window overlaps the record any more, apart from those in own (default: both shards of this packet)."""
    own = own_ids() if own is None else own
    taken = [(w['start'], w['end']) for w in load_registry(ROOT)['windows'] if w['target'] == 'node115'
             and w['id'] not in own and w.get('comparison_mode') != 'extent-mismatch']
    taken.sort()
    starts = [a for a, _ in taken]

    def free(r):
        i = bisect_left(starts, r['end'])
        return i == 0 or taken[i - 1][1] <= r['start']
    return free


def refreshed(group):
    """Live windows of GROUP that another packet refreshed in place (its own evidence, same id): kept as they are."""
    rel = f'{REL}/{group}.json'
    return {w['start']: w for w in json.loads((ROOT / SHARDS[group]).read_text())['windows'] if w['evidence'] != rel}


def write(group, out, kept):
    """Write GROUP.json and its shard from out['records']; a window in kept replaces the record's own."""
    path = HERE / f'{group}.json'
    path.write_text(json.dumps(out, separators=(',', ':')) + '\n')
    rel = f'{REL}/{group}.json'
    windows = []
    for i, r in enumerate(out['records']):
        if r.get('replaced'):
            continue
        w = kept.get(r['start'])
        if w is not None and (w['end'], w['target_body_sha256']) == (r['end'], r['target_body_sha256']):
            windows.append(w)
            continue
        windows.append({
            'id': f"{PREFIX[group]}{r['start']:x}", 'label': label(r, group), 'component': r['component'],
            **{k: r[k] for k in ('dependency', 'dependency_identity') if k in r}, 'target': 'node115',
            'start': r['start'], 'end': r['end'], 'target_body_sha256': r['target_body_sha256'], 'source': r['source'],
            'source_kind': KIND[group] + (FILLED if 'filled_fields' in r else ''),
            'boundary_basis': 'Complete .eh_frame .text FDE; the source window compiled body compares relocation-qualified',
            'evidence': rel, 'relocations': {'path': rel, 'pointer': ['records', i, 'relocations']}})
    (ROOT / SHARDS[group]).write_text(
        json.dumps({'schema_version': 1, 'windows': windows}, separators=(',', ':'), ensure_ascii=False) + '\n')
    return path, rel


def refill(group):
    """--fill: fill the operand fields of the registered records; drop records another packet has registered since."""
    doc = json.loads((HERE / f'{group}.json').read_text())
    shard = {w['id']: w for w in json.loads((ROOT / SHARDS[group]).read_text())['windows']}
    # A copy that changed group has its window in the other shard, so only the windows of this group are its own here.
    free = taken_by_others(shard)
    kept = refreshed(group)
    rows = [{k: v for k, v in r.items() if k != 'replaced'} for r in doc['records'] if free(r)]
    # The fill changes sources only: a kept record is the live window of its id, or is registered again when its
    # window was dropped although no other window covers the function.
    for r in rows:
        w = shard.get(f"{PREFIX[group]}{r['start']:x}")
        if w is None:
            print('registered again, no other window covers it:', hex(r['start']), hex(r['end']))
            continue
        if r['start'] in kept:
            print('kept as refreshed in place by', w['evidence'], hex(r['start']))
            continue
        if not ((w['start'], w['end'], w['component'], w['label']) == (r['start'], r['end'], r['component'], label(r, group))):
            raise AssertionError(hex(r['start']))
    doc['registered_elsewhere_since_search'] = sorted(set(doc['registered_elsewhere_since_search'])
                                                      | {r['start'] for r in doc['records'] if not free(r)})
    rows = settled(doc['records'], rows)
    fill(group, rows, Image(), kept)
    doc['records'], doc['summary'] = rows, totals(rows)
    path, rel = write(group, doc, kept)
    reg = json.loads(REG.read_text())
    reg['evidence_sha256'][rel] = sha(path.read_bytes())
    reg['evidence_sha256'][f'{REL}/{PLACED[group]}'] = sha((HERE / PLACED[group]).read_bytes())
    REG.write_text(json.dumps(reg, separators=(',', ':'), ensure_ascii=False) + '\n')
    print(group, {k: doc['summary'][k] for k in ('windows', 'bytes', 'raw_equal_bytes', 'raw_equal_windows')},
          'filled windows', sum('filled_fields' in r for r in live(rows)), 'fields', sum(len(r.get('filled_fields', ())) for r in live(rows)))


def register(group):
    doc = json.loads(CANDIDATES.read_text())
    # Other packets register windows all the time: drop what they took since the search.
    free = taken_by_others()
    # A copy that another packet refreshed in place stays in its group, even if the search now lists it in this one.
    other = refreshed(next(g for g in SHARDS if g != group))
    rows = sorted((r for r in doc[group] if free(r) and r['start'] not in other), key=pinned)
    windows = [w for w in load_registry(ROOT)['windows'] if w['target'] == 'node115'
               and w['id'] not in own_ids()]
    im = Image()
    owners = Owners(im, windows, [r['start'] for r in rows])
    for r in rows:
        r['twin_owner'] = [r['component'], r.get('dependency')]
        r['component'], dependency, r['owner_rule'], r['owner_evidence'] = owners.place(r)
        if dependency:
            r['dependency'] = dependency
    kept = refreshed(group)
    rows = settled(recorded(group), rows, kept)
    fill(group, rows, im, kept)
    rejected = doc['rejected'] if group == 'strict' else []
    out = {'schema_version': 1, 'work_item': 'RE-001', 'issue': 11355, 'target_sha256': SHA, 'group': group,
           'depth': DEPTH, 'registry_windows_at_search': doc['registry_windows'],
           'registered_elsewhere_since_search': [r['start'] for r in doc[group] if not free(r)],
           'summary': totals(rows), 'records': rows, 'rejected': rejected}
    path, rel = write(group, out, kept)
    reg = json.loads(REG.read_text())
    gone = {r['replaces_mismatch'] for r in live(rows) if 'replaces_mismatch' in r}
    if not (all(w['id'] not in gone for s in reg['shards'] if s != SHARDS[group]
               for w in json.loads((ROOT / s).read_text())['windows'])):
        raise AssertionError('a replaced window lives in a shard')
    reg['windows'] = [w for w in reg['windows'] if w['id'] not in gone]
    if SHARDS[group] not in reg['shards']:
        reg['shards'].append(SHARDS[group])
    reg['evidence_sha256'][rel] = sha(path.read_bytes())
    reg['evidence_sha256'][f'{REL}/{PLACED[group]}'] = sha((HERE / PLACED[group]).read_bytes())
    REG.write_text(json.dumps(reg, separators=(',', ':'), ensure_ascii=False) + '\n')
    print(group, out['summary'], 'replaced mismatch windows', sorted(gone))


def place(group, rules=('enum-names', 'owner-audit', 'own-name', 'recorded-move')):
    """Place the registered copies again after a change to owners.py; matches and byte counts stay as they are.

    Only records that one of rules places, or placed before, change. The others keep the owner of the last
    --register, so a newer registry does not move them silently."""
    path, rel, shard = HERE / f'{group}.json', f'{REL}/{group}.json', ROOT / SHARDS[group]
    doc, reg, out = json.loads(path.read_text()), json.loads(REG.read_text()), json.loads(shard.read_text())
    windows = [w for w in load_registry(ROOT)['windows'] if w['target'] == 'node115'
               and w['id'] not in own_ids()]
    owners = Owners(Image(), windows, [r['start'] for r in live(doc['records'])])
    by_start, kept = {w['start']: w for w in out['windows']}, refreshed(group)
    if not (len(by_start) == len(out['windows'])):
        raise AssertionError()
    for r in doc['records']:
        w = by_start.get(r['start'])
        if w is None or r['start'] in kept:
            continue    # another packet has taken the window since --register, or refreshed it in place
        old = r['component'], r.get('dependency')
        before = r['owner_rule']
        twin = dict(r, component=r['twin_owner'][0])
        twin.pop('dependency', None)
        if r['twin_owner'][1]:
            twin['dependency'] = r['twin_owner'][1]
        if before not in rules and owners.place(twin)[2] not in rules:
            continue
        r['component'], dependency = r['twin_owner']
        r.pop('dependency', None)
        if dependency:
            r['dependency'] = dependency
        r['component'], dependency, r['owner_rule'], r['owner_evidence'] = owners.place(r)
        if dependency:
            r['dependency'] = dependency
        w.pop('dependency', None)
        w.update(component=r['component'], label=label(r, group), **(dict(dependency=dependency) if dependency else dict()))
        if old != (r['component'], dependency):
            print(hex(r['start']), old, '->', (r['component'], dependency), r['owner_rule'])
    doc['summary'] = totals(doc['records'])
    path.write_text(json.dumps(doc, separators=(',', ':')) + '\n')
    shard.write_text(json.dumps(out, separators=(',', ':'), ensure_ascii=False) + '\n')
    reg['evidence_sha256'][rel] = sha(path.read_bytes())
    REG.write_text(json.dumps(reg, separators=(',', ':'), ensure_ascii=False) + '\n')
    print(group, doc['summary']['by_owner_rule'])


WITHHELD = ('RE-010-i3912-direct-action-serializers', 'RE-010-i3912-direct-action-decoders-wave2',
            'RE-010-i3912-action-serializers-rmp0814', 'RE-010-i3912-action-traits-clone-debug')


def withheld():
    """Where each rule_h_withheld entry of the four RE-010 packets stands in the last --search."""
    doc = json.loads(CANDIDATES.read_text())
    state = {r['start']: k for k in ('strict', 'differing', 'rejected') for r in doc[k]}
    known = {w['start']: w['end'] for w in load_registry(ROOT)['windows']
             if w['target'] == 'node115' and w['id'] not in own_ids()}
    seen = {}
    for name in WITHHELD:
        rows = json.loads((ROOT / 'research/work-items' / name / 'records.json').read_text())['rule_h_withheld']
        count = Counter()
        for r in rows:
            s, e = int(r['start'], 16), int(r['end'], 16)
            kind = state.get(s) or ('already registered' if known.get(s) == e else 'no match')
            count[kind] += 1
            seen[s] = kind, e - s
        print(name, len(rows), dict(count))
    for kind in sorted({k for k, _ in seen.values()}):
        sizes = [n for k, n in seen.values() if k == kind]
        print('distinct', kind, len(sizes), sum(sizes))


def totals(rows):
    rows = live(rows)
    by = defaultdict(lambda: [0, 0])
    for r in rows:
        k = r['component'] + ('/' + r['dependency'] if 'dependency' in r else '')
        by[k][0] += 1
        by[k][1] += r['bytes']
    return {'windows': len(rows), 'bytes': sum(r['bytes'] for r in rows),
            'raw_equal_bytes': sum(r['raw_equal_bytes'] for r in rows), 'raw_equal_windows': sum(r['raw_equal'] for r in rows),
            'by_owner_rule': dict(Counter(r['owner_rule'] for r in rows)),
            'moved_from_twin_owner': sum([r['component'], r.get('dependency')] != r['twin_owner'] for r in rows),
            'by_owner': {k: v for k, v in sorted(by.items(), key=lambda x: -x[1][1])}}


def decoded_variants(im, s, count):
    """The first count names of every string table that a function at most two calls below s loads."""
    level, tables = {s}, []
    for _ in range(2):
        level = {x for f in level for _, k, x, _ in im.refs(f)[1] if k == 'c' and x in im.frames}
        for f in sorted(level):
            for _, k, x, _ in im.refs(f)[1]:
                rows = [(im.rel.get(x + 16 * i), im.read(x + 16 * i + 8, 8)) for i in range(count)] if k == 'd' else []
                if rows and all(p and n and 0 < int.from_bytes(n, 'little') < 60 for p, n in rows):
                    names = [im.read(p, int.from_bytes(n, 'little')) for p, n in rows]
                    if all(b and b.isascii() for b in names):
                        tables.append([b.decode() for b in names])
    return tables


def check(group):
    """Returns the number of records and negative controls; raises on the first disagreement."""
    im, so = Image(), Sources()
    cmp = Compare(im)
    doc = json.loads((HERE / f'{group}.json').read_text())
    kept = refreshed(group)
    controls, gone, moves = 0, 0, recorded_moves()
    first = sorted(s for s in FROZEN if s in {r['start'] for r in doc['records']})
    if not ([r['start'] for r in doc['records'][:len(first)]] == first):
        raise AssertionError('the FROZEN records lead, by address')
    for r in doc['records']:
        a, s, n = r['twin_start'], r['start'], r['end'] - r['start']
        at = hex(s)
        if not (im.frames[s] == r['end'] and im.frames[a] - a == n):
            raise AssertionError(at)
        ra, rs = im.refs(a), im.refs(s)
        if not (ra[0] == rs[0]):
            raise AssertionError(at)
        if not (r['referents'] == [[o, k, x, y] for (o, k, x, _), (_, _, y, _) in zip(ra[1], rs[1])]):
            raise AssertionError(at)
        if not ((cmp.same(a, s) is None) == (group == 'strict')):
            raise AssertionError(at)
        if group == 'differing':
            if not (r['differing_fields'] == differences(im, cmp, a, s) != []):
                raise AssertionError(at)
        # Another packet has these functions. Their owner is no longer this packet's claim, and no rerun updates the record.
        past = r.get('replaced', False) or s in kept
        rule = None if past else r['owner_rule']
        if rule == 'vtable':
            if not (all(r['start'] in (im.rel.get(v), *(im.rel.get(v + 24 + 8 * i) for i in range(64)))
                       for v, _, _ in r['owner_evidence'])):
                raise AssertionError(at)
        if rule == 'reviewed':
            component, keys, chain = REVIEWED[s]
            if not ((r['component'], r['owner_evidence']) == (component, {'keys': keys, 'chain': list(chain)})):
                raise AssertionError(at)
            loads = {im.read(x, 1) for _, _, x, _ in im.refs(s)[1]}
            if not (all(k.encode() in loads for k in keys)):
                raise AssertionError(at)
            for callee, caller in zip((s, *chain), chain):
                if not (any(callee in (x, im.rel.get(x)) for _, _, x, _ in im.refs(caller)[1])):
                    raise AssertionError(at)
        if rule == 'own-name':
            component, dependency, kind, name = OWN_NAMED[s]
            if not (r['owner_evidence'] == {'kind': kind, 'name': name} and r['component'] == component):
                raise AssertionError(at)
            if not (r.get('dependency') == dependency):
                raise AssertionError(at)
            data = [x for _, k, x, _ in im.refs(s)[1] if k == 'd']
            if kind == 'newtype':
                if not (any(im.read(x, len(name)) == name.encode() for x in data)):
                    raise AssertionError(at)
            elif kind == 'variants':
                if not (any(im.rel.get(x) and im.read(im.rel[x], len(name)) == name.encode() for x in data)):
                    raise AssertionError(at)
            elif kind == 'decoded-variants':
                if not (name.split(': ')[1].split('/') in decoded_variants(im, s, name.count('/') + 1)):
                    raise AssertionError(at)
            else:
                twin = next(w for w in load_registry(ROOT)['windows'] if w['id'] == r['twin'])
                if not (twin.get('dependency') == name):
                    raise AssertionError(at)
        if s in moves and rule not in (None, 'own-name', 'reviewed'):
            if not ((r['component'], r.get('dependency')) == moves[s]):
                raise AssertionError(at)
        if not (rule != 'recorded-move' or s in moves):
            raise AssertionError(at)
        if rule == 'callers':
            for f, _ in (e for e in r['owner_evidence'] if isinstance(e, list)):
                if not (any(s in (x, im.rel.get(x)) for _, _, x, _ in im.refs(f)[1])):
                    raise AssertionError(at)
        target, filled = im.read(s, n), r.get('filled_fields', [])
        if not (sha(target) == r['target_body_sha256']):
            raise AssertionError(at)
        if not (('compiled_source' in r) == bool(filled)):
            raise AssertionError(at)
        # The packet that compiled a body may have rebuilt its file since. A filled body stays: PLACED[group] only grows.
        body = so.body({**r, 'id': at}, gone=past and not filled)
        compiled = so.body({**r, 'id': at, 'source': r.get('compiled_source', r['source'])}, gone=past)
        gone += compiled is None
        if body is None:
            continue
        if compiled is not None:
            # The filled body is the compiled body plus placed(); a record without fields has nothing left to fill.
            # A window refreshed in place before its record was filled leaves the record with the compiled body.
            plain = s in FROZEN or past and not filled
            if not (((compiled, []) if plain else placed(im, r, compiled)) == (body, filled)):
                raise AssertionError(at)
            if not (all(body[i] == compiled[i] for i in range(n) if not any(o <= i < o + 4 for o in filled))):
                raise AssertionError(at)
        if filled:
            # Control: the source window's operand moved by any other distance misses the copy's field.
            o = filled[0]
            bad = bytearray(body)
            struct.pack_into('<i', bad, o, struct.unpack_from('<i', body, o)[0] + 8)
            if not (compare(bytes(bad), target, r['relocations'])['raw_equal_bytes'] < r['raw_equal_bytes']):
                raise AssertionError(at)
            controls += 1
        c = compare(body, target, r['relocations'])
        if not (c['relocation_qualified'] and all(c[k] == r[k] for k in STATS)):
            raise AssertionError(at)
        if not (compare(body, im.read(a, n), r['relocations'])['relocation_qualified']):
            raise AssertionError(at)
        # Controls: a changed instruction byte is rejected, and so is a field sent four bytes away.
        masked = {o + k for o, _, _, _ in r['referents'] for k in range(4)}
        masked |= {o + k for x in r['relocations'] for o in [x['offset']] for k in range(-4 if 'relaxation' in x else 0, 12 if 'relaxation' in x else 4)}
        probe = next(i for i in range(n) if i not in masked)
        bad = bytearray(target)
        bad[probe] ^= 0xff
        if not (not compare(body, bytes(bad), r['relocations'])['relocation_qualified']):
            raise AssertionError(at)
        controls += 1
        calls = [(x, y) for _, k, x, y in r['referents'] if k == 'c' and y in im.frames]
        if calls:
            if not (cmp.code(calls[0][0], calls[0][1] + 4, DEPTH)):
                raise AssertionError(at)
            controls += 1
    if not (totals(doc['records']) == doc['summary']):
        raise AssertionError()
    count = len(live(doc['records']))
    print(group, 'records', count, 'replaced', len(doc['records']) - count, 'bytes', doc['summary']['bytes'],
          'raw-equal bytes', doc['summary']['raw_equal_bytes'], 'controls rejected', controls)
    print(group, 'refreshed in place', len(kept), '| compiled body no longer in the tree, of these and the replaced', gone)
    return count, controls


if __name__ == '__main__':
    if sys.argv[1:] in (['--search'], ['--remaining']):
        search(sys.argv[1] == '--remaining')
    elif len(sys.argv) == 3 and sys.argv[1] == '--register':
        register(sys.argv[2])
    elif len(sys.argv) == 3 and sys.argv[1] == '--place':
        place(sys.argv[2])
    elif len(sys.argv) == 3 and sys.argv[1] == '--fill':
        refill(sys.argv[2])
    elif len(sys.argv) == 3 and sys.argv[1] == '--check':
        check(sys.argv[2])
    elif sys.argv[1:] == ['--withheld']:
        withheld()
    else:
        sys.exit(__doc__)
