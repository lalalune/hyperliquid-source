"""Split the node #115 raw-equal total into compiler-emitted bytes and reference operands placed later.

Many registry rows were first compared as unlinked compiler output with relocation fields masked, and were
then promoted by a later packet that filled in those fields. `prior_candidate` archives the earlier row.
This script walks every row back to its oldest archived body, repeats the masked comparison with that body
and its own relocation list, and counts which bytes the compiler emitted and which are relocation fields.

Static only: reads the registry, the pinned source excerpts and the #115 bytes. Run from the repository root.
    python3 research/work-items/RE-001-i3929-raw-equal-basis/basis.py [--write]
"""
import collections, csv, hashlib, json, struct, sys
from pathlib import Path
sys.path.insert(0, 'tools')
import byte_progress

HERE = Path('research/work-items/RE-001-i3929-raw-equal-basis')
SHA = 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
TEXT_DELTA, TEXT_BYTES = 0x1000, 83719936  # .text VA minus file offset; .text size
files, docs = {}, {}


def data(path):
    if path not in files: files[path] = Path(path).read_bytes()
    return files[path]


def at(path, pointer):
    if path not in docs: docs[path] = json.loads(data(path))
    v = docs[path]
    for k in pointer: v = v[k]
    return v


def body(row, size):
    s = row['source']; raw = data(s['path'])
    if s.get('encoding') == 'hex': raw = bytes.fromhex(raw.decode('ascii'))
    b = s.get('offset', 0); raw = raw[b:b + s.get('length', size)]
    return raw if hashlib.sha256(raw).hexdigest() == s['body_sha256'] else None


def archived(row):
    """The next older row. Some archives store only the fields that changed."""
    old = row['prior_candidate']
    if 'pointer' in old and 'source' not in old: old = at(old['path'], old['pointer'])
    base = {k: v for k, v in row.items() if k not in ('prior_candidate', 'relocations', 'comparison_mode')}
    return {**base, **old}


def fields(row):
    r = row.get('relocations')
    if isinstance(r, dict): r = at(r['path'], r['pointer'])
    return r or []


def classify(row, target):
    """(class, oldest comparable body's comparison, number of placements undone)"""
    size, chain = len(target), [row]
    while 'prior_candidate' in chain[-1]:
        old = archived(chain[-1])
        if (old['start'], old['end']) != (row['start'], row['end']): break
        chain.append(old)
    if len(chain) == 1: return 'never placed', None, 0
    try:
        old = chain[-1]
        if old.get('comparison_mode') == 'extent-mismatch': return 'replaced another extent', None, len(chain) - 1
        src = body(old, size)
        if src is None or len(src) != size: return 'archive not replayable', None, len(chain) - 1
        res = byte_progress.compare(src, target, fields(old))
    except (KeyError, IndexError, TypeError, ValueError, OSError):
        return 'archive not replayable', None, len(chain) - 1
    if not res['relocation_qualified']: return 'earlier body differed', res, len(chain) - 1
    return 'placed later', res, len(chain) - 1


def main():
    node = data('artifacts/node/115/hl-node'); assert hashlib.sha256(node).hexdigest() == SHA
    rows = [w for w in byte_progress.load_registry('.')['windows']
            if w['target'] == 'node115' and w.get('comparison_mode') != 'extent-mismatch']
    groups = {k: collections.defaultdict(collections.Counter) for k in ('all', 'first-party', 'dependency')}
    packets = collections.defaultdict(collections.Counter); control = 0
    shared = collections.defaultdict(list)
    for w in rows:
        target = node[w['start'] - TEXT_DELTA:w['end'] - TEXT_DELTA]
        assert hashlib.sha256(target).hexdigest() == w['target_body_sha256'], w['id']
        now = byte_progress.compare(body(w, len(target)), target, fields(w))
        kind, old, depth = classify(w, target)
        ref = old if kind == 'placed later' else now
        add = {'windows': 1, 'bytes': now['bytes'], 'raw equal bytes': now['raw_equal_bytes'],
               'raw equal windows': now['raw_equal'],
               'compiler bytes': ref['equal_non_relocation_bytes'],
               'relocation field bytes': ref['relocation_bytes'],
               'raw equal before placement': ref['raw_equal_bytes'],
               'raw equal windows before placement': ref['raw_equal']}
        for g in ('all', 'dependency' if 'dependency' in w else 'first-party'): groups[g][kind].update(add)
        src = _oldest(w) if kind == 'placed later' else w
        if kind in ('placed later', 'never placed') and (kind == 'placed later' or fields(w)):
            s, where = src['source'], []
            for x in fields(src):
                o = x['offset']; where.append(int.from_bytes(target[o:o + 4], 'little', signed=True) + w['start'] + o - x['addend'])
            shared[(s['path'], s.get('offset', 0), s['body_sha256'])].append((tuple(where), len(target), 'dependency' not in w, w['id']))
        if kind == 'placed later':
            p = packets[w['evidence'].split('/')[2]]; p.update(add)
            if control < 500:  # control: a flipped non-relocation byte must be rejected by the replay
                masks = {x['offset'] + k for x in fields(_oldest(w)) for k in range(4)}
                i = next(i for i in range(len(target)) if i not in masks)
                bad = bytearray(target); bad[i] ^= 0x80
                try: ok = byte_progress.compare(body(_oldest(w), len(target)), bytes(bad), fields(_oldest(w)))['relocation_qualified']
                except Exception: ok = False
                assert not ok, w['id']; control += 1
    out = {'schema_version': 1, 'target_sha256': SHA, 'captured_binary_executed': False, 'groups': {}, 'packets': {}}
    for g, kinds in groups.items():
        total = collections.Counter()
        for c in kinds.values(): total.update(c)
        out['groups'][g] = {'total': dict(total), **{k: dict(c) for k, c in sorted(kinds.items())}}
    # Two separate signals for a reused body, against the most common destination vector:
    # - a site reaches FDEs of different length: differently compiled code. This can still be one function that ThinLTO
    #   optimised differently in two codegen units, so it proves nothing about the source.
    # - a site reads .rodata objects whose first byte differs: another constant, so another source. Jump tables are
    #   excluded, because their entries depend on the address. Equal first bytes prove nothing: a lower bound.
    with open('work/index/node-115-fde.tsv') as f:
        length = {int(x['start_va'], 16): int(x['end_va'], 16) - int(x['start_va'], 16) for x in csv.DictReader(f, delimiter='\t')}
    shoff = int.from_bytes(node[40:48], 'little'); heads = [struct.unpack_from('<IIQQQQIIQQ', node, shoff + 64 * i) for i in range(int.from_bytes(node[60:62], 'little'))]
    names = heads[int.from_bytes(node[62:64], 'little')][4]
    ro, = [(h[3], h[3] + h[5], h[4]) for h in heads if node[names + h[0]:names + h[0] + 8] == b'.rodata\0']
    span = {w['id']: (w['start'], w['end']) for w in rows}

    def constant(a, b, name, main_name):
        if a == b or not (ro[0] <= a < ro[1] - 4 and ro[0] <= b < ro[1] - 4): return False
        for va, owner in ((a, name), (b, main_name)):
            o = va - ro[0] + ro[2]; lo, hi = span[owner]
            if lo <= va + int.from_bytes(node[o:o + 4], 'little', signed=True) < hi: return False  # jump table of this window
        return node[a - ro[0] + ro[2]] != node[b - ro[0] + ro[2]]
    by_packet = collections.defaultdict(collections.Counter); evidence = {w['id']: w['evidence'].split('/')[2] for w in rows}
    reuse = {g: collections.Counter() for g in ('all', 'first-party', 'dependency')}
    for uses in shared.values():
        vectors = collections.Counter(u[0] for u in uses); main_vector = vectors.most_common(1)[0][0]
        main_name = next(u[3] for u in uses if u[0] == main_vector)
        for v, n, first, name in uses:
            other = any(a in length and b in length and length[a] != length[b] for a, b in zip(v, main_vector))
            literal = any(constant(a, b, name, main_name) for a, b in zip(v, main_vector))
            if literal and first: by_packet[evidence[name]].update({'windows': 1, 'bytes': n})
            for g in ('all', 'first-party' if first else 'dependency'):
                c = reuse[g]; c['windows with relocation fields'] += 1; c['bytes'] += n
                if len(uses) > 1: c['windows sharing one compiled body'] += 1; c['shared bytes'] += n
                if v != main_vector: c['windows with other destinations'] += 1; c['other-destination bytes'] += n
                if other: c['windows reaching code of another length'] += 1; c['other-length bytes'] += n
                if literal: c['windows reading another constant'] += 1; c['other-constant bytes'] += n
    out['shared_compiled_bodies'] = {g: dict(c) for g, c in reuse.items()}
    out['first_party_other_constant_by_packet'] = {k: dict(c) for k, c in sorted(by_packet.items(), key=lambda x: -x[1]['bytes'])}
    out['packets'] = {k: dict(c) for k, c in sorted(packets.items(), key=lambda x: -(x[1]['raw equal bytes'] - x[1]['raw equal before placement']))}
    for g, kinds in out['groups'].items():
        t = kinds['total']
        print(g, {k: f"{v:,}" for k, v in t.items()})
        print('   %% of .text: compared %.3f, raw-equal now %.3f, raw-equal before placement %.3f, compiler bytes %.3f' % tuple(
            100 * t[k] / TEXT_BYTES for k in ('bytes', 'raw equal bytes', 'raw equal before placement', 'compiler bytes')))
        for k, c in kinds.items():
            if k != 'total': print('   ', k, {a: f"{b:,}" for a, b in c.items()})
    for g, c in out['shared_compiled_bodies'].items(): print('reuse', g, {k: f"{v:,}" for k, v in c.items()})
    print('flipped-byte controls rejected', control)
    if '--write' in sys.argv: (HERE / 'basis.json').write_text(json.dumps(out, indent=1, sort_keys=True) + '\n')


def _oldest(w):
    while 'prior_candidate' in w: w = archived(w)
    return w


if __name__ == '__main__':
    main()
