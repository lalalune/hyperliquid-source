"""Compare compiled functions with complete node #115 FDEs. A packet lists its functions in packet.json.

compare.py PACKET --write OBJECTS   save the comparison of the functions found in OBJECTS (a glob)
compare.py PACKET [OBJECTS]         recheck the saved comparison, optionally against fresh objects

Per function: equal length, equal bytes outside the relocation fields, and an operand check of every field
(function starts, constants, jump tables; from RE-010-alt-trading-state-json-decoders/census.py). One source
symbol has to have one target, and the bodies of called functions that the build also contains are compared too.
"""
import argparse, collections, glob, hashlib, importlib.util, json, re, struct, subprocess, sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
spec = importlib.util.spec_from_file_location('census_base', HERE.parent / 'RE-010-alt-trading-state-json-decoders/census.py')
base = importlib.util.module_from_spec(spec)
spec.loader.exec_module(base)
compare = base.byte_progress.compare


def sha(b):
    return hashlib.sha256(b).hexdigest()


def demangle(names):
    names = sorted(names)
    out = subprocess.run(['c++filt'], input='\n'.join(names), capture_output=True, text=True, check=True).stdout
    return {n: re.sub(r'\[[0-9a-f]{1,16}\]|::h[0-9a-f]{16}\b', '', d) for n, d in zip(names, out.splitlines())}


def relocations(fn):
    return [{'offset': o, 'type': k, 'addend': a} for o, k, _, a in fn[2]]


def equal(t, fn, a):
    if t.fde.get(a) != a + len(fn[1]):
        return None
    try:
        r = compare(fn[1], t.read(a, len(fn[1])), relocations(fn))
    except ValueError:
        return None
    return r if r['relocation_qualified'] else None


def calls(t, fn, a):
    """(symbol, target) of every direct or GOT call and function pointer that lands on a function start"""
    for o, k, sym, add in fn[2]:
        if sym['st_info']['type'] == 'STT_SECTION':
            continue
        v = a + o + 4 + struct.unpack('<i', t.read(a + o, 4))[0]
        if k in base.GOT:
            v = t.rel.get(v)
        if v in t.fde:
            yield sym.name, v


def load(pattern):
    return [base.Obj(p) for p in sorted(glob.glob(str(pattern))) if 'no-opt' not in p]


def measure(t, want, objects):
    names = demangle({f[0] for o in objects for f in o.funcs})
    home = collections.defaultdict(list)
    for o in objects:
        for f in o.funcs:
            home[f[0]].append(f)
    rows, pool, where = [], bytearray(), {}
    for item in want:
        a, found = int(item['start'], 16), None
        for o in objects:
            for f in o.funcs:
                if re.search(item['symbol'], names[f[0]]) and equal(t, f, a):
                    counts, bad = base.operand_check(t, o, f, a)[:2]
                    if not bad:
                        found = o, f, counts
                        break
            if found:
                break
        if not found:
            raise SystemExit(f'{a:#x}: no equal body')
        _, f, counts = found
        seen = collections.defaultdict(set)
        for s, v in calls(t, f, a):
            seen[s].add(v)
        callees = []
        for s, vs in seen.items():
            same = [any(equal(t, g, v) is not None for g in home.get(s, ())) for v in vs] if s in home else None
            callees.append({'symbol': names.get(s) or list(demangle([s]).values())[0], 'targets': sorted(map(hex, vs)),
                            'bodies': 'not in build' if same is None else 'equal' if all(same) else 'differ'})
        r = equal(t, f, a)
        if f[1] not in where:
            where[f[1]] = len(pool)
            pool.extend(f[1])
        rows.append({'start': a, 'end': a + len(f[1]), 'symbol': names[f[0]][:400], 'source_offset': where[f[1]],
                     'source_body_sha256': sha(f[1]), 'target_body_sha256': sha(t.read(a, len(f[1]))),
                     'raw_equal_bytes': r['raw_equal_bytes'], 'operands': dict(sorted(counts.items())),
                     'callees': sorted(callees, key=lambda c: c['targets']), 'relocations': relocations(f)})
    return rows, bytes(pool)


def recheck(t, doc, pool):
    """The saved bodies against the target, with a changed byte and a shortened body as controls."""
    for w in doc['records']:
        a, e = w['start'], w['end']
        body, target = pool[w['source_offset']:w['source_offset'] + e - a], t.read(a, e - a)
        base.byte_progress.require(t.fde.get(a) == e and sha(body) == w['source_body_sha256']
                                   and sha(target) == w['target_body_sha256'], f'{a:#x} identity')
        r = compare(body, target, w['relocations'])
        base.byte_progress.require(r['relocation_qualified'] is True and r['raw_equal_bytes'] == w['raw_equal_bytes'], f'{a:#x}')
        masked = {x['offset'] + i for x in w['relocations'] for i in range(4)}
        changed = 0
        for i in range(0, len(body), 1 + len(body) // 400):
            if i not in masked:
                bad = body[:i] + bytes([body[i] ^ 1]) + body[i + 1:]
                base.byte_progress.require(compare(bad, target, w['relocations'])['relocation_qualified'] is False, f'{a:#x} control')
                changed += 1
        outside = len(body) - len(masked)
        print(f"{a:#x}..{e:#x} {e - a} bytes, raw equal {w['raw_equal_bytes']}, outside fields {outside}/{outside}, "
              f"fields {len(w['relocations'])}, changed bytes refused {changed}")
        print('   ', w['symbol'][:150])
        for c in w['callees']:
            print('    calls', ' '.join(c['targets']), c['bodies'], c['symbol'][:100])


def main():
    p = argparse.ArgumentParser()
    p.add_argument('packet', type=Path)
    p.add_argument('objects', nargs='?')
    p.add_argument('--write', action='store_true')
    a = p.parse_args()
    t, cfg = base.Target(), json.loads((a.packet / 'packet.json').read_text(encoding="utf-8"))
    if a.objects:
        rows, pool = measure(t, cfg['functions'], load(a.objects))
        doc = {'target_sha256': base.SHA, 'records': rows}
        if a.write:
            (a.packet / 'census.json').write_text(json.dumps(doc, separators=(',', ':')) + '\n', encoding="utf-8")
            (a.packet / 'bodies.bin').write_bytes(pool)
    saved, bodies = json.loads((a.packet / 'census.json').read_text(encoding="utf-8")), (a.packet / 'bodies.bin').read_bytes()
    if a.objects:
        base.byte_progress.require(saved == doc and bodies == pool, 'fresh objects differ from the saved comparison')
    print(a.packet.name, base.SHA)
    recheck(t, saved, bodies)


def build_delta(packet, prefix, records, bodies_sha, census_sha):
    """Window rows for tools/register_census_delta.py."""
    cfg = json.loads((packet / 'packet.json').read_text(encoding="utf-8"))
    d, want = 'research/work-items/' + packet.name, {int(x['start'], 16): x for x in cfg['functions']}
    if [r['start'] for r in records] != list(want):
        raise ValueError('function list')
    return {'windows': [{
        'id': f"{prefix}{r['start']:x}", 'component': want[r['start']]['component'],
        **({'dependency': want[r['start']]['dependency']} if 'dependency' in want[r['start']] else {}),
        'target': 'node115', 'label': f"{want[r['start']]['label']} ({r['start']:#x})", 'start': r['start'], 'end': r['end'],
        'target_body_sha256': r['target_body_sha256'], 'source_kind': cfg['source_kind'],
        'boundary_basis': 'Complete #115 .eh_frame FDE and post-ThinLTO STT_FUNC of equal length',
        'source': {'path': d + '/bodies.bin', 'encoding': 'binary', 'offset': r['source_offset'], 'length': r['end'] - r['start'],
                   'body_sha256': r['source_body_sha256']},
        'evidence': d + '/census.json', 'relocations': {'path': d + '/census.json', 'pointer': ['records', i, 'relocations']}}
        for i, r in enumerate(records)],
        'evidence_sha256': {d + '/census.json': census_sha, d + '/bodies.bin': bodies_sha}}


if __name__ == '__main__':
    main()
