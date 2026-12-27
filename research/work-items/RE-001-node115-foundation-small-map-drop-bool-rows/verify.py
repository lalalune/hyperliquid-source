"""RE-001 3906: drop of Result<SmallMap<[u8; 32], bool>, serde_json::Error> (33-byte rows), built by the wave-3 drop_only harness with one more model.

verify.py --write OBJDIR...   census of unregistered drops, write census.json, bodies.bin and the shard
verify.py [OBJDIR...]         recheck the packet (and, given objects, that a rebuild gives the same census)
"""
import argparse, bisect, hashlib, importlib.util, json, sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.path.insert(0, str(ROOT / 'tools'))
import byte_progress  # noqa: E402
spec = importlib.util.spec_from_file_location('census010', ROOT / 'research/work-items/RE-010-alt-trading-state-json-decoders/census.py')
census = importlib.util.module_from_spec(spec)
spec.loader.exec_module(census)
REL = HERE.relative_to(ROOT).as_posix()
SHARD = ROOT / 'research/byte-windows/foundation-small-map-drop-bool-rows.json'
PC = (2, 4)


def registered():
    reg = byte_progress.load_registry(ROOT)
    iv = sorted((w['start'], w['end']) for w in reg['windows']
                if w.get('target', 'node115') == 'node115' and not w['id'].startswith('node115-fp-smdb-'))
    starts = [a for a, _ in iv]

    def hit(a, e):
        i = bisect.bisect_left(starts, e)
        return any(y > a for _, y in iv[max(0, i - 2):i])
    return hit


def masked_equal(body, rel, tb):
    m = {o + i for o, *_ in rel for i in range(4)}
    return len(body) == len(tb) and all(body[i] == tb[i] for i in range(len(body)) if i not in m)


def callee_check(t, obj, fn, start, index):
    """Every PC-relative call field must reach a #115 function equal to the compiled callee outside its own fields."""
    name, body, rel = fn[:3]
    good, bad = 0, []
    for off, kind, sym, addend in rel:
        field = int.from_bytes(t.read(start + off, 4), 'little', signed=True)
        dest = start + off + 4 + field
        if kind not in PC:
            continue
        callee = index.get(sym.name)
        if callee is None:
            continue
        cb, crel = callee
        if dest in t.fde and masked_equal(cb, crel, t.read(dest, len(cb))) and t.fde[dest] - dest == len(cb):
            good += 1
        else:
            bad.append(dest)
    return good, bad


def build_census(objdirs):
    t = census.Target()
    hit = registered()
    objs = [census.Obj(p) for d in objdirs for p in sorted(Path(d).glob('drop_only-*.rcgu.o'))]
    index = {}
    for o in objs:
        for fn in o.funcs:
            index.setdefault(fn[0], (fn[1], fn[2]))
    found = {}
    for o in objs:
        for fn in o.funcs:
            name, body, rel = fn[:3]
            if 'drop_in_place' not in name or '6Result' not in name or '8SmallMap' not in name:
                continue
            if any(k not in PC + census.GOT for _, k, _, _ in rel):
                continue
            for a in t.bylen.get(len(body), ()):
                if hit(a, t.fde[a]) or not masked_equal(body, rel, t.read(a, len(body))):
                    continue
                good, bad = callee_check(t, o, fn, a, index)
                if all(d in t.fde and hit(d, t.fde[d]) for d in bad):
                    found.setdefault(a, {})[body] = (name, rel, good, sorted(bad))
    pool, where, windows = bytearray(), {}, []
    for a in sorted(found):
        if len(found[a]) != 1:
            continue
        (body, (name, rel, good, other)), = found[a].items()
        if body not in where:
            where[body] = len(pool)
            pool += body
        tb = t.read(a, len(body))
        rows = [dict(offset=o, width=4, kind=k, addend=ad) for o, k, _, ad in rel]
        res = byte_progress.compare(body, tb, rows)
        assert res['relocation_qualified']
        windows.append(dict(start=a, end=t.fde[a], symbol=name, offset=where[body], length=len(body),
                            body_sha256=hashlib.sha256(body).hexdigest(), target_body_sha256=hashlib.sha256(tb).hexdigest(),
                            raw_equal_bytes=res['raw_equal_bytes'], callees_equal=good,
                            callees_differing_at_registered_destinations=other, relocations=rows))
    return dict(target_sha256=census.SHA, window_count=len(windows), total_bytes=sum(w['end'] - w['start'] for w in windows),
                total_raw_equal_bytes=sum(w['raw_equal_bytes'] for w in windows),
                bodies_sha256=hashlib.sha256(pool).hexdigest(), windows=windows), bytes(pool)


def shard(c):
    out = []
    for i, w in enumerate(c['windows']):
        out.append(dict(id=f"node115-fp-smdb-{w['start']:x}", target='node115', component='foundation',
                        label=f"drop_in_place::<Result<SmallMap<[u8; 32], bool>, serde_json::Error>> for the 64-entry pair map JSON reader 0x2d76070 ({w['start']:#x}) [layout stand-in types]",
                        source_kind='Independent Rust 1.95.0 layout model',
                        start=w['start'], end=w['end'], target_body_sha256=w['target_body_sha256'],
                        boundary_basis='Complete #115 .eh_frame FDE and compiled function of equal length',
                        evidence=f'{REL}/census.json',
                        source=dict(path=f'{REL}/bodies.bin', encoding='binary', offset=w['offset'], length=w['length'], body_sha256=w['body_sha256']),
                        relocations=dict(path=f'{REL}/census.json', pointer=['windows', i, 'relocations'])))
    return dict(schema_version=1, windows=out)


EXPECTED_OFFLINE_LOG_EXACT = ['$ bash build.sh $TMPDIR/b2', '$ python3 verify.py $TMPDIR/b2/reference/objects', 'RE-001-node115-foundation-small-map-drop-bool-rows a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301', 'windows 1 bytes 294 raw equal 271 controls rejected 1', '$ python3 verify.py', 'RE-001-node115-foundation-small-map-drop-bool-rows a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301', 'windows 1 bytes 294 raw equal 271 controls rejected 1', 'scratch scan: #115 FDEs of 294 bytes equal to the drop_only body outside its relocation fields:', '0x2de1da0']

def offline_log_exact_mismatch(lines):
    return None if list(lines) == EXPECTED_OFFLINE_LOG_EXACT else 'offline.log'


def main():
    from pathlib import Path as _ExactPath
    import json as _exact_json
    _exact_dir = _ExactPath(__file__).resolve().parent
    if offline_log_exact_mismatch(open(_exact_dir / 'offline.log').read().splitlines()):
        raise AssertionError('offline.log exact mismatch')
    ap = argparse.ArgumentParser()
    ap.add_argument('objdirs', nargs='*')
    ap.add_argument('--write', action='store_true')
    a = ap.parse_args()
    if a.write:
        c, pool = build_census(a.objdirs)
        (HERE / 'census.json').write_text(json.dumps(c, indent=1) + '\n')
        (HERE / 'bodies.bin').write_bytes(pool)
        SHARD.write_text(json.dumps(shard(c), separators=(',', ':')) + '\n')
    c = json.loads((HERE / 'census.json').read_text())
    pool = (HERE / 'bodies.bin').read_bytes()
    byte_progress.require(hashlib.sha256(pool).hexdigest() == c['bodies_sha256'], 'bodies drift')
    byte_progress.require(json.loads(SHARD.read_text()) == shard(c), 'shard drift')
    t = census.Target()
    for w in c['windows']:
        body = pool[w['offset']:w['offset'] + w['length']]
        tb = t.read(w['start'], w['length'])
        byte_progress.require(hashlib.sha256(tb).hexdigest() == w['target_body_sha256'], 'target drift')
        byte_progress.require(byte_progress.compare(body, tb, w['relocations'])['relocation_qualified'], 'body mismatch')
        bad = bytearray(body); bad[0] ^= 0xff
        byte_progress.require(not masked_equal(bytes(bad), [(r['offset'],) for r in w['relocations']], tb), 'control accepted')
    if a.objdirs and not a.write:
        again, p2 = build_census(a.objdirs)
        byte_progress.require([w['start'] for w in again['windows']] == [w['start'] for w in c['windows']] and p2 == pool, 'rebuild drift')
    print(HERE.name, census.SHA)
    print('windows', c['window_count'], 'bytes', c['total_bytes'], 'raw equal', c['total_raw_equal_bytes'], 'controls rejected', c['window_count'])


if __name__ == '__main__':
    main()
