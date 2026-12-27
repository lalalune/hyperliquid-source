"""RE-001 3906: drops of Result<SmallMap, serde_json::Error> whose row stride needed two more layout models.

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
SHARD = ROOT / 'research/byte-windows/foundation-small-map-drop-strides.json'
PC = (2, 4)


def registered():
    reg = byte_progress.load_registry(ROOT)
    iv = sorted((w['start'], w['end']) for w in reg['windows']
                if w.get('target', 'node115') == 'node115' and not w['id'].startswith('node115-fp-smds-'))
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
    good = bad = 0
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
            bad += 1
    return good, bad


def build_census(objdirs):
    t = census.Target()
    hit = registered()
    objs = [census.Obj(p) for d in objdirs for p in sorted(Path(d).glob('json_small_map-*.rcgu.o'))]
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
                if bad == 0 and good > 0:
                    found.setdefault(a, {})[body] = (name, rel, good)
    pool, where, windows = bytearray(), {}, []
    for a in sorted(found):
        if len(found[a]) != 1:
            continue
        (body, (name, rel, good)), = found[a].items()
        if body not in where:
            where[body] = len(pool)
            pool += body
        tb = t.read(a, len(body))
        rows = [dict(offset=o, width=4, kind=k, addend=ad) for o, k, _, ad in rel]
        res = byte_progress.compare(body, tb, rows)
        assert res['relocation_qualified']
        windows.append(dict(start=a, end=t.fde[a], symbol=name, offset=where[body], length=len(body),
                            body_sha256=hashlib.sha256(body).hexdigest(), target_body_sha256=hashlib.sha256(tb).hexdigest(),
                            raw_equal_bytes=res['raw_equal_bytes'], callees_equal=good, relocations=rows))
    return dict(target_sha256=census.SHA, window_count=len(windows), total_bytes=sum(w['end'] - w['start'] for w in windows),
                total_raw_equal_bytes=sum(w['raw_equal_bytes'] for w in windows),
                bodies_sha256=hashlib.sha256(pool).hexdigest(), windows=windows), bytes(pool)


def shard(c):
    out = []
    for i, w in enumerate(c['windows']):
        out.append(dict(id=f"node115-fp-smds-{w['start']:x}", target='node115', component='foundation',
                        label=f"drop_in_place::<Result<SmallMap>> for the 64-entry pair map JSON reader ({w['start']:#x}) [layout stand-in types]",
                        source_kind='Independent Rust 1.95.0 layout model',
                        start=w['start'], end=w['end'], target_body_sha256=w['target_body_sha256'],
                        boundary_basis='Complete #115 .eh_frame FDE and compiled function of equal length; direct callees equal',
                        evidence=f'{REL}/census.json',
                        source=dict(path=f'{REL}/bodies.bin', encoding='binary', offset=w['offset'], length=w['length'], body_sha256=w['body_sha256']),
                        relocations=dict(path=f'{REL}/census.json', pointer=['windows', i, 'relocations'])))
    return dict(schema_version=1, windows=out)


EXPECTED_OFFLINE_LOG_EXACT = ['$ rustc +1.95.0 --version', 'rustc 1.95.0 (59807616e 2026-04-14)', '', '$ sha256sum artifacts/node/115/hl-node', 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301  artifacts/node/115/hl-node', '', '$ bash research/work-items/RE-001-node115-foundation-small-map-drop-strides/build.sh $TMPDIR/sd ; bash research/work-items/RE-001-node115-foundation-small-map-drop-strides/build.sh $TMPDIR/sd2   (two clean --offline --locked builds)', "$ (cd sd; sha256sum value/objects/json_small_map-*.o reference/objects/json_small_map-*.o | awk '{print }' | sha256sum)", '4e7e4883ac9dc5d5f282690e6c4b6c3da06e16c3cb438b92c5398b0dcc27258b  -', "$ (cd sd2; sha256sum value/objects/json_small_map-*.o reference/objects/json_small_map-*.o | awk '{print }' | sha256sum)", '4e7e4883ac9dc5d5f282690e6c4b6c3da06e16c3cb438b92c5398b0dcc27258b  -', '', '$ python3 research/work-items/RE-001-node115-foundation-small-map-drop-strides/verify.py --write $TMPDIR/sd/value/objects $TMPDIR/sd/reference/objects', 'RE-001-node115-foundation-small-map-drop-strides a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301', 'windows 2 bytes 392 raw equal 340 controls rejected 2', '', '$ python3 research/work-items/RE-001-node115-foundation-small-map-drop-strides/verify.py $TMPDIR/sd2/value/objects $TMPDIR/sd2/reference/objects   (rebuild check)', 'RE-001-node115-foundation-small-map-drop-strides a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301', 'windows 2 bytes 392 raw equal 340 controls rejected 2', '', '$ census windows: start length callees_equal raw_equal', '0x2deb630 196 2 170', '0x2deb700 196 2 170', '', '$ negative result: (String, Owner<String, 20>) model, earlier build of this packet: drop body equal, VecDeque::drop 278 B vs 307 B at 0x24fc8f0, BTreeMap::drop 261 B vs 252 B at 0x246e490 (callee check rejects); 0x2de2430 calls VecDeque::drop 0x24fe6e0 with out-of-line row drop 0x24b51a0: not modelled, no window', '', '$ python3 -m unittest tests.test_foundation_small_map_drop_strides_115', 'Ran 2 tests in 0.148s', '', 'OK', '', '$ overlaps.py']

def offline_log_exact_mismatch(lines):
    return None if list(lines) == EXPECTED_OFFLINE_LOG_EXACT else 'offline.log'

EXPECTED_MODELS_RS_EXACT = ['models! {', '    m_0: u64, u64;', '    m_1: u64, Words<2>;', '    m_2: u64, Words<4>;', '    m_3: u64, Words<5>;', '    m_4: u64, Words<6>;', '    m_5: u64, Words<7>;', '    m_6: u64, Words<8>;', '    m_7: u64, Words<9>;', '    m_8: u64, Words<11>;', '    m_9: u64, Words<12>;', '    m_10: u64, Words<13>;', '    m_11: u64, Words<22>;', '    m_12: u64, bool;', '    m_13: u64, Vec<u64>;', '    m_14: u64, Owner<String, 22>;', '    m_15: u64, Owner<String, 30>;', '    m_16: u64, Owner<String, 34>;', '    m_17: u64, BTreeMap<u64, u64>;', '    m_18: u32, Halves<2>;', '    m_19: u32, Halves<4>;', '    m_20: u32, Owner<String, 1>;', '    m_21: Bytes<20>, u64;', '    m_22: Bytes<20>, String;', '    m_23: Bytes<20>, BTreeMap<u64, u64>;', '    m_24: String, u8;', '    m_25: String, String;', '    m_26: String, VecDeque<u64>;', '    m_27: String, Owner<String, 2>;', '    m_28: String, Owner<String, 3>;', '    m_29: String, Owner<String, 4>;', '    m_30: String, Owner<String, 6>;', '    m_31: String, Owner<String, 7>;', '    m_32: String, Owner<String, 8>;', '    m_33: String, Owner<String, 9>;', '    m_34: String, Owner<String, 14>;', '    m_35: String, Owner<String, 22>;', '    m_36: String, Words<3>;', '    m_37: u64, Row<11>;', '}']

def models_rs_exact_mismatch(lines):
    return None if list(lines) == EXPECTED_MODELS_RS_EXACT else 'models.rs'


def main():
    from pathlib import Path as _ExactPath
    import json as _exact_json
    _exact_dir = _ExactPath(__file__).resolve().parent
    if offline_log_exact_mismatch(open(_exact_dir / 'offline.log').read().splitlines()):
        raise AssertionError('offline.log exact mismatch')
    if models_rs_exact_mismatch(open(_exact_dir / 'models.rs').read().splitlines()):
        raise AssertionError('models.rs exact mismatch')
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
