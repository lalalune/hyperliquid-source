"""RE-001 3906: drop glue of a struct of two L1Maps and an address set (354 B), three #115 copies, rebuilt from probe/main.rs.

verify.py --build --write   compile probe/main.rs twice, require equal output, write census.json, bodies.bin and the shard
verify.py --build           compile twice and require the committed census
verify.py                   recheck the committed bodies against #115 (masked compare, callees, controls)
"""
import argparse, hashlib, json, os, subprocess, sys, tempfile
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.path[:0] = [str(ROOT / 'tools'), str(ROOT / 'research/work-items/RE-001-i3917-bridge-retain-predicates')]
from objects import Image, functions_in  # noqa: E402
import byte_progress  # noqa: E402

REL = HERE.relative_to(ROOT).as_posix()
SHARD = ROOT / 'research/byte-windows/foundation-l1map-set-struct-drop.json'
SYMBOL = 'drop_in_place::<S354>'
MARK = '_ZN4core3ptr30drop_in_place$LT$app..S354$GT$'
TARGETS = [0x2abb930, 0x2c9f120, 0x2dfe240]
CALLERS = {0x2abb930: [0x2a95653, 0x2a95a42, 0x2a97de9, 0x2a97f6c, 0x2aa1370, 0x2aa1566, 0x2af3f67, 0x2af436f, 0x2af627c, 0x2af6319],
           0x2c9f120: [0x2c83c73, 0x2c84062, 0x2c86089, 0x2c8620c, 0x2c8d600, 0x2c8d7f6, 0x2cbf5fc, 0x2cbf9f2, 0x2cc0094, 0x2cc4781, 0x2cc4829],
           0x2dfe240: [0x2dd9033, 0x2dd9422, 0x2e1d7c9, 0x2e1d948]}
OWNER = {0x2abb930: 'node-runtime', 0x2c9f120: 'node-runtime', 0x2dfe240: 'consensus'}
PC = (2, 4)


def build_once(out, probe=HERE / 'probe'):
    subprocess.run(['rustc', '+1.95.0', '--edition=2021', '--crate-type=bin', '--crate-name=app', '-C', 'opt-level=3',
                    '-C', 'overflow-checks=yes', '-C', 'codegen-units=16', '-C', 'lto=thin', '-C', 'save-temps',
                    '-C', 'link-arg=-Wl,--unresolved-symbols=ignore-all', '--cap-lints', 'allow',
                    '-o', str(Path(out, 'app')), str(probe / 'main.rs')], check=True, cwd=out, stderr=subprocess.DEVNULL,
                   env={**os.environ, 'CARGO_INCREMENTAL': '0'})
    every, shared = {}, {}
    for path in sorted(Path(out).glob('app.app.*.rcgu.o')):
        for name, body, rows in functions_in(path.read_bytes(), shared):
            every.setdefault(name, (body, rows))
    names = [n for n in every if n.startswith(MARK)]
    byte_progress.require(len(names) == 1, 'one drop_in_place::<S354>')
    every[SYMBOL] = every[names[0]]
    return every


def masked_equal(body, offsets, tb):
    m = {o + i for o in offsets for i in range(4)}
    return len(body) == len(tb) and all(body[i] == tb[i] for i in range(len(body)) if i not in m)


def census(every, img):
    body, rows = every[SYMBOL]
    windows = []
    for va in TARGETS:
        tb = img.read(va, len(body))
        byte_progress.require(img.ends[va] - va == len(body), 'FDE length')
        byte_progress.require(masked_equal(body, [r['offset'] for r in rows], tb), 'masked body')
        rel = [dict(offset=r['offset'], width=4, kind=r['kind'], addend=r['addend']) for r in rows]
        res = byte_progress.compare(body, tb, rel)
        callees = []
        for r in rows:
            o = r['offset']
            if r['kind'] not in PC:
                continue
            dest = va + o + 4 + int.from_bytes(tb[o:o + 4], 'little', signed=True) - (r['addend'] + 4)
            row = dict(offset=o, symbol=r['symbol'], destination=dest)
            if r['symbol'] in every:
                cb, cr = every[r['symbol']]
                row['callee_length'] = len(cb)
                row['target_fde_length'] = img.ends.get(dest, 0) - dest
                row['callee_equal'] = row['target_fde_length'] == len(cb) and masked_equal(
                    cb, [x['offset'] for x in cr], img.read(dest, len(cb)))
            callees.append(row)
        for site in CALLERS[va]:
            byte_progress.require(img.read(site, 1) == b'\xe8' and site + 5 + int.from_bytes(img.read(site + 1, 4), 'little', signed=True) == va, 'caller')
        windows.append(dict(start=va, end=va + len(body), component=OWNER[va], call_sites=CALLERS[va], symbol=SYMBOL, offset=0,
                            length=len(body), body_sha256=hashlib.sha256(body).hexdigest(),
                            target_body_sha256=hashlib.sha256(tb).hexdigest(), raw_equal_bytes=res['raw_equal_bytes'],
                            relocation_qualified=res['relocation_qualified'], callees=callees, relocations=rel))
    return dict(target_sha256=byte_progress_sha(img), window_count=len(windows),
                total_bytes=sum(w['length'] for w in windows),
                total_raw_equal_bytes=sum(w['raw_equal_bytes'] for w in windows),
                bodies_sha256=hashlib.sha256(body).hexdigest(), windows=windows), body


def byte_progress_sha(img):
    return hashlib.sha256(img.raw).hexdigest()


def shard(c):
    out = []
    for i, w in enumerate(c['windows']):
        out.append(dict(id=f"node115-fp-l1map-set-struct-drop-{w['start']:x}", target='node115', component=w['component'],
                        label=f"drop_in_place of a struct {{L1Map<u64, (L1Map<u64, 24 B>, BTreeSet<[u8; 20]>)> @0, L1Map<u64, BTreeSet<[u8; 20]>> @0x28, BTreeSet<[u8; 20]> @0x70}}, called from {len(w['call_sites'])} sites ({w['start']:#x}) [layout stand-in types]",
                        source_kind='Independent Rust 1.95.0 rebuild (probe/main.rs)',
                        start=w['start'], end=w['end'], target_body_sha256=w['target_body_sha256'],
                        boundary_basis='Complete #115 .eh_frame FDE and compiled function of equal length',
                        evidence=f'{REL}/census.json',
                        source=dict(path=f'{REL}/bodies.bin', encoding='binary', offset=w['offset'], length=w['length'],
                                    body_sha256=w['body_sha256']),
                        relocations=dict(path=f'{REL}/census.json', pointer=['windows', i, 'relocations'])))
    return dict(schema_version=1, windows=out)


EXPECTED_OFFLINE_LOG_EXACT = ['$ python3 verify.py --build', 'two builds equal', '0x2abb930 354 B raw equal 302 callees 0x2472e20:differs 0x24fc0c0:equal 0x247ade0:differs 0x24fe1b0:differs 0x2447f90:differs 0x2a9fa60:external 0x246e3a0:equal 0x63f0a50:external', '0x2c9f120 354 B raw equal 302 callees 0x2472e20:differs 0x24fc0c0:equal 0x247ade0:differs 0x24fe1b0:differs 0x2447f90:differs 0x2c8cb00:external 0x246e3a0:equal 0x63f0a50:external', '0x2dfe240 354 B raw equal 303 callees 0x2472e20:differs 0x24fc0c0:equal 0x247ade0:differs 0x24fe1b0:differs 0x2447f90:differs 0x2de0440:external 0x246e3a0:equal 0x63f0a50:external', 'windows 3 bytes 1062 raw equal 907', '$ python3 verify.py ', '0x2abb930 354 B raw equal 302 callees 0x2472e20:differs 0x24fc0c0:equal 0x247ade0:differs 0x24fe1b0:differs 0x2447f90:differs 0x2a9fa60:external 0x246e3a0:equal 0x63f0a50:external', '0x2c9f120 354 B raw equal 302 callees 0x2472e20:differs 0x24fc0c0:equal 0x247ade0:differs 0x24fe1b0:differs 0x2447f90:differs 0x2c8cb00:external 0x246e3a0:equal 0x63f0a50:external', '0x2dfe240 354 B raw equal 303 callees 0x2472e20:differs 0x24fc0c0:equal 0x247ade0:differs 0x24fe1b0:differs 0x2447f90:differs 0x2de0440:external 0x246e3a0:equal 0x63f0a50:external', 'windows 3 bytes 1062 raw equal 907', '', 'Scratch negative builds (probe/main.rs variants; compare = masked byte diff against 0x2abb930, FDE 354 B):', 'variant A: probe/main.rs plus this line:', '#[inline(never)] #[no_mangle] pub fn c3(m: BTreeMap<u64, BTreeSet<A20>>) -> Vec<(u64, BTreeSet<A20>)> { m.into_iter().collect() }', 'variant A codegen-units=1: tlen 354 ours 708 maskdiff 324', 'variant A codegen-units=16: tlen 354 ours 434 maskdiff 305', 'probe/main.rs codegen-units=1: tlen 354 ours 708 maskdiff 324', 'probe/main.rs codegen-units=16: tlen 354 ours 354 maskdiff 0']

def offline_log_exact_mismatch(lines):
    return None if list(lines) == EXPECTED_OFFLINE_LOG_EXACT else 'offline.log'


def main():
    from pathlib import Path as _ExactPath
    import json as _exact_json
    _exact_dir = _ExactPath(__file__).resolve().parent
    if offline_log_exact_mismatch(open(_exact_dir / 'offline.log').read().splitlines()):
        raise AssertionError('offline.log exact mismatch')
    ap = argparse.ArgumentParser()
    ap.add_argument('--build', action='store_true')
    ap.add_argument('--write', action='store_true')
    a = ap.parse_args()
    img = Image()
    if a.build:
        with tempfile.TemporaryDirectory(dir=os.environ.get('TMPDIR')) as t1, \
                tempfile.TemporaryDirectory(dir=os.environ.get('TMPDIR')) as t2:
            first, second = build_once(t1), build_once(t2)
            byte_progress.require(first[SYMBOL] == second[SYMBOL], 'two builds differ')
            c, body = census(first, img)
        if a.write:
            (HERE / 'census.json').write_text(json.dumps(c, indent=1) + '\n')
            (HERE / 'bodies.bin').write_bytes(body)
            SHARD.write_text(json.dumps(shard(c), separators=(',', ':')) + '\n')
        byte_progress.require(json.loads((HERE / 'census.json').read_text()) == c, 'rebuild drift')
        print('two builds equal')
    c = json.loads((HERE / 'census.json').read_text())
    pool = (HERE / 'bodies.bin').read_bytes()
    byte_progress.require(hashlib.sha256(pool).hexdigest() == c['bodies_sha256'], 'bodies drift')
    byte_progress.require(json.loads(SHARD.read_text()) == shard(c), 'shard drift')
    for w in c['windows']:
        body = pool[w['offset']:w['offset'] + w['length']]
        tb = img.read(w['start'], w['length'])
        byte_progress.require(hashlib.sha256(tb).hexdigest() == w['target_body_sha256'], 'target drift')
        byte_progress.require(byte_progress.compare(body, tb, w['relocations'])['relocation_qualified'], 'body mismatch')
        offs = [r['offset'] for r in w['relocations']]
        for at in (0, w['length'] // 2, w['length'] - 1):
            bad = bytearray(body); bad[at] ^= 0xff
            byte_progress.require(at in {o + i for o in offs for i in range(4)} or not masked_equal(bytes(bad), offs, tb), 'control accepted')
        print(f"{w['start']:#x} {w['length']} B raw equal {w['raw_equal_bytes']} callees " + ' '.join(
            f"{x['destination']:#x}:{'equal' if x.get('callee_equal') else ('differs' if 'callee_equal' in x else 'external')}" for x in w['callees']))
    print('windows', c['window_count'], 'bytes', c['total_bytes'], 'raw equal', c['total_raw_equal_bytes'])


if __name__ == '__main__':
    main()
