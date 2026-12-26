"""RE-001 3906: vec::IntoIter<([u64; 3], Vec<352-byte row>)>::drop, three #115 copies, rebuilt from probe/.

verify.py --build --write   compile probe/ twice, require equal output, write census.json, bodies.bin and the shard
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
SHARD = ROOT / 'research/byte-windows/evm-tx-group-iter-drop.json'
SYMBOL = 'IntoIter::drop'
MARK = '_ZN86_$LT$alloc..vec..into_iter..IntoIter$LT$T$C$A$GT$$u20$as$u20$core..ops..drop..Drop$GT$4drop17h'
TARGETS = [0x2826870, 0x3d63250, 0x59d5460]
CALLERS = {0x2826870: [0x1c5b96e, 0x1d41021, 0x22c4352, 0x22c43f1], 0x3d63250: [0x34aa96e, 0x357f800, 0x3d774f2, 0x3d77591],
           0x59d5460: [0x4c30ece, 0x4cea101, 0x5ada792, 0x5ada831]}
OWNER = {0x2826870: 'evm', 0x3d63250: 'evm', 0x59d5460: 'evm'}
PC = (2, 4)


def build_once(out, probe=HERE / 'probe'):
    subprocess.run(['cargo', '+1.95.0', 'rustc', '--quiet', '--release', '--offline', '--locked',
                    '--manifest-path', str(probe / 'Cargo.toml'), '-p', 'ret', '--lib', '--target-dir', out,
                    '--', '-Csave-temps'], check=True, cwd=ROOT, stderr=subprocess.DEVNULL,
                   env={**os.environ, 'CARGO_INCREMENTAL': '0',
                        'RUSTFLAGS': '-C link-arg=-Wl,--unresolved-symbols=ignore-all'})
    every, shared = {}, {}
    for path in sorted(Path(out, 'release/deps').glob('ret.*.rcgu.o')):
        for name, body, rows in functions_in(path.read_bytes(), shared):
            every.setdefault(name, (body, rows))
    names = [n for n in every if n.startswith(MARK)]
    byte_progress.require(len(names) == 1, 'one IntoIter::drop')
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
        out.append(dict(id=f"node115-evm-tx-group-iter-drop-{w['start']:x}", target='node115', component=w['component'], dependency='rust-alloc',
                        label=f"alloc (rustc-1.95.0-sysroot) vec::IntoIter<(24-byte key, Vec<352-byte transaction row>)>::drop, called from {''.join(hex(x) for x in w['call_sites'])} ({w['start']:#x}) [layout stand-in types]",
                        source_kind='Independent Rust 1.95.0 rebuild (probe/)',
                        start=w['start'], end=w['end'], target_body_sha256=w['target_body_sha256'],
                        boundary_basis='Complete #115 .eh_frame FDE and compiled function of equal length',
                        evidence=f'{REL}/census.json',
                        source=dict(path=f'{REL}/bodies.bin', encoding='binary', offset=w['offset'], length=w['length'],
                                    body_sha256=w['body_sha256']),
                        relocations=dict(path=f'{REL}/census.json', pointer=['windows', i, 'relocations'])))
    return dict(schema_version=1, windows=out)


EXPECTED_OFFLINE_EXACT = ['$ python3 verify.py --build', 'two builds equal', '0x2826870 426 B raw equal 386 callees 0x23001a0:differs 0x23001a0:differs 0x277a460:equal 0x63f0a50:external', '0x3d63250 426 B raw equal 388 callees 0x3d85960:differs 0x3d85960:differs 0x3d55930:equal 0x63f0a50:external', '0x59d5460 426 B raw equal 395 callees 0x5b11010:differs 0x5b11010:differs 0x594ceb0:equal 0x63f0a50:external', 'windows 3 bytes 1278 raw equal 1169', '$ python3 verify.py ', '0x2826870 426 B raw equal 386 callees 0x23001a0:differs 0x23001a0:differs 0x277a460:equal 0x63f0a50:external', '0x3d63250 426 B raw equal 388 callees 0x3d85960:differs 0x3d85960:differs 0x3d55930:equal 0x63f0a50:external', '0x59d5460 426 B raw equal 395 callees 0x5b11010:differs 0x5b11010:differs 0x594ceb0:equal 0x63f0a50:external', 'windows 3 bytes 1278 raw equal 1169']

def offline_exact_mismatch(lines):
    return None if list(lines) == EXPECTED_OFFLINE_EXACT else 'offline.log'


def main():
    from pathlib import Path as _ExactPath
    import json as _exact_json
    _exact_dir = _ExactPath(__file__).resolve().parent
    if offline_exact_mismatch(open(_exact_dir / 'offline.log').read().splitlines()):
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
