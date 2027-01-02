"""RE-002 #11364 / #3925: unwind records of nine vaults windows from five RE-001-i3925-vaults-* Cargo harnesses.

The packets RE-001-i3925-vaults-{create-vault,staking-deposit,withdraw3,mode-order,create-address-entry} landed after
the vaults unwind sweep, so no unwind ledger carried a verdict for their windows. This script builds each harness with the
flags of its rebuild.sh (rustc 1.95.0, release, -Csave-temps, unresolved _rjem_* symbols ignored at the never-run link),
binds the post-ThinLTO ELF objects to #115 windows with the relocation-qualified binding of
RE-002-node115-unwind-comparison/compare.py, and compares the .eh_frame record and LSDA of each window.

  verify.py           recheck results.tsv / records.jsonl against #115 (offline, no compiler) + controls
  verify.py --build   build, bind, and rewrite results.tsv, records.jsonl, summary.json

The captured #115 binary is parsed statically, never executed. Compiled binaries are never run.
"""
import argparse
import importlib.util
import json
import os
from pathlib import Path
import runpy
import subprocess
import sys
import tempfile

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
CMP = ROOT / 'research/work-items/RE-002-node115-unwind-comparison/compare.py'
ITEMS = ROOT / 'research/work-items'
spec = importlib.util.spec_from_file_location('unwind_comparison_compare', CMP)
compare = importlib.util.module_from_spec(spec)
spec.loader.exec_module(compare)
unwind = compare.unwind
sys.path.insert(0, str(ROOT / 'tools'))
import byte_progress  # noqa: E402

BUILDS = (('create-vault', None), ('staking-deposit', None), ('withdraw3', None), ('mode-order', None),
          ('create-address-entry', None))
O = 'RE-001-i3925-vaults-'
WINDOWS = {
    0x2bdd3b0: (O + 'create-vault', 'create-vault', '12create_vault'),
    0x54a45a0: (O + 'create-vault', 'create-vault', '12create_vault'),
    0x54a4cb0: (O + 'create-vault', 'create-vault', '12create_vault'),
    0x2c3c800: (O + 'create-vault', 'create-vault', '5State4with'),
    0x5597270: (O + 'staking-deposit', 'staking-deposit', '15staking_deposit'),
    0x55976a0: (O + 'staking-deposit', 'staking-deposit', '15staking_deposit'),
    0x5597a60: (O + 'withdraw3', 'withdraw3', '8withdraw'),
    0x55983f0: (O + 'mode-order', 'mode-order', '5place'),
    0x46dba10: (O + 'create-address-entry', 'create-address-entry', '13vault_address'),
}
HEADER = 'start\tpacket\tprior\tresult\trecord\tseen\tliteral\tbuild\tsymbol'
BUILD = 'research/work-items/' + O + '{}/harness/Cargo.toml'


HEX = ('cfa', 'cie', 'lsda')  # byte fields; 'personality' is a symbol name, 'types' a list


def enc(frame):
    for f in HEX:
        if frame[f] is not None and not isinstance(frame[f], bytes):
            raise ValueError(f'{f} must be bytes')
    return {f: (frame[f].hex() if isinstance(frame[f], bytes) else frame[f]) for f in unwind.FIELDS}


def dec(rec):
    out = {}
    for f in unwind.FIELDS:
        v = rec[f]
        out[f] = bytes.fromhex(v) if f in HEX and isinstance(v, str) else v
    if isinstance(out['types'], list):
        out['types'] = tuple(out['types'])  # the reader keeps the type table as a tuple; JSON gives a list
    return out


def compile_objects(td, mode, units):
    """Post-ThinLTO ELF objects of one harness build (flags of its rebuild.sh), in name order."""
    out = Path(td, mode)
    env = dict(os.environ, CARGO_INCREMENTAL='0', RUSTFLAGS='-Csave-temps -Clink-arg=-Wl,--unresolved-symbols=ignore-all')
    subprocess.check_call(['cargo', '+1.95.0', 'build', '--release', '--offline', '--locked', '--manifest-path',
                           str(ITEMS / (O + mode) / 'harness/Cargo.toml'), '--target-dir', str(out)], env=env)
    objs = sorted(p for p in (out / 'release/deps').glob('*.rcgu.o') if 'no-opt' not in p.name)
    blobs = [b for b in (p.read_bytes() for p in objs) if b[:4] == bytes([0x7f]) + b'ELF']
    unwind.require(len(blobs) > 0, f'{mode}: no ELF objects')
    return blobs


def build(target):
    rows, records, harness = [HEADER], [], {}
    with tempfile.TemporaryDirectory() as td:
        bound = {}
        for mode, units in BUILDS:
            blobs = compile_objects(td, mode, units)
            ledger = compare.Ledger(target, Path(td) / f'{mode}.pickle')
            harness[mode] = ledger.add_objects(BUILD.format(mode), blobs)
            frames = {}
            for blob in blobs:
                obj = unwind.Object(blob)
                for names, shndx, offset, size in obj.functions():
                    frames[names[0]] = (obj.frame(shndx, offset), size)
            bound[mode] = (ledger, frames, units)
    for start, (owner, mode, want) in sorted(WINDOWS.items()):
        ledger, frames, units = bound[mode]
        row = ledger.rows.get(start)
        unwind.require(row is not None, f'{start:x}: no compiled function bound')
        ident, (why, _, symbol, literal) = next(iter(row.items()))
        unwind.require(want in symbol, f'{start:x}: bound to {symbol}')
        frame, size = frames[symbol]
        unwind.require(size == target.fdes[start]['end'] - start, f'{start:x}: size')
        cols = [f'{start:x}', owner, '-', why, ident, str(len(row)), str(literal), BUILD.format(mode), symbol]
        rows.append(chr(9).join(cols))
        records.append(dict(start=f'{start:x}', result=why, record=ident, symbol=symbol, size=size,
                            literal=literal, compiled=enc(frame)))
    (HERE / 'results.tsv').write_text(chr(10).join(rows) + chr(10))
    (HERE / 'records.jsonl').write_text(''.join(json.dumps(r, sort_keys=True) + chr(10) for r in records))
    summary = dict(harness=harness, totals=totals(target, rows[1:]))
    (HERE / 'summary.json').write_text(json.dumps(summary, indent=1, sort_keys=True) + chr(10))
    return summary


def totals(target, rows):
    out = {}
    for line in rows:
        start, result = int(line.split('\t')[0], 16), line.split('\t')[3]
        fde, lsda = compare.record_bytes(target, start)
        t = out.setdefault(result, dict(windows=0, fde_bytes=0, lsda_bytes=0))
        t['windows'] += 1
        t['fde_bytes'] += fde
        t['lsda_bytes'] += lsda
    return out


def check(target, rows=None, records=None):
    """Recheck every row: registered to vaults, FDE extent, compiled record == #115 record."""
    if rows is None:
        rows = (HERE / 'results.tsv').read_text().splitlines()
    if records is None:
        records = [json.loads(l) for l in (HERE / 'records.jsonl').read_text().splitlines() if l.strip()]
    unwind.require(rows[0] == HEADER, 'header')
    moved_back = runpy.run_path(str(HERE.parent / 'RE-001-node115-function-owners/moved.py'))['restore']  # owners before later moves
    reg = {w['start']: w for w in moved_back(byte_progress.load_registry(ROOT)['windows']) if w.get('target', 'node115') == 'node115'}
    kept = {r['start']: r for r in records}
    seen = set()
    for line in rows[1:]:
        start, packet, prior, result, ident, nseen, literal, build_, symbol = line.split('\t')
        va = int(start, 16)
        unwind.require(va in WINDOWS and va not in seen, f'{start}: unexpected or duplicate row')
        seen.add(va)
        w = reg.get(va)
        unwind.require(w is not None and w['component'] == 'vaults' and w['end'] == target.fdes[va]['end'],
                       f'{start}: not a registered vaults FDE window')
        unwind.require(packet == WINDOWS[va][0], f'{start}: owner packet')
        rec = kept[start]
        compiled = dec(rec['compiled'])
        unwind.require(compare.digest(compiled) == ident == rec['record'], f'{start}: compiled digest')
        tframe = target.frame(va)
        unwind.require(unwind.cause(compiled, tframe) == result, f'{start}: verdict {result}')
        unwind.require((compare.digest(tframe) == ident) == (result == 'equal'), f'{start}: target digest')
    unwind.require(seen == set(WINDOWS), 'missing rows')
    saved = json.loads((HERE / 'summary.json').read_text())['totals']
    unwind.require(totals(target, rows[1:]) == saved, 'totals mismatch')
    return len(rows) - 1, saved


def controls(target):
    rows = (HERE / 'results.tsv').read_text().splitlines()
    records = [json.loads(l) for l in (HERE / 'records.jsonl').read_text().splitlines() if l.strip()]
    cases = []
    bad = list(rows)
    p = bad[1].split('\t')
    p[4] = ('0' if p[4][0] != '0' else '1') + p[4][1:]
    bad[1] = '\t'.join(p)
    cases.append(('row digest altered', bad, records))
    br = [json.loads(json.dumps(r)) for r in records]
    cfa = bytearray.fromhex(br[0]['compiled']['cfa'])
    cfa[1] ^= 1
    br[0]['compiled']['cfa'] = cfa.hex()
    cases.append(('compiled CFA program byte flipped', rows, br))
    br = [json.loads(json.dumps(r)) for r in records]
    br[0]['compiled']['range'] += 1
    cases.append(('compiled range off by one', rows, br))
    bad = list(rows)
    p = bad[1].split('\t')
    p[0] = f'{int(p[0], 16) + 0x10:x}'
    bad[1] = '\t'.join(p)
    cases.append(('row moved to a neighbouring start', bad, records))
    cases.append(('one row dropped', rows[:-1], records))
    cases.append(('duplicate row', rows + [rows[1]], records))
    out = []
    for name, r, rec in cases:
        try:
            check(target, r, rec)
            out.append((name, 'ACCEPTED'))
        except Exception:
            out.append((name, 'rejected'))
    return out


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument('--build', action='store_true')
    args = ap.parse_args()
    target = unwind.load_target()
    if args.build:
        print('BUILD:', json.dumps(build(target), sort_keys=True))
    n, saved = check(target)
    print(f'CHECK PASS: {n} rows recheck against #115:', json.dumps(saved, sort_keys=True))
    for name, outcome in controls(target):
        print(f'CONTROL {name}: {outcome}')
        unwind.require(outcome == 'rejected', name)
    print('CONTROLS PASS')


if __name__ == '__main__':
    main()
