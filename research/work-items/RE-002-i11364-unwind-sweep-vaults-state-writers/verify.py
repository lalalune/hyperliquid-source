"""RE-002 #11364 / #3925: unwind records of nine vaults rmp writer windows built by RE-002-node115-state-sequence-writers.

No unwind ledger carried a verdict for these windows. The owning packets either keep no compilable source (RE-010) or
build through a script the sweeps do not run (build.sh of RE-002-node115-state-sequence-writers, which copies rmp-serde
1.3.0 from the cargo registry). This script runs that build.sh in three of its recorded configurations (state 16, agents 12, records 10),
binds every ELF object it leaves to #115 windows with the relocation-qualified binding of
RE-002-node115-unwind-comparison/compare.py, and compares the .eh_frame record and LSDA of each vaults window.

  verify.py           recheck results.tsv / records.jsonl against #115 (offline, no compiler) + controls
  verify.py --build   build, bind, and rewrite results.tsv, records.jsonl, summary.json

The captured #115 binary is parsed statically, never executed. Compiled objects are never linked or run.
"""
import argparse
import importlib.util
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
CMP = ROOT / 'research/work-items/RE-002-node115-unwind-comparison/compare.py'
BUILDSH = ROOT / 'research/work-items/RE-002-node115-state-sequence-writers/build.sh'
spec = importlib.util.spec_from_file_location('unwind_comparison_compare', CMP)
compare = importlib.util.module_from_spec(spec)
spec.loader.exec_module(compare)
unwind = compare.unwind
sys.path.insert(0, str(ROOT / 'tools'))
import byte_progress  # noqa: E402

SSW = 'RE-002-node115-state-sequence-writers'
REL = 'RE-010-i3925-vaults-relationship'
SUB = 'RE-010-i3925-vaults-sub-writers'
SEQ, FIELD, SUBACC = '11collect_seq', '15serialize_field', 'SubAccount'
BUILDS = (('state', 16), ('agents', 12), ('records', 10))
WINDOWS = {
    0x2248b10: (SSW, 'state', SEQ), 0x413fd30: (SSW, 'agents', SEQ),
    0x293f740: (REL, 'state', FIELD), 0x44f8060: (REL, 'state', FIELD), 0x4e0cbf0: (REL, 'state', FIELD),
    0x366b850: (SUB, 'agents', SUBACC), 0x4d6df50: (SUB, 'agents', SUBACC),
    0x366b9f0: (SUB, 'records', SUBACC), 0x4d6e440: (SUB, 'records', SUBACC),
}
HEADER = 'start\tpacket\tprior\tresult\trecord\tseen\tliteral\tbuild\tsymbol'
BUILD = str(BUILDSH.relative_to(ROOT))


HEX = ('cfa', 'cie', 'lsda')  # byte fields; 'personality' is a symbol name, 'types' a list


def enc(frame):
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
    """Objects that build.sh leaves in OUT/objects for one configuration, in name order."""
    out = Path(td, f'{mode}{units}')
    env = dict(os.environ, JOBS=os.environ.get('JOBS', '3'))
    subprocess.check_call(['bash', str(BUILDSH), str(out), mode, str(units)], env=env)
    objs = sorted((out / 'objects').glob('*.o'))
    unwind.require(len(objs) > 0, f'{mode} {units}: no objects')
    blobs = [b for b in (p.read_bytes() for p in objs) if b[:4] == bytes([0x7f]) + b'ELF']
    unwind.require(len(blobs) > 0, f'{mode} {units}: no ELF objects')
    return blobs


def build(target):
    rows, records, harness = [HEADER], [], {}
    with tempfile.TemporaryDirectory() as td:
        bound = {}
        for mode, units in BUILDS:
            blobs = compile_objects(td, mode, units)
            ledger = compare.Ledger(target, Path(td) / f'{mode}.pickle')
            harness[mode] = ledger.add_objects(f'{BUILD} {mode} {units}', blobs)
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
        cols = [f'{start:x}', owner, '-', why, ident, str(len(row)), str(literal), f'{BUILD} {mode} {units}', symbol]
        rows.append(chr(9).join(cols))
        records.append(dict(start=f'{start:x}', result=why, record=ident, symbol=symbol, size=size,
                            literal=literal, compiled=enc(frame)))
    (HERE / 'results.tsv').write_text(chr(10).join(rows) + chr(10))
    (HERE / 'records.jsonl').write_text(''.join(json.dumps(r, sort_keys=True) + chr(10) for r in records))
    summary = dict(harness=harness, totals=totals(target, rows[1:]))
    (HERE / 'summary.json').write_text(json.dumps(summary, indent=1, sort_keys=True) + chr(10))
    return summary


def totals(target, rows):
    out, seen = {}, set()
    for line in rows:
        start, result = int(line.split('\t')[0], 16), line.split('\t')[3]
        if start in seen:
            raise ValueError(f'duplicate window row {start:x}')
        seen.add(start)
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
    reg = {w['start']: w for w in byte_progress.load_registry(ROOT)['windows'] if w.get('target', 'node115') == 'node115'}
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
