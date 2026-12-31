"""RE-002 #11364 / #3925: unwind records of the two SubAccountTracker lookup windows.

0x366af60 (master_lookup, 213 B) and 0x366b040 (is_sub_account, 134 B) are registered to vaults by
RE-001-i3925-sub-account-lookup-relocations, which keeps no source. Their source is the rustc 1.95.0
rebuild of RE-007-node115-risk-exchange-vaults-logic-byte-matches (stubs.rs + main.rs, two-step build),
which no unwind sweep compiles. This script compiles it, binds compiled functions to #115 windows with
the relocation-qualified binding of RE-002-node115-unwind-comparison/compare.py, and compares the
.eh_frame record and LSDA of the two vaults windows.

  verify.py           recheck results.tsv / records.jsonl against #115 (offline, no compiler) + controls
  verify.py --build   compile, bind, and rewrite results.tsv, records.jsonl, summary.json

The captured #115 binary is parsed statically, never executed. The object is never linked or run.
"""
import argparse
import importlib.util
import json
from pathlib import Path
import subprocess
import sys
import tempfile

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
CMP = ROOT / 'research/work-items/RE-002-node115-unwind-comparison/compare.py'
SRC = ROOT / 'research/work-items/RE-007-node115-risk-exchange-vaults-logic-byte-matches'
OWNER = 'RE-001-i3925-sub-account-lookup-relocations'
spec = importlib.util.spec_from_file_location('unwind_comparison_compare', CMP)
compare = importlib.util.module_from_spec(spec)
spec.loader.exec_module(compare)
unwind = compare.unwind
sys.path.insert(0, str(ROOT / 'tools'))
import byte_progress  # noqa: E402

WINDOWS = {0x366af60: 'main::vault_master_lookup_213', 0x366b040: 'main::vault_is_sub_account_134'}
HEADER = 'start\tpacket\tprior\tresult\trecord\tseen\tliteral\tbuild\tsymbol'
BUILD = str(SRC.relative_to(ROOT)) + '/main.rs'


def enc(frame):
    return {f: (frame[f].hex() if isinstance(frame[f], bytes) else frame[f]) for f in unwind.FIELDS}


def dec(rec):
    out = {}
    for f in unwind.FIELDS:
        v = rec[f]
        out[f] = bytes.fromhex(v) if isinstance(v, str) else v
    return out


def compile_objects(td):
    common = ['rustc', '+1.95.0', '--edition=2021', '-C', 'opt-level=3', '-C', 'overflow-checks=yes']
    subprocess.check_call(common + ['--crate-type=rlib', '-C', 'embed-bitcode=no',
                                    '-o', f'{td}/libstubs.rlib', str(SRC / 'stubs.rs')])
    subprocess.check_call(common + ['--crate-type=bin', '-C', 'relocation-model=pie', '-C', 'codegen-units=1',
                                    '--extern', f'stubs={td}/libstubs.rlib', '--emit=obj',
                                    '-o', f'{td}/main.o', str(SRC / 'main.rs')])
    return Path(td, 'main.o').read_bytes()


def build(target):
    with tempfile.TemporaryDirectory() as td:
        blob = compile_objects(td)
        ledger = compare.Ledger(target, Path(td) / 'ledger.pickle')
        harness = ledger.add_objects(BUILD, [blob])
        obj = unwind.Object(blob)
        frames = {}
        for names, shndx, offset, size in obj.functions():
            frames[names[0]] = (obj.frame(shndx, offset), size)
    rows, records = [HEADER], []
    for start, want in sorted(WINDOWS.items()):
        row = ledger.rows.get(start)
        unwind.require(row is not None, f'{start:x}: no compiled function bound')
        ident, (why, _, symbol, literal) = next(iter(row.items()))
        unwind.require(want.split('::')[-1] in symbol, f'{start:x}: bound to {symbol}')
        frame, size = frames[symbol]
        unwind.require(size == target.fdes[start]['end'] - start, f'{start:x}: size')
        rows.append(f'{start:x}\t{OWNER}\t-\t{why}\t{ident}\t{len(row)}\t{literal}\t{BUILD}\t{symbol}')
        records.append(dict(start=f'{start:x}', result=why, record=ident, symbol=symbol, size=size,
                            literal=literal, compiled=enc(frame)))
    (HERE / 'results.tsv').write_text('\n'.join(rows) + '\n')
    (HERE / 'records.jsonl').write_text(''.join(json.dumps(r, sort_keys=True) + '\n' for r in records))
    summary = dict(harness=harness, totals=totals(target, rows[1:]))
    (HERE / 'summary.json').write_text(json.dumps(summary, indent=1, sort_keys=True) + '\n')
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
    br = [json.loads(json.dumps(r, sort_keys=True)) for r in records]
    cfa = bytearray.fromhex(br[0]['compiled']['cfa'])
    cfa[1] ^= 1
    br[0]['compiled']['cfa'] = cfa.hex()
    cases.append(('compiled CFA program byte flipped', rows, br))
    br = [json.loads(json.dumps(r, sort_keys=True)) for r in records]
    br[1]['compiled']['range'] += 1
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
