"""RE-002 #11364 / #3922: unwind records of seven registered evm-rpc windows that no unwind ledger compared.

The seven windows are relocation-qualified (or raw-equal) full-FDE windows of component evm-rpc, but
none of the committed unwind ledgers holds a record for them, so the catalogue counts them as
compared code without an unwind result. Their sources are five offline packets:

  0x16bff00  RE-012-node115-agy-transport-evmrpc-b1            build.sh, response_normal.o
  0x173fb60  RE-002-node115-config-median-user-state-readers   build.sh, program `file`
  0x1740070  RE-002-node115-config-median-user-state-readers   build.sh, program `file`
  0x17433f0  RE-002-node115-config-median-user-state-readers   build.sh, program `file`
  0x17059e0  RE-002-i3929-elf-json-locations                   build.sh, linked image `duration`
  0x2a35640  RE-011-node115-i3922-lookup-placements            donor driver RE-011-node115-i3922-step2-b
  0x2a5ec30  RE-002-node115-part-vendored-crates-13-axum-boxed census.py --build

`--build` runs those builds into a fresh directory under work/, binds one compiled function to each
window (name pattern plus code equality outside relocation fields; for the linked `duration` image,
equality with the committed duration.bin outside its recorded relocation fields), and compares the
.eh_frame record, CIE, personality and LSDA with tools/unwind_compare_115.py. Without `--build` the
committed records are rechecked against #115 with no compiler, followed by negative controls.

  verify.py           recheck results.tsv / records.jsonl against #115 (offline, no compiler) + controls
  verify.py --build   rebuild, bind, and rewrite results.tsv, records.jsonl, summary.json

The captured #115 binary is parsed statically, never executed. Nothing built is run.
"""
import argparse
import glob
import importlib.util
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import sys
import tempfile
from hashlib import sha256

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
WI = ROOT / 'research/work-items'
sys.path.insert(0, str(ROOT / 'tools'))
import byte_progress  # noqa: E402
import unwind_compare_115 as unwind  # noqa: E402

spec = importlib.util.spec_from_file_location('unwind_comparison_compare', WI / 'RE-002-node115-unwind-comparison/compare.py')
compare = importlib.util.module_from_spec(spec)
spec.loader.exec_module(compare)

AGY = 'RE-012-node115-agy-transport-evmrpc-b1'
CFG = 'RE-002-node115-config-median-user-state-readers'
DUR = 'RE-002-i3929-elf-json-locations'
LKP = 'RE-011-node115-i3922-lookup-placements'
AXM = 'RE-002-node115-part-vendored-crates-13-axum-boxed'
# start -> (owner packet, build key, mangled-name pattern)
WINDOWS = {
    0x16bff00: (AGY, 'agy', r'^copy_json$'),
    0x173fb60: (CFG, 'cfg', r'12EvmRpcConfig.*9visit_seq'),
    0x1740070: (CFG, 'cfg', r'14read_from_file.*12EvmRpcConfigEB2_$'),
    0x17433f0: (CFG, 'cfg', r'9any_inner.*12EvmRpcConfig'),
    0x17059e0: (DUR, 'dur', r'8Duration.*11deserialize.*serde_json2de12Deserializer.*7StrRead'),
    0x2a35640: (LKP, 'lkp', r'14profiled_reads4lock4read.*6lookup'),
    0x2a5ec30: (AXM, 'axm', r'p13n3bxd9via_parts'),
}
HEADER = 'start\tpacket\tprior\tresult\trecord\tseen\tliteral\tbuild\tsymbol'


BYTES = ('cfa', 'cie', 'lsda')


def enc(frame):
    """JSON form of the compared fields: byte fields as hex, the type list as a list."""
    out = {}
    for f in unwind.FIELDS:
        v = frame[f]
        out[f] = v.hex() if f in BYTES and v is not None else list(v) if f == 'types' and v is not None else v
    return out


def dec(rec):
    out = {}
    for f in unwind.FIELDS:
        v = rec[f]
        out[f] = bytes.fromhex(v) if f in BYTES and v is not None else tuple(v) if f == 'types' and v is not None else v
    return out


def run(cmd, **kw):
    subprocess.run(cmd, cwd=ROOT, check=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, **kw)


def build_sources(out):
    """Run the five source builds; return build key -> list of compiled files."""
    files = {}
    run(['sh', str(WI / AGY / 'build.sh'), str(out / 'agy')])
    files['agy'] = [out / 'agy/response_normal.o']
    run(['bash', str(WI / CFG / 'build.sh'), str(out / 'cfg')], env=dict(os.environ, RUNS='first', PROGRAMS='file'))
    files['cfg'] = sorted(Path(p) for p in glob.glob(str(out / 'cfg/first-file/*.o')))
    name = out.relative_to(ROOT / 'work').as_posix().replace('/', '-') + '-dur'
    run(['bash', str(WI / DUR / 'build.sh'), name])
    files['dur'] = [ROOT / 'work' / name / 'duration']
    run([sys.executable, '-B', str(WI / AXM / 'census.py'), '--build', str(out / 'axm')])
    files['axm'] = sorted(Path(p) for p in glob.glob(str(out / 'axm/*/*.o')))
    lspec = importlib.util.spec_from_file_location('lookup_placements', WI / LKP / 'verify.py')
    lp = importlib.util.module_from_spec(lspec)
    lspec.loader.exec_module(lp)
    donor = lp.load()
    (out / 'lkp').mkdir()
    h = donor.prepare(out / 'lkp')
    donor.compile_probe(out / 'lkp', h)
    objects, _, _, digest = donor.extract(out / 'lkp')
    obj, = [o for o in objects if sha256(o.b).hexdigest() == digest]
    (out / 'lkp/lookup.o').write_bytes(obj.b)
    files['lkp'] = [out / 'lkp/lookup.o']
    return files, ROOT / 'work' / name


def linked_body_equal(image, symbol, start, size):
    """The linked duration body equals the committed duration.bin outside its relocation fields."""
    rec = json.loads((WI / DUR / 'duration.json').read_text(encoding="utf-8"))
    ref = (WI / DUR / 'duration.bin').read_bytes()
    unwind.require(sha256(ref).hexdigest() == rec['source_body_sha256'] and rec['start'] == start, 'duration.bin')
    va = image.symbols[symbol]
    body = image.body(va, size)
    masked = set()
    for r in rec['relocations']:
        masked.update(range(r['offset'], r['offset'] + r['width']))
    return len(body) == len(ref) and all(a == b or i in masked for i, (a, b) in enumerate(zip(body, ref)))


def bind(target, start, files, pattern):
    """The single compiled function for one window, with its unwind record."""
    rx = re.compile(pattern)
    want = target.frame(start)
    code = target.body(start, want['range'])
    hits = []
    for path in files:
        data = path.read_bytes()
        if int.from_bytes(data[16:18], 'little') == 1:
            obj = unwind.Object(data)
            for names, shndx, offset, size in obj.functions():
                if rx.search(names[0]) and size == want['range']:
                    body, fields = obj.body(shndx, offset, size)
                    if unwind.same_code(body, fields, code) and obj.relaxed(shndx, offset, body, code):
                        hits.append((names[0], obj.frame(shndx, offset), len(code) - sum(w for _, w in fields)))
        else:
            image = unwind.Image(data)
            for name in image.symbols:
                if rx.search(name) and linked_body_equal(image, name, start, want['range']):
                    hits.append((name, image.frame(image.symbols[name]), None))
    unwind.require(len(hits) == 1, f'{start:x}: {len(hits)} bound functions')
    return hits[0]


def build(target):
    work = ROOT / 'work'
    work.mkdir(exist_ok=True)
    out = Path(tempfile.mkdtemp(prefix='unwind-sweep-evm-rpc-', dir=work))
    try:
        files, dur = build_sources(out)
        cat = {w['start']: w for w in json.loads((ROOT / 'research/catalogue/byte-coverage.json').read_bytes())['windows']
               if w.get('target', 'node115') == 'node115'}
        rows, records = [HEADER], []
        for start, (owner, key, pattern) in sorted(WINDOWS.items()):
            symbol, frame, literal = bind(target, start, files[key], pattern)
            literal = cat[start]['non_relocation_bytes'] if literal is None else literal
            result = unwind.cause(frame, target.frame(start))
            ident = compare.digest(frame)
            rows.append(f'{start:x}\t{owner}\t-\t{result}\t{ident}\t1\t{literal}\tresearch/work-items/{owner}\t{symbol}')
            records.append(dict(start=f'{start:x}', result=result, record=ident, symbol=symbol,
                                size=target.fdes[start]['end'] - start, literal=literal, compiled=enc(frame)))
    finally:
        shutil.rmtree(out, ignore_errors=True)
        if 'dur' in locals():
            shutil.rmtree(dur, ignore_errors=True)
    (HERE / 'results.tsv').write_text('\n'.join(rows) + '\n', encoding="utf-8")
    (HERE / 'records.jsonl').write_text(''.join(json.dumps(r, sort_keys=True) + '\n' for r in records), encoding="utf-8")
    summary = dict(sources=sorted({v[0] for v in WINDOWS.values()}), totals=totals(target, rows[1:]))
    (HERE / 'summary.json').write_text(json.dumps(summary, indent=1, sort_keys=True) + '\n', encoding="utf-8")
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
    """Recheck every row: registered evm-rpc full-FDE window, compiled record digest and verdict against #115."""
    if rows is None:
        rows = (HERE / 'results.tsv').read_text(encoding="utf-8").splitlines()
    if records is None:
        records = [json.loads(line) for line in (HERE / 'records.jsonl').read_text(encoding="utf-8").splitlines() if line.strip()]
    unwind.require(rows[0] == HEADER, 'header')
    reg = {w['start']: w for w in byte_progress.load_registry(ROOT)['windows'] if w.get('target', 'node115') == 'node115'}
    kept = {r['start']: r for r in records}
    seen = set()
    for line in rows[1:]:
        start, packet, prior, result, ident, nseen, literal, build_, symbol = line.split('\t')
        va = int(start, 16)
        unwind.require(va in WINDOWS and va not in seen, f'{start}: unexpected or duplicate row')
        unwind.require(packet == WINDOWS[va][0] and re.search(WINDOWS[va][2], symbol) is not None, f'{start}: source')
        seen.add(va)
        w = reg.get(va)
        unwind.require(w is not None and w['component'] == 'evm-rpc' and w['end'] == target.fdes[va]['end'],
                       f'{start}: not a registered evm-rpc FDE window')
        rec = kept[start]
        unwind.require(rec['symbol'] == symbol and rec['result'] == result, f'{start}: record row mismatch')
        compiled = dec(rec['compiled'])
        unwind.require(compare.digest(compiled) == ident == rec['record'], f'{start}: compiled digest')
        tframe = target.frame(va)
        unwind.require(unwind.cause(compiled, tframe) == result, f'{start}: verdict {result}')
        unwind.require((compare.digest(tframe) == ident) == (result == 'equal'), f'{start}: target digest')
    unwind.require(seen == set(WINDOWS), 'missing rows')
    saved = json.loads((HERE / 'summary.json').read_text(encoding="utf-8"))['totals']
    unwind.require(totals(target, rows[1:]) == saved, 'totals mismatch')
    return len(rows) - 1, saved


def controls(target):
    rows = (HERE / 'results.tsv').read_text(encoding="utf-8").splitlines()
    records = [json.loads(line) for line in (HERE / 'records.jsonl').read_text(encoding="utf-8").splitlines() if line.strip()]
    cases = []
    bad = list(rows)
    p = bad[1].split('\t')
    p[4] = ('0' if p[4][0] != '0' else '1') + p[4][1:]
    bad[1] = '\t'.join(p)
    cases.append(('row digest altered', bad, records))
    br = [json.loads(json.dumps(r)) for r in records]
    cfa = bytearray.fromhex(br[1]['compiled']['cfa'])
    cfa[1] ^= 1
    br[1]['compiled']['cfa'] = cfa.hex()
    cases.append(('compiled CFA program byte flipped', rows, br))
    br = [json.loads(json.dumps(r)) for r in records]
    br[2]['compiled']['range'] += 1
    cases.append(('compiled range off by one', rows, br))
    br = [json.loads(json.dumps(r)) for r in records]
    lsda = next(r for r in br if r['compiled']['lsda'])
    table = bytearray.fromhex(lsda['compiled']['lsda'])
    table[-1] ^= 1
    lsda['compiled']['lsda'] = table.hex()
    cases.append(('compiled LSDA byte flipped', rows, br))
    bad = list(rows)
    p = bad[1].split('\t')
    p[3] = 'equal' if p[3] != 'equal' else 'padding'
    bad[1] = '\t'.join(p)
    cases.append(('verdict relabelled', bad, records))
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
