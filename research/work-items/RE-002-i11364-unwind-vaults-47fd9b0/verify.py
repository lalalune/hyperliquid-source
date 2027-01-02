"""RE-002 #11364 / #3925: unwind record of 0x47fd9b0, the last function given to vaults without an unwind verdict.

  verify.py                      recheck record.json against #115 (offline, no compiler) and run the controls
  verify.py --objects DIR        also find the function in the objects of `build.sh` and require the committed record
  verify.py --objects DIR --write    rewrite record.json

The captured #115 binary is parsed statically, never executed. Compiled binaries are never run.
"""
import argparse
import hashlib
import importlib.util
import json
from pathlib import Path
import sys

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
CMP = ROOT / 'research/work-items/RE-002-node115-unwind-comparison/compare.py'
spec = importlib.util.spec_from_file_location('unwind_comparison_compare', CMP)
compare = importlib.util.module_from_spec(spec)
spec.loader.exec_module(compare)
unwind = compare.unwind
sys.path.insert(0, str(ROOT / 'tools'))
import byte_progress  # noqa: E402

START, END = 0x47FD9B0, 0x47FDB44
WINDOW = 'node115-unit-sweep-47fd9b0'
SYMBOL = 'TupleVisitor$LT$T0$C$T1$GT$$u20$as$u20$serde_core..de..Visitor$GT$9visit_seq'
HEX = ('cfa', 'cie', 'lsda')


def enc(frame):
    return {f: frame[f].hex() if isinstance(frame[f], bytes) else frame[f] for f in unwind.FIELDS}


def dec(rec):
    out = {f: bytes.fromhex(rec[f]) if f in HEX and rec[f] is not None else rec[f] for f in unwind.FIELDS}
    if isinstance(out['types'], list):
        out['types'] = tuple(out['types'])
    return out


def window():
    rows = [w for w in byte_progress.load_registry(ROOT)['windows'] if w['id'] == WINDOW]
    unwind.require(len(rows) == 1 and (rows[0]['start'], rows[0]['end']) == (START, END), 'registered window')
    return rows[0]


def bind(folder):
    """The one compiled function whose code is the registered body, and its .eh_frame record."""
    row, found = window(), []
    src = row['source']
    body = (ROOT / src['path']).read_bytes()[src['offset']:src['offset'] + src['length']]
    unwind.require(hashlib.sha256(body).hexdigest() == src['body_sha256'], 'registered body')
    count = 0
    for path in sorted(folder.rglob('*.o')):
        blob = path.read_bytes()
        if 'no-opt' in path.name or blob[:4] != b'\x7fELF' or SYMBOL.encode() not in blob:
            continue
        count += 1
        obj = unwind.Object(blob)
        for names, shndx, offset, size in obj.functions():
            if size == END - START and any(SYMBOL in n for n in names) and body in blob:
                found.append((names[0], obj.frame(shndx, offset)))
    unwind.require(len(found) == 1, f'{len(found)} compiled functions in {count} objects')
    name, frame = found[0]
    return dict(start=f'{START:x}', window=WINDOW, symbol=name, record=compare.digest(frame), compiled=enc(frame))


def check(target, rec):
    frame, compiled = target.frame(START), dec(rec['compiled'])
    unwind.require(int(rec['start'], 16) == START and rec['window'] == WINDOW and SYMBOL in rec['symbol'], 'identity')
    unwind.require(target.fdes[START]['end'] == END, 'FDE extent')
    unwind.require(compare.digest(compiled) == rec['record'], 'compiled digest')
    unwind.require(unwind.cause(compiled, frame) == 'equal', f'verdict {unwind.cause(compiled, frame)}')
    unwind.require(compare.digest(frame) == rec['record'], 'target digest')
    return compare.record_bytes(target, START)


def controls(target, rec):
    def flip(field, at):
        def change(r):
            b = bytearray.fromhex(r['compiled'][field])
            b[at] ^= 1
            r['compiled'][field] = b.hex()
            r['record'] = compare.digest(dec(r['compiled']))  # a consistent file, so that the comparison must reject it
        return change

    def rng(r):
        r['compiled']['range'] += 1
        r['record'] = compare.digest(dec(r['compiled']))

    size = len(rec['compiled']['cfa']) // 2
    cases = [(f'CFA program byte {i} changed', flip('cfa', i)) for i in (1, size // 2)]
    cases += [('CIE byte changed', flip('cie', 9)), ('range off by one', rng),
              ('digest altered', lambda r: r.update(record=r['record'][::-1])),
              ('other start', lambda r: r.update(start=f'{START + 16:x}'))]
    for name, change in cases:
        bad = json.loads(json.dumps(rec))
        change(bad)
        try:
            check(target, bad)
        except (ValueError, KeyError, SystemExit):
            print(f'CONTROL {name}: rejected')
            continue
        unwind.require(False, f'control accepted: {name}')


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument('--objects', type=Path)
    ap.add_argument('--write', action='store_true')
    args = ap.parse_args()
    target, path = unwind.load_target(), HERE / 'record.json'
    if args.objects:
        text = json.dumps(bind(args.objects), indent=1, sort_keys=True) + '\n'
        if args.write:
            path.write_text(text)
        unwind.require(path.read_text() == text, 'record.json differs from the build')
        print('OBJECTS PASS: the code is the registered body, the record is record.json')
    rec = json.loads(path.read_text())
    window()
    fde, lsda = check(target, rec)
    print(f'CHECK PASS: 0x{START:x} equal, FDE {fde} bytes, LSDA {lsda} bytes')
    controls(target, rec)
    print('CONTROLS PASS')


if __name__ == '__main__':
    main()
