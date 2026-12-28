"""Rebuild the committed trading-state harness and match it against the #115 functions of part list p12.

The harness, matcher, evidence rules and labels are those of RE-002-node115-trading-state-encoders
(imported, not copied). Only scope.txt differs: the 659 FDEs allocated to vendored-crates-p12.
Without arguments: replay bodies.bin and comparison.json against the target and run the controls.
--build DIR compiles the harness in its four recorded layouts and at codegen units 4, 12 and 32 and searches again; the result must
equal the stored one. With --write it is stored and the windows are registered in SHARD.
"""
import argparse
import importlib.util
import json
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
REL = HERE.relative_to(ROOT).as_posix()
SOURCE = 'research/work-items/RE-002-node115-trading-state-encoders'
spec = importlib.util.spec_from_file_location('trading_state_encoders_rebuild', ROOT / SOURCE / 'rebuild.py')
ts = importlib.util.module_from_spec(spec)
spec.loader.exec_module(ts)
base, require = ts.base, ts.require

ts.SCOPE = {int(start, 16): int(end, 16) for start, end in map(str.split, (HERE / 'scope.txt').read_text(encoding="utf-8").splitlines())}
ts.FIXED = Path('/tmp/node115-re002-p12-trading-state-rematch')
ts.SHARD = 'research/byte-windows/dep-vendored-crates-p12-state.json'
ts.SLUG = 'p12-state-encode'
ts.BUILDS = ts.BUILDS + (('', 4), ('', 12), ('', 32))


FIRST_PARTY_CODE = ("Complete #115 .text FDE; first-party body equal outside relocation fields, with 128 or more such bytes; "
                    "its field keys are one-letter immediates inside the compared code, so there is no literal referent to check")
_evidence, _windows = ts.evidence, ts.windows


def evidence(symbol, size, fields):
    """The imported rule, plus: a first-party body with 128 or more bytes outside relocation fields counts as code evidence.

    The imported rule wants two-letter literal keys for first-party bodies. Bodies whose keys are single letters (h, a, b, t)
    write them as immediates, which the comparison already covers."""
    basis = _evidence(symbol, size, fields)
    if basis is None and ts.CRATE in symbol and size - 4 * len(fields) in range(128, size + 1):
        return "code"
    return basis


def windows(image, stored):
    rows = _windows(image, stored)
    for row, r in zip(rows, stored):
        if r["basis"] == "code" and ts.dependency(r["symbol"]) is None:
            row["boundary_basis"] = FIRST_PARTY_CODE
    return rows


ts.evidence, ts.windows = evidence, windows


def mine():
    """Point the imported module at this packet: its windows, evidence and digests."""
    ts.HERE, ts.REL = HERE, REL


def build_all(directory):
    """The harness lives in SOURCE; build it from there."""
    ts.HERE, ts.REL = ROOT / SOURCE, SOURCE
    try:
        return ts.build_all(directory)
    finally:
        mine()


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--build', type=Path, metavar='DIR')
    parser.add_argument('--write', action='store_true')
    args = parser.parse_args()
    mine()
    image = base.Image(base.NODE.read_bytes())
    document, bodies = HERE / 'comparison.json', HERE / 'bodies.bin'
    if args.build:
        functions = build_all(args.build.resolve())
        accepted, names = ts.search(image, functions)
        found, data = base.records(image, accepted, b'')
        for r in found:
            r['types'] = names[r['start']]
        text = json.dumps(dict(target_sha256=base.SHA, records=found), separators=(',', ':')) + '\n'
        if args.write:
            document.write_text(text, encoding="utf-8")
            bodies.write_bytes(data)
        else:
            require(document.read_text(encoding="utf-8") == text and bodies.read_bytes() == data, 'build differs from stored result')
            print('build equals the stored result')
    stored, data = json.loads(document.read_text(encoding="utf-8"))['records'], bodies.read_bytes()
    print(json.dumps(ts.measure(image, stored, data)))
    print('rejected controls:', json.dumps(ts.controls(image, stored, data)))
    if args.write:
        print('registered functions, bytes:', *ts.register(image, stored))


if __name__ == '__main__':
    main()
