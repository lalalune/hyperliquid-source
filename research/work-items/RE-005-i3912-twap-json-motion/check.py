"""RE-005 #3912. Compare the complete in-place TWAP JSON conversion."""
import argparse
import importlib.util
import json
from pathlib import Path
import re

HERE = Path(__file__).resolve().parent
ROOT = Path.cwd().resolve()
PACKETS = ROOT / 'research/work-items'
peer = PACKETS / 'RE-005-i3912-twap-convert'
spec = importlib.util.spec_from_file_location('twap_pair', peer / 'check.py')
P = importlib.util.module_from_spec(spec)
spec.loader.exec_module(P)
R, require = P.R, P.require
START = 0x3c4b540
SIZE = 332
DESTS = [0x7bc409, 0x6476a60, 0x39d5fd0, 0x64e4d00, 0x46f3570]
P.CASES[START] = (SIZE, 117, 320, DESTS, 0x3a49750, 3653, (0x3a49be5, 0x3a49d73))


def find(directory):
    functions = {}
    for path in sorted(directory.glob('twap.*.o')):
        for name, body, fields in R.read_object(path)[0]:
            functions[name] = (path, body, fields)
    name, = [n for n, (_, _, fields) in functions.items()
             if 'twap..Twap$u20$as$u20$serde_core..de..Deserialize' in n
             and 'serde_json..error..Error' in fields[-1][1][1]]
    return name, functions


def stores(directory):
    name, funcs = find(directory)
    path, body, _ = funcs[name]
    ir = path.with_suffix('.ll').read_text(encoding="utf-8")
    block, = [m.group() for m in re.finditer(r'^define [^\n]+\{\n.*?^}', ir, re.S | re.M)
              if name in m.group().splitlines()[0]]
    lines = [line.strip() for line in block.splitlines() if ' = phi ' in line or
             'inttoptr i64' in line or re.search(r'store (i64|ptr) .*, ptr %_0,', line)]
    print(directory.name, len(body), R.digest(body), lines)
    return lines


def collect(image, directory):
    name, funcs = find(directory / 'motion')
    path, body, fields = funcs[name]
    require(len(body) == SIZE, 'extent')
    rows, data = R.records(image, {START: ((name, body, fields), 'literals')}, b'')
    doc = R.pack(rows)
    doc.update(cfi=P.cfi(path, START, SIZE), comparison=R.compare(body, image.body(START), rows[0]['relocations']),
               target_body_sha256=R.digest(image.body(START)), destinations=DESTS, helpers=[], controls=[])
    for idx in (2, 4):
        symbol = fields[idx][1][1]
        child = funcs[symbol][1]
        target = image.body(DESTS[idx])
        doc['helpers'].append(dict(start=DESTS[idx], symbol=R.short(symbol), target_size=len(target),
                                   source_size=len(child), target_sha256=R.digest(target),
                                   source_sha256=R.digest(child)))
    for subdir, length in [('', 328), ('separate', 335)]:
        n, fs = find(directory / subdir)
        x = fs[n][1]
        require(len(x) == length, 'extent control')
        doc['controls'].append(dict(start=START, target_size=SIZE, source_size=length,
                                    target_sha256=R.digest(image.body(START)), source_sha256=R.digest(x)))
    before, after = (stores(directory / mode) for mode in ('separate', 'motion'))
    require(not any('phi ptr' in l for l in before) and any('phi ptr' in l for l in after)
            and any('inttoptr' in l for l in after), 'merged word')
    n, fs = find(directory / 'thin')
    _, thin, refs = fs[n]
    require(len(thin) == SIZE and [r for r, _ in refs] == rows[0]['relocations'], 'thin mask')
    result = R.compare(thin, image.body(START), rows[0]['relocations'])
    diff = result['non_relocation_difference_offsets']
    require(len(diff) == 72 and min(diff) == 206 and not result['relocation_qualified'], 'thin mismatch')
    print('ThinLTO', R.digest(thin), result)
    return doc, data


def check(image, doc, data):
    require(doc['target_sha256'] == R.SHA and len(data) == SIZE, 'identity')
    row, = R.unpack(doc)
    require(row['start'] == START, 'start')
    print(R.SHA, R.measure(image, [row], data))
    P.check_one(image, doc, data, row)
    require(image.at(START + 154, 7) == bytes.fromhex('48890340886b16'), 'shared output')
    require(image.at(START + 327, 1) == b'\xe9' and image.operand(START, 328) == START + 154, 'return edge')


def register(image, doc):
    require(HERE.parent == PACKETS, 'packet path')
    R.REL = HERE.relative_to(ROOT).as_posix()
    R.PREFIX = 'node115-aw-twap-json-motion-'
    R.CRATE = 'twap..Twap'
    require(R.register(image, R.unpack(doc)) == (1, SIZE), 'overlap')
    pins = json.loads((ROOT / 'research/byte-windows.json').read_text(encoding="utf-8"))['evidence_sha256']
    for f in ('comparison.json', 'bodies.bin'):
        pins[R.REL + '/' + f] = R.digest((HERE / f).read_bytes())
    P.replace_windows(ROOT, {}, pins)


if __name__ == '__main__':
    parser = argparse.ArgumentParser()
    parser.add_argument('--objects', type=Path)
    parser.add_argument('--write', action='store_true')
    parser.add_argument('--register', action='store_true')
    args = parser.parse_args()
    image = R.Image(R.NODE.read_bytes())
    meta, bodies = HERE / 'comparison.json', HERE / 'bodies.bin'
    if args.objects:
        doc, data = collect(image, args.objects)
        check(image, doc, data)
        if args.write:
            meta.write_text(json.dumps(doc, indent=2) + '\n', encoding="utf-8")
            bodies.write_bytes(data)
        require(doc == json.loads(meta.read_text(encoding="utf-8")) and data == bodies.read_bytes(), 'rebuild')
        print('object replay equal')
    else:
        doc = json.loads(meta.read_text(encoding="utf-8"))
        check(image, doc, bodies.read_bytes())
    if args.register:
        register(image, doc)
