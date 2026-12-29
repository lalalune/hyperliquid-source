"""Six shard routers and five route releases of node #115 with their reconstructed callees (#115 is read as data).

  verify.py               check records.json, no compiler needed
  verify.py --self-test   also run the damaged-record controls
  verify.py --rebuild     build the harness twice, offline with an empty CARGO_HOME, and compare with records.json
  verify.py --controls    --rebuild, and build once with `#[inline]` on the flush and drop of the line writer; the
                          releases must then reach other code
  verify.py --write       --rebuild, then write records.json
"""
from concurrent.futures import ThreadPoolExecutor
import copy
import json
from pathlib import Path
import sys
import tempfile

sys.dont_write_bytecode = True
HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent / 'RE-009-i3910-storage-reference-check'))
import verify as references  # noqa: E402  (the reference packet; before refs, which extends sys.path)
import refs  # noqa: E402

closure, require = refs.raw_equal.closure, refs.require
RECORDS = HERE / 'records.json'
ROUTERS = (0x3d4c7c0, 0x3d4cbe0, 0x3d4d000, 0x57c58d0, 0x57c5cf0, 0x57c6110)
RELEASES = (0x2ddea30, 0x51b2d90, 0x5b0a510, 0x5b0d4b0, 0x5b27940)
WINDOWS = sorted(ROUTERS + RELEASES)
# Fields that are not equal: the table of key prefixes, compared entry by entry in
# RE-009-node115-storage-4of4-dec24-pointer-tables, and the writer drop of one release (163 B in #115, 360 B here).
PREFIXES = 0xdc
OPEN = {**{a: [PREFIXES] for a in ROUTERS}, 0x2ddea30: [0x3c, 0x70]}
# The same with `#[inline]` on the flush and drop of the line writer.
WRITER = (0x3c, 0x70)


def compare(target, library, folder):
    rows = refs.best([dict(r, harness='harness') for r in refs.windows(folder, target, WINDOWS, library)])
    for row in rows:
        body, code = bytes.fromhex(row.pop('body')), target.elf.body(int(row['start'], 16), row['bytes'])
        gaps = [(f['offset'], 4) for f in row['fields']]
        require(closure.masked(body, gaps) == closure.masked(code, gaps), f"{row['start']}: code differs")
        for f in row['fields']:
            if 'location' in f['compiled']:
                f['compiled']['location'][0] = refs.path_tail(f['compiled']['location'][0])
    return rows


def unequal(rows):
    found = {int(r['start'], 16): [f['offset'] for f in r['fields'] if f['class'] not in (*refs.SAME, 'cell')]
             for r in rows}
    return {a: offsets for a, offsets in found.items() if offsets}


def rebuild(target, folder, control):
    """Two builds at once, the control with them; both builds must give the same records."""
    library = refs.placer.library()

    def one(turn):
        out = folder / turn
        (out / 'home').mkdir(parents=True)
        words = ['--features', 'base_liner/neg_inline'] if turn == 'inline' else []
        return closure.cargo(HERE / 'harness', out / 'target', closure.environment(out / 'home'), *words)

    turns = ['a', 'b'] + ['inline'] * control
    with ThreadPoolExecutor(3) as pool:
        folders = dict(zip(turns, pool.map(one, turns)))
    first, second = (compare(target, library, folders[t]) for t in 'ab')
    require(first == second, 'the two builds differ')
    if control:
        have = unequal(compare(target, library, folders['inline']))
        print('control: `#[inline]` on the writer:', json.dumps({hex(a): list(map(hex, o)) for a, o in have.items()}))
        require(all(set(WRITER) <= set(have.get(a, ())) for a in RELEASES), 'control build still equal')
    return first


def check(target, record):
    """Everything the reference packet checks; the open fields are the listed ones; direct calls reach a function."""
    references.check(target, record)
    start = int(record['start'], 16)
    code = target.elf.body(start, record['bytes'])
    require(unequal([record]).get(start, []) == OPEN.get(start, []), f'{start:#x}: open fields')
    for f in record['fields']:
        at = f['offset']
        if code[at - 1] in (0xe8, 0xe9) and f['kind'] in (2, 4):
            to = start + at + 4 + int.from_bytes(code[at:at + 4], 'little', signed=True)
            require(to in target.elf.fdes or to in target.plt, f'{start:#x}+{at:#x}: call into the middle of a function')


def controls(target, records):
    """Every damaged record must be refused, each for one changed bit or one changed field."""
    def flip(text, bit):
        data = bytearray.fromhex(text)
        data[bit // 8] ^= 1 << bit % 8
        return data.hex()

    def field(row, kind):
        return next(f for f in row['fields'] if f['class'] == kind)

    def callee(row):
        f = field(row, 'code')
        f['compiled']['sha256'] = flip(f['compiled']['sha256'], 9)

    def destination(row):
        f = field(row, 'code')
        f['to'] = hex(int(f['to'], 16) ^ 16)

    def constant(row):
        f = next(f for f in row['fields'] if f['class'] == 'data' and not f['compiled']['pointers'])
        f['compiled']['data'] = flip(f['compiled']['data'], 3)

    def line(row):
        field(row, 'location')['compiled']['location'][1] ^= 1

    def offset(row):
        row['fields'][2]['offset'] ^= 1

    def hidden(row):
        next(f for f in row['fields'] if f['offset'] == PREFIXES)['class'] = 'data'

    first, last, release = ROUTERS[0], ROUTERS[-1], RELEASES[1]
    cases = [
        ('one bit of the code digest', first, lambda r: r.update(sha256=flip(r['sha256'], 100))),
        ('one bit of a callee digest', release, callee),
        ('one bit of a call destination', RELEASES[2], destination),
        ('one bit of a constant', first, constant),
        ('one bit of a source line', last, line),
        ('one bit of an operand delta', last, lambda r: field(r, 'data').update(delta=field(r, 'data')['delta'] ^ 1)),
        ('one bit of a field offset', release, offset),
        ('open field recorded as equal', first, hidden),
        ('dropped field', RELEASES[3], lambda r: r['fields'].pop()),
        ('extent one byte short', RELEASES[4], lambda r: r.update(bytes=r['bytes'] - 1)),
        ('start moved by 16', last, lambda r: r.update(start=hex(last + 16))),
        ('writer drop recorded as equal', 0x2ddea30, lambda r: field(r, 'other').update({'class': 'code'})),
    ]
    for name, start, damage in cases:
        good = next(r for r in records if int(r['start'], 16) == start)
        bad = copy.deepcopy(good)
        damage(bad)
        require(bad != good, f'{name}: nothing damaged')
        try:
            check(target, bad)
        except (ValueError, SystemExit, AssertionError, KeyError):
            print('control rejected:', name)
            continue
        raise SystemExit(f'control accepted: {name}')


def main(args):
    require(not set(args) - {'--self-test', '--rebuild', '--controls', '--write'}, __doc__)
    target = refs.Target()
    if set(args) & {'--rebuild', '--controls', '--write'}:
        (refs.ROOT / 'work').mkdir(exist_ok=True)
        with tempfile.TemporaryDirectory(dir=refs.ROOT / 'work') as scratch:
            rows = rebuild(target, Path(scratch), '--controls' in args)
        print('harness built twice, registry-free, empty CARGO_HOME: records identical')
        if '--write' in args:
            RECORDS.write_text('[\n' + ',\n'.join(json.dumps(r, separators=(',', ':')) for r in rows) + '\n]\n', encoding="utf-8")
        # Symbol hashes depend on the checkout path.
        plain = [[{k: v for k, v in r.items() if k != 'symbol'} for r in x] for x in (rows, json.loads(RECORDS.read_text(encoding="utf-8")))]
        require(plain[0] == plain[1], 'rebuilt records differ from records.json')
        print('rebuilt records equal records.json')
    records = json.loads(RECORDS.read_text(encoding="utf-8"))
    require([int(r['start'], 16) for r in records] == WINDOWS, 'windows')
    for record in records:
        check(target, record)
    print('PASS', references.summary(records))
    if '--self-test' in args:
        controls(target, records)


if __name__ == '__main__':
    main(sys.argv[1:])
