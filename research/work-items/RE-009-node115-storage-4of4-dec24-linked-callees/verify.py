"""Eight storage windows of node #115 with their reconstructed callees (#115 is read as data, never executed).

  verify.py               check records.json, no compiler needed
  verify.py --self-test   also run the damaged-record controls
  verify.py --rebuild     build both programs twice, offline with an empty CARGO_HOME, and compare with records.json
  verify.py --controls    --rebuild, and build the tables program with the row type upstream; five calls must reach
                          other code
  verify.py --write       --rebuild, then write records.json
"""
from concurrent.futures import ThreadPoolExecutor
import copy
import json
from pathlib import Path
import shutil
import sys
import tempfile

sys.dont_write_bytecode = True
HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent / 'RE-009-i3910-storage-reference-check'))
import verify as references  # noqa: E402  (the reference packet; before refs, which extends sys.path)
import refs  # noqa: E402

closure, require = refs.raw_equal.closure, refs.require
RECORDS = HERE / 'records.json'
SAVE, READERS = 0x38c2e00, 0x232e7d0
ELEMENTS, ACCOUNT, BATCH, SLOT = (0x3c29090, 0x3c29210, 0x3c29370), 0x3d4c310, 0x3d4c440, 0x3d4c6a0
WINDOWS = {SAVE: 'save', READERS: 'save', **{a: 'tables' for a in (*ELEMENTS, ACCOUNT, BATCH, SLOT)}}
UNITS, STATEMENTS = 7, 20
# With the row type in an upstream crate and three units these fields call functions with other code.
UPSTREAM = {ACCOUNT: [0xcb], BATCH: [0x1b4, 0x1d4, 0x23e], SLOT: [0xb8]}


def slot_batch_sources(out, env):
    """The generated sources of RE-009-i3923-abci-slot-batch, checked against its recorded digests."""
    path = HERE.parent / 'RE-009-i3910-storage-dec24-unwind-wave2'
    closure.run([sys.executable, '-B', path / 'sources.py', out], env)
    recorded = json.loads((HERE.parent / 'RE-009-i3923-abci-slot-batch/census.json').read_text())['build']['inputs']
    for name, digest in recorded.items():
        require(closure.sha((out / name).read_bytes()) == digest, f'{name}: not the recorded source')
    return path / 'harness/deps'


def tables(out, env, units=UNITS, local=True):
    """The table functions in one crate. local: the row type and its error are in that crate, not in an upstream one."""
    probe = out / 'probe'
    probe.mkdir(parents=True)
    deps = closure.cargo(slot_batch_sources(probe, env), out / 'deps', env)

    def extern(*names):
        found = {n: sorted(deps.glob(f'lib{n}-*.rlib')) for n in names}
        require(all(len(f) == 1 for f in found.values()), 'one rlib of each crate')
        return [f'--extern={n}={f[0]}' for n, f in found.items()]

    common = ['rustc', '+1.95.0', '--edition=2021', '-O', '-Coverflow-checks=yes', f'-Ldependency={deps}',
              f'-Ldependency={out}/deps/release/deps', '-L.']
    source = (probe / 'linked.rs').read_text()
    rows = []
    if local:
        (probe / 'rows18').mkdir()
        shutil.move(probe / 'rows.rs', probe / 'rows18.rs')
        shutil.move(probe / 'rowerror.rs', probe / 'rows18/rowerror.rs')
        head = 'include!("allocator.rs");'
        require(source.count(head) == 1, 'allocator line')
        source = source.replace(head, head + '\nmod rows18;')
    else:
        closure.run([*common, '--crate-type=rlib', '-Ccodegen-units=16', '--crate-name=rows18',
                     *extern('alloy_primitives'), 'rows.rs'], env, probe)
        rows = ['--extern=rows18=librows18.rlib']
    # Unused code of a chosen size: it only moves the borders of the codegen units.
    steps = ''.join(f'x = x.wrapping_mul({2 * i + 3}) ^ (x >> {i + 1});' for i in range(STATEMENTS))
    source += f'\npub mod filler {{ #[inline(never)] #[no_mangle] pub fn filler(mut x: u64) -> u64 {{ {steps} x }} }}\n'
    (probe / 'linked.rs').write_text(source)
    closure.run([*common, '-Clto=thin', f'-Ccodegen-units={units}', '-Csave-temps', f'-Clinker={closure.LINKER}',
                 '-Clink-arg=-Wl,--unresolved-symbols=ignore-all', *rows,
                 *extern('blake3', 'revm_bytecode', 'rocksdb', 'alloy_primitives', 'base64', 'rmp_serde', 'serde'),
                 'linked.rs'], env, probe)
    return probe


def save(out, env):
    """The checkpoint save over the db and base crates of the checkpoint group, and the archive readers."""
    return closure.cargo(HERE / 'save', out, env)


def compare(target, library, folder, name):
    """Records of the windows of one program. open: operands whose value does not follow from the compiled referent."""
    rows = refs.windows(folder, target, [a for a, n in WINDOWS.items() if n == name], library)
    rows = refs.best([dict(r, harness=name) for r in rows])
    for row in rows:
        body, code = bytes.fromhex(row.pop('body')), target.elf.body(int(row['start'], 16), row['bytes'])
        row['open'] = [f['offset'] for f in row['fields']
                       if body[f['offset']:f['offset'] + 4] != code[f['offset']:f['offset'] + 4]]
        gaps = [(at, 4) for at in row['open']]
        require(closure.masked(body, gaps) == closure.masked(code, gaps), f"{row['start']}: placed code differs")
        for f in row['fields']:
            if 'location' in f['compiled']:
                f['compiled']['location'][0] = refs.path_tail(f['compiled']['location'][0])
    return rows


def rebuild(target, folder, controls):
    """Build each program twice at once; the records must be the same."""
    library = refs.placer.library()

    def one(job):
        name, turn = job
        out = folder / f'{name}-{turn}'
        (out / 'home').mkdir(parents=True)
        env = closure.environment(out / 'home')
        if turn == 'upstream':
            return tables(out, env, 3, False)
        return {'save': save, 'tables': tables}[name](out, env)

    jobs = [(name, turn) for turn in 'ab' for name in ('save', 'tables')] + [('tables', 'upstream')] * controls
    with ThreadPoolExecutor(3) as pool:
        folders = dict(zip(jobs, pool.map(one, jobs)))
    first, second = (sorted(compare(target, library, folders['save', t], 'save')
                            + compare(target, library, folders['tables', t], 'tables'), key=lambda r: int(r['start'], 16))
                     for t in 'ab')
    require(first == second, 'the two builds differ')
    if controls:
        rows = compare(target, library, folders['tables', 'upstream'], 'tables')
        have = {int(r['start'], 16): [f['offset'] for f in r['fields'] if f['class'] not in refs.SAME] for r in rows}
        require({a: v for a, v in have.items() if v} == UPSTREAM, f'row type upstream: {have}')
        print('control: with the row type upstream', sum(map(len, UPSTREAM.values())), 'calls of',
              ', '.join(map(hex, UPSTREAM)), 'reach other code')
    return first


def check(target, record):
    """Everything the reference packet checks; every reference equal; direct calls reach a function start or the PLT."""
    references.check(target, record)
    start = int(record['start'], 16)
    code = target.elf.body(start, record['bytes'])
    require(record['harness'] == WINDOWS.get(start), 'harness')
    for f in record['fields']:
        at = f['offset']
        require(f['class'] in (*refs.SAME, 'cell'), f'{start:#x}+{at:#x}: {f["class"]}')
        if code[at - 1] in (0xe8, 0xe9) and f['kind'] in (2, 4):
            to = start + at + 4 + int.from_bytes(code[at:at + 4], 'little', signed=True)
            require(to in target.elf.fdes or to in target.plt, f'{start:#x}+{at:#x}: call into the middle of a function')
    # Not placed: the writable static, and the allocator entries that allocator.rs declares without the _rjem_ prefix.
    left = [f['offset'] for f in record['fields']
            if f['class'] == 'cell' or f['compiled'].get('undefined') in refs.placer.JEMALLOC]
    require(record['open'] == left, f'{start:#x}: open operands')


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

    cases = [
        ('one bit of the code digest', BATCH, lambda r: r.update(sha256=flip(r['sha256'], 100))),
        ('one bit of a callee digest', BATCH, callee),
        ('one bit of a call destination', ACCOUNT, destination),
        ('one bit of a constant', SAVE, constant),
        ('one bit of a source line', ELEMENTS[1],
         lambda r: field(r, 'location')['compiled']['location'].__setitem__(1, field(r, 'location')['compiled']['location'][1] ^ 1)),
        ('one bit of an operand delta', SAVE, lambda r: field(r, 'data').update(delta=field(r, 'data')['delta'] ^ 1)),
        ('one bit of a field offset', READERS, lambda r: r['fields'][2].update(offset=r['fields'][2]['offset'] ^ 1)),
        ('import with another name', READERS, lambda r: field(r, 'symbol')['compiled'].update(undefined='missing')),
        ('dropped field', ELEMENTS[0], lambda r: r['fields'].pop()),
        ('extent one byte short', ELEMENTS[2], lambda r: r.update(bytes=r['bytes'] - 1)),
        ('start moved by 16', ELEMENTS[2], lambda r: r.update(start=hex(ELEMENTS[2] + 16))),
        ('static recorded as derived', SAVE, lambda r: r.update(open=r['open'][1:])),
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
        print('2 programs built twice, registry-free, empty CARGO_HOME: records identical')
        if '--write' in args:
            RECORDS.write_text('[\n' + ',\n'.join(json.dumps(r, separators=(',', ':')) for r in rows) + '\n]\n')
        # Symbol hashes depend on the checkout path.
        plain = [[{k: v for k, v in r.items() if k != 'symbol'} for r in x] for x in (rows, json.loads(RECORDS.read_text()))]
        require(plain[0] == plain[1], 'rebuilt records differ from records.json')
        print('rebuilt records equal records.json')
    records = json.loads(RECORDS.read_text())
    require([int(r['start'], 16) for r in records] == sorted(WINDOWS), 'windows')
    for record in records:
        check(target, record)
    print('PASS', references.summary(records))
    if '--self-test' in args:
        controls(target, records)


if __name__ == '__main__':
    main(sys.argv[1:])
