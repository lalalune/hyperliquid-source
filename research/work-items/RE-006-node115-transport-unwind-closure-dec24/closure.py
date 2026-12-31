"""Unwind closure checks shared by the transport and storage packets (RE-006, RE-009).

A packet gives WINDOWS (start -> (harness, note)) and HARNESSES (name -> function(out, env) that compiles and
returns the folders with objects). A compiled function counts for a window only when its code equals #115 outside
its relocation fields; its .eh_frame FDE, CIE, personality and .gcc_except_table entry are then compared with
the reader of tools/unwind_compare_115.py. Nothing compiled is linked or run; the node is only parsed.
"""
import argparse
from concurrent.futures import ThreadPoolExecutor
import copy
import hashlib
import json
import os
from pathlib import Path
import shutil
import struct
import subprocess
import sys
import tempfile

ROOT = Path(__file__).resolve().parents[3]
WI = ROOT / 'research/work-items'
sys.path.insert(0, str(ROOT / 'tools'))
import unwind_compare_115 as uc  # noqa: E402

TRIPLE = 'x86_64-unknown-linux-gnu'
LINKER = WI / 'RE-012-i3911-gossip-exchange-poll/cc'  # keeps the objects; host build scripts link normally
JOBS = os.environ.get('CLOSURE_JOBS', '4')
BYTES = ('cfa', 'cie', 'lsda')


def require(ok, message):
    if not ok:
        raise ValueError(message)


def sha(data):
    return hashlib.sha256(data).hexdigest()


def masked(body, fields):
    out = bytearray(body)
    for at, width in fields:
        out[at:at + width] = bytes(width)
    return bytes(out)


def run(command, env, cwd=ROOT):
    done = subprocess.run([str(c) for c in command], env=env, cwd=cwd, capture_output=True, text=True)
    require(done.returncode == 0, f'{command[0]} failed:\n{done.stderr[-3000:]}')
    return done.stdout


def cargo(crate, out, env, *words):
    """Locked offline release build of a harness with an empty CARGO_HOME; returns the deps folder."""
    lock = (Path(crate) / 'Cargo.lock').read_text()
    require('registry+' not in lock, f'{crate}: registry source in Cargo.lock')
    run(['cargo', '+1.95.0', 'build', f'-j{JOBS}', '--offline', '--locked', '--release', '--target', TRIPLE,
         '--manifest-path', Path(crate) / 'Cargo.toml', *words], dict(env, CARGO_TARGET_DIR=str(out)))
    return Path(out) / TRIPLE / 'release/deps'


def environment(home):
    env = {k: v for k, v in os.environ.items() if not k.startswith(('CARGO_', 'RUSTFLAGS'))}
    env.update(CARGO_HOME=str(home), CARGO_INCREMENTAL='0', CARGO_NET_OFFLINE='true',
               CARGO_TARGET_X86_64_UNKNOWN_LINUX_GNU_LINKER=str(LINKER))
    env.setdefault('LIBCLANG_PATH', '/usr/lib/llvm-18/lib')
    return env


def candidates(folders, target, starts):
    """window start -> records of every compiled function with its code, in a fixed order."""
    want, found = {s: target.frame(s) for s in starts}, {s: [] for s in starts}
    sizes = {w['range'] for w in want.values()}
    for path in sorted({p for f in folders for p in Path(f).rglob('*.o') if 'no-opt' not in p.name}):
        data = path.read_bytes()
        if data[:4] != b'\x7fELF' or struct.unpack_from('<HH', data, 16) != (1, 62):
            continue
        obj = uc.Object(data)
        for names, shndx, offset, size in obj.functions():
            if size not in sizes:
                continue
            body, fields = obj.body(shndx, offset, size)
            for start in starts:
                code = target.body(start, size)
                if want[start]['range'] == size and uc.same_code(body, fields, code) \
                        and obj.relaxed(shndx, offset, body, code):
                    frame, places = obj.frame(shndx, offset), list(obj.frame_places())
                    branches = [at for at, (kind, _, _) in
                                ((a - offset, r) for a, r in obj.relocations(shndx).items()
                                 if offset <= a < offset + size) if kind in (2, 4) and body[at - 1] in (0xe8, 0xe9)]
                    found[start].append({
                        'start': hex(start), 'bytes': size, 'symbol': sorted(names)[0],
                        'fde_position': f'{places.index((shndx, offset)) + 1}/{len(places)}',
                        'fields': [list(f) for f in fields], 'branches': sorted(branches),
                        'masked_sha256': sha(masked(body, fields)), 'body_sha256': sha(body),
                        'cfa': frame['cfa'].hex(), 'cie': frame['cie'].hex(), 'personality': frame['personality'],
                        'lsda': frame['lsda'] and frame['lsda'].hex(),
                        'types': None if frame['types'] is None else list(frame['types'])})
    return found


def rebuild(target, windows, harnesses, scratch):
    """Every harness twice, in separate folders with separate empty CARGO_HOMEs; both must agree."""
    def one(job):
        name, turn = job
        home, out = scratch / f'{name}-{turn}-home', scratch / f'{name}-{turn}'
        home.mkdir()
        out.mkdir()
        starts = [s for s, h in windows.items() if h == name]
        found = candidates(harnesses[name](out, environment(home)), target, starts)
        shutil.rmtree(out)
        for start in starts:
            require(found[start], f'{start:#x}: no compiled function of {name} has its code')
        return {s: dict(v[0], harness=name) for s, v in found.items()}

    # Two harnesses at a time: rustc itself uses JOBS threads.
    with ThreadPoolExecutor(int(os.environ.get('CLOSURE_PARALLEL', '4'))) as pool:
        done = list(pool.map(one, [(n, t) for t in 'ab' for n in harnesses]))
    first, second = ({k: v for part in half for k, v in part.items()}
                     for half in (done[:len(harnesses)], done[len(harnesses):]))
    require(first == second, 'the two builds differ')
    return [first[s] for s in sorted(first)]


def header_entry(target):
    """.eh_frame_hdr search table: function start -> FDE address."""
    s = target.secs['.eh_frame_hdr']
    data = target.data[s['offset']:s['offset'] + s['size']]
    require(data[:4] == b'\x01\x1b\x03\x3b', '.eh_frame_hdr encodings')
    count = struct.unpack_from('<I', data, 8)[0]
    rows = struct.iter_unpack('<ii', data[12:12 + 8 * count])
    return {s['address'] + a: s['address'] + b for a, b in rows}


def branch_targets(target, row):
    """The #115 destinations of the compiled direct calls and jumps that carry a relocation."""
    start = int(row['start'], 16)
    code = target.body(start, row['bytes'])
    for at in row['branches']:
        require(code[at - 1] in (0xe8, 0xe9), f'{start:#x}+{at:#x}: not a direct call or jump in #115')
        yield start + at + 4 + struct.unpack_from('<i', code, at)[0]


def verdict(target, header, row, windows):
    """Raise ValueError unless the committed compiled record equals the one of #115."""
    start = int(row['start'], 16)
    require(windows.get(start) == row['harness'], f'{start:#x}: not a window of this packet')
    want = target.frame(start)
    require(row['bytes'] == want['range'], f'{start:#x}: range')
    code = target.body(start, row['bytes'])
    require(sha(masked(code, row['fields'])) == row['masked_sha256'], f'{start:#x}: code outside relocation fields')
    for field in BYTES:
        have = row[field] if row[field] is None else bytes.fromhex(row[field])
        require(have == want[field], f'{start:#x}: {field} differs')
    require(row['personality'] == want['personality'], f'{start:#x}: personality')
    types = None if row['types'] is None else tuple(row['types'])
    require(types == want['types'], f'{start:#x}: type entries')
    slot = target.fdes[start]['fde']
    require(header.get(start) == slot, f'{start:#x}: .eh_frame_hdr entry')
    plt = target.secs['.plt']
    for to in branch_targets(target, row):
        require(to in target.fdes or plt['address'] <= to < plt['address'] + plt['size'] or
                (start <= to < start + row['bytes']), f'{start:#x}: branch to {to:#x}, not an FDE start')


def check(target, rows, windows):
    require([int(r['start'], 16) for r in rows] == sorted(windows), 'one record per window')
    header = header_entry(target)
    for row in rows:
        verdict(target, header, row, windows)
    return header


def flip(row, field, at=0):
    raw = bytearray.fromhex(row[field])
    raw[at] ^= 1
    row[field] = raw.hex()


def controls(target, header, rows, windows):
    """One-bit and one-entry corruptions that the check must reject."""
    base = next(r for r in rows if r['lsda'] and r['branches'])
    start = int(base['start'], 16)

    def code_bit(row):
        free = set(range(row['bytes'])) - {i for a, w in row['fields'] for i in range(a, a + w)}
        body = bytearray(target.body(start, row['bytes']))
        body[min(free)] ^= 1
        row['masked_sha256'] = sha(masked(bytes(body), row['fields']))

    def branch(row):
        # A field one byte early is no longer the operand of an E8/E9 in #115.
        row['branches'][0] -= 1
    cases = {'CFA program bit': lambda r: flip(r, 'cfa', len(r['cfa']) // 4), 'CIE bit': lambda r: flip(r, 'cie', 9),
             'LSDA call-site bit': lambda r: flip(r, 'lsda', 4), 'LSDA header bit': lambda r: flip(r, 'lsda', 1),
             'code bit': code_bit, 'range': lambda r: r.update(bytes=r['bytes'] + 1),
             'personality': lambda r: r.update(personality='other_personality'),
             'four DW_CFA_nop more': lambda r: r.update(cfa=r['cfa'] + '00000000'), 'branch field': branch}
    for name, damage in cases.items():
        row = copy.deepcopy(base)
        damage(row)
        try:
            verdict(target, header, row, windows)
        except ValueError as error:
            print(f'control rejected: {name} ({error})')
        else:
            raise SystemExit(f'control accepted: {name}')
    moved = dict(header)
    moved[start] ^= 1
    try:
        verdict(target, moved, base, windows)
    except ValueError as error:
        print(f'control rejected: .eh_frame_hdr entry bit ({error})')
    else:
        raise SystemExit('control accepted: .eh_frame_hdr entry')


def main(here, component, windows, harnesses, argv=None):
    ap = argparse.ArgumentParser()
    ap.add_argument('--self-test', action='store_true', help='also run the corruption controls')
    ap.add_argument('--rebuild', action='store_true', help='compile every harness twice and require records.json')
    ap.add_argument('--write', action='store_true', help='--rebuild, then write records.json and results.tsv')
    ap.add_argument('--table', action='store_true', help='write results.tsv from the checked records.json')
    args = ap.parse_args(argv)
    target, path = uc.load_target(), Path(here) / 'records.json'
    if args.rebuild or args.write:
        (ROOT / 'work').mkdir(exist_ok=True)
        with tempfile.TemporaryDirectory(dir=ROOT / 'work') as scratch:
            built = rebuild(target, windows, harnesses, Path(scratch))
        print(f'{len(harnesses)} harnesses built twice, registry-free, empty CARGO_HOME: records identical')
        if args.write:
            path.write_text(json.dumps(built, indent=1, sort_keys=True) + '\n')
        # Symbol hashes and the order of functions in an object depend on the checkout path.
        plain = [[{k: v for k, v in r.items() if k not in ('symbol', 'fde_position')} for r in rows]
                 for rows in (built, json.loads(path.read_text()))]
        require(plain[0] == plain[1], 'rebuilt records differ from records.json')
        print('rebuilt records equal records.json')
    rows = json.loads(path.read_text())
    header = check(target, rows, windows)
    from unwind_registry import frame_digest, frame_sizes
    lines = ['start\tcomponent\tcode_bytes\tresult\trecord\tfde_bytes\tlsda_bytes\tharness\tfde_position\tsymbol']
    for row in rows:
        frame = target.frame(int(row['start'], 16))
        fde, lsda = frame_sizes(frame)
        lines.append('\t'.join(map(str, (row['start'], component, row['bytes'], 'equal', frame_digest(frame), fde,
                                         lsda, row['harness'], row['fde_position'], row['symbol']))))
    table = '\n'.join(lines) + '\n'
    if args.write or args.table:
        (Path(here) / 'results.tsv').write_text(table)
    require((Path(here) / 'results.tsv').read_text() == table, 'results.tsv is not the table of records.json')
    print(f"{len(rows)} {component} windows, {sum(r['bytes'] for r in rows)} code bytes: "
          'range, CFA program, CIE, personality, LSDA, type entries and .eh_frame_hdr entry equal #115')
    print(f"{sum(len(r['branches']) for r in rows)} relocated direct calls and jumps: every #115 destination is an "
          'FDE start or a PLT entry')
    if args.self_test:
        controls(target, header, rows, windows)
    return 0
