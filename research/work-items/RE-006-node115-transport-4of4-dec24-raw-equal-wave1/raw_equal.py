"""Build, place and check the windows of a raw-equal packet (transport RE-006 and storage RE-009).

--rebuild compiles every harness twice and places the windows with placer.py on the blinded node. The committed
records.json holds for each relocation field the rule, the copies it chose from and the placed value; placed.bin holds
the compiled bodies with those values. The default check replays the choices and compares placed.bin with #115.
"""
import argparse
from concurrent.futures import ProcessPoolExecutor
import copy
import json
import multiprocessing
import os
from pathlib import Path
import re
import shutil
import struct
import sys
import tempfile

HERE = Path(__file__).resolve().parent
sys.path[:0] = [str(HERE), str(HERE.parent / 'RE-006-node115-transport-unwind-closure-dec24')]
import closure  # noqa: E402
import placer  # noqa: E402

require, sha, uc, ROOT = closure.require, closure.sha, closure.uc, closure.ROOT
NODE = LIBRARY = None


def plain(name):
    """Symbol without the hashes that depend on the checkout path."""
    return re.sub(r'17h[0-9a-f]{16}E|\.llvm\.\d+$', '', name)


def carries(obj, sec, offset, size, literal):
    """Whether data that the function names directly starts with the literal."""
    for at, (_, index, _) in obj.relocations(sec).items():
        _, _, owner, value, _ = obj.syms[index]
        if offset <= at < offset + size and 0 < owner < len(obj.sh) and \
                obj.section_name(owner).startswith('.rodata') and obj.section(owner)[value:].startswith(literal):
            return True
    return False


def place(folders, program, starts, target):
    """Records of the windows from the objects of one program; equal candidates must agree."""
    paths = sorted({p for f in folders for p in sorted(Path(f).rglob('*.o'))
                    if p.name.startswith(program + '-') or p.name.startswith(program + '.')})
    build = placer.Build([p.read_bytes() for p in paths if 'no-opt' not in p.name], LIBRARY)
    engine, out = placer.Placer(NODE, build), {}
    for start, (unit, literal) in starts.items():
        size, rows = target.fdes[start]['end'] - start, []
        for obj, path in zip(build.objects, (p for p in paths if 'no-opt' not in p.name)):
            if unit and f'.{unit}.' not in path.name:
                continue
            for names, sec, offset, length in obj.functions():
                if length != size:
                    continue
                body, fields = obj.body(sec, offset, size)
                code = target.body(start, size)
                if uc.same_code(body, fields, code) and obj.relaxed(sec, offset, body, code) and \
                        (literal is None or carries(obj, sec, offset, size, literal)):
                    rows.append((engine.place(obj, sec, offset, size, start), body, sorted(names)[0]))
        require(rows, f'{start:#x}: no compiled function of {program} has its code')
        fields = [[[r[0], r[1], r[3], r[4], r[5]] for r in row] for row, _, _ in rows]
        require(all(f == fields[0] for f in fields),
                f'{start:#x}: {len(rows)} compiled functions place differently {[n for _, _, n in rows]}')
        row, body, name = rows[0]
        for r in row:
            require(r[3], f'{start:#x}+{r[0]:#x}: {r[2]} not placed')
        out[start] = {'start': hex(start), 'bytes': size, 'symbol': plain(name), 'body': bytes(body).hex(),
                      'fields': [dict(offset=r[0], kind=r[1], symbol=plain(r[2]), rule=r[3], value=r[4], copies=r[5])
                                 for r in row]}
    return out


def job(args):
    here, name, turn, scratch, module = args
    global NODE, LIBRARY
    sys.path.insert(0, here)
    packet = __import__(module)
    target = uc.load_target()
    if NODE is None:
        NODE = placer.Node(target, [(s, target.fdes[s]['end']) for s in packet.WINDOWS])
        LIBRARY = placer.library()
    build, program = packet.HARNESSES[name]
    home, out = Path(scratch) / f'{name}-{turn}-home', Path(scratch) / f'{name}-{turn}'
    home.mkdir()
    out.mkdir()
    starts = {s: (unit, literal) for s, (h, unit, literal) in packet.WINDOWS.items() if h == name}
    try:
        return place(build(out, closure.environment(home)), program, starts, target)
    finally:
        shutil.rmtree(out)


def rebuild(here, module, harnesses):
    (ROOT / 'work').mkdir(exist_ok=True)
    with tempfile.TemporaryDirectory(dir=ROOT / 'work') as scratch, \
            ProcessPoolExecutor(int(os.environ.get('CLOSURE_PARALLEL', '4')),
                                multiprocessing.get_context('spawn')) as pool:
        done = list(pool.map(job, [(str(here), n, t, scratch, module) for t in 'ab' for n in harnesses]))
    first, second = ({s: r for part in half for s, r in part.items()}
                     for half in (done[:len(harnesses)], done[len(harnesses):]))
    require(first == second, 'the two builds differ')
    return [first[s] for s in sorted(first)]


def verdict(node, row, body):
    """Raise ValueError unless the placed body follows from the record and equals #115."""
    target, start, size = node.target, int(row['start'], 16), row['bytes']
    require(target.fdes.get(start, {}).get('end') == start + size, f'{start:#x}: not a complete FDE')
    at = target.secs['.text']['offset'] + start - target.secs['.text']['address']
    require(node.data[at:at + size] == b'\xcc' * size, f'{start:#x}: window is not blinded')
    compiled = bytes.fromhex(row['body'])
    require(len(compiled) == size, f'{start:#x}: body length')
    rows = [(f['offset'], f['kind'], f['symbol'], f['rule'], f['value']) for f in row['fields']]
    for f in row['fields']:
        where = f"{start:#x}+{f['offset']:#x}"
        if f['rule'] == 'near':
            want = min(f['copies'], key=lambda v: (abs(v - start), v))
        elif f['rule'] == 'near-ref':
            add = f['value'] - (f['value'] + 4) if f['kind'] in placer.KINDS else 0
            refs = node.references({v - add for v in f['copies']})
            near = [(abs(p - start), v) for v in f['copies'] for p in refs.get(v - add, ())]
            require(near, f'{where}: no reference from unmeasured code')
            want = min(near)[1]
        else:
            require(f['rule'] in ('content', 'witness'), f'{where}: rule')
            want = f['value']
        require(want == f['value'], f'{where}: value is not the choice of rule {f["rule"]}')
        if f['kind'] == placer.PLT32 and compiled[f['offset'] - 1] in (0xe8, 0xe9):
            to, plt = f['value'] + 4, target.secs['.plt']
            require(to in target.fdes or plt['address'] <= to < plt['address'] + plt['size'],
                    f'{where}: branch to {to:#x}, not an FDE start')
    placed = placer.fill(compiled, rows, start)
    require(placed == body, f'{start:#x}: placed.bin is not the compiled body with the placed values')
    require(placed == target.body(start, size), f'{start:#x}: differs from #115')


def controls(node, rows, bodies):
    """Corruptions of one bit or one entry; every one must be rejected."""
    i = next(i for i, r in enumerate(rows) if {'near', 'content'} <= {f['rule'] for f in r['fields']})
    base, start = rows[i], int(rows[i]['start'], 16)

    def field(row, rule):
        return next(f for f in row['fields'] if f['rule'] == rule)

    def code(row):
        body = bytearray.fromhex(row['body'])
        body[0] ^= 1
        row['body'] = body.hex()

    def other(row):
        f = field(row, 'near')
        f['value'] = next(v for v in f['copies'] if v != f['value'])

    cases = {'placed value bit': lambda r: field(r, 'content').update(value=field(r, 'content')['value'] ^ 1),
             'compiled code bit': code, 'other equal copy': other,
             'field offset': lambda r: field(r, 'content').update(offset=field(r, 'content')['offset'] ^ 1),
             'field removed': lambda r: r['fields'].remove(field(r, 'content')),
             'rule name': lambda r: field(r, 'content').update(rule=''),
             'window start': lambda r: r.update(start=hex(start ^ 16)),
             'window size': lambda r: r.update(bytes=r['bytes'] - 1)}
    for name, damage in cases.items():
        row = copy.deepcopy(base)
        damage(row)
        reject(name, node, row, bodies[i])
    body = bytearray(bodies[i])
    body[len(body) // 2] ^= 1
    reject('placed.bin bit', node, base, bytes(body))
    open_node = copy.copy(node)
    open_node.data, open_node.seen = node.target.data, {}
    reject('unblinded window', open_node, base, bodies[i])


def reject(name, node, row, body):
    try:
        verdict(node, row, body)
    except ValueError as error:
        print(f'control rejected: {name} ({error})')
    else:
        raise SystemExit(f'control accepted: {name}')


def main(here, module, component, windows, harnesses, argv=None):
    ap = argparse.ArgumentParser()
    ap.add_argument('--self-test', action='store_true', help='also run the corruption controls')
    ap.add_argument('--rebuild', action='store_true', help='compile twice, place blind and require records.json')
    ap.add_argument('--write', action='store_true', help='--rebuild, then write records.json and placed.bin')
    args = ap.parse_args(argv)
    here = Path(here)
    path, binary = here / 'records.json', here / 'placed.bin'
    if args.rebuild or args.write:
        built = rebuild(here, module, harnesses)
        print(f'{len(harnesses)} harnesses built twice, registry-free, empty CARGO_HOME: placements identical')
        if args.write:
            path.write_text(json.dumps(built, indent=1) + '\n')
            binary.write_bytes(b''.join(placer.fill(bytes.fromhex(r['body']), [
                (f['offset'], 0, 0, 0, f['value']) for f in r['fields']], int(r['start'], 16)) for r in built))
        require(built == json.loads(path.read_text()), 'rebuilt placement differs from records.json')
        print('rebuilt placement equals records.json')
    rows, data = json.loads(path.read_text()), binary.read_bytes()
    require([int(r['start'], 16) for r in rows] == sorted(windows), 'one record per window')
    require(len(data) == sum(r['bytes'] for r in rows), 'placed.bin length')
    target = uc.load_target()
    node, bodies, at = placer.Node(target, [(s, target.fdes[s]['end']) for s in windows]), [], 0
    for row in rows:
        bodies.append(data[at:at + row['bytes']])
        at += row['bytes']
        verdict(node, row, bodies[-1])
    count, strong = {}, [r for r in rows if {f['rule'] for f in r['fields']} <= {'content', 'witness'}]
    for row in rows:
        for f in row['fields']:
            count[f['rule']] = count.get(f['rule'], 0) + 1
    print(f'{len(rows)} {component} windows, {len(data)} bytes: raw-equal to #115 after blind placement')
    print('fields by rule: ' + ', '.join(f'{k} {v}' for k, v in sorted(count.items())))
    print(f"windows without a near rule: {len(strong)} ({sum(r['bytes'] for r in strong)} bytes)")
    if args.self_test:
        controls(node, rows, bodies)
    return 0
