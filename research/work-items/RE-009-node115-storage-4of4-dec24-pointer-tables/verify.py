#!/usr/bin/env python3
"""Tables of node #115 that hold only pointers and are named by storage functions: verify.py [--self-test] [--rebuild] [--write]

The file has zeros where such a table is loaded; its content is in .rela.dyn. A byte window over it would compare
nothing, and tools/byte_progress.py refuses it. Here the entries are compared: how many the compiled table has, and what
each names. Nothing compiled is linked or run; the node is only parsed.
"""
from concurrent.futures import ProcessPoolExecutor
import copy
import importlib.util
import json
import multiprocessing
from pathlib import Path
import struct
import sys
import tempfile

HERE = Path(__file__).resolve().parent
WI = HERE.parent
sys.path.insert(0, str(WI / 'RE-006-node115-transport-4of4-dec24-data-wave1'))
import data  # noqa: E402

closure, placer, uc, require = data.closure, data.placer, data.uc, data.require
TABLES = (0x6408c50, 0x6479df0, 0x648c7d0, 0x64b1038)
GOT = (9, 41, 42)  # GOTPCREL and its relaxable forms: the linker turned the load into a lea


def load(packet):
    path = WI / packet / 'verify.py'
    spec = importlib.util.spec_from_file_location(packet.replace('-', '_'), path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def guards(out, env):
    wave = load('RE-009-node115-storage-4of4-dec24-data-wave2')
    return wave.crate(wave.HERE / 'harness/db-shard-guards')(out, env)


def router(out, env):
    return [closure.cargo(WI / 'RE-009-i3910-small-data-items/harness/shard-router', out, dict(env, RUSTFLAGS='-Csave-temps'))]


def frames(out, env):
    return load('RE-009-node115-storage-4of4-dec24-unwind-wave2').frames(out, env)


HARNESSES = {
    'db-shard-guards': (guards, (0x1696b90,)),
    'shard-router': (router, (0x3d4c7c0, 0x3d4cbe0, 0x3d4d000, 0x57c58d0, 0x57c5cf0, 0x57c6110)),
    'frames': (frames, (0x38dc850,))}


def entry(build, obj, index, add):
    """What a compiled pointer names: ('function', name, masked code) or ('text', bytes from there to the end)."""
    _, kind, sec, value, size = obj.syms[index]
    if sec == 0:
        found = build.find(obj.text(obj.syms[index][0]))
        require(found, f'undefined {obj.text(obj.syms[index][0])}')
        obj, sec, value, size, kind = found
    if obj.section_name(sec).startswith('.text'):
        at = value + add if kind != placer.SECTION else add
        names, home, at, size = next(f for f in obj.functions() if f[1:3] == (sec, at))
        body, fields = obj.body(home, at, size)
        return {'function': data.re.sub(r'17h[0-9a-f]{16}E|\.llvm\.\d+', '', sorted(names)[0]), 'bytes': size,
                'fields': [list(f) for f in fields], 'masked': closure.masked(body, fields).hex()}
    raw = obj.section(sec)
    first = value + add
    if obj.sh[sec][2] & data.STRINGS:
        return {'text': raw[first:raw.index(b'\0', first)].decode()}
    return {'text': raw[first:value + size if size else len(raw)].decode()}


def compiled(image, build, starts):
    """table address -> record, for every pointer-only table that a compiled window names."""
    found = {}
    for obj in build.objects:
        for _, sec, offset, size in obj.functions():
            for start in starts:
                if image.target.fdes[start]['end'] - start != size:
                    continue
                body, fields = obj.body(sec, offset, size)
                code = image.target.body(start, size)
                if not (uc.same_code(body, fields, code) and obj.relaxed(sec, offset, body, code)):
                    continue
                rels = obj.relocations(sec)
                for at in sorted(rels):
                    kind, index, add = rels[at]
                    if not offset <= at < offset + size or kind not in (placer.PC32, *GOT):
                        continue
                    home, (name, what, owner, value, length) = obj, obj.syms[index]
                    if owner == 0:  # a table of another crate
                        there = build.find(obj.text(name))
                        if not there:
                            continue
                        home, owner, value, length, what = there
                    if not 0 < owner < len(home.sh) or not home.section_name(owner).startswith('.data.rel.ro'):
                        continue
                    first, last = data.piece(home, owner, value, length, what, add)
                    slots = {p - first: r for p, r in home.relocations(owner).items() if first <= p < last}
                    if sorted(slots) != list(range(0, last - first, 8)):
                        continue
                    field = at - offset
                    address = start + field + struct.unpack_from('<i', code, field)[0] - (add if kind == placer.PC32 else -4) - value + first
                    row = {'address': hex(address), 'window': hex(start), 'field': field,
                           'entries': [entry(build, home, to, plus) for _, (_, to, plus) in sorted(slots.items())]}
                    have = found.get(address)
                    if have is None or (start, field) < (int(have['window'], 16), have['field']):
                        found[address] = row
    return found


def job(args):
    name, turn, scratch = args
    make, starts = HARNESSES[name]
    home, out = Path(scratch) / f'{name}-{turn}-home', Path(scratch) / f'{name}-{turn}'
    home.mkdir()
    out.mkdir()
    folders = make(out, closure.environment(home))
    paths = sorted({p for f in folders for p in Path(f).rglob('*.o') if 'no-opt' not in p.name})
    blobs = [b for b in (p.read_bytes() for p in paths) if b[:4] == b'\x7fELF']  # LTO leaves some objects as bitcode
    return compiled(data.Image(), placer.Build(blobs, placer.library()), starts)


def rebuild():
    """Every harness twice, side by side, with separate empty CARGO_HOMEs."""
    (closure.ROOT / 'work').mkdir(exist_ok=True)
    with tempfile.TemporaryDirectory(dir=closure.ROOT / 'work') as scratch, \
            ProcessPoolExecutor(4, multiprocessing.get_context('spawn')) as pool:
        done = list(pool.map(job, [(n, t, scratch) for n in HARNESSES for t in 'ab']))
    require(done[::2] == done[1::2], 'the two builds differ')
    print(f'{len(HARNESSES)} harnesses built twice, registry-free, empty CARGO_HOME: tables identical')
    merged = {a: dict(row, harness=n) for n, part in zip(HARNESSES, done[::2]) for a, row in part.items()}
    return [merged[a] for a in TABLES]


def check(image, rows):
    """Raise ValueError unless each compiled table is the one that its window names in #115."""
    require([int(r['address'], 16) for r in rows] == list(TABLES), 'one record per table')
    target = image.target
    for row in rows:
        address, start, field = int(row['address'], 16), int(row['window'], 16), row['field']
        where, size = row['address'], 8 * len(row['entries'])
        code = target.body(start, field + 4)
        require(code[field - 2] == 0x8d and code[field - 3] in (0x48, 0x4c) and
                start + field + 4 + struct.unpack_from('<i', code, field)[0] == address, f'{where}: not what the window loads')
        require(image.section(address, size) == '.data.rel.ro' and not any(image.read(address, size)), f'{where}: file bytes')
        for i, item in enumerate(row['entries']):
            to = image.pointer.get(address + 8 * i)
            require(to is not None, f'{where}[{i}]: no relative relocation')
            if 'text' in item:
                text = item['text'].encode()
                require(text and image.section(to, len(text)) == '.rodata' and image.read(to, len(text)) == text,
                        f'{where}[{i}]: text')
            else:
                fde = target.fdes.get(to)
                require(fde and fde['end'] - to == item['bytes'], f'{where}[{i}]: not a function of this size')
                body = closure.masked(target.body(to, item['bytes']), item['fields'])
                require(body.hex() == item['masked'], f'{where}[{i}]: code')


def controls(image, rows):
    def bit(i, k):
        def damage(r):
            text = bytearray(r[i]['entries'][k]['text'].encode())
            text[-1] ^= 1
            r[i]['entries'][k]['text'] = text.decode()
        return damage

    def swap(i, a, b):
        def damage(r):
            e = r[i]['entries']
            e[a], e[b] = e[b], e[a]
        return damage

    def code(r):
        e = r[2]['entries'][0]
        e['masked'] = ('%02x' % (int(e['masked'][:2], 16) ^ 1)) + e['masked'][2:]
    cases = {'kind name bit': bit(0, 2), 'first prefix bit': bit(1, 0), 'last prefix bit': bit(3, 28), 'code bit': code,
             'two names swapped': swap(0, 0, 1), 'two prefixes swapped': swap(1, 21, 22), 'two functions swapped': swap(2, 1, 2),
             'function size': lambda r: r[2]['entries'][4].update(bytes=2),
             'one entry more': lambda r: r[0]['entries'].append(r[0]['entries'][0]),
             'first entry missing': lambda r: r[3]['entries'].pop(0), 'field': lambda r: r[1].update(field=r[1]['field'] + 1),
             'address': lambda r: r[1].update(address=r[3]['address'])}
    for name, damage in cases.items():
        bad = copy.deepcopy(rows)
        damage(bad)
        try:
            check(image, bad)
        except ValueError as error:
            print(f'control rejected: {name} ({error})')
        else:
            raise SystemExit(f'control accepted: {name}')
    # A changed .rela.dyn entry of the node, one bit.
    moved = copy.copy(image)
    moved.pointer = {**image.pointer, TABLES[1] + 40: image.pointer[TABLES[1] + 40] ^ 2}
    try:
        check(moved, rows)
    except ValueError as error:
        print(f'control rejected: .rela.dyn addend bit ({error})')
    else:
        raise SystemExit('control accepted: .rela.dyn addend bit')


def main():
    path = HERE / 'records.json'
    if {'--rebuild', '--write'} & set(sys.argv):
        rows = rebuild()
        if '--write' in sys.argv:
            path.write_text(json.dumps(rows, indent=1, sort_keys=True) + '\n')
        require(json.loads(path.read_text()) == rows, 'rebuilt tables differ from records.json')
        print('rebuilt tables equal records.json')
    rows, image = json.loads(path.read_text()), data.Image()
    check(image, rows)
    for r in rows:
        print(f"{r['address']}: {len(r['entries'])} entries, each names in #115 what the compiled one names ({r['harness']}, {r['window']})")
    if '--self-test' in sys.argv:
        controls(image, rows)


if __name__ == '__main__':
    main()
