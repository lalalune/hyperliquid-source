"""RE-010 #3917. Rebuild the three ring conversions and follow their cleanup calls."""
import argparse
from hashlib import sha256
from pathlib import Path
import re
import struct
import subprocess
import sys
import tempfile
import json

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.path.insert(0, str(ROOT / 'research/work-items/RE-002-node115-alloc-ring-row-units'))
import rebuild as rows

SHA = 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
# Target VAs and the three calls within the promotion FDEs (offset of rel32).
ROOTS = [(0x388d4b0, 45, 0x3dd51f0), (0x38930b0, 45, 0x3db2f90),
         (0x388cc70, 45, 0x3daec70)]
# Select by type and compiler symbol. Follow direct source calls for the cleanups.
BUILDS = [('outer', 5), ('inner', 5), ('voter', 5), ('outer', 7), ('inner', 7), ('outer', 2), ('cleanup', 2)]
ROUTES = [(0x3dd51f0, 1207, 0x3d8ca90, 0), (0x3dd51f0, 1188, 0x3d8b9d0, 3),
          (0x3db2f90, 1091, 0x3d8bbc0, 1), (0x3db2f90, 966, 0x4590880, 5),
          (0x3db2f90, 1078, 0x3d8a010, 6)]
# Source symbol fragment, GOT slot (if any) and required destination.
BIND = [('7raw_vec12handle_error', 0x64df498, 0x141e264),
        ('malloc', 0x64df480, 0x6355830), ('sdallocx', 0x64df4a0, 0x635de30),
        ('16panic_in_cleanup', 0x64df4c0, 0x1680cab), ('_Unwind_Resume', None, 0x63f0a50),
        ('drop_in_placeSTNt1p11WithdrawKey', None, 0x4531b70),
        ('3vec3VecTNt1p11WithdrawKey', None, 0x3d8b9d0),
        ('9into_iter8IntoIterTNt1p11WithdrawKey', None, 0x3d8ca90),
        ('3vec3VecTNt1p7Payload', None, 0x3d8a010),
        ('9into_iter8IntoIterTNt1p7Payload', None, 0x3d8bbc0),
        ('8VecDequeTNt1p7Payload', None, 0x4590880),
        ('drop_in_placeINt1p5Votes', None, 0x452dd80),
        ('drop_in_placeINtNvXs_', None, 0x4533ad0),
        ('3vecINtB5_3VecTNt1p11WithdrawKey', None, 0x3da3970)]


def need(ok, what):
    if not ok:
        raise ValueError(what)


def fails(fn, *args):
    try:
        fn(*args)
    except ValueError:
        return
    raise AssertionError('negative control accepted')


def hash_bytes(x):
    return sha256(x).hexdigest()


def word(buf, at):
    return struct.unpack_from('<i', buf, at)[0]


def edge(t, parent, off, dest):
    body = t.body(parent)
    need(body[off-1] == 0xe8 and parent+off+4+word(body, off) == dest, 'direct call')
    return dict(parent=parent, field=off, call=body[off-1:off+4].hex(), target=dest)


def frame(obj, symbol, size):
    j = obj.names.index('.eh_frame')
    data = obj.content(j)
    rel = obj.relocations(j)
    at, = [i for i, k, a, s in rel if (k, a, s) == (2, 0, '.text.'+symbol)]
    cie = at-4-word(data, at-4)
    need((at+9, 2, 0, '.gcc_except_table.'+symbol) in rel and
         (cie+19, 2, 0, 'DW.ref.rust_eh_personality') in rel, 'frame RELA')
    fde = data[at-8:at-4+word(data, at-8)]
    need(word(fde, 12) == size and fde[16] == 4, 'object FDE range')
    return fde, data[cie:cie+4+word(data, cie)]


def check_frame(t, addr, fde, cie):
    r = t.fdes[addr]
    a, b = r['fde'], r['cie']
    x = t.read(a, 4+word(t.read(a, 4), 0))
    y = t.read(b, 4+word(t.read(b, 4), 0))
    need(a+4-word(x, 4) == b and a+8+word(x, 8) == addr and
         a+17+word(x, 17) == r['lsda'], 'target FDE pointers')
    need(x[12:17] == fde[12:17] and x[21:].rstrip(b'\0') == fde[21:].rstrip(b'\0'),
         'CFI program')
    need(y[:19]+y[23:] == cie[:19]+cie[23:], 'CIE')
    slot = b+19+word(y, 19)
    need(t.relative[slot] == 0x5cad7b0, 'personality')
    return dict(fde=x.hex(), cie=y.hex(), obj_fde=fde.hex(), obj_cie=cie.hex(), slot=slot)


def build(directory, row, units):
    directory.mkdir(parents=True)
    subprocess.run(['rustc', '+1.95.0', *rows.FLAGS, f'-Ccodegen-units={units}',
                    '--cfg', row, '--out-dir', directory, HERE/'probe.rs'], check=True)
    found = {}
    for path in sorted(directory.glob('*.o')):
        obj = rows.insert.Object(path)
        symtab, = [h for h in obj.heads if h[1] == 2]
        need(symtab[9] == 24, 'ELF64 symbol size')
        for i, (name, kind, sec, value, size) in enumerate(obj.symbols):
            if obj.data[symtab[4]+24*i+4] >> 4 != (0 if row == "cleanup" else 1):
                continue
            if kind != 2 or not sec or size < 80:
                continue
            s = rows.portable(name)
            if not ('drop' in s or re.search(rows.PATTERNS['ring'], s)):
                continue
            found.setdefault(s, []).append((obj, name, sec, value, size))
    return found


def extract(image, name):
    choices = image[name]
    if len(choices) > 1:
        need(len(choices) == 2 and '3vec3VecTNt1p7Payload' in name, 'unexpected duplicates')
        a, b = [extract({name: [item]}, name) for item in choices]
        need(a[:3] == b[:3] and a[3][0][12:] == b[3][0][12:] and a[3][1] == b[3][1],
             'local drop clones disagree')
        return a
    (obj, symbol, sec, value, size), = choices
    code = obj.content(sec)[value:value+size]
    links = [dict(offset=o-value, width=4, kind=k, addend=a, symbol=rows.portable(n).removeprefix('.text.'))
             for o, k, a, n in obj.relocations(sec) if value <= o < value+size]
    exc = obj.content(obj.names.index('.gcc_except_table.'+symbol))
    return code, links, exc, frame(obj, symbol, size)


def bind(addr, link, operand):
    hits = [(slot, dst) for key, slot, dst in BIND if key in link['symbol']]
    need(len(hits) == 1, link['symbol'])
    slot, dst = hits[0]
    # Two distinct builds of the Votes drop call a twin each.
    if addr == 0x3d8a010 and dst == 0x452dd80:
        dst = 0x3d86810
    need(operand.get('slot') == (hex(slot) if slot else None) and
         operand['destination'] == hex(dst), 'wrong call target')
    need(link['addend'] == -4 and link['kind'] == (9 if slot else 4), 'relocation type')


def check(t, addr, code, links, exc, frames):
    mask = {i for link in links for i in range(link['offset'], link['offset']+4)}
    need(len(mask) == 4*len(links) and all(0 <= i < len(code) and code[i] == 0 for i in mask),
         'object RELA fields')
    body, ops = rows.compare(t, addr, code, links, exc)
    for link, op in zip(links, ops, strict=True):
        bind(addr, link, op)
    meta = check_frame(t, addr, *frames)
    return dict(target=t.fdes[addr], target_sha256=hash_bytes(body), source_sha256=hash_bytes(code),
                raw_equal=sum(i == j for i, j in zip(body, code, strict=True)),
                unmasked=len(code)-len(mask), exception=exc.hex(), frames=meta,
                relocations=links, operands=ops)


def inspect(t, d):
    builds = [build(d/str(i), *cfg) for i, cfg in enumerate(BUILDS)]
    roots = []
    for image in builds[:-1]:
        name, = [s for s in image if re.search(rows.PATTERNS['ring'], s)]
        roots.append(name)
    rec, blob = {}, bytearray()
    edges = []
    for i, (parent, off, addr) in enumerate(ROOTS):
        edges.append(edge(t, parent, off, addr))
        fails(edge, t, parent, off, ROOTS[(i+1) % 3][2])
    for i, addr in enumerate([x[2] for x in ROOTS]+[x[2] for x in ROUTES]):
        if i < 3:
            unit = i
            symbol = roots[i]
        else:
            parent, off, _, unit = ROUTES[i-3]
            edges.append(edge(t, parent, off, addr))
            symbol, = [r['symbol'] for r in rec[parent]['relocations'] if r['offset'] == off]
        need(len(builds[unit][symbol]) == (2 if addr == 0x3d8a010 else 1), 'definition count')
        fields = extract(builds[unit], symbol)
        code, links, exc, frames = fields
        row = check(t, addr, *fields)
        row.update(symbol=symbol, build=BUILDS[unit], offset=len(blob), length=len(code))
        rec[addr] = row
        blob.extend(code)
        # Keep relocation entries fixed for code mutations and corrupt metadata separately.
        for k in (0, len(code)-1):
            bad = bytearray(code)
            bad[k] ^= 1
            fails(check, t, addr, bad, links, exc, frames)
        fails(check, t, addr, code[:-1], links, exc, frames)
        fails(check, t, addr, code, links[:-1], exc, frames)
        fails(check, t, addr, code, links, bytes([exc[0]^1])+exc[1:], frames)
        fde, cie = frames
        fails(check_frame, t, addr, fde[:21]+bytes([fde[21]^1])+fde[22:], cie)
        for link, op in zip(links, row['operands'], strict=True):
            fails(bind, addr, link, dict(op, destination=hex(int(op['destination'], 16)+1)))
        print(hex(addr), BUILDS[unit], len(code), row['raw_equal'], row['unmasked'], len(links), len(exc))
    for parent, a, b in [(0x3dd51f0, 1188, 1207), (0x3db2f90, 1078, 1091)]:
        row = rec[parent]
        x, = [r for r in row['relocations'] if r['offset'] == a]
        y, = [r for r in row['operands'] if r['offset'] == b]
        fails(bind, parent, x, y)
    for parent, child, other, nested in [(0x4590880, 0x452dd80, 0x3d86810, 0x4536a60),
                                          (0x3d8a010, 0x3d86810, 0x452dd80, 0x3d968f0)]:
        for link, op in zip(rec[parent]['relocations'], rec[parent]['operands'], strict=True):
            if op['destination'] == hex(child):
                edges.append(edge(t, parent, link['offset'], child))
                fails(bind, parent, link, dict(op, destination=hex(other)))
        edges.append(edge(t, child, 312, nested))
        edges.append(edge(t, nested, 119, 0x3909ff0))
    sizes = [[e[-1] for e in image[name]] for name, image in zip(roots, builds[:-1], strict=True)]
    need(sizes[3:] == [[693], [649], [1132]], 'alternative layouts')
    print('alternate collector extents', sizes[3:])
    print('unique targets', len(rec), 'bytes', len(blob), 'raw', sum(r['raw_equal'] for r in rec.values()),
          'outside RELA', sum(r['unmasked'] for r in rec.values()), 'fields',
          sum(len(r['relocations']) for r in rec.values()))
    return bytes(blob), json.dumps(dict(sha256=SHA, builds=BUILDS, collector_sizes=sizes,
                edges=edges, records=list(rec.values())), indent=2, sort_keys=True)+'\n'


if __name__ == '__main__':
    cli = argparse.ArgumentParser()
    cli.add_argument('--write', action='store_true')
    args = cli.parse_args()
    target = rows.insert.Target()
    need(hash_bytes(target.data) == SHA, 'wrong artifact')
    print('node #115', SHA)
    print('VA (row, units) bytes raw_equal outside_RELA fields LSDA')
    with tempfile.TemporaryDirectory(dir=ROOT/'work') as temp:
        one = inspect(target, Path(temp)/'a')
        two = inspect(target, Path(temp)/'b')
        need(one == two, 'builds diverge')
    for path, data in [(HERE/'bodies.bin', one[0]), (HERE/'records.json', one[1].encode())]:
        if args.write:
            path.write_bytes(data)
        need(path.read_bytes() == data, path)
        print(path.name, hash_bytes(data))
    print('two builds and controls passed')
