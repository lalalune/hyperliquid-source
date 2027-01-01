#!/usr/bin/env python3
"""Both TCP write polls and the lz4 compressor of node #115 from lz4_flex 0.11.6: verify.py [--self-test] [--rebuild] [--write]

closure.py of RE-006-node115-transport-unwind-closure-dec24 compares extent, code outside relocation fields, unwind record,
exception table and direct branches. Here, in addition: every panic Location of lz4_flex that the four functions of #115
name is compared with the one that the same field of the compiled function names. Nothing built is linked or run.
"""
from pathlib import Path
import struct
import sys

HERE = Path(__file__).resolve().parent
WI = HERE.parent
sys.path[:0] = [str(WI / 'RE-006-node115-transport-unwind-closure-dec24'),
                str(WI / 'RE-006-node115-transport-4of4-dec24-data-wave1')]
import closure  # noqa: E402
import data  # noqa: E402

require, uc = closure.require, closure.uc
# Read from the panic location strings of #115; an input of the build, not a result. Line and column are results.
VENDOR = '/home/ubuntu/hl/code_Mainnet/z_vendor'
LZ4 = WI / 'RE-006-node115-transport-4of4-dec24-data-wave2/harness/vendor/lz4_flex-0.11.6'
WINDOWS = dict.fromkeys((0x2b7a290, 0x477e950, 0x477f040, 0x5ab5be0), 'polls')
HEADER = 'window\tfield\taddress\tpath\tline\tcolumn'
PC32 = 2
BUILT = []  # the Locations of each build


def node_location(image, va):
    """(path, line, column) of the panic Location at an address of #115, or None."""
    if image.section(va, 24) != '.data.rel.ro' or va not in image.pointer:
        return None
    size, line, column = struct.unpack('<QII', image.read(va + 8, 16))
    if size > 300 or not image.section(image.pointer[va], size):
        return None
    return image.read(image.pointer[va], size).decode('latin-1'), line, column


def compiled_location(obj, index, plus):
    """The same of what a relocation of a compiled object names."""
    _, _, sec, value, _ = obj.syms[index]
    at = value + plus
    raw, to = obj.section(sec)[at:at + 24], obj.relocations(sec).get(at)
    if len(raw) < 24 or not to:
        return None
    size, line, column = struct.unpack('<QII', raw[8:])
    _, name, add = to
    text = obj.section(obj.syms[name][2])[obj.syms[name][3] + add:][:size]
    return text.decode('latin-1'), line, column


def expected(image):
    """(window, field) -> (address, path, line, column) of the lz4_flex Locations that #115 names, by the code alone."""
    from capstone import CS_ARCH_X86, CS_MODE_64, Cs
    engine, out = Cs(CS_ARCH_X86, CS_MODE_64), {}
    engine.detail = True
    for start in WINDOWS:
        for i in engine.disasm(bytes(image.target.body(start, image.target.fdes[start]['end'] - start)), start):
            if i.disp_offset and i.reg_name(i.operands[-1].mem.base if i.operands[-1].type == 3 else 0) == 'rip':
                va = i.address + i.size + i.disp
                found = node_location(image, va)
                if found and '/lz4_flex/' in found[0]:
                    out[start, i.address - start + i.disp_offset] = (va, *found)
    return out


def compiled(image, folder, want):
    """The same table from the compiled functions; equal copies of a function must agree."""
    out = {}
    for path in sorted(p for p in sorted(Path(folder).rglob('*.o')) if 'no-opt' not in p.name):
        raw = path.read_bytes()
        if raw[:4] != b'\x7fELF' or struct.unpack_from('<HH', raw, 16) != (1, 62):
            continue
        obj = uc.Object(raw)
        for _, sec, offset, size in obj.functions():
            for start in WINDOWS:
                if size != image.target.fdes[start]['end'] - start:
                    continue
                body, fields = obj.body(sec, offset, size)
                code = image.target.body(start, size)
                if not (uc.same_code(body, fields, code) and obj.relaxed(sec, offset, body, code)):
                    continue
                for at, (kind, index, add) in obj.relocations(sec).items():
                    key = start, at - offset
                    if offset <= at < offset + size and kind == PC32 and key in want:
                        row = (want[key][0], *(compiled_location(obj, index, add + 4) or ('no Location', 0, 0)))
                        require(out.setdefault(key, row) == row, f'{start:#x}+{at - offset}: two compiled Locations')
    return out


def table(rows):
    return '\n'.join([HEADER, *('\t'.join([hex(s), str(f), hex(r[0]), *map(str, r[1:])]) for (s, f), r in sorted(rows.items()))]) + '\n'


def polls(out, env):
    deps = closure.cargo(HERE / 'harness', out, dict(env, RUSTFLAGS=f'--remap-path-prefix={LZ4}={VENDOR}/lz4_flex'))
    image = data.Image()
    BUILT.append(table(compiled(image, deps, expected(image))))
    return [deps]


def locations(text, want):
    require(text == table(want), 'locations.tsv: differs from #115')


def main():
    path = HERE / 'locations.tsv'
    code = closure.main(HERE, 'transport', WINDOWS, {'polls': polls})
    if BUILT:
        require(len(set(BUILT)) == 1, 'the Locations of the two builds differ')
        if '--write' in sys.argv:
            path.write_text(BUILT[0])
        require(path.read_text() == BUILT[0], 'the rebuild gives other Locations')
        print('rebuilt Locations equal locations.tsv')
    want, text = expected(data.Image()), path.read_text()
    locations(text, want)
    print(f"{len(want)} operands name {len({r[0] for r in want.values()})} lz4_flex Locations: path, line and column equal #115")
    if '--self-test' in sys.argv:
        first = text.splitlines()[1]
        cells = first.split('\t')
        for name, i, value in (('field', 1, str(int(cells[1]) ^ 1)), ('address', 2, hex(int(cells[2], 16) ^ 8)),
                               ('line of 0.14.0', 4, '606'), ('column', 5, str(int(cells[5]) ^ 1)), ('row missing', None, None)):
            other = '\t'.join([*cells[:i], value, *cells[i + 1:]]) + '\n' if i else ''
            try:
                locations(text.replace(first + '\n', other, 1), want)
            except ValueError as error:
                print(f'control rejected: Location {name} ({error})')
            else:
                raise SystemExit(f'control accepted: Location {name}')
    return code


if __name__ == '__main__':
    sys.exit(main())
