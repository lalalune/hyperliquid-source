"""Follow actual PC32/absolute data edges from the three-CGU approval probe."""
import io
import struct
import tempfile
from pathlib import Path

from replay import g, rebuild, check
from unwind import measure


def metadata(node, obj, sym):
    body = obj.get_section_by_name('.text.'+sym)
    refs = {off:sec for off,kind,add,_,sec in g.relocations(obj, body) if (kind,add) == (2,-4)}
    g.require(set(refs) == {0x172, 0x179, 0x180}, 'data edges')
    lines = []
    for off, size, section in [(0x172,43,'.rodata'), (0x179,32,'.data.rel.ro'), (0x180,24,'.data.rel.ro')]:
        addr = g.PINS[off][2]
        raw = refs[off].data()
        g.require(raw == g.read(node, addr, size, section), 'unrelocated data')
        lines.append(f'{addr:#x} {raw.hex()}')
    loc, = g.relocations(obj, refs[0x180])
    g.require(loc[:3] == (0,1,0) and loc[4].data() == g.read(node, 0x434c18, 38, '.rodata'), 'path')
    drop, fmt = g.relocations(obj, refs[0x179])
    g.require(drop[:3] == (0,1,0) and g.DROP in drop[3] and fmt[:3] == (24,1,0)
              and 'Debug' in fmt[3], 'vtable slots')
    calls = [name for i,kind,add,name,_ in g.relocations(obj, body) if i in (0x3e,0x19f)]
    g.require(calls == [drop[3], drop[3]], 'drop edges')
    for field, link in [(0x648b990,loc), (0x648c5f8,drop), (0x648c610,fmt)]:
        lines.append(f'{field:#x} {link[3]} RELATIVE {g.LINKS[field]:#x}')
    return lines


def build(node, frames):
    with tempfile.TemporaryDirectory(dir=g.ROOT/'work') as tmp:
        root = Path(tmp)
        sha, funcs = rebuild(root, location=True)
        objs = [g.ELFFile(io.BytesIO(p.read_bytes())) for p in sorted(root.glob('*.o'))]
        lines = [f'guard {sha}', 'lookup '+g.digest((root/'l1/src/dex_registry/clearinghouses.rs').read_bytes())]
        for row in check(node, frames, funcs):
            sym = row['symbol']
            obj, = [o for o in objs if o.get_section_by_name('.text.'+sym)]
            if row['frame']['start'] == g.START:
                lines.extend(metadata(node, obj, sym))
            lines.append(measure(node, row, obj).splitlines()[-1])
            lines.append(f'{sym} {g.digest(funcs[sym][0])}')
        return lines


if __name__ == '__main__':
    data = g.BINARY_PATH.read_bytes()
    g.require(g.digest(data) == g.EXPECTED_BINARY_SHA256, 'node digest')
    print(g.digest(data))
    node = g.ELFFile(io.BytesIO(data))
    frames = {r['start']:r for r in g.eh_frame_records(data)[1]}
    g.inspect_target(node, frames)
    lines = build(node, frames)
    g.require(lines == build(node, frames), 'second build')
    print(*lines, sep='\n')
