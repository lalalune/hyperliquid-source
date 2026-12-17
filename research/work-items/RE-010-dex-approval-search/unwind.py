"""RE-010 #3920. Recompute .eh_frame links, CIEs and exception data for the three-CGU build."""
import io
import struct
import tempfile
from pathlib import Path

from replay import g, rebuild, check, MEMCMP

PERSONALITY_REF = 0x64efa28
PERSONALITY = 0x5cad7b0


def u32(buf, pos):
    return struct.unpack_from('<I', buf, pos)[0]


def record(blob, pos):
    size = 4 + u32(blob, pos)
    g.require(pos >= 0 and 16 <= size <= 128 and pos + size <= len(blob), 'frame length')
    return bytearray(blob[pos:pos+size])


def compare_frame(placed, target, padding):
    # Only the last record of the object may contain these four extra DW_CFA_nop bytes.
    return (len(placed) == len(target) + padding and u32(placed, 0) == u32(target, 0) + padding
            and placed[4:] == target[4:] + bytes(padding))


def measure(node, row, obj):
    sym, frame = row['symbol'], row['frame']
    va, addr, cie = frame['start'], frame['fde'], frame['cie']
    table = obj.get_section_by_name('.eh_frame')
    data = table.data()
    rels = list(g.relocations(obj, table))
    pc, = [i for i, k, a, name, _ in rels if (k, a, name) == (2, 0, '.text.' + sym)]
    off = pc - 8
    parent = off + 4 - u32(data, off+4)
    source, common = record(data, off), record(data, parent)
    target = record(node.get_section_by_name('.eh_frame').data(), addr-node.get_section_by_name('.eh_frame')['sh_addr'])
    raw = source.hex()
    g.require(source[8:12] == bytes(4) and u32(source, 12) == frame['end']-va, 'extent')
    struct.pack_into('<Ii', source, 4, addr+4-cie, va-(addr+8))
    lsda = b''
    if va == g.START:
        ptr, = [ref for i,k,a,name,ref in rels if (i,k,a,name) ==
                (parent+19,2,0,'DW.ref.rust_eh_personality')]
        link, = g.relocations(obj, ptr)
        g.require(link[:4] == (0,1,0,'rust_eh_personality') and common[18:23] == b'\x9b'+bytes(4),
                  'indirect PC-relative personality')
        struct.pack_into('<i', common, 19, PERSONALITY_REF-(cie+19))
        tab, = [ref for i,k,a,name,ref in rels if (i,k,a,name) ==
                (off+17,2,0,'.gcc_except_table.'+sym)]
        lsda = tab.data()
        g.require(not obj.get_section_by_name('.rela'+tab.name) and len(lsda) == 36
                  and lsda == g.read(node, frame['lsda'], len(lsda), '.gcc_except_table'), 'LSDA')
        g.require(source[16:21] == b'\x04'+bytes(4), 'augmentation')
        struct.pack_into('<i', source, 17, frame['lsda']-(addr+17))
    else:
        g.require(frame['lsda'] is None and source[16] == 0, 'unexpected LSDA')
    g.require(common == g.read(node, cie, len(common), '.eh_frame'), 'CIE')
    padding = 0 if va == g.FIND else 4
    g.require(not padding or off+len(source) == len(data), 'non-terminal padding')
    g.require(compare_frame(source, target, padding), 'FDE')
    for i in range(len(source)):
        bad = source.copy()
        bad[i] ^= 1
        g.require(not compare_frame(bad, target, padding), 'accepted corrupt frame')
    return (f'{va:#x} FDE {addr:#x} object {raw} placed {source.hex()} target {target.hex()}\n'
            f'CIE {cie:#x} placed {common.hex()} LSDA {frame["lsda"]} {lsda.hex()}\n'
            f'object/target {len(source)}/{len(target)} extra terminal nops {padding} '
            f'rejected {len(source)} mutations')


def run(node, frames):
    with tempfile.TemporaryDirectory(dir=g.ROOT/'work') as tmp:
        root = Path(tmp)
        sha, funcs = rebuild(root)
        objs = [g.ELFFile(io.BytesIO(p.read_bytes())) for p in root.glob('*.o')]
        lines = [f'probe {sha}']
        for row in check(node, frames, funcs):
            sym, frame = row['symbol'], row['frame']
            obj, = [o for o in objs if o.get_section_by_name('.text.'+sym)]
            va = frame['start']
            body, rels = funcs[sym]
            placed = bytearray(body)
            for r in rels:
                pos = r['offset']
                dest = g.PINS[pos][2] if va == g.START else MEMCMP
                struct.pack_into('<i', placed, pos, dest+r['addend']-(va+pos))
            g.require(placed == g.read(node, va, frame['end']-va, '.text'), 'text placement')
            lines.append(f'{va:#x} placed text {len(placed)} bytes {g.digest(placed)}')
            lines.append(measure(node, row, obj))
        return '\n'.join(lines)


if __name__ == '__main__':
    data = g.BINARY_PATH.read_bytes()
    g.require(g.digest(data) == g.EXPECTED_BINARY_SHA256, 'node digest')
    node = g.ELFFile(io.BytesIO(data))
    frames = {r['start']:r for r in g.eh_frame_records(data)[1]}
    g.inspect_target(node, frames)
    links = [(k,a) for o,k,a in struct.iter_unpack('<QQq',node.get_section_by_name('.rela.dyn').data())
             if o == PERSONALITY_REF]
    g.require(links == [(8, PERSONALITY)] and PERSONALITY in frames, 'personality reference')
    print(g.digest(data), hex(PERSONALITY_REF), 'RELATIVE', hex(PERSONALITY))
    result = run(node, frames)
    g.require(result == run(node, frames), 'unstable builds')
    print(result)
