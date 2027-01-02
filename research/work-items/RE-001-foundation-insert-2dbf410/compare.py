"""Static node #115 L1Map comparisons. Run at the repository root, Python assertions enabled."""
import hashlib
import io
import json
import struct
import subprocess
import sys
from pathlib import Path

import capstone
import elftools
from elftools.elf.elffile import ELFFile

HERE = Path(__file__).resolve().parent.relative_to(Path.cwd())
SHA = 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
START, END = 0x2dbf410, 0x2dbf9e5
MESSAGE, LOCATION = 0x5ee15f, 0x642faf0
EXPECT, PANIC, RESUME = 0x64df770, 0x64df4c0, 0x63f0a50
DROPS = (0x2476150, 0x243a880)
def sha(data):
    return hashlib.sha256(data).hexdigest()


def record(data, off):
    return data[off:off+4+struct.unpack_from('<I', data, off)[0]]


def destination(code, a, off):
    return a + off + 4 + struct.unpack_from('<i', code, off)[0]


def compare(a, target, code, fields, expected):
    if len(target) != len(code):
        return False
    pos = 0
    for f, dest in zip(fields, expected, strict=True):
        off = f['offset']
        if not pos <= off <= len(code)-4 or code[pos:off] != target[pos:off]:
            return False
        if code[off:off+4] != bytes(4) or destination(target, a, off) != dest:
            return False
        pos = off + 4
    return target[pos:] == code[pos:]


def extract(root):
    # Resolve all symbols against the post-ThinLTO object set before linking.
    defs = {}
    for path in sorted(root.glob('nested.*.o')):
        elf = ELFFile(io.BytesIO(path.read_bytes()))
        for s in elf.get_section_by_name('.symtab').iter_symbols():
            if s['st_size'] and s.name:
                defs.setdefault(s.name, []).append((elf, s))

    def section(name):
        (obj, sym), = defs[name]
        sec = obj.get_section(sym['st_shndx'])
        off = sym['st_value']
        return obj, sec, sec.data()[off:off+sym['st_size']]

    def relas(obj, sec):
        table = obj.get_section_by_name('.rela' + sec.name)
        syms = obj.get_section_by_name('.symtab')
        for r in table.iter_relocations():
            sym = syms.get_symbol(r['r_info_sym'])
            name = sym.name or obj.get_section(sym['st_shndx']).name.removeprefix('.text.')
            yield r['r_offset'], r['r_info_type'], r['r_addend'], name

    def body(name):
        obj, sec, code = section(name)
        if not (sec.name == '.text.' + name and len(code) == sec.data_size):
            raise AssertionError()
        fields, names = [], []
        for off, kind, add, ref in relas(obj, sec):
            if not (kind in (2, 4, 9) and add == -4):
                raise AssertionError()
            fields.append(dict(offset=off, kind=kind, width=4, addend=add))
            names.append(ref)
        return code, fields, names

    symbol, = [s for s in defs if '5L1Map' in s and s.endswith('6insert')]
    code, fields, names = body(symbol)
    obj, sec, _ = section(symbol)
    lsda = obj.get_section_by_name('.gcc_except_table.' + symbol)
    if not (not obj.get_section_by_name('.rela' + lsda.name)):
        raise AssertionError()
    frame = obj.get_section_by_name('.eh_frame')
    pc, = [off for off, kind, add, name in relas(obj, frame) if name == symbol]
    fde = record(frame.data(), pc-8)
    cie = record(frame.data(), pc-4-struct.unpack_from('<I', fde, 4)[0])
    for i in (10,13):
        if not (section(names[i])[2] == b'Out of bounds access'):
            raise AssertionError()
        obj, sec, loc = section(names[i+1])
        if not (loc == struct.pack('<QQII', 0, 24, 64, 17)):
            raise AssertionError()
        (off, kind, add, ref), = relas(obj, sec)
        if not ((off, kind, add) == (0, 1, 0)):
            raise AssertionError()
        if not (section(ref)[2].rstrip(b'\0') == b'base/src/l1_map/entry.rs'):
            raise AssertionError()
    if not (names[17].endswith('6nested') and names[19].endswith('5views')):
        raise AssertionError()
    extra = {name: len(section(name)[2]) for name in names if name in defs}
    return code, fields, symbol, names, lsda.data(), cie, fde, extra


def main():
    if not __debug__:
        raise SystemExit('Requires Python assertions')
    sys.path.insert(0, 'tools')
    from fde_extents import fde_extents
    sys.path.insert(0, 'research/work-items/RE-008-node115-l1map-entry-layouts')
    import verify
    image = Path('artifacts/node/115/hl-node').read_bytes()
    if not (sha(image) == SHA):
        raise AssertionError()
    print(HERE, 'Linux x86-64 node #115', SHA)
    print(sys.version.split()[0], 'capstone', capstone.__version__, 'pyelftools', elftools.__version__)
    print(subprocess.check_output(['rustc', '+1.95.0', '-Vv'], text=True).strip())
    roots = [Path(x).resolve() for x in sys.argv[1:3]]
    if not (roots[0] != roots[1]):
        raise AssertionError()
    for path in sorted(roots[0].rglob('*.rs')):
        rel = path.relative_to(roots[0])
        if not (path.read_bytes() == (roots[1] / rel).read_bytes()):
            raise AssertionError()
        print(rel, sha(path.read_bytes()))
    first = extract(roots[0])
    if not (first == extract(roots[1])):
        raise AssertionError()
    code, fields, symbol, names, lsda, cie, fde, extra = first
    print('Two builds agree', symbol, sha(code))
    elf = ELFFile(io.BytesIO(image))

    def read(addr, n):
        offset, = elf.address_offsets(addr, n)
        return image[offset:offset+n]

    imp, _ = verify.imports(image)
    for slot, addr in [(PANIC, 0x1680cab), (EXPECT, 0x1680bd0), (LOCATION, 0x4402cd)]:
        if not (verify.RELATIVE[slot] == addr):
            raise AssertionError()
        print(hex(slot), 'RELATIVE', hex(addr))
    if not (read(MESSAGE, 20) == b'Out of bounds access'):
        raise AssertionError()
    if not (read(LOCATION, 24) == struct.pack('<QQII', 0, 24, 64, 17)):
        raise AssertionError()
    if not (read(0x4402cd, 24) == b'base/src/l1_map/entry.rs'):
        raise AssertionError()
    print(imp[hex(RESUME)], read(MESSAGE, 20), read(LOCATION, 24).hex(), read(0x4402cd, 24))
    frames = fde_extents(image)[1]
    by_start = {f['start']: f for f in frames}
    frame = by_start[START]
    if not (frame['end'] == END and frame['lsda'] and frame['section'] == '.text'):
        raise AssertionError()
    target = read(START, END-START)
    tf = read(frame['fde'], 4 + int.from_bytes(read(frame['fde'], 4), 'little'))
    tc = read(frame['cie'], len(cie))
    print('CIE', tc.hex(), cie.hex(), 'FDE', tf.hex(), fde.hex(), 'LSDA', lsda.hex())
    if not (tc[:19] == cie[:19] and tc[23:] == cie[23:] and tc[18] == 0x9b):
        raise AssertionError()
    if not (tf[12:17] == fde[12:17] and tf[16] == 4):
        raise AssertionError()
    if not (read(frame['lsda'], len(lsda)) == lsda):
        raise AssertionError()
    print('FDE', hex(frame['fde']), 'LSDA equal at', hex(frame['lsda']))
    target_cfi, source_cfi = (f[21:].rstrip(b'\0') for f in (tf, fde))
    cfi_diff = [i for i, (x,y) in enumerate(zip(target_cfi, source_cfi, strict=True)) if x != y]
    if not (len(cfi_diff) == 2):
        raise AssertionError()
    for i in cfi_diff:
        if not (target_cfi[i-1:i+2] == bytes.fromhex('0ea002')):
            raise AssertionError()
        if not (source_cfi[i-1:i+2] == bytes.fromhex('0ec002')):
            raise AssertionError()
    print('CFA offset differences at CFI offsets', cfi_diff, 'target 288 source 320')
    call, = verify.rel32_callers(image, START)
    if not (call == 0x262b74a):
        raise AssertionError()
    parent, = [f['start'] for f in frames if f['start'] <= call < f['end']]
    cs = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    inst = list(cs.disasm(read(parent, call+5-parent), parent))[-1]
    if not (inst.address == call and inst.mnemonic == 'call' and inst.bytes[0] == 0xe8):
        raise AssertionError()
    if not (destination(inst.bytes, call, 1) == START):
        raise AssertionError()
    print('caller', hex(parent), 'site', hex(call), read(call, 23).hex())
    print('target', hex(START), hex(END), sha(target), len(target))
    if not (len(code) == len(target) == 1493):
        raise AssertionError()
    dests = [0x2377c50, 0x2481490, 0x24caea0, 0x23acc00, 0x24bf8d0, 0x2500360,
             0x64df4a0, 0x2481490, 0x64dfb50, 0x26da620, MESSAGE, LOCATION, EXPECT,
             MESSAGE, LOCATION, EXPECT, 0x64df4a0, DROPS[0], PANIC, DROPS[1], RESUME, PANIC]
    mask = set()
    bindings = {}
    for f, n, addr in zip(fields, names, dests, strict=True):
        i = f['offset']
        if not (code[i:i+4] == bytes(4) and destination(target, START, i) == addr):
            raise AssertionError()
        if not (bindings.setdefault(n, addr) == addr):
            raise AssertionError()
        mask.update(range(i, i+4))
        if f['kind'] == 4 and addr != RESUME:
            if not (addr in by_start):
                raise AssertionError()
            info = (by_start[addr]['end']-addr, extra.get(n))
        elif f['kind'] == 9:
            info = hex(verify.RELATIVE[addr]) if addr in (EXPECT, PANIC) else imp[hex(addr)]
        else:
            info = 'data' if f['kind'] == 2 else imp[hex(addr)]
        print(hex(i), f['kind'], hex(addr), info, n)
    if not (len(mask) == 88):
        raise AssertionError()
    expected = [13, 14, 1202, 1228, 1244, 1252, 1273, 1274]

    def differences(t):
        return [i for i in range(len(code)) if i not in mask and code[i] != t[i]]

    if not (differences(target) == expected):
        raise AssertionError()
    if not (not compare(START, target, code, fields, dests)):
        raise AssertionError()
    print('raw equal', sum(a == b for a,b in zip(target,code)), 'of', len(code),
          'equal outside relocations', len(code)-len(mask)-len(expected), 'of', len(code)-len(mask))
    for label, buf in [('target', target), ('compiled', code)]:
        for inst in cs.disasm(buf, START):
            if any(inst.address <= START+i < inst.address+inst.size for i in expected):
                print(label, hex(inst.address), inst.bytes.hex(), inst.mnemonic, inst.op_str)

    # Exercise strict equality on a separate, self-consistent positive control.
    # No target bytes or target displacements are used to manufacture a candidate.
    own = [destination(code, START, f['offset']) for f in fields]
    if not (compare(START, code, code, fields, own)):
        raise AssertionError()
    for bad in [code[:-1], code+b'\0']:
        if not (not compare(START, bad, code, fields, own)):
            raise AssertionError()
    for i in range(len(code)):
        bad = bytearray(code)
        bad[i] ^= 1
        if not (not compare(START, bad, code, fields, own)):
            raise AssertionError()
    print('control accepted identical object, rejected short, extended and 1493 low-bit flips')
    print('target REJECTED: 8 non-relocation differences and different CFI; no registration')


if __name__ == '__main__':
    main()
