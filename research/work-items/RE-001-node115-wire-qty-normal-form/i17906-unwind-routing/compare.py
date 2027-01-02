"""Static cross-check of the two WireQty unwind routes in linked ELF files."""
import hashlib
from pathlib import Path
from struct import unpack_from, pack

from capstone import Cs, CS_ARCH_X86, CS_MODE_64
from capstone.x86 import X86_REG_RIP
from elftools.elf.elffile import ELFFile

NODE = Path('artifacts/node/115/hl-node')
SHA = 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'


def i32(data, offset):
    return unpack_from('<i', data, offset)[0]


def routes(table):
    if not (table[:3] == b'\xff\xff\x01' and table[3] == len(table) - 4):
        raise AssertionError()
    it = iter(table[4:])

    def uleb():
        n = 0
        for shift in range(0, 35, 7):
            b = next(it)
            n |= (b & 127) << shift
            if b < 128:
                return n
        raise ValueError('oversized ULEB')

    rows = []
    for _ in range(2):
        start, size, pad, action = uleb(), uleb(), uleb(), uleb()
        rows.append((start, start + size, pad, action))
    if not (not list(it)):
        raise AssertionError()
    return rows


def inspect(path):
    with path.open('rb') as f:
        elf = ELFFile(f)
        if path == NODE:
            f.seek(0)
            if not (hashlib.file_digest(f, 'sha256').hexdigest() == SHA):
                raise AssertionError()
            print('node', SHA)
            pc = 0x41c57f0
        else:
            sym, = [s for s in elf.get_section_by_name('.symtab').iter_symbols()
                    if 'wire_qty_to_string' in s.name]
            pc = sym['st_value']
            if not (sym['st_size'] == 915):
                raise AssertionError()

        def read(name, va, size):
            sec = elf.get_section_by_name(name)
            off = va - sec['sh_addr']
            if not (0 <= off <= sec['sh_size'] - size):
                raise AssertionError()
            f.seek(sec['sh_offset'] + off)
            return f.read(size)

        hdr = elf.get_section_by_name('.eh_frame_hdr')
        base, data = hdr['sh_addr'], hdr.data()
        if not (data[:4] == bytes.fromhex('011b033b')):
            raise AssertionError()
        idx, = [i for i in range(12, 12 + 8 * i32(data, 8), 8)
                if data[i:i+4] == pack('<i', pc - base)]
        fv = base + i32(data, idx + 4)
        size = i32(read('.eh_frame', fv, 4), 0) + 4
        if not (size == (64 if path == NODE else 68)):
            raise AssertionError()
        fde = read('.eh_frame', fv, size)
        cv = fv + 4 - i32(fde, 4)
        cie = read('.eh_frame', cv, 32)
        if not (cie[8:19] == bytes.fromhex('017a504c5200017810079b')):
            raise AssertionError()
        if not (cie[23:25] == b'\x1b\x1b'):
            raise AssertionError()
        if not (fv + 8 + i32(fde, 8) == pc and i32(fde, 12) == 915):
            raise AssertionError()
        if not (fde[16] == 4):
            raise AssertionError()
        lv = fv + 17 + i32(fde, 17)
        table = read('.gcc_except_table', lv, 15)
        body = read('.text', pc, 915)
        for name, va, raw in [('body', pc, body), ('cie', cv, cie),
                              ('fde', fv, fde), ('lsda', lv, table)]:
            print(name, hex(va), raw.hex())
        return pc, body, cie, fde, table


def operands(pc, body, table):
    decoder = Cs(CS_ARCH_X86, CS_MODE_64)
    decoder.detail = True
    mask = []
    calls = []
    rows = routes(table)
    print('routes', rows)
    insns = list(decoder.disasm(body, pc))
    if not (len(insns) == 237 and sum(i.size for i in insns) == len(body)):
        raise AssertionError()
    for i in insns:
        off = i.address - pc
        if i.mnemonic == 'call':
            row, = [r for r in rows if r[0] <= off < r[1]]
            if not (off + i.size <= row[1] and row[3] == 0):
                raise AssertionError()
            calls.append((off, row[2]))
            print('call', hex(i.address), i.op_str, 'pad', hex(pc + row[2]) if row[2] else '-')
        if i.disp_size and X86_REG_RIP in i.regs_access()[0]:
            if not (i.disp_size == 4 and i.mnemonic in ('lea', 'call')):
                raise AssertionError()
            mask.append(off + i.disp_offset)
        elif i.mnemonic == 'call':
            if not (i.bytes[0] == 0xe8 and i.imm_size == 4):
                raise AssertionError()
            mask.append(off + i.imm_offset)
    print('calls', calls, 'disp32', mask)
    if not (calls == [(763, 881), (836, 881), (875, 0), (901, 0), (910, 0)]):
        raise AssertionError()
    if not (len(mask) == 12):
        raise AssertionError()
    return mask


def compare(label, a, b, offsets):
    ignored = {i for start in offsets for i in range(start, start + 4)}
    diff = {i for i, (x, y) in enumerate(zip(a, b)) if x != y}
    print(label, 'size', len(a), 'equal', len(a)-len(diff), 'mask', offsets,
          'raw diff', sorted(diff), 'outside', sorted(diff - ignored))
    if not (len(a) == len(b) and not diff - ignored):
        raise AssertionError()


def main():
    pc, body, cie, fde, table = inspect(NODE)
    mask = operands(pc, body, table)
    if not (routes(table) == [(753, 842, 881, 0), (842, 915, 0, 0)]):
        raise AssertionError()
    for name in ('a', 'b'):
        print('build', name)
        addr, code, c, f, t = inspect(Path('work/i17906', name,
                                         'x86_64-unknown-linux-gnu/release/hl_wq115_bin'))
        if not (mask == operands(addr, code, t)):
            raise AssertionError()
        compare('text', body, code, mask)
        compare('CIE', cie, c, [19])
        print('FDE sizes', len(fde), len(f), 'trailing DW_CFA_nop', f[64:].hex())
        if not (f[64:] == bytes(4)):
            raise AssertionError()
        compare('FDE after length through final CFA change', fde[4:], f[4:64], [0, 4, 13])
        compare('CFI', fde[21:], f[21:64], [])
        compare('LSDA', table, t, [])
    for index in (6, 7, 13):
        bad = bytearray(table)
        bad[index] ^= 1
        if not (routes(bad) != routes(table)):
            raise AssertionError()
        print('LSDA bit flip', index, routes(bad))
    for label, raw, pos, offsets in [('FDE', fde, 22, [4, 8, 17]), ('text', body, 892, mask)]:
        bad = bytearray(raw)
        bad[pos] ^= 1
        try:
            compare(label + ' control', raw, bad, offsets)
        except AssertionError:
            continue
        raise RuntimeError('unmasked change accepted')


if __name__ == '__main__':
    if not __debug__:
        raise RuntimeError('requires assertions')
    main()
