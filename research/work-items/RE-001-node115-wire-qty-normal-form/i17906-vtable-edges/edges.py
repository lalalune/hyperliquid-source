"""Follow WireQty LEAs through RELATIVE slots into complete linked FDEs."""
from hashlib import file_digest
from pathlib import Path
from struct import unpack_from, iter_unpack
from capstone import Cs, CS_ARCH_X86, CS_MODE_64
from capstone.x86 import X86_OP_MEM, X86_REG_RIP
from elftools.elf.elffile import ELFFile

SHA = 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
decoder = Cs(CS_ARCH_X86, CS_MODE_64)
decoder.detail = True


def inspect(path, node=False):
    with path.open('rb') as stream:
        if node:
            if not (file_digest(stream, 'sha256').hexdigest() == SHA):
                raise AssertionError()
            print(SHA)
        elf = ELFFile(stream)

        def read(section, addr, size):
            s = elf.get_section_by_name(section)
            off = addr - s['sh_addr']
            if not (0 <= off <= s['sh_size'] - size):
                raise AssertionError()
            stream.seek(s['sh_offset'] + off)
            return stream.read(size)

        h = elf.get_section_by_name('.eh_frame_hdr')
        base = h['sh_addr']
        data = h.data()
        if not (data[:4] == bytes.fromhex('011b033b')):
            raise AssertionError()
        index = {base+x: base+y for x, y in iter_unpack('<ii', data[12:])}

        def body(addr):
            fv = index[addr]
            record = read('.eh_frame', fv, 16)
            cie, delta, size = unpack_from('<Iii', record, 4)
            if not (fv + 8 + delta == addr):
                raise AssertionError()
            print('VA FDE CIE size', hex(addr), hex(fv), hex(fv+4-cie), size)
            return read('.text', addr, size)

        if node:
            pc = 0x41c57f0
        else:
            symbols = {s['st_value']: s for s in elf.get_section_by_name('.symtab').iter_symbols()
                       if s['st_info']['type'] == 'STT_FUNC'}
            pc, = [k for k, s in symbols.items() if 'wire_qty_to_string' in s.name]
        code = body(pc)
        if not (len(code) == 915):
            raise AssertionError()
        rel = {a: v for a, info, v in iter_unpack('<QQq', elf.get_section_by_name('.rela.dyn').data())
               if info == 8}
        out = []
        for off, slots in [(741, [0, 24, 32, 40]), (812, [24]), (851, [24])]:
            ins = next(decoder.disasm(code[off:], pc+off))
            if not (ins.mnemonic == 'lea' and ins.operands[1].mem.base == X86_REG_RIP):
                raise AssertionError()
            v = ins.address + ins.size + ins.disp
            raw = read('.data.rel.ro', v, slots[-1]+8)
            print('LEA', hex(ins.address), ins.bytes.hex(), 'vtable', hex(v), raw.hex())
            if not ([k for k in range(0, len(raw), 8) if v+k in rel] == slots):
                raise AssertionError()
            for k in slots:
                addr = rel[v+k]
                print('slot', hex(v+k), 'RELATIVE', hex(addr))
                b = body(addr)
                if not node:
                    if not (symbols[addr]['st_size'] == len(b)):
                        raise AssertionError()
                    print(symbols[addr].name)
                print(b.hex())
                mask = []
                literal = None
                total = 0
                for i in decoder.disasm(b, addr):
                    total += i.size
                    if any(o.type == X86_OP_MEM and o.mem.base == X86_REG_RIP for o in i.operands):
                        if not (i.disp_size == 4):
                            raise AssertionError()
                        mask.append(i.address-addr+i.disp_offset)
                        if off in (812, 851) and literal is None:
                            p = i.address + i.size + i.disp
                            literal = read('.rodata', p, 5 if off == 812 else 15)
                            print('literal', hex(p), literal)
                    elif i.bytes[0] in (0xe8, 0xe9) and not addr <= i.operands[0].imm < addr+len(b):
                        mask.append(i.address-addr+i.imm_offset)
                if not (total == len(b)):
                    raise AssertionError()
                out.append((raw, b, mask, literal))
        return out


def compare(a, b):
    if not (len(a) == len(b) == 6):
        raise AssertionError()
    for (raw, x, mask, lit), (other, y, fields, text) in zip(a, b):
        if not (raw == other and mask == fields and lit == text and len(x) == len(y)):
            raise AssertionError()
        diff = {j for j in range(len(x)) if x[j] != y[j]}
        outside = diff - {k for j in mask for k in range(j, j+4)}
        print('size', len(x), 'equal', len(x)-len(diff), 'disp32', mask,
              'diff', sorted(diff), 'outside', sorted(outside))
        if not (not outside):
            raise AssertionError()


if __name__ == '__main__':
    if not __debug__:
        raise RuntimeError('requires assertions')
    a = inspect(Path('artifacts/node/115/hl-node'), True)
    for name in ('a', 'b'):
        print('build', name)
        b = inspect(Path('work/i17906', name, 'x86_64-unknown-linux-gnu/release/hl_wq115_bin'))
        compare(a, b)
    if not ([r[3] for r in a[-2:]] == [b'Error', b'TryFromIntError']):
        raise AssertionError()
    for change in ('swap', 'opcode'):
        bad = b.copy()
        if change == 'swap':
            bad[-2:] = reversed(bad[-2:])
        else:
            r, x, m, l = bad[0]
            bad[0] = (r, bytes([x[0]^1])+x[1:], m, l)
        try:
            compare(a, bad)
        except AssertionError:
            print('rejected', change)
        else:
            raise RuntimeError(change)
