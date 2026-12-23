"""Static call graph from the two String methods in the WireQty writer."""
import sys
from pathlib import Path
from struct import iter_unpack, unpack_from
from hashlib import file_digest
from elftools.elf.elffile import ELFFile
from capstone import Cs, CS_ARCH_X86, CS_MODE_64
from capstone.x86 import X86_REG_RIP, X86_OP_MEM

SHA = 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
cs = Cs(CS_ARCH_X86, CS_MODE_64)
cs.detail = True


class Image:
    def __init__(self, name):
        self.node = name == 'node'
        path = (Path('artifacts/node/115/hl-node') if self.node else
                Path('work/i17906', name, 'x86_64-unknown-linux-gnu/release/hl_wq115_bin'))
        self.f = path.open('rb')
        digest = file_digest(self.f, 'sha256').hexdigest()
        assert not self.node or digest == SHA
        print(name, digest)
        self.elf = ELFFile(self.f)
        section = self.elf.get_section_by_name
        hdr = section('.eh_frame_hdr')
        base = hdr['sh_addr']
        assert hdr.data()[:4] == bytes.fromhex('011b033b')
        self.index = {base+x: base+y for x, y in iter_unpack('<ii', hdr.data()[12:])}
        self.rel = {x: (i, v) for x, i, v in iter_unpack('<QQq', section('.rela.dyn').data())}
        self.symbols = {} if self.node else {
            s['st_value']: s for s in section('.symtab').iter_symbols()
            if s['st_info']['type'] == 'STT_FUNC'}

    def get(self, section, addr, size):
        s = self.elf.get_section_by_name(section)
        off = addr - s['sh_addr']
        assert 0 <= off <= s['sh_size'] - size
        self.f.seek(s['sh_offset'] + off)
        return self.f.read(size)

    def resolve(self, slot):
        info, va = self.rel[slot]
        print('slot', hex(slot), hex(info), hex(va))
        if info == 8:
            return va
        assert info & 0xffffffff == 6 and va == 0
        name = self.elf.get_section_by_name('.dynsym').get_symbol(info >> 32).name
        assert name == 'memcpy'
        return name

    def scan(self, va):
        fde = self.index[va]
        delta, size = unpack_from('<iI', self.get('.eh_frame', fde, 16), 8)
        assert fde + 8 + delta == va
        b = self.get('.text', va, size)
        print('body', hex(va), hex(fde), size, b.hex())
        if not self.node:
            assert self.symbols[va]['st_size'] == size
            print(self.symbols[va].name)
        targets, mask = [], []
        end = va
        for i in cs.disasm(b, va):
            end += i.size
            rip = any(o.type == X86_OP_MEM and o.mem.base == X86_REG_RIP for o in i.operands)
            if i.mnemonic == 'call':
                if rip:
                    assert i.bytes[:2] == b'\xff\x15'
                    dest = self.resolve(end + i.disp)
                    field = i.disp_offset
                else:
                    assert i.bytes[0] == 0xe8
                    dest = i.operands[0].imm
                    field = i.imm_offset
                print('call', hex(i.address), i.bytes.hex(), dest if isinstance(dest,str) else hex(dest))
                mask.append(i.address - va + field)
                targets.append(dest)
            else:
                assert not rip
        assert end == va + size
        return (b, mask), targets

    def trace(self):
        pc = 0x41c57f0 if self.node else next(k for k,s in self.symbols.items()
                                            if 'wire_qty_to_string' in s.name)
        lea = self.get('.text', pc+741, 7)
        assert lea[:3] == bytes.fromhex('488d05')
        vt = pc+748+unpack_from('<i', lea, 3)[0]
        print('writer', hex(pc+741), lea.hex(), hex(vt))
        s, (copy, one) = self.scan(self.resolve(vt+24))
        c, (two,) = self.scan(self.resolve(vt+32))
        assert copy == 'memcpy'
        assert one == two, 'reserve split'
        r, (err, grow, again) = self.scan(one)
        assert err == again
        g, calls = self.scan(grow)
        assert len(set(calls)) == len(calls) == 4
        return [s,c,r,g], err


def compare(left, right):
    for (a, fields), (b, other) in zip(left, right, strict=True):
        assert len(a) == len(b) and fields == other
        diff = [k for k in range(len(a)) if a[k] != b[k]]
        outside = set(diff) - {j for k in fields for j in range(k,k+4)}
        print('size',len(a),'raw',len(a)-len(diff),'fields',fields,'diff',diff,'outside',sorted(outside))
        assert not outside


def main():
    target = Image('node')
    ref, err = target.trace()
    assert err == 0x141e264
    for name in ('a','b'):
        candidate = Image(name)
        rows, _ = candidate.trace()
        compare(ref,rows)
    # Change only the second writer's masked rel32 in memory.
    original = candidate.get

    def redirect(section, addr, size):
        b = original(section, addr, size)
        if section == '.text' and size == 270:
            return b[:113] + bytes([b[113] ^ 1]) + b[114:]
        return b

    candidate.get = redirect
    try:
        candidate.trace()
    except AssertionError as exc:
        assert str(exc) == 'reserve split'
        print('rejected redirected write_char')
    else:
        raise RuntimeError('missed redirect')
    for idx, off in [(2,26),(3,0)]:
        data, fields = rows[idx]
        bad = bytearray(data)
        bad[off] ^= 1
        try:
            compare([ref[idx]],[(bad,fields)])
        except AssertionError:
            print('rejected',idx,off)
        else:
            raise RuntimeError('missed mutation')


if __name__ == '__main__':
    if not __debug__:
        sys.exit('assertions required')
    main()
