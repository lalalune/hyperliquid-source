"""Static RE-006 guard and unwind replay. Run from the repository root."""
import hashlib
import struct
from operator import length_hint
from pathlib import Path

import capstone as cs
import elftools
from elftools.elf.elffile import ELFFile

PIN = 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
BASE = 0x2419810
SITES = (0x241a1b8, 0x241a17a)
md = cs.Cs(cs.CS_ARCH_X86, cs.CS_MODE_64)
md.detail = True


def require(ok, label):
    if not ok:
        raise ValueError(label)


def read(va, size):
    image.seek(next(elf.address_offsets(va, size)))
    return image.read(size)


def fmt(va, spec):
    return struct.unpack(spec, read(va, struct.calcsize(spec)))


def frame(fde, start, end):
    cie, rel, size = fmt(fde + 4, '<IiI')
    require((fde + 8 + rel, size) == (start, end - start), 'FDE range')
    print(f'FDE {fde:x} {start:x}..{end:x}')
    if start == BASE:
        require(read(fde + 4 - cie + 8, 17).hex() ==
                '017a504c5200017810079b11244b051b1b', 'CIE zPLR')
        length, delta = fmt(fde + 16, '<Bi')
        require(length == 4 and fde + 17 + delta == 0x219a60, 'LSDA pointer')


def landing(data, report):
    it = iter(data)

    def leb():
        n = 0
        for shift in range(0, 64, 7):
            b = next(it)
            n |= (b & 127) << shift
            if b < 128:
                return n
        raise ValueError('uleb overflow')

    require((next(it), next(it), leb(), next(it)) == (255, 155, 136, 1), 'LSDA header')
    length = leb()
    require(length == 129, 'call table size')
    it = iter(data[7:7 + length])
    got = {}
    while length_hint(it):
        start, size, pad, action = [leb() for _ in range(4)]
        for site in SITES:
            if BASE + start <= site < BASE + start + size:
                require(site not in got and site + 6 <= BASE + start + size, 'call span')
                got[site] = (BASE + pad, action)
                if report:
                    print(f'LSDA {BASE+start:x}..{BASE+start+size:x} call {site:x} -> {BASE+pad:x} action {action}')
    require(got == {SITES[0]: (0x241a230, 0), SITES[1]: (0x241a2a1, 0)}, 'landing pads')


def rip(i):
    mem = i.operands[-1].mem
    require(mem.base == cs.x86.X86_REG_RIP, 'rip')
    return i.address + i.size + mem.disp


def guards(code):
    ins = {i.address: i for i in md.disasm(code, BASE)}
    for a, dst in [(0x241992e, 0x241a182), (0x2419b4c, 0x241a144)]:
        require(ins[a].mnemonic == 'jae' and ins[a].operands[0].imm == dst, 'unsigned bound')
    require(ins[0x2419a54].op_str == 'dword ptr [rsp + 0x10], 0' and
            ins[0x241a284].op_str == 'al, 1' and
            ins[0x241a286].op_str == 'dword ptr [rsp + 0x10], eax' and
            ins[0x241a2e9].op_str == 'byte ptr [rsp + 0x10], 0' and
            ins[0x241a2ee].mnemonic == 'je' and
            ins[0x241a2ee].operands[0].imm == 0x241a355, 'source flag')
    for site in SITES:
        require(ins[site].mnemonic == 'call' and rip(ins[site]) == 0x64df6a0, 'unwrap slot')
    return ins


def reject(fn, buf, offset, label, mask=1):
    corrupt = bytearray(buf)
    corrupt[offset] ^= mask
    try:
        fn(corrupt)
    except ValueError as e:
        require(str(e) == label, 'wrong rejection')
        print(f'rejected +{offset:x} {label}')
        return
    raise ValueError('accepted mutation')


def proof():
    print(PIN, 'capstone', cs.__version__, 'pyelftools', elftools.__version__)
    for row in [(0x1108b0c, BASE, 0x241a3c0), (0x118b5a4, 0x2c2f020, 0x2c2f7c2),
                (0x11093b4, 0x2429210, 0x24296cd), (0xd0f2c0, 0x2439fc0, 0x2439ff6),
                (0x114d5c4, 0x2822f50, 0x2823012), (0x11382ec, 0x2776340, 0x277680a),
                (0x114f798, 0x282c3a0, 0x282c85d), (0x11096a4, 0x242a4e0, 0x242a5a2),
                (0x12a7bd0, 0x44e0810, 0x44e0b5a)]:
        frame(*row)
    data = read(0x219a60, 144)
    landing(data, True)
    code = read(BASE, 2992)
    ins = guards(code)
    for addr, dst in [(0x241996c, 0x2419a27), (0x241a2d9, 0x241a2e9),
                      (0x242923b, 0x242934c), (0x277636b, 0x2776423), (0x282c3cb, 0x282c4dc)]:
        table = rip(next(md.disasm(read(addr, 7), addr)))
        delta, = fmt(table + 8, '<i')
        require(table + delta == dst, 'tag4 table')
        print(f'{addr:x} table {table:x}[2] +{delta:x} -> {dst:x}')
    require(read(0x7d3212, 43) == b'called `Result::unwrap()` on an `Err` value', 'message')
    rel = elf.get_section_by_name('.rela.dyn')
    syms = elf.get_section(rel['sh_link'])
    wanted = {0x648b990: 0x434c18, 0x648b9a8: 0x434c18, 0x64df4a0: 0x635de30,
              0x64df6a0: 0x1680c30, 0x64df508: 'memcpy'}
    for va, info, add in struct.iter_unpack('<QQq', rel.data()):
        if va in wanted:
            kind = info & 0xffffffff
            require(kind in (8, 6), 'relocation type')
            value = add if kind == 8 else syms.get_symbol(info >> 32).name
            require(value == wanted.pop(va), 'slot')
            print(f'RELA {va:x} type={kind}', hex(value) if kind == 8 else value)
    require(not wanted, 'missing slots')
    for va, line, col in [(0x648b9a8, 17, 33), (0x648b990, 11, 29)]:
        require(fmt(va + 8, '<QII') == (37, line, col), 'location')
        print(hex(va), read(0x434c18, 37).decode(), line, col)
    for start, end in [
        (0x2c2f468, 0x2c2f4ea), (0x2419830, 0x241988c), (0x24198c5, 0x241997c),
        (0x2419a27, 0x2419a6d), (0x2419b2b, 0x2419bd9), (0x241a11e, 0x241a132),
        (0x241a144, 0x241a1c0), (0x241a230, 0x241a242), (0x241a264, 0x241a2ff),
        (0x241a355, 0x241a374), (0x2439fc0, 0x2439ff6), (0x242921e, 0x242924b),
        (0x242934c, 0x2429377), (0x2822f59, 0x2822fbe), (0x277634e, 0x277637b),
        (0x2776423, 0x277644e), (0x282c3ae, 0x282c3db), (0x282c4dc, 0x282c507),
        (0x44e0815, 0x44e081f), (0x44e084b, 0x44e0860), (0x44e09ca, 0x44e09d0)]:
        for i in md.disasm(read(start, end-start), start):
            if BASE <= start < BASE + len(code):
                require(i.address in ins, 'instruction boundary')
            print(f'{i.address:x} {i.bytes.hex()} {i.mnemonic} {i.op_str}'.rstrip())
        require(i.address + i.size == end, 'short decode')
    require((87 * 0x66fd0eb66fd0eb67) % (1 << 64) == 1, 'iterator stride inverse')
    reject(guards, code, 0x241992f - BASE, 'unsigned bound', mask=4)
    reject(guards, code, 0x2419a58 - BASE, 'source flag')
    reject(lambda b: landing(b, False), data, data.index(b'\x91\x15\x00'), 'landing pads')


with open('artifacts/node/115/hl-node', 'rb') as image:
    require(hashlib.file_digest(image, 'sha256').hexdigest() == PIN, 'target digest')
    image.seek(0)
    elf = ELFFile(image)
    proof()
