"""RE-010 #3924. Static interpretation only, no native target execution."""
import hashlib
from pathlib import Path
import struct
import sys

import capstone

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.path.insert(0, str(ROOT / 'tools'))
import x86_115 as x

SHA = 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
WRITER, FORMAT = 0x57cdcf0, 0x44a61d0
BASE = x.HEAP_BASE


def check(ok, reason):
    if not ok:
        raise ValueError(reason)


def inspect(img):
    decoder = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    decoder.detail = True
    for start, end in [(WRITER, 0x57cddd3), (FORMAT, 0x44a6312)]:
        check(img.exact_fde(start) == (start, end), 'FDE')
        at = img.offset(start)
        code = img.blob[at:at + end - start]
        rows = list(decoder.disasm(code, start))
        starts = {i.address for i in rows}
        check(sum(i.size for i in rows) == len(code), 'decode')
        print(f'FDE {start:#x}..{end:#x}', len(rows), 'instructions', hashlib.sha256(code).hexdigest())
        for i in rows:
            if i.group(capstone.CS_GRP_JUMP):
                check(i.operands[0].type == capstone.CS_OP_IMM and
                      i.operands[0].imm in starts, 'branch outside decoded CFG')
            if i.mnemonic == 'call' and i.operands[0].type == capstone.CS_OP_MEM:
                mem = i.operands[0].mem
                check(mem.base == capstone.x86.X86_REG_RIP, 'call base')
                slot = i.address + i.size + mem.disp
                target = img.relative()[slot]
                print(f'{i.address:x} call [{slot:#x}] -> {target:#x}')
                if i.address == 0x57cdd05:
                    check(target == FORMAT, 'writer xref')
            elif i.address in (0x57cdd39, 0x57cdd56, 0x44a6259, 0x44a625f,
                                0x44a6268, 0x44a6278, 0x44a627c, 0x44a6281,
                                0x44a6288, 0x44a628c, 0x44a6294, 0x44a62c9):
                print(f'{i.address:x} {i.mnemonic} {i.op_str}')


def interpret(img, bits, patches=None):
    m = x.Machine(img, patches)
    mem = m.memory
    mem.reset()
    mem.statics.update(img.relative())
    live, events = {}, []
    blocks = iter(range(BASE + 1024, BASE + x.HEAP_SIZE - 512, 512))

    def allocate(size):
        check(0 < size <= 512, 'allocation range')
        ptr = next(blocks)
        live[ptr] = size
        m.regs[x.RAX] = ptr
        return ptr

    def malloc(cpu):
        size = cpu.regs[x.RDI]
        events.append(('alloc', size))
        allocate(size)

    def realloc(cpu):
        old, size = cpu.regs[x.RDI], cpu.regs[x.RSI]
        events.append(('resize', size))
        mem.copy(allocate(size), old, min(live.pop(old), size))

    def release(cpu):
        ptr, size = cpu.regs[x.RDI], cpu.regs[x.RSI]
        check(cpu.regs[x.RDX] == 0, 'free flags')
        check(live.pop(ptr) == size, 'sized free disagrees with allocation')
        events.append(('free', size))

    def copy(cpu):
        dst = cpu.regs[x.RDI]
        mem.copy(dst, cpu.regs[x.RSI], cpu.regs[x.RDX])
        cpu.regs[x.RAX] = dst

    def fill(cpu):
        dst = cpu.regs[x.RDI]
        mem.put_bytes(dst, bytes([cpu.regs[x.RSI] & 255]) * cpu.regs[x.RDX])
        cpu.regs[x.RAX] = dst

    for slot, hook in [(0x64df480, malloc), (0x64df588, realloc), (0x64df4a0, release)]:
        target = img.relative()[slot]
        m.slots[target] = m.calls[target] = hook
    m.real = frozenset(img.starts) - m.calls.keys()
    strings = img.named['.dynstr']['offset']
    symbols = img.named['.dynsym']['offset']
    for slot, kind, _, sym in img.relocations():
        if kind in (6, 7) and sym:
            pos = strings + struct.unpack_from('<I', img.blob, symbols + sym * 24)[0]
            name = img.blob[pos:img.blob.index(b'\0', pos)]
            hook = {b'memcpy': copy, b'memmove': copy, b'memset': fill}.get(name)
            if hook:
                mem.statics[slot] = slot
                m.slots[slot] = hook

    mem.put_bytes(BASE, struct.pack('<5Q', bits, BASE + 16, 128, BASE + 64, 0))
    m.run(WRITER, {x.RDI: BASE, x.RSI: BASE + 8})
    check({0x57cdd05, FORMAT, 0x57cdd39, 0x57cdd65} <= m.seen, 'writer path')
    check(not live and events[-1][0] == 'free', 'outstanding quantity')
    length, = struct.unpack('<Q', mem.bytes_at(BASE + 32, 8))
    wire = mem.bytes_at(BASE + 64, length).decode()
    replaced = 0x44a6281 in m.seen
    if replaced:
        check(events[-3:] == [('alloc', 3), ('free', events[-4][1]), ('free', 3)],
              'replacement lifetime')
    print(f'{bits:016x}', wire, events)
    return wire, events[-1][1], replaced


def main():
    print('RE-010 #3924 Linux x86-64 #115', SHA, 'capstone', capstone.__version__)
    img = x.load_image(ROOT / 'artifacts/node/115/hl-node', SHA)
    inspect(img)
    midpoint = x.to_bits(5e-11)
    sign = 1 << 63
    vectors = []
    for magnitude in (0, 1, 1 << 52, midpoint - 1, midpoint, midpoint + 1):
        for negative in (False, True):
            bits = magnitude | (sign if negative else 0)
            wire, cap, replaced = interpret(img, bits)
            zero = magnitude < midpoint
            expected = '0.0' if zero else ('-' if negative else '') + '0.0000000001'
            check(wire == '"' + expected + '"', 'wire')
            check(replaced == (zero and negative), 'replacement gate')
            check(cap == (3 if replaced else 16), 'capacity')
            vectors.append(f'{bits:016x}\t{wire}\t{cap}\n')
    check(img.blob[img.offset(0x44a6284)] == 3, 'capacity immediate')
    try:
        interpret(img, sign, {0x44a6284: 4})
    except ValueError as err:
        if str(err) != 'sized free disagrees with allocation':
            raise
        print('REJECT 0x44a6284 capacity 3 -> 4:', err)
    else:
        raise ValueError('corrupt capacity survived')
    path = HERE / 'vectors.tsv'
    if sys.argv[1:] == ['--emit']:
        path.write_text(''.join(vectors))
    check(path.read_text() == ''.join(vectors), 'stale vectors')


if __name__ == '__main__':
    main()
