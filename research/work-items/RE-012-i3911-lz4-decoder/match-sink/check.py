"""RE-012 #3911. Static integer slice from match length to sink commit."""
from pathlib import Path
from collections import Counter
import runpy
import sys
import capstone as cs

if not __debug__:
    raise RuntimeError("assertions required")
root = Path(__file__).resolve().parents[1]
m = runpy.run_path(str(root/'compare.py'))
image = m['cd'].Image(m['elf'].NODE, True)
md = cs.Cs(cs.CS_ARCH_X86, cs.CS_MODE_64)
md.detail = True
ops = {}
for start, size, digest in [
    (0x477f8c0, 2658, '10a9048db35784eedbcd3273dff3b2c159163a9cc0b8fc080c8d4b09a6c7ab92'),
    (0x477e5c0, 276, '17da7d9bf180ba7aeb551ee5980eeede3b1ecd6803e6910f4fcb35220e7c5fb1')
]:
    frame = image.frame(start)
    assert frame['range'] == size
    data = image.read(start, size)
    assert m['sha'](data) == digest
    print(cs.__version__, m['sha'](image.blob), hex(start), frame['bytes'], digest)
    ops.update((i.address, i) for i in md.disasm(data, start))

seen = set()
mask = (1 << 64) - 1

def match(n, room, offset=80, fault=None):
    # Sink-relative addresses. Slots other than sink fields are dead
    # reloads on the selected path. Start with decoded offset and length.
    cap = 80 + room
    buf = bytearray((37*i+13)%256 for i in range(80)) + bytearray(room)
    stack = {0x40: 0, 0x48: cap, 0x50: 80, 14: 0, 32: 0, 40: 0, 24: 0}
    reg = {'rax': offset, 'r14': n}
    pc = 0x477fd41
    width = 0
    for _ in range(100):
        if pc == 0x478006a:
            return 'match-full', 'output'
        if pc == 0x477f9d5:
            pos = stack[0x50]
            if pos >= cap:
                return f'{width}/tail-full', 'output'
            # One-byte final literal. See terminal-literals and trace below.
            buf[pos] = 0xee
            return f'{width}/ok', f'{pos+1} {buf[:pos+1].hex()}'
        seen.add(pc)
        i = ops[pc]
        pc += i.size
        op = i.mnemonic
        if op == 'nop':
            continue
        a, *rest = i.operands
        if op.startswith('j'):
            if {'jb': carry, 'ja': not carry and not zero,
                'jbe': carry or zero, 'jae': not carry, 'jmp': True}[op]:
                pc = a.imm
            continue
        if op == 'call':
            slot = pc + a.mem.disp
            assert image.slots[slot] == 'memmove'
            src, dst, width = reg['rsi'], reg['rdi'], reg['rdx']
            assert 0 <= src < dst <= cap-width
            buf[dst:dst+width] = buf[src:src+width]
            if fault == 'physical':
                reg['rbp'] = dst + width
            continue
        b, = rest
        if op == 'lea':
            assert not b.mem.index
            value = reg[i.reg_name(b.mem.base)] + b.mem.disp
        elif b.type == cs.CS_OP_MEM:
            assert i.reg_name(b.mem.base) == 'rsp'
            value = stack[b.mem.disp]
        elif b.type == cs.CS_OP_IMM:
            value = b.imm & mask
        else:
            value = reg['rax' if b.reg == cs.x86.X86_REG_AX else i.reg_name(b.reg)]
        if a.type == cs.CS_OP_MEM:
            assert op == 'mov' and i.reg_name(a.mem.base) == 'rsp'
            stack[a.mem.disp] = value
            continue
        name = i.reg_name(a.reg)
        if op in ('add', 'sub', 'cmp'):
            result = reg[name] + (value if op == 'add' else -value)
            carry = not 0 <= result <= mask
            zero = (result & mask) == 0
            if op != 'cmp':
                reg[name] = result & mask
        else:
            assert op in ('mov', 'movzx', 'lea')
            reg[name] = value
    raise AssertionError(hex(pc))

if __name__ == '__main__':
    rows = []
    counts = Counter()
    for n in [4, 18, 19, 31, 32, 33, 63, 64, 65]:
        for room in sorted({n-1, n, n+1, 31, 32, 33, 63, 64, 65, 96}):
            path, result = match(n, room)
            counts[path] += 1
            print(n, room, path, result)
            rows.append(f'case {n} {room} {result}\n')
    assert ''.join(rows).encode() == Path(sys.argv[1]).read_bytes()
    print(len(rows), sorted(counts.items()))
    for n, room in [(4,32), (31,33), (33,64), (63,96)]:
        assert match(n, room)[1] != match(n, room, fault='physical')[1]
        print('rejected physical advance', n, room)
    for lo, hi in [(0x477f9d5,0x477fa36), (0x477fc6a,0x477fcaf),
                   (0x477e5ce,0x477e60d), (0x477e67c,0x477e686),
                   (0x477fcee,0x477fcf8), (0x477fd2f,0x477fd41),
                   (0x478006a,0x4780097)]:
        seen.update(pc for pc in ops if lo <= pc < hi)
    for pc in sorted(seen):
        i = ops[pc]
        print(hex(pc), i.bytes.hex(), i.mnemonic, i.op_str)
