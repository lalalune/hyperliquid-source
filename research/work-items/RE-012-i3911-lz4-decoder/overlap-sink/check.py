"""RE-012 #3911. Static replay of the bounded overlapping copy loops."""
from pathlib import Path
from collections import Counter
import runpy
import sys
import capstone as cs

# Reuse authenticated decoder and sink FDE readers. No ELF execution.
base = runpy.run_path(str(Path(__file__).resolve().parents[1]/'match-sink/check.py'))
ops = base['ops']
seen = set()
mask = (1 << 64) - 1

def overlap(distance, n, fault=None):
    cap = 48+n+1
    reg = dict(rax=distance, r14=n, rbp=48+n, rdi=48, rbx=cap)
    buf = bytearray((17*i+3)%256 for i in range(48)) + bytearray(n+1)
    orig = bytes(buf)
    widths = []
    pc = 0x477fe10
    for _ in range(2000):
        if pc == 0x477f9d0:
            assert ops[pc].op_str == 'qword ptr [rsp + 0x50], rbp'
            assert reg['rdi'] == reg['rbp'] == cap-1
            assert sum(widths) == n
            buf[reg['rbp']] = 0xab
            return widths, buf[48:].hex()
        seen.add(pc)
        i = ops[pc]
        pc += i.size
        op = i.mnemonic
        if op == 'nop':
            continue
        a, *rest = i.operands

        def addr(x):
            mem = x.mem
            return (reg[i.reg_name(mem.base)] + mem.disp +
                    (reg[i.reg_name(mem.index)]*mem.scale if mem.index else 0)) & mask

        def cond(code):
            return {'ae': not cf, 'a': not cf and not zf, 'b': cf,
                    'e': zf, 'ne': not zf, 'mp': True}[code]

        if op.startswith('j'):
            if cond(op[1:]):
                pc = a.imm
            continue
        if op == 'cmp' and a.type == cs.CS_OP_MEM:
            assert i.reg_name(a.mem.base) == 'rsp' and a.mem.disp == 12
            cf, zf = distance < rest[0].imm, distance == rest[0].imm
            continue
        if a.type == cs.CS_OP_MEM:
            assert op in ('movups', 'mov')
            start = addr(a)
            assert start == 48+sum(widths) and start+a.size < cap
            assert i.reg_name(rest[0].reg) in ('xmm0','r8b')
            value = reg['xmm0'] if a.size == 16 else reg['r8']
            buf[start:start+a.size] = value.to_bytes(a.size, 'little')
            widths.append(a.size)
            continue
        name = i.reg_name(a.reg)
        name = {'esi':'rsi','r8d':'r8','r10d':'r10'}.get(name, name)
        limit = (1 << (a.size*8))-1
        if rest:
            b, = rest
            if b.type == cs.CS_OP_IMM:
                value = b.imm
            elif b.type == cs.CS_OP_REG:
                src = i.reg_name(b.reg)
                value = reg['r8'] & 0xffffffff if src == 'r8d' else reg[src]
            elif op == 'lea':
                value = addr(b)
            elif i.reg_name(b.mem.base) == 'rsp':
                assert b.mem.disp == 0x40
                value = 0
            else:
                start = addr(b)
                assert start == 48 + sum(widths) - distance
                assert start+b.size <= 48 + sum(widths)
                memory = orig if fault == b.size else buf
                value = int.from_bytes(memory[start:start+b.size], 'little')
        if op.startswith('cmov'):
            if cond(op[4:]):
                reg[name] = value
        elif op in ('mov', 'movzx', 'movups', 'lea'):
            reg[name] = value & limit
        elif op == 'not':
            reg[name] ^= limit
        else:
            x = reg[name]
            if op in ('cmp','sub'):
                result = x-value
            elif op == 'add':
                result = x+value
            elif op == 'and':
                result = x & value
            elif op == 'neg':
                result = -x
            elif op == 'inc':
                result = x+1
            elif op == 'dec':
                result = x-1
            else:
                raise AssertionError(hex(i.address))
            if op not in ('inc','dec'):
                cf = not 0 <= result <= limit
            zf = (result & limit) == 0
            if op != 'cmp':
                reg[name] = result & limit
    raise AssertionError(hex(pc))

rows = []
totals = Counter()
for d in [2,15,16,17,31,32,33,48]:
    for n in [16,17,18,19,31,32,33,34,47,48,49,64,65,97]:
        if n <= d:
            continue
        widths, data = overlap(d, n)
        v, s = widths.count(16), widths.count(1)
        assert widths == [16]*v + [1]*s
        assert v == ((n-1)//16 if d >= 16 else 0)
        totals['mixed' if v else 'scalar'] += 1
        print(d, n, v, s, data)
        rows.append(f'case {d} {n} {data}\n')
assert ''.join(rows).encode() == Path(sys.argv[1]).read_bytes()
print(len(rows), sorted(totals.items()))
for d,n,width in [(2,16,1),(15,33,1),(16,33,16),(17,49,16),(32,65,16)]:
    assert overlap(d,n)[1] != overlap(d,n,width)[1]
    print('rejected snapshot', d, n, width)
seen.update(pc for pc in ops if 0x477fd41 <= pc < 0x477fd88)
for pc in sorted(seen | {0x477f9d0}):
    i = ops[pc]
    print(hex(pc), i.bytes.hex(), i.mnemonic, i.op_str)
