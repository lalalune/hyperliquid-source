"""Static replay of #115 short tokens through the slow sink handoff."""
from pathlib import Path
import runpy
import sys
from collections import Counter
import capstone as cs

ops = runpy.run_path(str(Path(__file__).resolve().parents[1]/'match-sink/check.py'))['ops']
seen = set()


def trace(n, tail, room, fault=None):
    block = (b'\xa0abcdefghij\x0a\x00' + bytes([60+n]) + b'WXYZ'
             + bytes([n, 0, tail*16]) + bytes(range(200, 200+tail)))
    cap = 14+room
    # Disjoint synthetic addresses for input, sink and spills.
    mem = bytearray(4096)
    mem[256:256+len(block)] = block
    mem[512:512+cap] = bytes([0xcc])*cap
    r = dict(rsp=1024, rbx=len(block)+4, r13=cap, r9=252, rax=512, r12=0, rbp=0)
    pc = 0x477f93c
    fast = 0
    for _ in range(240):
        seen.add(pc)
        i = ops[pc]
        op = i.mnemonic
        if pc == 0x477fc05:
            pos = int.from_bytes(mem[1104:1112], 'little')
            cur = r['r13']
            assert (cur, pos) == ((13, 14) if fast == 1 else (20, 18+n))
            out = mem[512:512+pos]
            # Previously verified logical slow match and terminal literal.
            if fast == 1:
                out.extend(block[cur+1:cur+5])
                out.extend(out[-block[cur+5]:])
                cur += 7
            assert block[cur] == tail*16
            out.extend(block[cur+1:])
            return fast, out.hex()
        pc += i.size
        if op == 'nop':
            continue
        a, *rest = i.operands
        if op.startswith('j'):
            if op == 'jmp' or {'je': z, 'jb': c, 'jae': not c, 'ja': not c and not z}[op]:
                pc = a.imm
            continue

        def name(x):
            s = i.reg_name(x.reg)
            if s.startswith('e'):
                return 'r'+s[1:]
            return {'si': 'rsi'}.get(s, s.rstrip('bdw') if s[1:2].isdigit() else s)

        def address(x):
            m = x.mem
            return ((r[i.reg_name(m.base)] if i.reg_name(m.base) != 'rip' else pc) + m.disp
                    + (r[i.reg_name(m.index)] * m.scale if m.index else 0))

        def read(x):
            if x.type == cs.CS_OP_IMM:
                return x.imm & ((1 << (8*x.size))-1)
            if x.type == cs.CS_OP_REG:
                return r[name(x)] & ((1 << (8*x.size))-1)
            p = address(x)
            assert 256 <= p <= 256+len(block)-x.size or 512 <= p <= 512+cap-x.size or 1024 <= p < 1280
            return int.from_bytes(mem[p:p+x.size], 'little')

        b = rest[0]
        val = address(b) if op == 'lea' else read(b)
        limit = (1 << (8*a.size))-1
        if op == 'cmovb':
            if not c:
                continue
        elif op in ('cmp', 'sub', 'add', 'test', 'and', 'xor', 'shr'):
            x = read(a)
            if op in ('cmp', 'sub'):
                val = x-val
            elif op == 'add':
                val += x
            elif op == 'xor':
                val ^= x
            elif op == 'shr':
                val = x >> val
            else:
                val &= x
            c, z = not 0 <= val <= limit, val & limit == 0
            if op in ('cmp', 'test'):
                continue
        else:
            assert op in ('mov', 'movzx', 'movups', 'lea'), op
        if i.address == 0x477fbd7:
            fast += 1
            if fault == 'copy':
                val ^= 1
        if a.type == cs.CS_OP_MEM:
            p = address(a)
            assert 512 <= p <= 512+cap-a.size or 1024 <= p < 1280
            mem[p:p+a.size] = val.to_bytes(a.size, 'little')
        else:
            key = name(a)
            high = r.get(key, 0) & ~limit if a.size < 4 else 0
            r[key] = high | (val & limit)
    raise AssertionError(hex(pc))


if __name__ == '__main__':
    rows = []
    counts = Counter()
    for n in [4, 6, 14, 16, 18]:
        for tail in range(9, 12):
            for room in range(33, 37):
                k, data = trace(n, tail, room)
                assert k == 1 + (room > 34 and tail+8 > 18)
                counts[k] += 1
                print(n, tail, room, k, data)
                rows.append(f'case {n} {tail} {room} {data}\n')
    assert ''.join(rows).encode() == Path(sys.argv[1]).read_bytes()
    print(len(rows), sorted(counts.items()))
    for tail, room in [(10,35), (11,34), (11,35)]:
        assert trace(18, tail, room) != trace(18, tail, room, 'copy')
        print('rejected changed store', tail, room)
    for pc in sorted(seen):
        i = ops[pc]
        print(hex(pc), i.bytes.hex(), i.mnemonic, i.op_str)
