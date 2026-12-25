"""RE-007 #3916. Read-only x86-64 direct CFG and reaching definitions."""
import hashlib
import json
import struct
from collections import defaultdict
from pathlib import Path

import capstone as cs
from elftools.elf.elffile import ELFFile

if not __debug__:
    raise RuntimeError("Run without -O")
ROOT = Path("research/work-items")
CHILD = ROOT / "RE-007-i3916-risk-user-time-touch"
HISTORY = ROOT / "RE-004-i3908-p02n-history-window"
SHA = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
TOUCH = 0x447ebf0
CASES = [
    (0x2bf2ed0, 0x2bf6c92, 0x7c8),
    (0x54cfa90, 0x54d3ad2, 0x1338),
    (0x54d57b0, 0x54d9797, 0x7c8),
]
md = cs.Cs(cs.CS_ARCH_X86, cs.CS_MODE_64)
md.detail = True


def digest(data):
    return hashlib.sha256(data).hexdigest()


def show(i):
    print(f"{i.address:x} {i.bytes.hex()} {i.mnemonic} {i.op_str}")


def full_reg(name):
    for family in ('ax', 'bx', 'cx', 'dx', 'di', 'si', 'bp', 'sp'):
        if name in ('e'+family, family, family+'l'):
            return 'r'+family
        if family.endswith('x') and name in (family[0]+'l', family[0]+'h'):
            return 'r'+family
    return name.rstrip('dwb') if name.startswith(('r1', 'r8', 'r9')) else name


class Flow:
    def __init__(self, start, data):
        self.start = start
        self.code = {i.address: i for i in md.disasm(data, start)}
        self.pred = defaultdict(set)
        self.writes = defaultdict(set)
        self.used = set()
        todo = [start]
        seen = set()
        while todo:
            a = todo.pop()
            if a in seen:
                continue
            seen.add(a)
            i = self.code[a]
            if i.mnemonic in ('ret', 'ud2', 'int3'):
                continue
            out = [] if i.mnemonic == 'jmp' else [a + i.size]
            if i.group(cs.CS_GRP_JUMP):
                assert i.operands[0].type == cs.CS_OP_IMM
                out.append(i.operands[0].imm)
            for b in out:
                if start <= b < start + len(data):
                    self.pred[b].add(a)
                    todo.append(b)
            if i.mnemonic == 'call':
                self.writes[a].update('rax rdi rsi rdx rcx r8 r9 r10 r11'.split())
            for reg in i.regs_access()[1]:
                self.writes[a].add(full_reg(i.reg_name(reg)))
            for op in i.operands:
                if op.type == cs.CS_OP_MEM and op.access & cs.CS_AC_WRITE and i.reg_name(op.mem.base) == 'rsp':
                    if not op.mem.index:
                        self.writes[a].update(range(op.mem.disp, op.mem.disp + op.size))
        self.seen = seen

    def source(self, a, key, width=8):
        # Each live predecessor must agree on the origin. Stop on partial writes.
        keys = {key} if isinstance(key, str) else set(range(key, key + width))
        todo = [a]
        visited = set()
        values = set()
        while todo:
            b = todo.pop()
            if b in visited:
                continue
            visited.add(b)
            if b == self.start:
                assert key in ('rsi', 'rdx'), key
                values.add(key)
            for p in self.pred[b]:
                if not keys & self.writes[p]:
                    todo.append(p)
                    continue
                i = self.code[p]
                self.used.add(p)
                assert keys <= self.writes[p] and i.mnemonic in ('mov', 'lea', 'add', 'imul'), (key, str(i))
                dst, src = i.operands[:2]
                assert dst.size == width, str(i)
                if src.type == cs.CS_OP_REG:
                    value = self.source(p, full_reg(i.reg_name(src.reg)), width)
                elif src.type == cs.CS_OP_IMM:
                    value = src.imm
                else:
                    m = src.mem
                    assert not m.index
                    base = i.reg_name(m.base)
                    if base == 'rsp':
                        value = ('stack', m.disp) if i.mnemonic == 'lea' else self.source(p, m.disp, width)
                    else:
                        value = ('+', self.source(p, base), m.disp)
                        if i.mnemonic != 'lea':
                            value = ('load', value, width)
                if i.mnemonic == 'add':
                    value = ('+', self.source(p, key), value)
                if i.mnemonic == 'imul':
                    value = ('*', value, i.operands[2].imm)
                values.add(value)
        assert len(values) == 1, (hex(a), key, values)
        return values.pop()


def binding(start, site, offset, data):
    flow = Flow(start, data)
    assert site in flow.seen
    assert flow.code[site].mnemonic == 'call'
    # The same stack coordinate must apply throughout the live slice.
    todo, live = [site], set()
    while todo:
        x = todo.pop()
        if x in live:
            continue
        live.add(x)
        i = flow.code[x]
        if 'rsp' in flow.writes[x] and i.mnemonic != 'call':
            assert x < start + 0x20 and i.mnemonic in ('push', 'sub')
        todo.extend(flow.pred[x])
    snapshot = flow.source(site, 'rdx')
    assert snapshot[0] == 'stack'
    for displacement, size in [(0, 8), (8, 4)]:
        origin = flow.source(site, snapshot[1] + displacement, size)
        assert origin == ('load', ('+', ('+', 'rsi', 0x60), displacement), size), origin
    owner = flow.source(site, 'rdi')
    assert owner == ('+', ('load', ('+', 'rsi', offset), 8), ('*', 'rdx', 0x510)), owner
    return flow


def check_guard(flow, site, offset):
    # Follow the unique straight-line predecessor chain to the unsigned bound.
    a = site
    while True:
        prev, = flow.pred[a]
        i = flow.code[prev]
        assert prev + i.size == a
        flow.used.add(prev)
        if i.mnemonic == 'jae':
            assert i.operands[0].imm != a
            break
        a = prev
    cmp_va, = flow.pred[prev]
    cmp = flow.code[cmp_va]
    flow.used.add(cmp_va)
    assert cmp.mnemonic == 'cmp' and cmp_va + cmp.size == prev
    index, length = cmp.operands
    assert index.size == length.size == 8 and length.mem.disp == offset + 8
    assert not length.mem.index
    assert flow.source(cmp_va, cmp.reg_name(index.reg)) == 'rdx'
    assert flow.source(cmp_va, cmp.reg_name(length.mem.base)) == 'rsi'


def compare(start, data, built, fields):
    assert len(data) == len(built)
    diff = {i for i, (x, y) in enumerate(zip(data, built)) if x != y}
    mask = {r['offset'] + j for r in fields for j in range(r['width'])}
    assert diff <= mask
    print(f"{start:#x} raw_diff={len(diff)}/{len(data)} relocation_bytes={len(mask)} outside=0")


def main():
    with open('artifacts/node/115/hl-node', 'rb') as f:
        assert digest(f.read()) == SHA
        elf = ELFFile(f)
        text = elf.get_section_by_name('.text')
        base, code = text['sh_addr'], text.data()
        eh = elf.get_section_by_name('.eh_frame')
        unwind = eh.data()
        rel = elf.get_section_by_name('.rela.dyn').data()
    print('node115', SHA, 'capstone', cs.__version__)
    slots = [p for p, k, v in struct.iter_unpack('<QQq', rel) if k == 8 and v == TOUCH]
    slot, = slots
    sites = []
    n = code.find(b'\xff\x15')
    while n >= 0:
        if base + n + 6 + struct.unpack_from('<i', code, n + 2)[0] == slot:
            sites.append(base + n)
        n = code.find(b'\xff\x15', n + 1)
    assert sites == [s for _, s, _ in CASES]
    print(f'R_X86_64_RELATIVE {slot:#x} -> {TOUCH:#x}', [hex(s) for s in sites])
    bodies = {}
    with open('work/index/node-115-fde.tsv') as table:
        next(table)
        for line in table:
            row = line.split()
            a = int(row[0], 16)
            if a not in {TOUCH, 0x54df000, 0x54df490, 0x4717ed0, *(x[0] for x in CASES)}:
                continue
            va = int(row[4], 16)
            length, cie, delta, size = struct.unpack_from('<IIiI', unwind, va - eh['sh_addr'])
            assert length >= 12 and va + 4 - cie == int(row[5], 16)
            assert va + 8 + delta == a and a + size == int(row[1], 16)
            bodies[a] = code[a-base:a-base+size]
            print(f'FDE {va:#x} [{a:#x},{a+size:#x})')
    history = json.loads((HISTORY / 'windows.json').read_text())
    saved = (HISTORY / 'bodies.bin').read_bytes()
    assert digest(saved) == history['bodies_sha256']
    for row, fields, case in zip(history['windows'], history['relocations'], CASES[:0:-1], strict=True):
        a, pos = row['start'], row['source']['offset']
        data = bodies[a]
        built = saved[pos:pos+len(data)]
        compare(a, data, built, fields)
        ins = list(md.disasm(data, a))
        call = next(i for i in ins if i.mnemonic == 'call')
        assert fields[0]['offset'] == call.address + 1 - a and fields[0]['kind'] == 4
        assert '5check' in fields[0]['symbol'] and fields[0]['addend'] == -4
        assert call.operands[0].imm == case[0]
        assert ins[ins.index(call)-1].op_str == 'edx, edx' and ins[ins.index(call)-1].mnemonic == 'xor'
        assert not any('rsi' in [i.reg_name(r) for r in i.regs_access()[1]] for i in ins[:ins.index(call)])
        print('check PLT32', built[0x25:0x29].hex(), '->', call.bytes[1:].hex())
        show(ins[ins.index(call)-1])
        show(call)
        wrapper = Flow(a, data)
        for off in (0x60, 0x64, 0x68, case[2]):
            load = next(i for i in ins if i.mnemonic == 'mov' and i.op_str.endswith(f'[r14 + {off:#x}]'))
            assert wrapper.source(load.address, 'r14') == 'rsi'
            show(load)
    child = json.loads((CHILD / 'records.json').read_text())['records'][0]
    built = (CHILD / 'bodies.bin').read_bytes()
    assert digest(built) == child['source_body_sha256'] and 'user_time_l16Holder5touch' in child['symbol']
    compare(TOUCH, bodies[TOUCH], built, child['relocations'])
    flow = Flow(TOUCH, bodies[TOUCH])
    assert flow.source(0x447ed64, 'rbx') == 'rdx'
    assert 0x4717ed0 in bodies
    for a, expected in zip((0x447ed5f, 0x447ed64, 0x447ed67, 0x447ed6a, 0x447ed6d),
                           ('call 0x4717ed0', 'mov ecx, dword ptr [rbx + 8]',
                            'mov dword ptr [rax + 0x70], ecx', 'mov rcx, qword ptr [rbx]',
                            'mov qword ptr [rax + 0x68], rcx')):
        i = flow.code[a]
        assert i.mnemonic + ' ' + i.op_str == expected
        show(i)
    for a, site, offset in CASES:
        data = bodies[a]
        flow = binding(a, site, offset, data)
        check_guard(flow, site, offset)
        print(f'caller {a:#x} direct_CFG={len(flow.seen)} state+0x60 -> record+0x68 size=12')
        for x in sorted(flow.used | {site}):
            show(flow.code[x])
        time_field = ('add', 'imm_offset') if a == CASES[0][0] else ('lea', 'disp_offset')
        for name, op, field in [('stride', 'imul', 'imm_offset'), ('time', *time_field)]:
            instr = next(i for i in flow.code.values() if i.address in flow.used and i.mnemonic == op
                         and (op == 'imul' or i.op_str == 'r8, 0x60' or i.op_str.endswith('+ 0x60]')))
            bad = bytearray(data)
            bad[instr.address - a + getattr(instr, field)] ^= 1
            try:
                binding(a, site, offset, bytes(bad))
            except AssertionError as e:
                assert ('1297' if name == 'stride' else '97') in str(e)
                print(f'rejected {name} at {instr.address:#x}', e)
            else:
                raise RuntimeError(name)


if __name__ == '__main__':
    main()
