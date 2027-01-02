"""Selected normal-return CFG paths carrying Context into the slow-state reader."""
from collections import deque
import struct

import capstone as cs

TABLE = 0x64c6ef8
# Function, context save, restore, direct call and next FDE. The incoming
# register is specified independently of the outgoing argument position.
CHAINS = [
    (0x2ae1985, 0x20, 0xb0, 0x2ae1a47, [
        (0x2ae41e0, 0x2ae420b, 0x2ae4618, 0x2ae4627, 8),
        (0x2aeaef0, 0x2aeaf3d, 0x2aec14c, 0x2aec151, 24),
        (0x2af0660, 0x2af069e, 0x2af0a5c, 0x2af0a5f, 'r13')]),
    (0x2ae1e1d, 0x38, 0x2e68, 0x2ae1eeb, [
        (0x2cde430, 0x2cde441, 0x2cde6f1, 0x2cde6f4, 'rbx'),
        (0x2cb6500, 0x2cb654d, 0x2cb776c, 0x2cb7771, 8),
        (0x2cbbbe0, 0x2cbbc1e, 0x2cbc068, 0x2cbc06b, 'rbp')]),
]


def route(t, ins, first, last):
    # Use only entry zero for the selected dispatches, except case 2
    # of the startup result switch. Do not infer feasibility of branches.
    q, pred = deque([first]), {first: None}
    while q:
        pc = q.popleft()
        if pc == last:
            break
        i = ins[pc]
        if i.mnemonic in ('ret', 'ud2', 'int3'):
            continue
        edges = [] if i.mnemonic == 'jmp' else [pc+i.size]
        if i.group(cs.CS_GRP_JUMP):
            if i.operands[0].type == cs.x86.X86_OP_IMM:
                edges.append(i.operands[0].imm)
            else:
                base = pc - (19 if pc in (0x2aeaf5c, 0x2cb656c) else 14)
                if base not in ins or ins[base].mnemonic != 'lea':
                    continue
                load, extend, add = ins[base], ins[base+7], ins[base+11]
                if not ('rip' in load.op_str and extend.mnemonic == 'movsxd'):
                    raise AssertionError()
                if not ('*4]' in extend.op_str and add.mnemonic == 'add'):
                    raise AssertionError()
                table = base+7+load.disp
                index = 2 if pc == 0x2b41e20 else 0
                edges.append(table+struct.unpack('<i', t.read(table+4*index, 4))[0])
        for dest in edges:
            if dest in ins and dest not in pred:
                pred[dest] = pc
                q.append(dest)
    path, pc = [], last
    while pc is not None:
        path.append(ins[pc])
        pc = pred[pc]
    path.reverse()
    print('path', hex(first), hex(last), len(path), 'taken transfers' +
          ''.join(f' {i.address:x}>{j.address:x}' for i, j in zip(path, path[1:])
                   if i.address+i.size != j.address))
    return path


def preserved(path, start, stop, place):
    positions = [i.address for i in path]
    a, b = positions.index(start), positions.index(stop)
    if not (a < b):
        raise AssertionError()
    for i in path[a+1:b]:
        if i.mnemonic == 'call':
            if not (place not in ('rsi', 'rdx')):
                raise AssertionError()
            continue
        writes = [i.reg_name(r) for r in i.regs_access()[1]]
        if isinstance(place, int):
            if not ('rsp' not in writes):
                raise AssertionError()
            for op in i.operands:
                if op.type == cs.x86.X86_OP_MEM and op.access & cs.CS_AC_WRITE:
                    if op.mem.base == cs.x86.X86_REG_RSP:
                        if not (not op.mem.index):
                            raise AssertionError()
                        if not (op.mem.disp >= place+8 or op.mem.disp+op.size <= place):
                            raise AssertionError()
        else:
            aliases = {'rbx': ['ebx','bx','bh','bl'], 'rbp': ['ebp','bp','bpl'],
                       'rsi': ['esi','si','sil'], 'rdx': ['edx','dx','dh','dl']}
            if not (not set(writes).intersection([place, *aliases.get(place, [place+x for x in 'dwb'])])):
                raise AssertionError()


def verify(t, target):
    md = cs.Cs(cs.CS_ARCH_X86, cs.CS_MODE_64)
    md.detail = True

    def decode(fn):
        return {i.address: i for i in md.disasm(target.body(fn), fn)}

    def expect(i, text):
        print(hex(i.address), i.bytes.hex(), (i.mnemonic+" "+i.op_str).rstrip())
        if not ((i.mnemonic+' '+i.op_str).rstrip() == text):
            raise AssertionError()

    root = decode(0x2ae1690)
    startup = (0x2b41b70, 0x2b41b81, 0x2b4263e, 0x2b42641, 'r14')
    for first, pair, cx, call, chain in CHAINS:
        path = route(t, root, first, call)
        if not (first+7+path[0].disp == TABLE):
            raise AssertionError()
        if not (path[0].op_str.startswith('rcx, [rip')):
            raise AssertionError()
        expect(path[1], f'mov qword ptr [rsp + {pair:#x}], rcx')
        expect(path[2], f'mov qword ptr [rsp + {pair+8:#x}], rax')
        expect(path[3], f'lea rax, [rsp + {pair:#x}]')
        expect(path[4], f'mov qword ptr [rsp + {cx:#x}], rax')
        for pos, offset in [(1, pair), (2, pair+8), (4, cx)]:
            preserved(path, path[pos].address, call, offset)
        if pair == 0x20:
            expect(root[0x2ae19d2], 'lea r13, [rsp + 0xb0]')
            preserved(path, 0x2ae19d2, 0x2ae1a44, 'r13')
            expect(path[-2], 'mov rsi, r13')
        else:
            expect(path[-2], 'lea rsi, [rsp + 0x2e68]')
        expect(path[-1], f'call {chain[0][0]:#x}')
        for n, (fn, save, restore, site, place) in enumerate(chain+[startup]):
            arg = 'rsi' if n < 2 else 'rdx'
            out = 'rsi' if n == 0 else 'rdx'
            dest = (chain+[startup])[n+1][0] if n < 3 else 0x2e4aae0
            ins = decode(fn)
            path = route(t, ins, fn, site)
            slot = {8: 'qword ptr [rsp + 8]', 24: 'qword ptr [rsp + 0x18]'}.get(place, place)
            expect(ins[save], f'mov {slot}, {arg}')
            expect(ins[restore], f'mov {out}, {slot}')
            expect(ins[site], f'call {dest:#x}')
            preserved(path, fn, save, arg)
            preserved(path, save, restore, place)
            preserved(path, restore, site, out)

    if not ([t.rel[TABLE+i] for i in range(0,32,8)] == [0x5cfdce0, 0x5cfd8c0, 0x5cfd600, 0x5cfd5e0]):
        raise AssertionError()
    for fn, steps in [
        (0x2e4aae0, [(14,'mov r15, rdx'), (142,'mov rdx, qword ptr [r15]'),
                     (154,'call qword ptr [rax + 0x18]')]),
        (0x5cdb250, [(24,'mov rbx, rsi'), (36,'mov rax, qword ptr [rdx]'),
                     (39,'mov rdi, qword ptr [rdx + 8]'), (43,'call qword ptr [rax]'),
                     (77,'mov qword ptr [rbx + 0x10], r14'), (81,'mov qword ptr [rbx + 0x18], r15')]),
        (0x5cfdce0, [(0,'lock inc qword ptr [rdi - 0x10]'), (14,'mov rdx, rdi'), (17,'ret')])]:
        decoded = decode(fn)
        for off, text in steps:
            expect(decoded[fn+off], text.rstrip())
        if fn == 0x5cfdce0:
            if not (decoded[fn+7].op_str.startswith('rax, [rip') and fn+14+decoded[fn+7].disp == TABLE):
                raise AssertionError()
