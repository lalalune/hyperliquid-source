"""#115 compute-referrer-states, nonzero staged write result. Static only."""
from pathlib import Path
from runpy import run_path

lib = run_path(str(Path(__file__).resolve().parents[1] / 'i11358-referrer-storage/replay.py'))
cs, frame, ins, show, slots, destination = (
    lib[k] for k in 'cs frame ins show slots destination'.split())
for offset in (0x48f7dc, 0x485920, 0x3a423c, 0x3a4290, 0xad44, 0x3a0a18,
               0x3a0c0c, 0x3a08c8, 0x726780):
    frame(0xca6ed8 + offset)

for start, end in [(0x273bc6d, 0x273bca6), (0x26a4c5e, 0x26a4c8f),
                   (0x150255d, 0x150257f), (0x1502651, 0x150267e),
                   (0x15026e0, 0x1502749), (0x150d950, 0x150d98a),
                   (0x14cbdd0, 0x14cbe20), (0x14cc590, 0x14cc60c),
                   (0x14cb790, 0x14cb7d2)]:
    show(start, end)


def rip(i):
    return i.address + i.size + i.disp


def bind():
    for a, target in [(0x273bc6d, 0x26a4970), (0x26a4c5e, 0x15024a0),
                      (0x150255d, 0x5ca5110), (0x1502575, 0x15026e0),
                      (0x150272e, 0x150d950), (0x150d968, 0x141e3a0),
                      (0x150d971, 0x14cbdd0), (0x14cbde8, 0x5c8afb0),
                      (0x14cbe11, 0x14cc590), (0x14cc5d0, 0x6355830),
                      (0x14cb7a1, 0x1553950)]:
        if not (destination(ins[a]) == target):
            raise AssertionError()
    for a, end in [(0x1502566, 0x150257f), (0x1502659, 0x150266c), (0x26a4c67, 0x26a4c7d)]:
        if not (ins[a].mnemonic == 'je' and ins[a].op_str == hex(end)):
            raise AssertionError()
    if not (ins[0x1502563].op_str == 'rax, rax'):
        raise AssertionError()
    if not (ins[0x1502656].op_str == 'rsi, rsi'):
        raise AssertionError()
    if not (ins[0x26a4c64].op_str == 'r13, r13'):
        raise AssertionError()
    if not (ins[0x150257a].op_str == '0x1502651'):
        raise AssertionError()
    # RSI is rsp+16 after push and sub 64. Thus DL&1 is zero.
    if not (ins[0x1502729].op_str == 'rsi, [rsp + 0x10]'):
        raise AssertionError()
    if not (ins[0x150d950].op_str == 'rdx, rsi'):
        raise AssertionError()
    if not (ins[0x150d956].op_str == 'dl, 1'):
        raise AssertionError()
    if not (ins[0x150d959].mnemonic == 'jne'):
        raise AssertionError()
    if not (ins[0x14cc5cb].op_str == 'edi, 0x50'):
        raise AssertionError()
    if not (slots[rip(ins[0x14cb7cc])] == 0x635de30):
        raise AssertionError()


def construct():
    # Track byte origins, including the vector crossing the two fields.
    memory = {'rsp': [None]*80, 'rax': [None]*80,
              'rdi': list(range(56, 80)), 'rsi': list(range(8, 56))}
    table = rip(ins[0x14cc595])
    registers = {'rax': list(table.to_bytes(8, 'little'))}
    for start, end in [(0x14cc59c, 0x14cc5cb), (0x14cc5db, 0x14cc606)]:
        while start < end:
            i = ins[start]
            if not (i.mnemonic in ('mov', 'movups')):
                raise AssertionError()
            dst, src = i.operands
            if not (src.size == dst.size):
                raise AssertionError()
            if src.type == cs.CS_OP_MEM:
                m = src.mem
                registers[i.reg_name(dst.reg)] = memory[i.reg_name(m.base)][m.disp:m.disp+src.size]
            else:
                m = dst.mem
                memory[i.reg_name(m.base)][m.disp:m.disp+dst.size] = registers[i.reg_name(src.reg)]
            if not (not m.index):
                raise AssertionError()
            start += i.size
        registers.clear()
    obj = memory['rax']
    if not (obj[8:] == list(range(8, 80))):
        raise AssertionError()
    return int.from_bytes(bytes(obj[:8]), 'little')


def check(table_slots, verbose=False):
    bind()
    table = construct()
    if not (table == 0x63fa198):
        raise AssertionError()
    # Three independent preservation sites. A call can clobber RAX.
    for mask in range(4):
        regs = {'rax': 'object'}
        for save, call, restore, taken, target in [
                (0x1502733, 0x150273b, 0x1502740, True, 0x150c590),
                (0x1502660, 0x1502663, 0x1502669, mask & 1, 0x635de30),
                (0x26a4c71, 0x26a4c74, 0x26a4c7a, mask & 2, 0x635de30)]:
            if taken:
                if not (destination(ins[call]) == target):
                    raise AssertionError()
                for a in (save, restore):
                    i = ins[a]
                    if not (i.mnemonic == 'mov'):
                        raise AssertionError()
                    dst, src = i.op_str.split(', ')
                    regs[dst] = regs.get(src)
                    if a == save:
                        regs['rax'] = None
            if not (regs['rax'] == 'object'):
                raise AssertionError()
        if not (ins[0x273bc7c].op_str == 'rax, rax'):
            raise AssertionError()
        if not (ins[0x273bc7f].mnemonic == 'je' and ins[0x273bc7f].op_str == '0x273bc89'):
            raise AssertionError()
        if not (ins[0x273bc81].op_str == 'rcx, qword ptr [rax]'):
            raise AssertionError()
        if not (ins[0x273bc84].op_str == 'rdi, rax'):
            raise AssertionError()
        if not (ins[0x273bc87].mnemonic == 'call' and ins[0x273bc87].op_str == 'qword ptr [rcx]'):
            raise AssertionError()
        if not (table_slots[table] == 0x14cb790):
            raise AssertionError()
        if verbose:
            print('release bits', mask, 'table', hex(table), 'drop', hex(table_slots[table]))


check(slots, True)
for a, reg in [(0x1502740, '4989c0'), (0x1502669, '4889c8'), (0x26a4c7a, '4889d0'),
               (0x14cc603, '0f1108'), (0x150d956, 'f6c202'), (0x273bc87, 'ff10')]:
    old = ins[a]
    ins[a] = next(lib['md'].disasm(bytes.fromhex(reg), a))
    if not (ins[a].size == old.size):
        raise AssertionError()
    try:
        check(slots)
    except AssertionError:
        print('rejected', hex(a), old.bytes.hex(), reg)
    else:
        raise AssertionError(a)
    ins[a] = old
try:
    check({**slots, 0x63fa198: slots[0x63fa1a0]})
except AssertionError:
    print('rejected object_ref as object_drop', hex(slots[0x63fa1a0]))
else:
    raise AssertionError('wrong slot')
