"""Static provenance for paired #115 event-context selectors."""
from collections import deque
from pathlib import Path
import hashlib
import runpy
import capstone as cs
from capstone.x86_const import X86_OP_MEM, X86_OP_REG, X86_OP_IMM
from elftools.elf.elffile import ELFFile

prior = runpy.run_path(str(Path(__file__).resolve().parents[1] / 'verify.py'))
HIGH = 1 << 63


def reg(i, r):
    name = i.reg_name(r)
    for group in ('ax', 'bx', 'cx', 'dx', 'si', 'di', 'bp', 'sp'):
        if name in ('e'+group, group, group+'l', group[0]+'l' if group.endswith('x') else '',
                    group[0]+'h' if group.endswith('x') else ''):
            return 'r'+group
    return name.rstrip('bwd') if name.startswith('r') else name


def transfer(i, old):
    new = old.copy()
    for r in i.regs_access()[1]:
        new.pop(reg(i, r), None)
    if i.mnemonic == 'call':
        for r in 'rax rcx rdx rsi rdi r8 r9 r10 r11'.split():
            new.pop(r, None)
    for o in i.operands:
        if o.type == X86_OP_MEM and o.access & cs.CS_AC_WRITE and i.reg_name(o.mem.base) == 'rsp':
            assert not o.mem.index
            for k in list(new):
                if isinstance(k, int) and k < o.mem.disp + o.size and k+8 > o.mem.disp:
                    del new[k]
    if i.mnemonic in ('mov', 'movabs') and i.operands[0].size == 8:
        dst, src = i.operands
        value = None
        if src.type == X86_OP_REG:
            value = old.get(i.reg_name(src.reg))
        elif src.type == X86_OP_IMM and src.imm % (1 << 64) == HIGH:
            value = 'high'
        elif src.type == X86_OP_MEM and not src.mem.index:
            base = i.reg_name(src.mem.base)
            if base == 'rsp':
                value = old.get(src.mem.disp)
            elif old.get(base) == 'record' and src.mem.disp in (0, 88):
                value = 'extra' if src.mem.disp else 'index'
        if value:
            if dst.type == X86_OP_REG:
                new[i.reg_name(dst.reg)] = value
            elif i.reg_name(dst.mem.base) == 'rsp':
                new[dst.mem.disp] = value
    return new


def trace(row, body, log):
    _, start, end, pc, state, _, _, _, _ = row
    md = cs.Cs(cs.CS_ARCH_X86, cs.CS_MODE_64)
    md.detail = True
    ins = {i.address: i for i in md.disasm(body, start)}
    assert max(ins) + ins[max(ins)].size == end
    at = {start: {'r8': 'record', 'r9': 'state'}}
    work = deque([start])
    while work:
        a = work.popleft()
        i = ins[a]
        out = transfer(i, at[a])
        edges = []
        if i.group(cs.CS_GRP_JUMP):
            assert i.operands[0].type == X86_OP_IMM
            edges.append(i.operands[0].imm)
        if i.mnemonic not in ('ret', 'ud2', 'jmp', 'int3') and a+i.size < end:
            edges.append(a+i.size)
        for dest in edges:
            assert dest in ins
            common = {k: v for k, v in out.items() if dest not in at or at[dest].get(k) == v}
            if common != at.get(dest):
                at[dest] = common
                work.append(dest)
    lea = ins[pc]
    mem = lea.operands[1].mem
    keys = [lea.reg_name(mem.base), lea.reg_name(mem.index), state]
    values = [at[pc].get(k) for k in keys]
    if log:
        print('selector', hex(pc), keys, values, 'reachable', len(at), '/', len(ins))
        for a in sorted(at):
            i = ins[a]
            changes = {k:v for k,v in transfer(i,at[a]).items() if at[a].get(k)!=v}
            if changes or a == pc or i.op_str == '0x421dc00':
                print(hex(a), i.bytes.hex(), i.mnemonic, i.op_str, changes)
    assert values == ['high', 'index', 'state'], values
    calls = [a for a,i in ins.items() if i.mnemonic=='call' and i.op_str=='0x421dc00']
    assert at[calls[1]].get('r8') == 'extra', at[calls[1]]
    return ins, at


if __name__ == '__main__':
    assert __debug__
    path = Path('artifacts/node/115/hl-node')
    assert hashlib.sha256(path.read_bytes()).hexdigest() == prior['PIN']
    print('RE-010 #3914 #115',prior['PIN'],cs.__version__)
    with path.open('rb') as f:
        elf = ELFFile(f)
        text = elf.get_section_by_name('.text')
        data, base = text.data(), text['sh_addr']
        assert base-text['sh_offset']==4096
        for row in prior['ROWS']:
            prior['check_fde'](elf.get_section_by_name('.eh_frame'), *row[:3])
            body = data[row[1]-base:row[2]-base]
            prior['verify'](body, row, False)
            ins, at = trace(row, body, True)
            # Remove the high-bit immediate from every defining instruction.
            # Separately redirect the +88 load to +80. Neither changes the CFG.
            for label in ('high', 'extra'):
                bad = bytearray(body)
                edits = []
                for a,i in ins.items():
                    if a not in at:
                        continue
                    if label == 'high' and i.mnemonic=='movabs' and i.bytes[-8:]==HIGH.to_bytes(8,'little'):
                        offset = i.imm_offset
                    elif label == 'extra' and i.mnemonic=='mov' and i.op_str.startswith('r8, qword ptr') and i.op_str.endswith('+ 0x58]'):
                        offset = i.disp_offset
                    else:
                        continue
                    bad[a-row[1]+offset] ^= 1 if label=='high' else 8
                    edits.append(hex(a+offset))
                assert edits
                try:
                    trace(row, bytes(bad), False)
                except AssertionError as err:
                    assert err.args
                    print('rejected',label,edits)
                else:
                    raise AssertionError('accepted mutation')
