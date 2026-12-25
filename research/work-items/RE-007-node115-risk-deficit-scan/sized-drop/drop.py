"""Static reaching definitions for the deficit scan's sized releases. MIT."""
import json
import sys
from pathlib import Path
from capstone.x86_const import X86_OP_IMM, X86_OP_MEM, X86_REG_RIP

base = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(base/'cleanup-paths'))
from paths import decode, images, require, sites, v


def arguments(ins, calls, roots):
    entries = set(roots)
    entries.update(i.operands[0].imm for i in ins.values()
                   if i.mnemonic.startswith('j') and i.operands[0].type == X86_OP_IMM)
    records = []
    for pc in sorted(calls):
        block = [i for p,i in ins.items() if p < pc]
        if block[-3].mnemonic == 'mov':
            seq = block[-3:]
            expected = ['mov esi, 0x28', 'mov rdi, r14', 'xor edx, edx']
            size = '40'
        else:
            load, test, branch, ptr, shift, scale = block[-7:-1]
            require(branch.mnemonic == 'je' and branch.operands[0].imm != pc, 'guard')
            require(load.op_str.startswith('rax, qword ptr [') and
                    ptr.op_str.startswith('rdi, qword ptr ['), 'pair')
            require(load.operands[1].mem.base == ptr.operands[1].mem.base and
                    load.operands[1].mem.disp + 8 == ptr.operands[1].mem.disp and
                    not (load.operands[1].mem.index or ptr.operands[1].mem.index), 'layout')
            seq = block[-7:]
            expected = ['mov '+load.op_str, 'test rax, rax', 'je '+branch.op_str,
                        'mov '+ptr.op_str, 'shl rax, 4', 'lea rsi, [rax + rax*2]', 'xor edx, edx']
            size = '48*capacity'
        require([i.mnemonic+' '+i.op_str for i in seq] == expected, 'arguments')
        require(not entries.intersection([pc]+[i.address for i in seq[1:]]), 'alternate entry')
        records.append([pc, size, expected])
    return records


def trace(raw, start, pads, slot):
    ins = decode(raw, 0)
    load, = [i for i in ins.values() if i.mnemonic == 'mov' and
             i.operands[-1].type == X86_OP_MEM and i.operands[-1].mem.base == X86_REG_RIP and
             start+i.address+i.size+i.operands[-1].mem.disp == slot]
    reg = load.reg_name(load.operands[0].reg)
    require(reg in ('r12', 'r13', 'r15') and load.operands[1].size == 8, 'load')
    pending = [(x, False) for x in [0, *pads]]
    seen, calls = set(), set()
    while pending:
        pc, live = pending.pop()
        if (pc, live) in seen:
            continue
        seen.add((pc, live))
        i = ins[pc]
        if i.mnemonic == 'call' and i.op_str == reg:
            require(live, 'missing definition')
            calls.add(pc)
        if any(i.reg_name(r) in (reg, reg+'d', reg+'w', reg+'b') for r in i.regs_access()[1]):
            live = pc == load.address
        if i.mnemonic.startswith('j'):
            if i.operands[0].type == X86_OP_IMM:
                pending.append((i.operands[0].imm, live))
            else:
                require(i.mnemonic == 'jmp' and i.operands[0].mem.base == X86_REG_RIP, 'tail')
        if i.mnemonic not in ('jmp', 'ret', 'ud2') and pc+i.size < len(raw):
            pending.append((pc+i.size, live))
    require(calls and calls == {p for p,i in ins.items() if i.mnemonic == 'call'
                               and i.op_str.startswith('r')}, 'register calls')
    return dict(arguments=arguments(ins, calls, [0, *pads]), reg=reg, load=load.address, calls=sorted(calls), roots=[0, *pads])


def analyze(im, row, side, fn):
    f = row[side]
    a = f['start']
    require(im.frames[a] == f, 'frame')
    raw = im.read('.text', a, f['end']-a)
    require(raw.hex() == row['code'][side], 'body')
    pads = []
    if f['lsda']:
        table = im.read(".gcc_except_table", f["lsda"], 56)
        pads = sorted({p for _,_,p,_ in sites(raw, table)[0] if p})
    slot, = [p for p,x in im.dynamic.items() if x == fn]
    result = trace(raw, a, pads, slot)
    ins = decode(raw, 0)
    for pc in [result['load'], *result['calls']]:
        bad = v.flip(raw, pc+ins[pc].size-1)
        try:
            trace(bad, a, pads, slot)
        except ValueError:
            continue
        raise ValueError('accepted redirect')
    return dict(start=hex(a), slot=hex(slot), entry=hex(fn), body=raw.hex(),
                sites=[hex(a+x) for x in result['calls']], proof=result)


def run():
    s,t,names,_ = images()
    packet = json.loads((base/'linked-extension/layout.json').read_text())
    require(v.digest(s.img) == packet['elf'], 'link')
    out = {}
    for key in ('extend','bridge','list','vec','0x36d2c20','0x38eeba0'):
        row = packet['rows'][key]
        x = analyze(s, row, 'source', names['_rjem_sdallocx'])
        y = analyze(t, row, 'target', 0x635de30)
        require(x['proof'] == y['proof'] and y['slot'] == '0x64df4a0', 'binding')
        out[key] = [x,y]
    require(sum(len(y['sites']) for x,y in out.values()) == 12, 'total')
    return dict(node=v.SHA, elf=packet['elf'], rows=out)


if __name__ == '__main__':
    print(json.dumps(run(), sort_keys=True, indent=2))
