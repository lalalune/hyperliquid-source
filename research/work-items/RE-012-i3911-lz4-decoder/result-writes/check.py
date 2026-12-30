"""RE-012 #3911. Propagate result provenance through the bounded decoder CFG."""
from hashlib import sha256
from pathlib import Path
import json
import capstone as cs
from elftools.elf.elffile import ELFFile

if not __debug__:
    raise RuntimeError("assertions required")
base = Path(__file__).resolve().parents[1]
record, = json.loads((base/'records.json').read_text(encoding="utf-8"))['records']
node = Path('artifacts/node/115/hl-node')
digest = sha256(node.read_bytes()).hexdigest()
assert digest == 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
a, end = 0x477f8c0, 0x4780322
f = record['target_fde']
with node.open('rb') as stream:
    elf = ELFFile(stream)
    def read(pc, n):
        off, = elf.address_offsets(pc, n)
        stream.seek(off)
        return stream.read(n)
    eh = elf.get_section_by_name('.eh_frame')
    raw = bytes.fromhex(f['bytes'])
    assert eh.data().count(raw) == 1
    va = eh['sh_addr'] + eh.data().index(raw)
    def relative(i):
        return va+i+int.from_bytes(raw[i:i+4], 'little', signed=True)
    assert relative(8) == a and int.from_bytes(raw[12:16],'little') == end-a
    lsda = bytes.fromhex(f['sites']['bytes'])
    assert read(relative(17),len(lsda)) == lsda
    code = read(a,end-a)
assert sha256(code).hexdigest() == record['target_body_sha256']
print(digest,cs.__version__,hex(va),raw.hex(),hex(relative(17)),lsda.hex())
print(hex(a),hex(end),record['target_body_sha256'])
md = cs.Cs(cs.CS_ARCH_X86, cs.CS_MODE_64)
md.detail = True
# SysV caller-clobbered registers. Only values used in the result slice
# survive in the state. Absent registers carry no tracked provenance.
volatile = 'rax rcx rdx rsi rdi r8 r9 r10 r11'.split()
calls = {0x477f914:'allocation',0x477ffcb:'short',0x47800de:'decode',0x4780242:'limit'}
errors = {'short':0x4775f10,'decode':0x477e770,'limit':0x4775b40}

def check(data, verbose=False):
    ins = {i.address:i for i in md.disasm(data,a)}
    assert len(ins)==603 and sum(i.size for i in ins.values())==end-a
    pending = [(a,{'rdi':'out','rsi':'input'},())]
    for row in f['sites']['call_sites']:
        pad = int(row['landing_pad'],16)
        if pad:
            pending.append((a+pad,{48:'out'},()))
    seen, returns, stops, used = set(), set(), set(), set()
    while pending:
        pc, state, stores = pending.pop()
        key = (pc,frozenset(state.items()),stores)
        if key in seen:
            continue
        seen.add(key)
        i = ins[pc]
        op = i.mnemonic
        args = i.operands
        nxt = pc+i.size
        regs = state.copy()
        for operand in args:
            if operand.type == cs.CS_OP_MEM:
                mem = operand.mem
                assert state.get(i.reg_name(mem.index)) != 'out'
                if state.get(i.reg_name(mem.base)) == 'out':
                    assert op == 'mov' and args[0].type == cs.CS_OP_MEM
        if op == 'ret':
            assert regs.get('rax') == 'out'
            returns.add(stores)
            continue
        if op == 'ud2' or pc == 0x478031d:
            assert not stores
            stops.add(pc)
            continue
        if i.group(cs.CS_GRP_JUMP):
            pending.append((args[0].imm,regs,stores))
            if op == 'jmp':
                continue
        elif op == 'call':
            assert not stores
            assert all(regs.get(reg)!='out' for reg in volatile)
            for reg in volatile:
                regs.pop(reg,None)
            if pc in calls:
                name = calls[pc]
                if name in errors:
                    assert args[0].imm == errors[name]
                else:
                    assert nxt+args[0].mem.disp == 0x64df598
                regs['rax'] = name
                used.add(pc)
        else:
            for r in i.regs_access()[1]:
                name = i.reg_name(r)
                if name.startswith('e'):
                    name = 'r'+name[1:]
                regs.pop(name.removesuffix('d'),None)
            if op in ('mov','movabs','cmovae'):
                dst, src = args
                val = None
                if src.type == cs.CS_OP_REG and src.size == 8:
                    val = state.get(i.reg_name(src.reg))
                if src.type == cs.CS_OP_MEM and not src.mem.index:
                    reg = i.reg_name(src.mem.base)
                    if reg == 'rsp' and src.size == 8:
                        val = state.get(src.mem.disp)
                    if pc == 0x477f8ee:
                        assert state[reg]=='input' and src.size==4 and not src.mem.disp
                        val = 'capacity'
                    if pc == 0x477ff73:
                        assert reg=='rsp' and src.mem.disp==80 and src.size==8
                        val = 'sink_position'
                if src.type == cs.CS_OP_IMM:
                    if src.imm == 1 and pc==0x477f92a:
                        val = 'dangling'
                    if src.imm % (1<<64) == 1<<63:
                        val = 'sentinel'
                if pc == 0x477ff7b:
                    assert op=='cmovae' and state['rax']=='sink_position' and val=='capacity'
                    assert (ins[pc-3].mnemonic,ins[pc-3].op_str)==('cmp','rax, r13')
                    used.add(pc-3)
                    val = 'min'
                if dst.type == cs.CS_OP_REG:
                    if val:
                        name = i.reg_name(dst.reg)
                        regs[{'eax':'rax','r13d':'r13'}.get(name,name)] = val
                else:
                    reg = i.reg_name(dst.mem.base)
                    if state.get(reg)=='out':
                        assert dst.size==8 and not dst.mem.index and len(stores)<3
                        stores += ((dst.mem.disp,val),)
                    elif reg=='rsp' and not dst.mem.index:
                        regs.pop(dst.mem.disp,None)
                        if val:
                            regs[dst.mem.disp] = val
                if val:
                    used.add(pc)
        pending.append((nxt,regs,stores))
    expected = {((8,k),(0,'sentinel')) for k in errors}
    expected.update(((0,'capacity'),(8,k),(16,'min')) for k in ('allocation','dangling'))
    assert returns == expected, returns
    assert stops == {0x47802b2,0x478031d}
    if verbose:
        print('instructions',len(ins),'states',len(seen),'visited',len({k[0] for k in seen}))
        for pc in sorted(set(ins) - {k[0] for k in seen}):
            print('unvisited',hex(pc),ins[pc].mnemonic)
            assert 'nop' in ins[pc].mnemonic
        for pc in sorted(used | stops | {0x478010d}):
            i = ins[pc]
            print(hex(pc),i.bytes.hex(),i.mnemonic,*([i.op_str] if i.op_str else []))
        for row in sorted(returns):
            print(row)

check(code,True)
for pc, mask in [(0x477ff7d,1),(0x477ff8e,8),(0x477ffd6,24),(0x47800eb,24),
                 (0x477ffe0,1),(0x47800f5,1),(0x4780243,1)]:
    changed = bytearray(code)
    changed[pc-a] ^= mask
    try:
        check(bytes(changed))
    except AssertionError:
        print('rejected',hex(pc),hex(mask))
    else:
        raise RuntimeError(hex(pc))
