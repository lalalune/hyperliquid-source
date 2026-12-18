"""Find paths from callsite pointers to RDI in the registration calls."""
from collections import defaultdict, deque
from capstone import Cs, CS_ARCH_X86, CS_MODE_64, CS_GRP_CALL, CS_GRP_JUMP, CS_GRP_RET
from capstone.x86 import X86_OP_REG, X86_OP_MEM, X86_OP_IMM, X86_REG_RIP


def canonical(name):
    for base, aliases in {
        'rax': ('eax', 'ax', 'al', 'ah'), 'rbx': ('ebx', 'bx', 'bl', 'bh'),
        'rcx': ('ecx', 'cx', 'cl', 'ch'), 'rdx': ('edx', 'dx', 'dl', 'dh'),
        'rdi': ('edi', 'di', 'dil'), 'rsi': ('esi', 'si', 'sil'),
        'rbp': ('ebp', 'bp', 'bpl'), 'rsp': ('esp', 'sp', 'spl'),
    }.items():
        if name in aliases:
            return base
    if name.startswith('r') and name[1:-1].isdigit() and name[-1] in 'dwb':
        return name[:-1]
    return name


def calls(code, start, refs, slot):
    decoder = Cs(CS_ARCH_X86, CS_MODE_64)
    decoder.detail = True
    pred = defaultdict(list)
    by_ip = {}
    pos = start
    targets = []
    for ins in decoder.disasm(code, start):
        pos += ins.size
        ip = ins.address
        by_ip[ip] = ins
        if ins.group(CS_GRP_CALL):
            op = ins.operands
            if (len(op) == 1 and op[0].type == X86_OP_MEM and op[0].mem.base == X86_REG_RIP
                    and pos+op[0].mem.disp == slot):
                assert ins.bytes[:2] == b'\xff\x15' and ins.size == 6
                targets.append(ip)
            pred[pos].append(ip)
            continue
        if ins.group(CS_GRP_JUMP):
            op = ins.operands
            if op and op[0].type == X86_OP_IMM:
                pred[op[0].imm].append(ip)
            if ins.mnemonic == 'jmp':
                continue
        if not ins.group(CS_GRP_RET) and ins.mnemonic not in ('ud2', 'int3'):
            pred[pos].append(ip)
    assert pos == start+len(code)
    for address in targets:
        queue = deque([(address, 'rdi', ())])
        seen = set()
        origins = {}
        while queue:
            ip, reg, path = queue.popleft()
            if (ip, reg) in seen or len(path) >= 64:
                continue
            seen.add((ip, reg))
            for p in pred[ip]:
                ins = by_ip[p]
                steps = (p,)+path
                if ins.group(CS_GRP_CALL) and reg not in ('rbx', 'rbp', 'r12', 'r13', 'r14', 'r15'):
                    continue
                if reg not in {canonical(ins.reg_name(r)) for r in ins.regs_access()[1]}:
                    queue.append((p, reg, steps))
                    continue
                op = ins.operands
                if not op or op[0].type != X86_OP_REG or ins.reg_name(op[0].reg) != reg:
                    continue
                if p in refs:
                    assert op[0].size == 8
                    origins.setdefault(refs[p], steps)
                elif ins.mnemonic == 'mov' and op[1].type == X86_OP_REG and op[0].size == 8:
                    queue.append((p, ins.reg_name(op[1].reg), steps))
        yield address, origins
