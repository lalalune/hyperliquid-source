"""Static data flow on three #115 FDEs, synthetic tree addresses only."""
from pathlib import Path
from runpy import run_path
from capstone import CS_OP_REG, CS_OP_IMM, CS_OP_MEM

lib = run_path(str(Path(__file__).resolve().parents[1]/'i11358-referrer-storage/replay.py'))
frame, bodies, ins, show, slots = (lib[k] for k in 'frame bodies ins show slots'.split())
print(lib['digest'])
for f in (0x1111660, 0xd0e694, 0x110cb6c):
    frame(f)
for start, body in bodies.items():
    show(start, start+len(body))

MAP, NEXT, GUARD = 0x247cc70, 0x2441cc0, 0x2433140
DROP, FREE, RESUME = 0x24389b0, 0x635de30, 0x63f0a50
BASE, STACK = 0x20000000, 0x70000008
MASK = 2**64-1
if not (slots[0x64df4a0] == FREE):
    raise AssertionError()


def operand(i, op):
    if op.type == CS_OP_IMM:
        return op.imm
    if op.type == CS_OP_REG:
        r = i.reg_name(op.reg)
        if r.startswith('e'):
            r = 'r'+r[1:]
        return r.rstrip('dw')
    if not (op.type == CS_OP_MEM):
        raise AssertionError()
    m = op.mem
    return i.reg_name(m.base), i.reg_name(m.index), m.scale, m.disp


def decode(i):
    return i.mnemonic, [operand(i,o) for o in i.operands], i.address+i.size


code = {a:decode(i) for a,i in ins.items()}
seen = set()


def walk(memory, failure, program):
    mem = memory.copy()
    # Empty map loads inactive cursor words before inspecting the tag.
    for offset in (80,72,64):
        mem[STACK-offset] = 0xaaaaaaaaaaaaaaaa
    mem[0x64df4a0] = FREE
    mem[0x64df830] = slots[0x64df830]
    reg = dict.fromkeys(('rax','rbx','rbp','r12','r13','r14','r15',None), 0)
    reg.update(rdi=BASE, rsp=STACK)
    events = []
    calls = []
    ordinal = 0
    pc = MAP

    def address(o):
        base, index, scale, disp = o
        ptr = reg[base]+reg[index]*scale+disp
        return ptr

    def read(o):
        if isinstance(o, int):
            return o
        if isinstance(o, str):
            return reg[o]
        ptr = address(o)
        if not (ptr in mem):
            raise AssertionError(hex(ptr))
        return mem[ptr]

    def write(o, val):
        if isinstance(o, str):
            reg[o] = val & MASK
        else:
            mem[address(o)] = val & MASK

    for _ in range(1000+300*mem[BASE+16]):
        seen.add(pc)
        at = pc
        op, args, pc = program[at]
        reg['rip'] = pc
        if op == 'nop':
            continue
        if op == 'ret':
            if not calls:
                if not (reg['rsp'] == STACK and failure is None):
                    raise AssertionError()
                return events
            pc = calls.pop()
            reg['rsp'] += 8
            continue
        a = args[0]
        if op == 'call':
            callee = read(a)
            if callee in (NEXT, GUARD):
                calls.append(pc)
                reg['rsp'] -= 8
                pc = callee
                continue
            if callee == RESUME:
                if not (reg['rdi'] == 0xdead and ordinal > failure and not calls):
                    raise AssertionError()
                return events
            if not (callee != 0x1680c10):
                raise AssertionError('unexpected panic call at '+hex(at))
            if callee == FREE:
                events.append(('release', reg['rdi'], reg['rsi'], reg['rdx']))
                node = reg['rdi']
                for offset in (0, 844, 846, *range(848,944,8)):
                    mem.pop(node+offset, None)
            else:
                if not (callee == DROP):
                    raise AssertionError()
                events.append(('guard' if calls else 'normal', reg['rdi']))
                if ordinal == failure:
                    if not (at == 0x247ccfe):
                        raise AssertionError()
                    pc = 0x247cd20  # LSDA route checked by unwind-ownership
                ordinal += 1
            for volatile in ('rax','rcx','rdx','rdi','rsi','r8'):
                reg.pop(volatile, None)
            if pc == 0x247cd20:
                reg['rax'] = 0xdead
        elif op == 'push':
            reg['rsp'] -= 8
            mem[reg['rsp']] = reg.get('rax', 0xaaaa) if a == 'rax' else read(a)
        elif op == 'pop':
            reg[a] = mem[reg['rsp']]
            reg['rsp'] += 8
        elif op in ('mov','movzx'):
            write(a, read(args[1]))
        elif op == 'movups':
            if not (read(args[1]) == 0):
                raise AssertionError()
            mem[address(a)] = mem[address(a)+8] = 0
        elif op == 'lea':
            write(a, address(args[1]))
        elif op in ('xor','xorps'):
            if not (a == args[1]):
                raise AssertionError()
            write(a, 0)
            equal = True
            below = False
        elif op in ('cmp','test'):
            x, y = map(read,args)
            equal = x == y if op == 'cmp' else (x & y) == 0
            below = op == 'cmp' and x < y
        elif op == 'cmove':
            if equal:
                write(a, read(args[1]))
        elif op in ('add','sub','and','inc','dec'):
            x = read(a)
            y = read(args[1]) if len(args)>1 else 1
            z = x & y if op == 'and' else x+y if op in ('add','inc') else x-y
            write(a, z)
            equal = (z & MASK) == 0
        elif op == 'imul':
            write(a, read(args[1])*read(args[2]))
        elif op.startswith('j'):
            if op == 'jmp' or {'je':equal,'jne':not equal,'jae':not below,'jb':below,'ja':not (below or equal)}[op]:
                pc = a
        else:
            raise AssertionError((hex(at),op))
    raise AssertionError('no termination')


def tree(levels):
    # Independent recursive expectation. Nodes have distinct synthetic pages.
    mem = {BASE:0, BASE+8:0, BASE+16:0}
    events = []
    pages = 0

    def visit(depth, parent, slot):
        nonlocal pages
        pages += 1
        node = BASE+4096*pages
        n = levels[depth]
        if isinstance(n, tuple):
            n = n[slot]
        mem[node] = parent
        mem[node+844] = slot
        mem[node+846] = n
        internal = depth+1 < len(levels)
        for k in range(n+1):
            if internal:
                mem[node+848+8*k] = visit(depth+1, node, k)
            if k < n:
                events.append(('normal', node+8+56*k))
                mem[BASE+16] += 1
        events.append(('release',node,944 if internal else 848,0))
        return node

    if levels:
        mem[BASE] = visit(0, 0, 0)
        mem[BASE+8] = len(levels)-1
    return mem, events


def verify(levels, failure=None, program=code):
    mem, expected = tree(levels)
    rows = 0
    for j, event in enumerate(expected):
        if event[0] == 'normal':
            if failure is not None and rows > failure:
                expected[j] = ('guard', event[1])
            rows += 1
    actual = walk(mem, failure, program)
    if not (actual == expected):
        raise AssertionError()
    return actual


total = 0
for shape in [(), (0,), (1,), (11,), (1,5), (5,10), (10,5), (7,(5,11,6,8,10,7,9,5)), (11,11), (1,5,5), (2,6,5), (1,5,5,5)]:
    events = verify(shape)
    count = sum(e[0]=='normal' for e in events)
    positions = range(count) if count <= 150 else [0,4,5,6,34,35,36,214,215,216,count-1]
    for k in positions:
        result = verify(shape, k)
        if shape == (1,5) and k in (4,5):
            print('boundary',k,result)
    print(shape, 'rows',count,'nodes',len(events)-count,'cases',len(positions)+1)
    total += len(positions)+1
print('cases',total,'instructions reached',len(seen),'of',len(code))
for entry, data in bodies.items():
    pcs = {p for p in code if entry <= p < entry+len(data)}
    print(hex(entry), len(pcs & seen), 'of', len(pcs), 'unvisited', *(hex(p) for p in sorted(pcs-seen)))

for va, j, replacement in [(0x2441d23,3,0x50),(0x2441ed0,4,0x4e),(0x2441dba,1,0x50),
                           (0x2441cdb,2,0xc0),(0x2433170,5,0x30),(0x247ccf0,5,0x30),
                           (0x2441d0a,1,0x87)]:
    old = ins[va]
    data = bytearray(old.bytes)
    data[j] = replacement
    modified, = lib['md'].disasm(bytes(data), va)
    if not (data != old.bytes and modified.size == old.size):
        raise AssertionError()
    try:
        verify((1,5,5), 4, {**code, va:decode(modified)})
    except AssertionError as error:
        print('rejected',hex(va),data.hex(),modified.mnemonic,modified.op_str,str(error) or "event mismatch")
    else:
        raise AssertionError(hex(va))
