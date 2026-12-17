"""Integer data flow on selected basic blocks. No executable mapping or guest calls."""
import struct
from itertools import product

from bole_rate115 import (Machine, decode, HEAP_BASE, STACK_TOP, RAX, RBX, RDX, RSI, RSP,
                          RBP, R13, R14)
from byte_progress import require

F, S, V = HEAP_BASE, HEAP_BASE + 0x1000, HEAP_BASE + 0x6000
SP = STACK_TOP - 0x400
MAX = 2**64 - 1


def path(m, pc, *ends):
    for _ in range(120):
        if pc in ends:
            return pc
        if pc not in m.cache:
            row = decode(m.read_code, pc)
            require(row.op not in ('call', 'calli', 'ret'), 'non-local transfer')
            m.cache[pc] = row
        pc = m.step(m.cache[pc])
    raise ValueError('projection did not reach expected exit')


def optional(value):
    return [0] if value is None else [1, value]


def project(m, roots, age, checkpoint, responses):
    height, rnd, hf_height, version, hf_round, target = checkpoint
    r, put, get = m.regs, m.memory.write, m.memory.read
    m.memory.reset()
    r[RSP], r[RAX], r[RBX], r[R13] = SP, S, F, SP+0xe0
    put(S+0x10e8, 4, int(target is not None))
    put(S+0x10f0, 8, target or 0)
    put(S+0x10, 8, hf_height)
    put(S+0x18, 8, version)
    put(S+0x20, 8, hf_round)
    put(S+0x28, 8, height)
    put(S+0x30, 8, rnd)
    put(F+0x90, 8, S)
    put(F+0x88, 8, V if roots else 0)
    put(SP+0x10, 8, F)
    exit_pc = path(m, 0x2add9e7, 0x2adda1d, 0x2addc5e, 0x2ade561)
    if exit_pc == 0x2ade561:
        return None, 'Panic'
    if exit_pc == 0x2adda1d:
        path(m, 0x2addb77, 0x2addbaf)
        path(m, 0x2addc0b, 0x2addc5e)
    result = [get(S+i,8) for i in [0x10,0x18,0x20]]
    result.extend(optional(get(S+0x10f0,8) if get(S+0x10e8,4) else None))
    if path(m, 0x2addc67, 0x2ade132, 0x2addc7c) == 0x2addc7c:
        # In-range, same-day case. Project the three comparisons after time addition.
        seconds = m.xmm[0] & MAX
        deadline, = struct.unpack('<d', seconds.to_bytes(8, 'little'))
        r[R14], r[RBP], r[RBX] = 0x40, int(deadline), 0
        put(SP+0x20,4,0x40)
        put(SP+0x24,4,age[0])
        put(SP+0x28,4,age[1])
        if path(m,0x2adddb8,0x2addddd,0x2addf90) == 0x2addddd:
            return result, 'Immediate'

    # Materialize the final distinct successes. Verify the actual equal-key
    # 48-byte replacement separately from the assumed map iteration order.
    valid = {}
    for ip, reply in responses:
        if reply is not None:
            valid[ip] = reply
    r[RBX] = F
    put(F+0x1b0,8,len(valid))
    put(SP+0xd8,8,F+0x190)
    put(F+0x190,8,F+0xb8)
    put(F+0xb8,8,F+0x98)
    put(F+0xa8,8,len(responses))
    admission = path(m,0x2adf6db,0x2adf707,0x2adf9b9)
    if admission == 0x2adf9b9 or not valid:
        return result, 'InsufficientRpcStatuses'
    r[RBX] = 2
    for ip in sorted(valid):
        h, latest, version, rnd, consensus = valid[ip]
        for i,x in enumerate([int(consensus is not None),consensus if consensus is not None else MAX,h,latest,version,rnd]):
            put(V+8*i,8,x)
        r[RDX] = V
        path(m,0x2adf8ea,0x2adf876)
    # Spill and restore the aggregate, skipping frees, log calls and control tags.
    r[RAX] = F
    path(m,0x2adfb17,0x2adfb51)
    path(m,0x2adfd1c,0x2adfd59)
    r[RAX] = F
    path(m,0x2add2b3,0x2add2de)
    path(m,0x2add355,0x2add35d)
    ends = {0x2add69c:'StaleTooFarBehind', 0x2add6a8:'StaleHardfork',
            0x2ade17e:'UseLocal', 0x2add554:'InitializeForUpgrade'}
    return result, ends[path(m,0x2add47d,*ends)]


def samples():
    base = (100, 1000, 55, 4, 1000, None)
    state = (100, 101, 4, 10, None)
    for roots, age, target, version in product([0, 1], [(0,0), (540,0), (540,1), (840,0), (840,1)],
                                               [None,100,101], [3,4,MAX]):
        yield roots, age, (100, 1000, 55, version, 7, target), [(1,state)]
    for peers in [[], [(1,None)], [(1,state)], [(1,state),(2,None)], [(1,state),(1,state)],
                  [(1,state),(1,None),(2,state)], [(1,state),(2,state),(1,(101,0,0,0,None))]]:
        yield 0, (0,0), base, peers
    for roots, high, h, last, pair, rnd, reverse in product(
            [0,1], [0,1], [100,101], [20099,20100],
            [(3,MAX), (4,9), (4,11), (4,1001), (5,0), (MAX,MAX)],
            [None,0,409,410,411,MAX-1,MAX], [0,1]):
        local = (MAX-1,0,55,MAX,MAX,None) if high else base
        other = (MAX-101+h if high else h, MAX-(last==20099) if high else last, *pair, rnd)
        peers = [(1,state),(2,other)]
        yield roots, (841,0), local, peers[::-1] if reverse else peers
    for left, right in product([None,0,409,410,MAX],repeat=2):
        yield 0, (0,0), base, [(1,(*state[:4],left)),(2,(*state[:4],right))]


def rows(im, code):
    m = Machine(im)
    # Common equal-key block. Use six independently distinguishable words.
    m.regs[RSP], m.regs[RBP], m.regs[RSI] = SP, V+128, V
    m.memory.write(SP+0x60,8,V+64)
    before, after = bytes(range(48)), bytes(range(48,96))
    m.memory.put_bytes(V,before)
    m.memory.put_bytes(V+64,after)
    path(m,0x2dbe264,0x2dbe296)
    require(m.memory.bytes_at(V+128,48)==before and m.memory.bytes_at(V,48)==after,'replace status')
    require(project(m,0,(0,0),(100,10,0,1,0,99),[]) == (None,'Panic'), 'past freeze')
    for case in samples():
        roots, age, checkpoint, peers = case
        summary, decision = project(m,*case)
        values = [roots,*age,*checkpoint[:5],*optional(checkpoint[5]),len(peers)]
        for ip, status in peers:
            values.extend([ip,int(status is not None)])
            if status is not None:
                values.extend([*status[:4],*optional(status[4])])
        yield ' '.join(map(str,[*values,*summary,decision]))
    for pc,ins in m.cache.items():
        require(ins.next == pc+code[pc].size,'independent decoding')


def controls(im, code):
    # Invert selected unsigned, equality and presence branches in the decoder's
    # private view. Retain a witness for each changed outcome.
    tests = list(samples())
    good = Machine(im)
    expected = [project(good,*case) for case in tests]
    witnesses = {}
    for pc in [0x2adda17,0x2adddcd,0x2adddd7,0x2adf6e6,0x2adf701,
               0x2adf959,0x2adf96c,0x2adf979,0x2adf995,0x2add4ad,0x2add4c7,
               0x2add4ef,0x2add51d,0x2add527,0x2add54e]:
        raw = code[pc].bytes
        index = int(raw[0]==15)
        require(raw[index]>>4 in (7,8),f'jcc {pc:#x}')
        changed = Machine(im,{pc+index:raw[index]^1})
        for n,case in enumerate(tests):
            value = project(changed,*case)
            if value != expected[n]:
                witnesses[hex(pc)] = dict(row=n+1,expected=expected[n],modified=value)
                break
        require(hex(pc) in witnesses, f'missing witness {pc:#x}')
    return witnesses
