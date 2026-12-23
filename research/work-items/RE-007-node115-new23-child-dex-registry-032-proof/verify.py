# SPDX-License-Identifier: MIT
"""Static #115 registry -> price gate -> refresh -> update argument provenance."""
from collections import defaultdict
from graphlib import TopologicalSorter
from hashlib import sha256
import json
from pathlib import Path
from struct import iter_unpack, unpack

from capstone import Cs, CS_ARCH_X86, CS_MODE_64, CS_GRP_JUMP
from capstone.x86 import X86_OP_IMM, X86_OP_MEM, X86_OP_REG
from elftools.elf.elffile import ELFFile

HERE = Path(__file__).resolve().parent
IMAGE = Path('artifacts/node/115/hl-node')
DIGEST = 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
CALLER, GATE, REFRESH = 0x2bf2ed0, 0x447ab80, 0x274f9d0
SITE, UPDATE = 0x2bf3401, 0x274fb4f
md = Cs(CS_ARCH_X86, CS_MODE_64)
md.detail = True


def check(ok, label):
    if not ok:
        raise ValueError(label)


def read(va, n):
    elf.stream.seek(next(elf.address_offsets(va, n)))
    return elf.stream.read(n)


def frame(start, end, fde):
    length, back, delta, size = unpack('<IIiI', read(fde, 16))
    cie = fde + 4 - back
    eh = elf.get_section_by_name('.eh_frame')
    check(eh['sh_addr'] <= cie < fde < fde + length + 4 <= eh['sh_addr'] + eh['sh_size'], 'frame range')
    check(read(cie + 4, 21).hex() == '00000000017a504c5200017810079b11244b051b1b', 'zPLR pcrel sdata4')
    check((fde + 8 + delta, size) == (start, end-start), 'FDE')
    code = {i.address: i for i in md.disasm(read(start, size), start)}
    check(sum(i.size for i in code.values()) == size, 'decode')
    print(f'FDE {fde:#x} [{start:#x},{end:#x}) {size}B {len(code)} instructions')
    return code


def direct(i):
    if i.operands[0].type == X86_OP_IMM:
        return i.operands[0].imm


def slice_to(code, stop):
    # Reverse reachability over ordinary instruction successors, ending at call.
    pred = defaultdict(set)
    for a, i in code.items():
        if a == stop or i.mnemonic in ('ret', 'ud2', 'int3'):
            continue
        if i.group(CS_GRP_JUMP):
            if direct(i) in code:
                pred[direct(i)].add(a)
            if i.mnemonic == 'jmp':
                continue
        pred[a+i.size].add(a)
    todo, graph = [stop], {}
    while todo:
        a = todo.pop()
        if a not in graph:
            graph[a] = pred[a]
            todo.extend(pred[a])
    check([a for a in graph if not graph[a]] == [min(code)], 'entry')
    return graph


def reg(name):
    for base, aliases in [('rax','eax ax al'), ('rbx','ebx bx bl'), ('rcx','ecx cx cl'),
                          ('rdx','edx dx dl'), ('rsi','esi si sil'), ('rdi','edi di dil'),
                          ('rbp','ebp bp bpl')]:
        if name in aliases.split():
            return base
    return name.rstrip('dwb') if name.startswith('r') and name[1:2].isdigit() else name


def flow(code, stop, seed):
    # Tokens are immutable descriptions of definitions. Unknowns drop out at joins.
    graph = slice_to(code, stop)
    states, paths = {}, {}
    for a in TopologicalSorter(graph).static_order():
        parents = list(graph[a])
        paths[a] = sum(paths[p] for p in parents) or 1
        s = states[parents[0]].copy() if parents else seed.copy()
        for p in parents[1:]:
            s = {k:v for k,v in s.items() if states[p].get(k) == v}
        states[a] = s
        i = code[a]
        ops, m = i.operands, i.mnemonic

        def name(r):
            return reg(i.reg_name(r))

        def addr(o):
            b = s.get(name(o.mem.base)) if o.mem.base and not o.mem.index else None
            return (b, o.mem.disp) if b is not None else None

        def value(o):
            if o.type == X86_OP_REG:
                return s.get(name(o.reg))
            if o.type == X86_OP_IMM:
                return o.imm
            loc = addr(o)
            if loc is not None:
                b, d = loc
                if b in ('S', 'W', 'slot'):
                    return s.get((b, d, o.size))
                return ('load', b, d, o.size)

        if a == stop:
            print(f'CFG to {a:#x}: {len(graph)} instructions, {paths[a]} structural paths')
            return s
        if a in (0x2bf2eec, 0x2bf30bc):
            off = 0x7d0 if a == 0x2bf2eec else 0x3ad0
            check(m == 'cmp' and [value(o) for o in ops] == ['i', ('load','R',off,8)], 'index guard')
            j = code[a+i.size]
            check(j.mnemonic == 'jae' and direct(j) in code and direct(j) not in graph, 'guard exit')
            s[off] = True
        if m == 'call':
            if a == 0x2bf3165:
                check([s.get(r) for r in ('rdi','rsi','rdx','rcx')] ==
                      [('S',0x5c0),'slot',('S',0x250),'peer'], 'gate arguments')
                for d, n in LANES:
                    check(s.get(('S',0x250+d,n)) == ('load','input',d,n), 'gate input')
                    s['S',0x5c0+d,n] = ('result',d,n)
                s['gate'] = True
            if a == 0x2bf3230:
                check(direct(i) == 0x2ceb900 and s.get('rsi') == ('S',0x880), 'first range escape')
                split(s)
            if a == 0x2bf33b4:
                check(direct(i) == 0x2cd8720 and s.get('rsi') == ('slot',0x148), 'book peer')
                s['book'] = True
            for r in list(s):
                if r in ('rax','rcx','rdx','rsi','rdi','r8','r9','r10','r11') or str(r).startswith('xmm'):
                    del s[r]
            continue
        if m in ('push','sub') and (m == 'push' or i.op_str.startswith('rsp,')):
            continue  # S/W denote post-prologue bases
        v = None
        if m in ('mov','movzx','movups','movaps','movupd','movapd'):
            v = value(ops[1])
        elif m == 'lea':
            v = addr(ops[1])
        elif m == 'imul' and len(ops) == 3 and value(ops[1]) == 'i':
            v = ('stride',value(ops[2]))
        elif m == 'shl' and value(ops[0]) == 'i':
            v = ('stride',1 << value(ops[1]))
        elif m == 'add':
            pair = tuple(map(value, ops))
            if pair == (('load','R',0x7c8,8), ('stride',0x510)):
                v = 'slot'
            elif pair == (('load','R',0x3ac8,8), ('stride',0x200)):
                v = 'peer'
        dest = None
        # Capstone 5.0.7 omits WRITE on some movups memory destinations.
        if ops and ops[0].type == X86_OP_MEM and (ops[0].access & 2 or m.startswith("mov")):
            loc = addr(ops[0])
            if loc:
                b, d = loc
                n = ops[0].size
                for k in list(s):
                    if isinstance(k, tuple) and k[0] == b and k[1] < d+n and d < k[1]+k[2]:
                        del s[k]
                dest = (b,d,n)
        elif ops and ops[0].type == X86_OP_REG:
            dest = name(ops[0].reg)
        for r in i.regs_access()[1]:
            s.pop(name(r), None)
        if v is not None and dest is not None:
            s[dest] = v


LANES = [(d,16) for d in range(0,96,16)] + [(96,8)]


def split(s):
    for d, n in LANES:
        dst = 0x880+d if d < 80 else 0x5a0+d-80
        check(s.get(('S',dst,n)) == ('result',d,n), 'split')


def binding(s):
    check(all(s.get(k) for k in (0x7d0,0x3ad0,'gate','book')), 'dominators')
    split(s)
    for d in range(0,12,4):
        t = ('load','R',0x60+d,4)
        check(s.get(('slot',0x4f0+d,4)) == s.get(('S',0x250+d,4)) == t, 'time')
    check([s.get(r) for r in ('rdi','rsi','rdx','rcx','r8','r9',('S',0,8))] ==
          ['slot',('load','R',0xb9a,1),('S',0x250),('S',0x880),'peer',('R',0xb9b),('S',0x5a0)], 'refresh ABI')


def relocation(blob, slot):
    hits = [(info, add) for va,info,add in iter_unpack('<QQq',blob) if va == slot]
    check(hits == [(8,GATE)], 'gate RELATIVE')


def comparison():
    packet = HERE.parent/'RE-007-i3916-dex-registry-book-refresh'
    row = json.loads((packet/'records.json').read_text())['records'][0]
    target = read(REFRESH,450)
    obj = (packet/'bodies.bin').read_bytes()[:450]
    check(row['start'] == REFRESH and sha256(obj).hexdigest() == row['source_body_sha256'], 'registered source')
    diff = {j for j,(b,t) in enumerate(zip(obj,target)) if b != t}
    mask = set()
    for f in row['relocations']:
        d = f['offset']
        check(f['width'] == 4 and f['addend'] == -4, 'relocation form')
        mask.update(range(d,d+4))
        raw = target[d:d+4]
        to = REFRESH+d+4+int.from_bytes(raw,'little',signed=True)
        check(to == int(f['resolved'],16), 'destination')
        print(f'+{d:03x} type={f["kind"]} {obj[d:d+4].hex()} vs {raw.hex()} -> {to:#x}')
    check(len(diff) == 22 and len(mask) == 24 and not diff-mask,'registered diff')
    print('refresh 428/450 raw equal, 22 different in 24 relocation bytes, outside=0')


def main():
    caller = frame(CALLER,0x2bf8ad4,0x1188994)
    gate = frame(GATE,0x447aded,0x12a5278)
    refresh = frame(REFRESH,0x274fb92,0x11370c8)
    comparison()
    check([a for a,i in caller.items() if i.mnemonic == 'call' and direct(i) == REFRESH] == [SITE], 'xref')
    check(refresh[UPDATE].mnemonic == 'call' and direct(refresh[UPDATE]) == 0x2d193f0, 'update')
    call = caller[0x2bf3165]
    mem = call.operands[0].mem
    check(call.mnemonic == 'call' and call.reg_name(mem.base) == 'rip' and not mem.index, 'gate call')
    slot = call.address + call.size + mem.disp
    rela = elf.get_section_by_name('.rela.dyn').data()
    relocation(rela, slot)
    print(f'gate {call.address:#x} via {slot:#x} -> {GATE:#x}')
    check([a for a,i in gate.items() if i.mnemonic == 'ret'] == [0x447ad8c], 'gate return')
    # A load from 'lists' denotes the value at copy time, after any mutations.
    g = flow(gate,0x447ad7e,{'rsp':'G','rdi':'out','rdx':'lists'})
    check(g.get('rax') == 'out', 'result pointer')
    for d,n in LANES:
        check(g.get(('out',d,n)) == ('load','lists',d,n), 'gate return copy')
    print('gate returns 6 x 16 + 8 bytes from post-call lists')
    s = flow(caller,SITE,{'rsp':'S','rsi':'R','rdx':'i','rcx':'input'})
    binding(s)
    print('i < R[+7d0] and i < R[+3ad0]; slot=ptr(+7c8)+510*i peer=ptr(+3ac8)+200*i')
    print('gate input 104B; result [0,50) -> S+880, [50,68) -> S+5a0 (hex)')
    print('R+60..6c -> slot+4f0 and S+250; mode byte +b9a; adjacent address +b9b')
    incoming = {r:s[r] for r in ('rdi','rsi','rdx','rcx','r8','r9')}
    incoming['rsp'] = 'W'
    incoming['W',0x100,8] = s['S',0,8]
    w = flow(refresh,UPDATE,incoming)
    check(sum(i.mnemonic == 'push' for i in refresh.values() if i.address < 0x274f9e1) == 6
          and refresh[0x274f9da].op_str == 'rsp, 0xc8', 'stack argument offset')
    check(w['rdi'] == ('slot',0x148) and w['rsi'] == ('W',16), 'update base')
    for d,n,v in [(0x38,8,('S',0x880)),(0x48,8,'slot'),(0x50,8,'peer'),
                  (0x58,8,('R',0xb9b)),(0x60,8,('S',0x5a0)),
                  (0x68,8,('load',('S',0x250),0,8)),(0x70,4,('load',('S',0x250),8,4)),
                  (0x74,1,('load','R',0xb9a,1))]:
        check(w.get(('W',16+d,n)) == v, f'update field {d:#x}')
    print('update(slot+148) args +38 first +48 slot +50 peer +58 adjacent +60 last +68 time +74 mode')
    for i in (caller[0x2bf2f19],caller[0x2bf30c9],call,caller[SITE],refresh[UPDATE]):
        print(f'{i.address:x} {i.bytes.hex()} {i.mnemonic} {i.op_str}')
    bad = bytearray(rela)
    off = bad.index(slot.to_bytes(8,'little') + (8).to_bytes(8,'little') + GATE.to_bytes(8,'little'))
    bad[off+16] ^= 1
    for label, test in [('gate RELATIVE',lambda: relocation(bad,slot)),
                        ('split',lambda: binding({**s,('S',0x5b0,8):('result',80,8)}))]:
        try:
            test()
        except ValueError as e:
            check(str(e) == label,'wrong rejection')
            print('rejected corrupt',label)
        else:
            raise ValueError('accepted corrupt '+label)


if __name__ == '__main__':
    check(sha256(IMAGE.read_bytes()).hexdigest() == DIGEST, 'target')
    print(HERE.name,DIGEST)
    print('python3',HERE.relative_to(Path.cwd())/'verify.py')
    with IMAGE.open('rb') as stream:
        elf = ELFFile(stream)
        main()
