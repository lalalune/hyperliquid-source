"""RE-007 #3916. Static low-byte reaching definitions, node #115 only."""
import hashlib
import platform
import struct
from collections import defaultdict
from pathlib import Path

import capstone as cs
import elftools
from elftools.elf.elffile import ELFFile

SHA = 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
P = 0x4472010
A = 0x3beb700
U = 0x3beb980
S = 0x448b800
GOT = 0x64e8bb0
END = {P: 0x4472b92, A: 0x3beb972, U: 0x3bebd62, S: 0x448b967,
       0x455cb20: 0x455cc3c, 0x3c43150: 0x3c432f4,
       0x38b54b0: 0x38b55f3, 0x38b5300: 0x38b54a9}
md = cs.Cs(cs.CS_ARCH_X86, cs.CS_MODE_64)
md.detail = True


def check(ok, why):
    if not ok:
        raise ValueError(why)


def read(va, size):
    for sec in sections:
        off = va - sec['sh_addr']
        if 0 <= off <= sec['sh_size'] - size:
            stream.seek(sec['sh_offset'] + off)
            data = stream.read(size)
            check(len(data) == size, 'short read')
            return data
    raise ValueError(hex(va))


def frames():
    for line in Path('work/index/node-115-fde.tsv').read_text().splitlines():
        if not line.startswith('0x'):
            continue
        row = line.split()
        a = int(row[0], 16)
        if a not in END:
            continue
        f = int(row[4], 16)
        size, back, rel, length = struct.unpack('<IIiI', read(f, 16))
        cie = f + 4 - back
        check(read(cie, 25).hex() == '1c00000000000000017a504c5200017810079b11244b051b1b'
              or read(cie, 17).hex() == '1400000000000000017a5200017810011b',
              'CIE pcrel sdata4')
        check(size >= 12 and f + 8 + rel == a and a + length == END[a]
              and int(row[1], 16) == END[a], 'FDE extent')
        print(f'FDE {f:x} {a:x}..{a+length:x} {length}B')
        yield a, read(a, length)


def rip(i):
    op = i.operands[-1]
    check(op.type == cs.CS_OP_MEM and op.mem.base == cs.x86.X86_REG_RIP, 'RIP')
    return i.address + i.size + op.mem.disp


def graph(a, data, table):
    ins = {i.address: i for i in md.disasm(data, a)}
    check(sum(i.size for i in ins.values()) == len(data), 'decode')
    pred = defaultdict(set)
    succ = defaultdict(set)
    for v, i in ins.items():
        edges = []
        if i.group(cs.CS_GRP_JUMP):
            if i.operands[0].type == cs.CS_OP_IMM:
                edges.append(i.operands[0].imm)
            else:
                check(v == 0x448b845 and i.op_str == 'rdx', 'indirect branch')
                edges.extend(table)
        if i.mnemonic not in ('jmp', 'ret', 'ud2') and v+i.size < END[a]:
            edges.append(v+i.size)
        for w in edges:
            check(w in ins, f'branch {v:x}->{w:x}')
            pred[w].add(v)
            succ[v].add(w)
    return ins, pred, succ


def family(name):
    for group in ('rcx ecx cx cl', 'rbx ebx bx bl', 'rbp ebp bp bpl',
                  'r8 r8d r8w r8b', 'r9 r9d r9w r9b', 'rax eax ax al'):
        if name in group.split():
            return group.split()[0]
    return name


def defs(g, at, key):
    """First writers on every predecessor path. None denotes the entry."""
    ins, pred, _ = g
    found, seen, todo = set(), set(), [at]
    while todo:
        v = todo.pop()
        if v in seen:
            continue
        seen.add(v)
        if v == min(ins):
            found.add(None)
        for w in pred[v]:
            i = ins[w]
            if isinstance(key, int):
                writes = any(o.type == cs.CS_OP_MEM and o.access & cs.CS_AC_WRITE
                             and o.mem.base == cs.x86.X86_REG_RSP
                             and o.mem.disp <= key < o.mem.disp + o.size
                             for o in i.operands)
            else:
                writes = key in {family(i.reg_name(r)) for r in i.regs_access()[1]}
                writes |= i.mnemonic == 'call' and key in ('rax', 'rcx', 'r8', 'r9')
            if writes:
                found.add(w)
            else:
                todo.append(w)
    return found


def proof(bodies, verbose=False):
    table_va = 0x7cf4cc
    table = [table_va+x for x in struct.unpack('<5i', read(table_va, 20))]
    graphs = {a: graph(a, bodies[a], table) for a in (P, A, U, S)}
    ins = {k: i for g in graphs.values() for k, i in g[0].items()}

    def expect(v, s):
        i = ins[v]
        check(i.mnemonic+' '+i.op_str == s, f'instruction {v:x}')
        if verbose:
            print(f'{v:x} {i.bytes.hex()} {s}')

    def reaches(a, v, reg, *sites):
        actual = defs(graphs[a], v, reg)
        check(actual == set(sites), f'def {v:x} {reg}: {actual}')

    def edge(v, dst):
        i = ins[v]
        slot = rip(i)
        check(i.mnemonic == 'call' and rela.get(slot) == dst, f'callee {v:x}')
        if verbose:
            print(f'{v:x} {i.bytes.hex()} RELATIVE {slot:x}->{dst:x}')

    load, first, prior, post, retry = 0x44722a7, 0x44722c6, 0x44722f9, 0x4472782, 0x44727df
    check(rip(ins[load]) == GOT and rela[GOT] == A and
          ins[load].mnemonic == 'mov' and ins[load].op_str.startswith('rbx,'), 'saved GOT')
    if verbose:
        print(f'{load:x} {ins[load].bytes.hex()} RELATIVE {GOT:x}->{A:x}')
    for v in (first, prior):
        expect(v, 'call rbx')
        reaches(P, v, 'rbx', load)
    for v in (post, retry):
        edge(v, A)
    for v, d in [(first, 0x44722b7), (retry, 0x44727d7)]:
        reaches(P, v, 'rcx', d)
        expect(d, 'mov ecx, 2')

    # Both selectors originate in the signed result of the first call.
    reaches(P, 0x44722d2, 'rax', first)
    reaches(P, 0x44722ca, 'rax', first)
    reaches(P, 0x44722d5, 'rcx', 0x44722c8)
    reaches(P, 0x44722dc, 'rcx', 0x44722d5)
    reaches(P, 0x44722e1, 'rcx', 0x44722d5)
    reaches(P, prior, 'rcx', 0x44722e1)
    reaches(P, 0x447230d, 'rax', prior)
    reaches(P, 0x447259e, 0x20, 0x44722dc)
    reaches(P, 0x44725c7, 'r9', 0x447259e)
    reaches(P, 0x44725e0, 'r9', 0x44725c7)
    reaches(P, 0x4472616, 0x20, 0x44725e0)
    reaches(P, 0x4472628, 'r9', 0x44725c7, 0x4472616)
    reaches(P, 0x447276d, 'r9', 0x4472628)
    reaches(P, post, 'rcx', 0x447276d)
    reaches(P, 0x4472795, 0x108, 0x447230d)
    reaches(P, 0x44727b5, 0x100, 0x44722ca)
    for v, s in {
        0x44722c8: 'xor ecx, ecx', 0x44722ca: 'mov qword ptr [rsp + 0x100], rax',
        0x44722d2: 'test rax, rax', 0x44722d5: 'setle cl',
        0x44722dc: 'mov qword ptr [rsp + 0x20], rcx',
        0x44722e1: 'lea ecx, [rcx + rcx + 1]',
        0x447230d: 'mov qword ptr [rsp + 0x108], rax',
        0x447259e: 'mov r9, qword ptr [rsp + 0x20]',
        0x44725c7: 'add r9b, r9b', 0x44725e0: 'mov qword ptr [rsp + 0x20], r9',
        0x4472616: 'mov r9, qword ptr [rsp + 0x20]', 0x4472628: 'inc r9b',
        0x447276d: 'movzx ecx, r9b', 0x4472788: 'mov rcx, rax',
        0x447278b: 'add rcx, 0x64', 0x447278f: 'jo 0x44729e6',
        0x4472795: 'cmp rcx, qword ptr [rsp + 0x108]', 0x447279d: 'jge 0x44727fc',
        0x44727b5: 'cmp qword ptr [rsp + 0x100], 0', 0x44727be: 'jle 0x44727fc',
        0x44727c0: 'test rbx, rbx', 0x44727c3: 'jns 0x44727fc'
    }.items():
        expect(v, s)
    # No bypass of flag producers or side entry to the final call.
    pred = graphs[P][1]
    for lo, hi in [(0x44722d2, 0x44722d5), (post, 0x447279d), (0x44727b5, retry)]:
        v = lo
        while v < hi:
            w = v + ins[v].size
            check(pred[w] == {v}, f'side entry {w:x}')
            v = w

    # Direct CFG cuts: each guard must lie on all entry paths to its use.
    def reachable(src, skip=None):
        todo, seen = [src], set()
        while todo:
            v = todo.pop()
            if v != skip and v not in seen:
                seen.add(v)
                todo.extend(graphs[P][2][v])
        return seen

    chain = [first, prior, 0x44725c7, 0x4472628, post, 0x447279d,
             0x44727be, 0x44727c3, retry]
    check(retry in reachable(P), 'unreachable retry')
    for guard, use in zip(chain, chain[1:]):
        check(use not in reachable(P, guard), f'bypass {guard:x}')
    check(retry not in reachable(0x44727fc), 'retry on bypass')
    if verbose:
        print('dominance', ' > '.join(f'{x:x}' for x in chain))

    # The map lookup is a real call. Its callee-saved spill pair matters.
    expect(0x3beb832, 'call 0x455cb20')
    for v, dst in [(0x3beb7cf, U), (0x3beb901, S), (0x3bebbaf, S)]:
        edge(v, dst)
    for reg, low, sub, saved, save, restore, cross, single, store, reload, off in [
        ('rcx', 'cl', 'ecx', 'ebp', 0x3beb830, 0x3beb84c, 0x3beb7be,
         0x3beb8ed, 0x3beba70, 0x3bebb9e, 0x1c),
        ('r8', 'r8b', 'r8d', 'ebx', 0x3beb82d, 0x3beb84e, 0x3beb7c1,
         0x3beb8f0, 0x3beba78, 0x3bebba2, 0x18)
    ]:
        expect(save, f'mov {saved}, {sub}')
        expect(restore, f'mov {sub}, {saved}')
        reaches(A, save, reg, None)
        reaches(A, restore, family(saved), save)
        for v, use in [(cross, 0x3beb7cf), (single, 0x3beb901)]:
            expect(v, f'movzx {sub}, {low}')
            reaches(A, use, reg, v)
        reaches(A, cross, reg, None)
        reaches(A, single, reg, None, restore)
        extend = 0x3beba6d if reg == 'rcx' else 0x3beba74
        expect(extend, f'movzx ecx, {low}')
        reaches(U, extend, reg, None)
        expect(store, f'mov dword ptr [rsp + {off:#x}], ecx')
        reaches(U, store, 'rcx', extend)
        expect(reload, f'mov {sub}, dword ptr [rsp + {off:#x}]')
        reaches(U, reload, off, store)
        reaches(U, 0x3bebbaf, reg, reload)

    reaches(S, 0x448b834, 'rcx', None)
    expect(0x448b834, 'movzx eax, cl')
    expect(0x448b837, 'lea rcx, [rip - 0x3cbc372]')
    check(rip(ins[0x448b837]) == table_va, 'table base')
    expect(0x448b83e, 'movsxd rdx, dword ptr [rcx + rax*4]')
    expect(0x448b842, 'add rdx, rcx')
    expect(0x448b86d, 'movzx eax, r8b')
    expect(0x448b873, 'cmovb ecx, eax')
    check(table == [0x448b8b0, 0x448b847, 0x448b890, 0x448b8df, 0x448b868], 'dispatch')
    for v, dst in [(0x448b89e, 0x3c43150), (0x448b8ed, 0x3c43150),
                   (0x448b8aa, 0x38b54b0), (0x448b8f9, 0x38b5300)]:
        edge(v, dst)
    expect(0x448b85a, 'div ecx')
    expect(0x448b884, 'div rcx')
    si, _, succ = graphs[S]
    reads = {v for v, i in si.items()
             if 'r8' in {family(i.reg_name(r)) for r in i.regs_access()[0]}}
    check(reads == {0x448b86d}, 'explicit cap reads')
    for mode, start in enumerate(table):
        todo, seen = [start], set()
        while todo:
            v = todo.pop()
            if v not in seen:
                seen.add(v)
                todo.extend(succ[v])
        check(bool(reads & seen) == (mode == 4), 'cap dependence')
        if verbose:
            print(f'mode={mode} dst={start:x} explicit_cap_read={bool(reads & seen)}')

    if verbose:
        for x in [-(1 << 63), -1, 0, 1, (1 << 63)-1]:
            flag = int(x <= 0)
            addr = ins[0x44722e1].operands[1].mem
            before = flag + flag*addr.scale + addr.disp
            after = ((flag + flag) + 1) & 255
            check(before == after == (1 if x > 0 else 3), 'mode')
            print(f'first={x} prior={before} post={after} passes_first_result_retry_guard={x>0}')


if __name__ == '__main__':
    print('RE-007 #3916 linux x86-64 node #115', SHA)
    print('python3', Path(__file__).relative_to(Path.cwd()))
    print('Python', platform.python_version(), 'Capstone', cs.__version__, 'pyelftools', elftools.__version__)
    with open('artifacts/node/115/hl-node', 'rb') as stream:
        check(hashlib.file_digest(stream, 'sha256').hexdigest() == SHA, 'digest')
        elf = ELFFile(stream)
        sections = [elf.get_section_by_name(n) for n in ('.eh_frame', '.text', '.rodata')]
        rela = {r['r_offset']: r['r_addend'] for r in
                elf.get_section_by_name('.rela.dyn').iter_relocations() if r['r_info_type'] == 8}
        bodies = dict(frames())
        check(bodies.keys() == END.keys(), 'index')
        prior = Path(__file__).resolve().parent.parent / 'RE-007-i3916-risk-rebuild-available-operands'
        raw = bytes.fromhex((prior / 'compiler.hex').read_text())
        check(len(raw) == len(bodies[A]), 'prior length')
        diff = [n for n, pair in enumerate(zip(raw, bodies[A])) if pair[0] != pair[1]]
        print('prior compiler.hex raw unequal', len(diff), 'of', len(raw), 'offsets', *diff)
        check(len(diff) == 55, 'prior raw comparison')
        proof(bodies, True)
        for label, start, site, mask, reason in [
            ('signed-zero', P, 0x44722d6, 2, 'instruction 44722d5'),
            ('saved-selector', P, 0x44725e4, 8, 'def 4472616'),
            ('ring-restore', A, 0x3beb850, 1, 'instruction 3beb84e'),
            ('aggregate-slot', U, 0x3bebba6, 4, 'instruction 3bebba2'),
            ('cap-source', S, 0x448b870, 1, 'instruction 448b86d')
        ]:
            changed = bytearray(bodies[start])
            changed[site-start] ^= mask
            try:
                proof({**bodies, start: bytes(changed)})
            except ValueError as exc:
                check(str(exc).startswith(reason), f'{label}: {exc}')
                print(f'REJECT {label} {site:x} xor {mask:02x} {exc}')
            else:
                raise ValueError('accepted '+label)
        print('PASS')
