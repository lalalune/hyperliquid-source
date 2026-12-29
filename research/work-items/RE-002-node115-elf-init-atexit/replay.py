"""RE-002 #3929. Resolve #115 initializer registrations along direct normal edges."""
from collections import Counter, defaultdict
from hashlib import sha256
from pathlib import Path
import struct
import sys

import capstone as cs
from capstone.x86_const import X86_OP_IMM, X86_OP_MEM, X86_OP_REG, X86_REG_RIP

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.path.insert(0, str(ROOT / 'tools'))
from fde_extents import eh_frame_records, sections

SHA = 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
PLT = 0x63f0f80
STRING = 0x64ed5d8
DSO = 0x64efa20
MD = cs.Cs(cs.CS_ARCH_X86, cs.CS_MODE_64)
MD.detail = True
PRESERVED = {'rbx', 'rbp', 'r12', 'r13', 'r14', 'r15'}


def require(ok, message):
    if not ok:
        raise ValueError(message)


def decode(body, start):
    code = {i.address: i for i in MD.disasm(body, start)}
    require(sum(i.size for i in code.values()) == len(body), 'partial decode')
    return code


def graph(code, entry):
    # Exclude alignment bytes after jumps. Do not invent exception edges.
    pred = defaultdict(list)
    todo, seen = [entry], set()
    while todo:
        pc = todo.pop()
        if pc in seen:
            continue
        seen.add(pc)
        insn = code[pc]
        out = []
        if insn.mnemonic not in ('jmp', 'ret', 'ud2', 'int3'):
            out.append(pc + insn.size)
        if insn.group(cs.CS_GRP_JUMP) and insn.operands[0].type == X86_OP_IMM:
            out.append(insn.operands[0].imm)
        for dest in out:
            if dest in code:
                pred[dest].append(pc)
                todo.append(dest)
    return pred, seen


def full(name):
    for reg in ('rax', 'rbx', 'rcx', 'rdx', 'rsi', 'rdi', 'rbp'):
        root = reg[1:]
        aliases = {'e'+root, root, root+'l'}
        if root[1] == 'x':
            aliases.update((root[0]+'l', root[0]+'h'))
        if name in aliases:
            return reg
    if name.startswith('r') and name[-1:] in ('b', 'w', 'd') and name[1:-1].isdigit():
        return name[:-1]
    return name


def argument(code, pred, entry, pc, reg):
    todo, seen, found = [(pc, reg, 0)], set(), set()
    while todo:
        node, reg, delta = todo.pop()
        key = (node, reg, delta)
        if key in seen:
            continue
        seen.add(key)
        require(len(seen) <= 8*len(code) and node != entry and pred[node], 'unbound argument')
        for q in pred[node]:
            insn = code[q]
            if insn.mnemonic == 'call':
                require(reg in PRESERVED, 'volatile across call')
            writes = [full(insn.reg_name(w)) for w in insn.regs_access()[1]]
            if reg not in writes:
                todo.append((q, reg, delta))
                continue
            if reg == 'rsi' and insn.mnemonic == 'xor' and insn.op_str == 'esi, esi':
                found.add(('address', delta))
                continue
            require(insn.mnemonic in ('mov', 'lea') and insn.operands[0].type == X86_OP_REG
                    and insn.reg_name(insn.operands[0].reg) == reg, 'unsupported definition')
            src = insn.operands[1]
            if src.type == X86_OP_REG:
                require(src.size == 8, 'narrow source')
                todo.append((q, insn.reg_name(src.reg), delta))
            else:
                require(src.type == X86_OP_MEM and not src.mem.index and not src.mem.segment,
                        'unsupported address')
                if src.mem.base == X86_REG_RIP:
                    require(insn.mnemonic == 'lea' or delta == 0, 'adjusted GOT load')
                    kind = 'address' if insn.mnemonic == 'lea' else 'load'
                    found.add((kind, q + insn.size + src.mem.disp + delta))
                else:
                    require(insn.mnemonic == 'lea' and src.mem.base, 'unresolved memory')
                    todo.append((q, insn.reg_name(src.mem.base), delta + src.mem.disp))
    require(len(found) == 1, 'ambiguous argument')
    return found.pop()


def scan(data):
    require(sha256(data).hexdigest() == SHA, 'wrong #115')
    sec = {s['name']: s for s in sections(data)}
    fdes = {f['start']: f['end'] for f in eh_frame_records(data)[1]}

    def member(name, va, length=1):
        s = sec[name]
        return 0 <= va-s['address'] <= s['size']-length

    def read(name, va=None, length=None):
        s = sec[name]
        if va is None:
            va, length = s['address'], s['size']
        require(member(name, va, length), name)
        p = va-s['address']+s['offset']
        return data[p:p+length]

    def name_of(idx):
        off, = struct.unpack_from('<I', read('.dynsym'), 24*idx)
        return read('.dynstr')[off:].split(b'\0', 1)[0]

    reloc = {}
    for table in ('.rela.dyn', '.rela.plt'):
        for p, k, v in struct.iter_unpack('<QQq', read(table)):
            require(p not in reloc, 'duplicate relocation')
            reloc[p] = k & 0xffffffff, k >> 32, v

    def external(slot, kind, expected):
        k, idx, addend = reloc[slot]
        require(k == kind and not addend and name_of(idx) == expected, 'import')

    stub = decode(read('.plt', PLT, 6), PLT)[PLT]
    require(stub.mnemonic == 'jmp' and stub.operands[0].type == X86_OP_MEM
            and stub.operands[0].mem.base == X86_REG_RIP, 'PLT stub')
    external(PLT+6+stub.disp, 7, b'__cxa_atexit')
    external(STRING, 6, b'_ZNSt7__cxx1112basic_stringIcSt11char_traitsIcESaIcEED1Ev')
    require(reloc[DSO] == (8, 0, DSO), 'DSO self pointer')
    require(read('.init_array') == bytes(168*8), 'init array')
    rows, counts = [], Counter()
    for slot in range(168):
        kind, idx, start = reloc[sec['.init_array']['address']+8*slot]
        require((kind, idx) == (8, 0), 'init relocation')
        if slot == 1:
            require(start == 0x14193e0 and start not in fdes, 'CRT')
            continue
        entry = start
        code = decode(read('.text', start, fdes[start]-start), start)
        if len(code) == 2 and code[start].mnemonic == 'endbr64':
            jump = code[start+4]
            require(jump.mnemonic == 'jmp' and jump.operands[0].type == X86_OP_IMM, 'wrapper')
            entry = jump.operands[0].imm
            code = decode(read('.text', entry, fdes[entry]-entry), entry)
            counts['wrappers'] += 1
        pred, reachable = graph(code, entry)
        for pc, i in code.items():
            if (i.mnemonic not in ('call', 'jmp') or i.operands[0].type != X86_OP_IMM
                    or i.operands[0].imm != PLT):
                continue
            require(pc in reachable, 'orphan registration')
            (kind, callback), (obj_type, obj), handle = [
                argument(code, pred, entry, pc, reg) for reg in ('rdi', 'rsi', 'rdx')]
            require(handle == ('address', DSO), 'owner')
            require(obj_type == 'address' and (not obj or member('.bss', obj)
                                               or member('.data', obj)), 'object')
            if kind == 'load':
                require(callback == STRING, 'unknown callback import')
            else:
                require(callback in fdes, 'callback boundary')
            rows.append((slot, start, entry, pc, i.mnemonic, kind, callback, obj))
            counts['wrapper_sites' if entry != start else 'direct_sites'] += 1
    return rows, counts


def render(rows):
    return 'slot\tinit\tbody\tsite\top\tform\tcallback_or_got\tobject\n' + ''.join(
        f'{n}\t{a:#x}\t{b:#x}\t{pc:#x}\t{op}\t{kind}\t{cb:#x}\t{obj:#x}\n'
        for n, a, b, pc, op, kind, cb, obj in rows)


if __name__ == '__main__':
    rows, counts = scan((ROOT / 'artifacts/node/115/hl-node').read_bytes())
    print(SHA, len(rows), counts)
    print('slots', len({r[0] for r in rows}), 'sites', len({r[3] for r in rows}))
    print('callbacks', len({r[6] for r in rows}), 'objects', len({r[7] for r in rows if r[7]}))
    print(Counter(r[4] for r in rows), Counter(r[5] for r in rows))
    print('null', sum(not r[7] for r in rows), 'data', sum(0 < r[7] < 0x64ffe40 for r in rows))
    path = HERE / 'sites.tsv'
    if sys.argv[1:] == ['--write']:
        path.write_text(render(rows), encoding="utf-8")
    require(path.read_text(encoding="utf-8") == render(rows), 'site ledger')
