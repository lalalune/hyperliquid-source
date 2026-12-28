"""RE-010 #3912. Check all normal successors of TT through the #115 vote executors."""
import hashlib
from pathlib import Path
from hashlib import sha256
import struct
import sys

import capstone as cs

HERE = Path(__file__).resolve().parent

MANIFEST_EXTERNAL = frozenset({'../../../src/exchange/tests/global_reference_oracle_115.rs', '../../../src/exchange/src/global_actions/reference_oracle.rs'})


def manifest_entries(text, external=frozenset()):
    """Parse MANIFEST.sha256 lines into {name: digest}, refusing a
    duplicate name, a malformed line, or a name escaping the packet
    other than an explicitly pinned external entry."""
    entries = {}
    for line in text.splitlines():
        if not line.strip() or line.strip().startswith('#'):
            continue
        digest, sep, name = line.partition('  ')
        if not sep or len(digest) != 64 or not name:
            raise ValueError(f'malformed MANIFEST line: {line!r}')
        if (name.startswith('/') or '..' in name.split('/')) and name not in external:
            raise ValueError(f'MANIFEST name escapes the packet: {name!r}')
        if name in entries:
            raise ValueError(f'duplicate MANIFEST entry: {name!r}')
        entries[name] = digest
    return entries


def check_manifest():
    entries = manifest_entries((HERE / 'MANIFEST.sha256').read_text(),
                               MANIFEST_EXTERNAL)
    files = {p.relative_to(HERE).as_posix() for p in HERE.rglob('*')
             if p.is_file() and p.name != 'MANIFEST.sha256'
             and '__pycache__' not in p.parts}
    if set(entries) - MANIFEST_EXTERNAL != files:
        raise ValueError('manifest packet files')
    if set(entries) & MANIFEST_EXTERNAL != MANIFEST_EXTERNAL:
        raise ValueError('manifest external files')
    for name, digest in entries.items():
        if sha256((HERE / name).resolve().read_bytes()).hexdigest() != digest:
            raise ValueError(f'manifest hash {name}')

sys.path.insert(0, str(HERE.parent / 'RE-010-i3912-global-main-dex-115'))
from verify import SHA, EXECUTORS, check_lookup, close, decode, require, sequence


def selector(node, table):
    slot = table + 89 * 4
    return table + struct.unpack('<i', node.body(slot, slot + 4))[0]


def target(node, i):
    if i.operands[0].type == cs.CS_OP_IMM:
        return i.operands[0].imm
    require(i.operands[-1].mem.base == cs.x86.X86_REG_RIP, 'indirect operand')
    slot = i.address + i.size + i.disp
    if i.mnemonic != 'call':
        return slot
    kind, address = node.dynamic.get(slot, (0, 0))
    require(kind == 8, f'unresolved call at {i.address:#x}')
    return address


def input_layout(node):
    # Establish the input owner independently of code placement and caller count.
    writer = decode(node, 0x28e1150, 0x28e1373)
    name = target(node, writer[0x28e1183])
    sequence(writer, 0x28e118f, 'mov qword ptr [rsp + 0x20], 5', 'mov qword ptr [rsp + 0x40], 0x26')
    require(node.body(name, name + 38) == b'UnvalidatedReferenceOracleConfigChange', 'setting type')
    sequence(writer, 0x28e115b, 'mov r14, rsi')
    for field, key, setup, operand, call, destination in [
        (b'm', 0x28e11a5, 0x28e11a1, 'lea r8, [r14 + 0x2a]', 0x28e11bb, 0x250fce0),
        (b'n', 0x28e11d5, 0x28e11eb, 'mov r8, r14', 0x28e11ee, 0x2511fd0),
        (b'r', 0x28e1202, 0x28e11fe, 'lea r8, [r14 + 0x10]', 0x28e1218, 0x2510040),
        (b'k', 0x28e1228, 0x28e1224, 'lea r8, [r14 + 0x28]', 0x28e123e, 0x25124b0),
        (b'c', 0x28e124e, 0x28e124a, 'add r14, 0x29', 0x28e1267, 0x25124b0),
    ]:
        addr = target(node, writer[key])
        require(node.body(addr, addr + 1) == field, 'setting key')
        sequence(writer, setup, operand)
        sequence(writer, call, f'call {destination:#x}')
    sequence(writer, 0x28e1264, 'mov r8, r14')
    ins = decode(node, 0x46c83b0, 0x46c866d)
    sequence(ins, 0x46c83c4, 'movzx eax, byte ptr [rsi + 0x2a]', 'mov byte ptr [rsp + 0xf], al',
             'mov rbx, qword ptr [rsi + 0x10]', 'mov rcx, qword ptr [rsi + 0x18]',
             'mov rdx, qword ptr [rsi + 0x20]', 'mov r15, qword ptr [rsi]',
             'movzx r12d, byte ptr [rsi + 0x28]', 'movzx r13d, byte ptr [rsi + 0x29]')
    sequence(ins, 0x46c840c, 'mov qword ptr [r14 + 8], r15', 'mov qword ptr [r14 + 0x10], rbp',
             'mov qword ptr [r14 + 0x18], rax', 'movsd qword ptr [r14 + 0x20], xmm1',
             'mov byte ptr [r14 + 0x28], r12b', 'mov byte ptr [r14 + 0x29], r13b',
             'movzx eax, byte ptr [rsp + 0xf]', 'mov byte ptr [r14 + 0x2a], al')
    print('0x28e1150 -> 0x46c83b0 input m@42 n@0 r@16 k@40 c@41, result payload at +8')


def helpers(node):
    require(selector(node, 0x5fc954) == 0x28eea5f, 'TT serializer')
    ins = decode(node, 0x28ebdf0, node.ends[0x28ebdf0])
    name = target(node, ins[0x28eea70])
    require(node.body(name, name + 2) == b'TT', 'name')
    sequence(ins, 0x28eea82, 'mov r8d, 0x59', 'push 3', 'push 2', 'call 0x2612010')
    check_lookup(node)
    for a in (0x24a5600, 0x57c7b80):
        ins = decode(node, a, a + 115)
        sequence(ins, a + 8, 'cmp qword ptr [rsi + 0x18], 0x2710',
                 f'jbe {a+0x30:#x}', 'mov word ptr [rbx], 0x158')
        sequence(ins, a + 0x3f, 'mov word ptr [rbx], 0x1a2')
    for a in (0x24a5150, 0x57c80f0):
        ins = decode(node, a, a + 529)
        sequence(ins, a + 0x11, 'mov r13, qword ptr [rsi + 0x18]', 'cmp r13, 0x2710',
                 f'jbe {a+0x79:#x}', 'movabs r12, 0x8000000000000000', 'mov word ptr [rbx], 0x158')
        sequence(ins, a + 0x88, 'mov word ptr [rbx], 0x1a2')
    ins = decode(node, 0x421a8b0, 0x421a9cc)
    sequence(ins, 0x421a8d4, 'mov eax, 0x2710', 'mul qword ptr [rcx + 0x50]', 'jo 0x421a9b1')
    sequence(ins, 0x421a900, 'add r14, 0x20', 'inc r12', 'cmp r13, r14', 'je 0x421a943',
             'cmp r12, r15', 'jb 0x421a9a4', 'cmp rbx, qword ptr [rbp + r14 + 0x10]',
             'jne 0x421a900', 'mov rsi, qword ptr [rbp + r14 + 8]', 'mov rdi, qword ptr [rsp + 0x10]',
             'mov rdx, rbx', 'call qword ptr [rip + 0x22c50c9]', 'test eax, eax', 'jne 0x421a900',
             'mov rax, qword ptr [rsp + 8]', 'mov qword ptr [rax + 8], r12', 'mov word ptr [rax], 0x1a2')
    sequence(ins, 0x421a984, 'mov word ptr [rax], 0x68')
    ins = decode(node, 0x46c83b0, 0x46c866d)
    sequence(ins, 0x46c83e5, 'cmp r15, 1', 'jne 0x46c8402', 'mov rbp, qword ptr [rsi + 8]',
             'movabs rax, 0xccccccccccccccc', 'cmp rbp, rax', 'jae 0x46c84f1',
             'mov rax, rbx', 'neg rax', 'jno 0x46c844b', 'xor eax, eax')
    sequence(ins, 0x46c842f, 'mov word ptr [r14], 0x1a2')
    sequence(ins, 0x46c844b, 'cmp rdx, 0x65', 'jae 0x46c8519')
    require(target(node, ins[0x46c8462]) == 0x43099f0 and target(node, ins[0x46c8499]) == 0x5c44b40,
            'decimal parse and convert')
    sequence(ins, 0x46c846d, 'cmp eax, 0x1a2', 'jne 0x46c8556')
    sequence(ins, 0x46c84a5, 'mov word ptr [rsp + 0x30], 0xaf', 'cmp rax, 1', 'jne 0x46c85bb')
    sequence(ins, 0x46c84c0, 'xorpd xmm0, xmm0', 'movsd xmm1, qword ptr [rsp + 0x18]',
             'ucomisd xmm0, xmm1', 'ja 0x46c8634', 'ucomisd xmm1, qword ptr [rip - 0x426f22c]',
             'jae 0x46c8634', 'mov eax, 1', 'mov rcx, qword ptr [rsp + 0x10]', 'jmp 0x46c840c')
    one = target(node, ins[0x46c84d4])
    require(node.body(one, one + 8) == struct.pack('<d', 1.0), 'upper bound')
    sequence(ins, 0x46c8500, 'mov word ptr [r14], 0x154', 'mov qword ptr [r14 + 8], rbp')
    sequence(ins, 0x46c8528, 'mov word ptr [r14], 0x158')
    sequence(ins, 0x46c85bb, 'mov ax, 0xaf')
    sequence(ins, 0x46c8634, 'mov word ptr [r14], 0x155')
    ins = decode(node, 0x42096d0, 0x4209a50)
    sequence(ins, 0x4209737, 'mov qword ptr [rbx + 0x20], rcx', 'movsd qword ptr [rbx + 0x28], xmm0',
             'mov byte ptr [rbx + 0x30], al', 'mov byte ptr [rbx + 0x31], r9b', 'mov byte ptr [rbx + 0x32], r8b')
    sequence(ins, 0x4209992, 'cmp r15b, 3', 'jne 0x42097c0', 'pshufd xmm0, xmmword ptr [rsp + 0x80], 0xee',
             'movq rcx, xmm0', 'or rcx, rax', 'jne 0x42097c0', 'cmp r13b, 2', 'jne 0x42097c0',
             'cmp bpl, 2', 'jne 0x42097c0', 'mov rdi, r14', 'mov rsi, rbx', 'lea rdx, [rsp + 0xa0]', 'call 0x3ce49a0')
    sequence(ins, 0x4209821, 'call 0x3cdf1a0')


def walk(ins, start, stop, blocked=None):
    seen, todo = set(), [start]
    while todo:
        p = todo.pop()
        if p in seen or p == blocked:
            continue
        seen.add(p)
        if p == stop:
            continue
        require(p in ins, f'unresolved edge {p:#x}')
        i = ins[p]
        if i.group(cs.CS_GRP_RET):
            continue
        if i.mnemonic != 'jmp':
            todo.append(p + i.size)
        if i.group(cs.CS_GRP_JUMP):
            require(i.operands[0].type == cs.CS_OP_IMM, 'indirect branch')
            todo.append(i.operands[0].imm)
    return seen


def arm(node, ins, executor, entry):
    lo, _, _, owner, _, base, success = executor
    first = lo == 0x28cd7a0
    reached = walk(ins, entry, success)
    require(len(reached) == 485 and success in reached, 'success and normal instructions')
    reached.remove(success)
    calls = [(p, target(node, ins[p])) for p in sorted(reached) if ins[p].mnemonic == 'call']
    require(len(calls) == 28, 'TT calls')

    def sites(dest, count=1):
        result = [p for p, callee in calls if callee == dest]
        require(len(result) == count, f'call count for {dest:#x}')
        return result

    def find(text):
        result = [p for p in reached if ins[p].mnemonic + ' ' + ins[p].op_str == text]
        require(len(result) == 1, text)
        return result[0]

    dex, = sites(0x446b3f0)
    d, o, s = sites(0x46c83b0, 3)
    coins, = sites(0x24a5600 if first else 0x57c7b80)
    scalars, = sites(0x24a5150 if first else 0x57c80f0)
    lookup, = sites(0x421a8b0)
    i0, i1, i2, i3 = sites(0x2dc6100 if first else 0x4dd8450, 4)
    apply, = sites(0x42096d0)
    saved, key, short, arg = (0x308, 0x2e0, 0x500, 0x250) if first else (0x2e8, 0x370, 0x4e0, 0x240)
    sequence(ins, dex - 20, f'add {owner}, {base:#x}', 'mov r14b, 1', 'mov bpl, 1', 'mov bl, 1',
             f'mov rdi, {owner}', 'xor esi, esi')
    sequence(ins, dex + 6, f'mov qword ptr [rsp + {saved:#x}], rax', 'lea rsi, [r15 + 8]')
    sequence(ins, lookup - 8, f'mov rcx, qword ptr [rsp + {saved:#x}]')
    sequence(ins, apply - 58, f'mov rdi, qword ptr [rsp + {saved:#x}]', 'add rdi, 0x1a0')
    sequence(ins, apply + 6, f'jmp {success:#x}')

    def dominates(*path):
        for x, y in zip(path, path[1:]):
            require(y not in walk(ins, entry, success, x), f'{x:#x} must precede {y:#x}')

    length = find('cmp rdx, 0x65')
    dominates(dex, d, coins, scalars, apply, success)
    dominates(coins, length, lookup, o, i0, i1, i2)
    dominates(scalars, s, i3)
    for store in (i2, i3):
        require(apply in walk(ins, store, success), 'non-empty route')
    checks = [length + 4]
    require(ins[checks[0]].mnemonic == 'jae', 'name limit')
    for p in (d, coins, lookup, o, scalars, s):
        at = p + ins[p].size
        if p == d:
            at = sequence(ins, at, 'lea rbx, [r15 + 0x38]')
        at = sequence(ins, at, 'movzx eax, word ptr [rsp + 0x20]', 'cmp eax, 0x1a2')
        if p == lookup:
            at = sequence(ins, at, 'lea r15, [rsp + 0x310]' if first else 'lea r14, [rsp + 0x2f0]')
        if p == o:
            at = sequence(ins, at, 'mov r12, qword ptr [rsp + 0x238]')
        require(ins[at].mnemonic == 'jne', 'status branch')
        if p == lookup:
            sequence(ins, at + ins[at].size, 'mov rax, qword ptr [rsp + 0x28]', 'mov qword ptr [rsp + 0x238], rax')
        checks.append(at)
    for branch in checks:
        failure = walk(ins, ins[branch].operands[0].imm, success)
        require(not failure.intersection({apply, success, i0, i1, i2, i3}), 'rejection reaches a write')
        if branch == checks[0]:
            require(find('mov word ptr [rax], 0x158') in failure, 'name length status')

    for tag, store in zip(('1', '0x101', '0x201'), (i0, i1, i2)):
        text = f'mov word ptr [rsp + {key:#x}], {tag}'
        addr = find(text)
        sequence(ins, addr - 8, f'mov qword ptr [rsp + {key+8:#x}], r12', text)
        dominates(o, addr, store)
    addr = find(f'movzx eax, byte ptr [rsp + {arg:#x}]')
    sequence(ins, addr + 8, f'mov byte ptr [rsp + {short+1:#x}], al', f'mov byte ptr [rsp + {short:#x}], 0')
    dominates(scalars, addr, s)
    return [length, checks[-1], d, i0 + 13, apply - 50, apply], calls


def main():
    check_manifest()
    node = close.Node()
    require(hashlib.sha256(node.data).hexdigest() == SHA, 'node115')
    print(SHA, 'Capstone', cs.__version__)
    input_layout(node)
    helpers(node)
    for executor, expected in zip(EXECUTORS, (0x28d0b02, 0x539007f, 0x539ae9f)):
        lo, hi, table = executor[:3]
        ins = decode(node, lo, hi)
        entry = selector(node, table)
        require(entry == expected, 'TT entry')
        controls, calls = arm(node, ins, executor, entry)
        print(f'{lo:#x} TT={entry:#x} normal=484 rejection edges=7 calls={len(calls)}')
        print(' '.join(f'{p:x}->{dst:x}' for p, dst in calls))
        for p in controls:
            raw = bytearray(ins[p].bytes)
            # Change the conditional opcode, otherwise change the last operand.
            raw[1 if ins[p].mnemonic == 'jne' else -1] ^= 1
            altered, = node.md.disasm(bytes(raw), p)
            try:
                arm(node, {**ins, p: altered}, executor, entry)
            except ValueError:
                continue
            raise AssertionError(f'accepted change at {p:#x}')
        print('byte changes rejected', *(hex(p) for p in controls))


if __name__ == '__main__':
    main()
