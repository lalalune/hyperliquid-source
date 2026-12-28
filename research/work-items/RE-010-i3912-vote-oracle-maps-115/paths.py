"""#3912. Follow vote names, dispatch entries and serialized oracle field offsets."""
import hashlib
from pathlib import Path
import struct
import sys

import capstone

HERE = Path(__file__).resolve().parent

MANIFEST_EXTERNAL = frozenset({'../../../src/exchange/src/global_actions/oracle_map.rs', '../../../src/exchange/tests/global_oracle_maps_115.rs'})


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
    from hashlib import sha256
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
from verify import EXECUTORS, SHA, check_lookup, close, decode, require, sequence


def rip(op):
    require('rip ' in op.op_str, 'RIP operand')
    return op.address + op.size + op.disp


def entry(node, table, word):
    pos = table + (word - 20) * 4
    return table + struct.unpack('<i', node.body(pos, pos + 4))[0]


def call(node, op, target):
    require(op.mnemonic == 'call' and node.dynamic[rip(op)] == (8, target), 'indirect call')


def main():
    node = close.Node()
    require(hashlib.sha256(node.data).hexdigest() == SHA, 'target')
    print(SHA, 'Capstone', capstone.__version__)
    check_lookup(node)
    names = decode(node, 0x28ebdf0, 0x28eef51)
    table = rip(names[0x28ebe15])
    sequence(names, 0x28ec3fc, 'push r14', 'push 3', 'call 0x261b690')
    house = decode(node, 0x5aec940, 0x5aecf59)
    key = rip(house[0x5aecbf5])
    require(node.body(key, key + 6) == b'oracle', 'parent')
    sequence(house, 0x5aecc13, 'lea rsi, [r15 + 0x148]', 'lea rdi, [rsp + 8]',
             'mov rdx, r14', 'call 0x5180a30')
    oracle = decode(node, 0x5180a30, 0x5180dae)
    for word, name, field, site, off in [(122, b'iii', b'pmpo', 0x5180cb8, 0x130),
                                         (129, b'ppp', b'pmep', 0x5180cde, 0x150)]:
        start = entry(node, table, word)
        sequence(names, start, 'add r14, 8')
        address = rip(names[start + 11])
        require(node.body(address, address + 3) == name, 'vote name')
        stop = sequence(names, start + 29, f'mov r8d, {word - 20:#x}')
        if stop != 0x28ec3fc:
            sequence(names, stop, 'jmp 0x28ec3fc')
        sequence(oracle, site, f'lea rcx, [r14 + {off:#x}]')
        key = rip(oracle[site + 7])
        require(node.body(key, key + 4) == field, 'oracle key')
        sequence(oracle, site + 22, 'call 0x520bd40')
        print(word, name.decode(), hex(start), field.decode(), hex(key), hex(0x148 + off))
        for lo, hi, jt, owner, _, base, success in EXECUTORS:
            ins = decode(node, lo, hi)
            arm = entry(node, jt, word)
            a = sequence(ins, arm, 'add r15, 8', f'add {owner}, {base:#x}',
                         f'mov rdi, {owner}', 'xor esi, esi')
            call(node, ins[a], 0x446b3f0)
            a = sequence(ins, a + 6, 'mov rbx, rax', 'lea rdi, [rsp + 0x20]',
                         'mov rsi, r15', 'mov rdx, rax')
            call(node, ins[a], 0x46c73f0)
            b = sequence(ins, a + 6, 'movzx eax, word ptr [rsp + 0x20]', 'cmp eax, 0x1a2')
            require(ins[b].mnemonic == 'jne', 'error edge')
            b = sequence(ins, b + ins[b].size, 'movdqu xmm0, xmmword ptr [rsp + 0x28]',
                         'movupd xmm1, xmmword ptr [rsp + 0x38]')
            slot = ins[b].disp
            b = sequence(ins, b, f'movdqa xmmword ptr [rsp + {slot:#x}], xmm0',
                         f'movapd xmmword ptr [rsp + {slot + 16:#x}], xmm1',
                         f'add rbx, {0x148 + off:#x}', f'lea rsi, [rsp + {slot:#x}]')
            if ins[b].mnemonic == 'jmp':
                b = ins[b].operands[0].imm
            sequence(ins, b, 'mov rdi, rbx', 'call 0x38b7c70', f'jmp {success:#x}')
            print(hex(lo), 'arm', hex(arm), 'validator call', hex(a), 'merge', hex(b + 3))
    v = decode(node, 0x46c73f0, 0x46c7f4a)
    sequence(v, 0x46c743e, 'mov rax, qword ptr [rsi + 0x18]', 'cmp rax, 0x2711', 'jb 0x46c745d')
    sequence(v, 0x46c76d4, 'cmp rbx, 0x65', 'jae 0x46c7b7e')
    sequence(v, 0x46c774f, 'cmp rbp, 0x65', 'jae 0x46c7870')
    for at, target in [(0x46c76f1, 0x421a8b0), (0x46c7761, 0x43099f0), (0x46c7814, 0x421e9d0)]:
        call(node, v[at], target)
    sequence(v, 0x46c77eb, 'movzx eax, byte ptr [rcx + rax + 0x1d]', 'cmp al, 7',
             'jae 0x46c7e64', 'mov cl, 6', 'sub cl, al', 'movzx ecx, cl')
    sequence(v, 0x46c780f, 'mov edx, 2')
    print('validator', len(node.body(0x46c73f0, 0x46c7f4a)), 'bytes, 6 calls')


if __name__ == '__main__':
    check_manifest()
    main()
