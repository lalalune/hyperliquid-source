"""Static branch slices only. Never map ELF data as executable."""
import csv
import hashlib
import json
import subprocess
import sys
from pathlib import Path

from capstone import Cs, CS_ARCH_X86, CS_MODE_64
from capstone.x86 import X86_REG_RIP, X86_OP_MEM, X86_OP_IMM
from elftools.elf.elffile import ELFFile

def _strict_object_pairs_266_0034(pairs):
    obj = {}
    for key, value in pairs:
        if key in obj:
            raise ValueError("duplicate JSON key: %r" % (key,))
        obj[key] = value
    return obj



assert __debug__
sha = hashlib.sha256
data = Path('artifacts/node/115/hl-node').read_bytes()
digest = 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
assert sha(data).hexdigest() == digest
print('RE-009 #3910 node115', digest)
elf = ELFFile(open('artifacts/node/115/hl-node', 'rb'))
section = elf.get_section_by_name('.text')
base = section['sh_addr'] - section['sh_offset']
fde = {int(r['start_va'], 16): int(r['end_va'], 16)
       for r in csv.DictReader(open('work/index/node-115-fde.tsv'), delimiter='\t')}
windows = {w['start']: w for w in json.load(open('research/catalogue/byte-coverage.json'), object_pairs_hook=_strict_object_pairs_266_0034)['windows']}
cs = Cs(CS_ARCH_X86, CS_MODE_64)
cs.detail = True
ins = {}


def window(a):
    w = windows[a]
    assert sha(data[a-base:w['end']-base]).hexdigest() == w['target_body_sha256']
    assert w['raw_equal'] or w['relocation_qualified']
    print(hex(a), w['id'])


def decode(a):
    body = data[a-base:fde[a]-base]
    seq = list(cs.disasm(body, a))
    assert sum(i.size for i in seq) == len(body)
    ins.update((i.address, i) for i in seq)
    print(f'{a:x}..{fde[a]:x} {len(seq)} insns', sha(body).hexdigest())
    return seq


def rip(i):
    return i.address + i.size + i.disp


def edge(a, dest):
    i = ins[a]
    assert i.mnemonic == 'call'
    assert (i.operands[0].imm if i.operands[0].type == X86_OP_IMM else rip(i)) == dest
    print(f'{a:x} -> {dest:x}')


def twin(xs, ys):
    # Compare all instruction bytes except address fields, then resolve each pair.
    fields = 0
    for x, y in zip(xs, ys, strict=True):
        assert x.address + 0x5a0 == y.address
        if x.mnemonic == 'call' and x.operands[0].type == X86_OP_IMM:
            assert x.operands[0].imm == y.operands[0].imm
            off = x.imm_offset
        elif any(o.type == X86_OP_MEM and o.mem.base == X86_REG_RIP for o in x.operands):
            assert rip(x) == rip(y)
            off = x.disp_offset
        else:
            assert x.bytes == y.bytes
            continue
        assert x.bytes[:off] == y.bytes[:off] and x.bytes[off+4:] == y.bytes[off+4:]
        fields += 1
    return fields


def check(a, expected):
    i = ins[a]
    assert i.mnemonic + ' ' + i.op_str == expected, (hex(a), i.mnemonic, i.op_str)


for a in (0x5b57a00, 0x5b57860, 0x57c58d0, 0x57c6110, 0x57c4870, 0x57c4710,
          0x4c439f0, 0x58287c0):
    window(a)
for a in (0x5b57a00, 0x5b57860, 0x57c58d0, 0x57c6110, 0x57c5120, 0x57c49f0):
    decode(a)
tx, height = decode(0x51eb7f0), decode(0x51ebd90)
print('twin resolved rel32/disp32 pairs', twin(tx, height))
for site, dest in [(0x5b57a26, 0x57c58d0), (0x5b57a3b, 0x57c6110),
                   (0x5b57973, 0x57c5120), (0x5b57909, 0x57c49f0),
                   (0x57c52b0, 0x51eb7f0), (0x57c4b9b, 0x51ebd90),
                   (0x51ebe86, 0x57c4870), (0x51ebee1, 0x57c4710),
                   (0x51ec16d, 0x4c439f0), (0x57c573d, 0x58287c0),
                   (0x57c4fc2, 0x58287c0)]:
    edge(site, dest)
slots = {0x64e5bb0: 0x5d34840, 0x64e20a8: 0x5d34810, 0x64e20b0: 0x5d34900,
         0x64e50e0: 0x5d348e0, 0x64e6f80: 0x5d3a910, 0x64e7398: 0x5d34a50}
rela = elf.get_section_by_name('.rela.dyn')
bindings = {r["r_offset"]: r["r_addend"] for r in rela.iter_relocations() if r["r_info_type"] == 8 and r["r_offset"] in slots}
assert bindings == slots
for slot, dest in slots.items():
    window(dest)
for site, slot in [(0x51ebea1, 0x64e5bb0), (0x51ebeee, 0x64e20a8),
                   (0x51ebf8d, 0x64e20b0), (0x51ebf5a, 0x64e50e0),
                   (0x57c5585, 0x64e7398), (0x57c4e34, 0x64e7398),
                   (0x57c5629, 0x64e6f80), (0x57c4eda, 0x64e6f80)]:
    edge(site, slot)
for site, expected in {
    0x5b57a1e:'mov esi, 0x15', 0x5b57a33:'mov esi, 0x16',
    0x5b5796d:'mov rdi, r14', 0x5b578f3:'lea rdi, [r14 + 0xf8]',
    0x57c517a:'lea rax, [r14 + 0x20]', 0x57c4a51:'lea rsi, [r14 + 0x20]',
    0x57c52a3:'lea rdx, [rsp + 0x30]', 0x57c4b93:'lea rdx, [rsp + 0x80]',
    0x51ebe04:'mov r15, qword ptr [r14 + 0x18]', 0x51ebee6:'movzx r12d, byte ptr [r14 + 0x20]',
    0x51ec191:'mov edi, 0x220', 0x51ec202:'mov qword ptr [rax + rdx + 0x160], r13',
    0x51ec20a:'mov qword ptr [rax + rdx + 0x168], r12',
    0x51ec216:'shl rcx, 4', 0x51ec21a:'add rax, rcx', 0x51ec21d:'add rax, 0x160',
    0x57c4bf7:'mov qword ptr [rsp + 8], r15', 0x57c52b5:'mov rbp, rax',
    0x57c4ba0:'mov r15, rax', 0x57c530c:'mov qword ptr [rsp + 0x28], rax',
    0x57c4bf2:'mov qword ptr [rsp + 0x58], rax',
}.items():
    check(site, expected)

# Evaluate only the small integer decision blocks. Memory is keyed by decoded
# addressing expression. No target instructions are dispatched to the CPU.
def walk(pc, stop, env):
    z = c = None
    for _ in range(80):
        if pc in stop:
            return pc
        i = ins[pc]
        pc += i.size
        m = i.mnemonic
        args = [v.split(' ptr ')[-1] for v in i.op_str.split(', ')]
        a = args[0]
        if m.startswith('j'):
            take = {'ja': not c and not z, 'jbe': c or z, 'jne': not z, 'je': z,
                    'jae': not c, 'jb': c, 'jmp': True}[m]
            if take:
                pc = i.operands[0].imm
            continue
        if m == 'setne':
            env[a] = int(not z)
            continue
        b = args[1]
        if m == 'xor' and a == b:
            env[a], z, c = 0, True, False
            continue
        v = int(b, 0) if b[0].isdigit() else env[b]
        if m in ('mov', 'movzx'):
            env[a] = v
            if a == 'al':
                env['rax'] = (env.get('rax', 0) & ~255) | v
            if a == 'eax':
                env['rax'] = v
            if a == 'rcx':
                env['ecx'] = v & 0xffffffff
            if a == 'rax':
                env['eax'] = v & 0xffffffff
        elif m == 'bt':
            c = bool(env[a] & (1 << (v % 32)))
        elif m == 'test':
            z, c = (env[a] & v) == 0, False
        elif m == 'cmp':
            z, c = env[a] == v, env[a] < v
        elif m == 'add':
            total = env[a] + v
            env[a], c = total % (1 << 64), total >= 1 << 64
        elif m == 'cmovae':
            if not c:
                env[a] = v
        else:
            raise ValueError((hex(i.address), i.op_str))
    raise ValueError('unexpected loop')


def fresh(kind, lazy):
    d = 0 if kind == 21 else 0x840
    for site, expected in [(0x57c58e1, 'mov ebp, esi'), (0x57c58e8, 'movzx r15d, bpl'),
                           (0x57c59a4, 'mov qword ptr [rsp + 0x38], rax'),
                           (0x57c5a7f, 'mov byte ptr [rsp + 0x30], bpl'),
                           (0x57c5b6f, 'movups xmm0, xmmword ptr [rsp + 0x38]'),
                           (0x57c5b7d, 'movups xmmword ptr [rbx], xmm0'),
                           (0x57c5b92, 'mov rax, qword ptr [rsp + 0x30]'),
                           (0x57c5b97, 'mov qword ptr [rbx + 0x40], rax')]:
        check(site+d, expected)
    load = ins[0x57c5947+d]
    assert rip(load) == 0x64f01d8
    env = {'r15d':kind, 'bpl':kind, load.op_str.split(' ptr ')[1]:lazy}
    end = walk(0x57c58f5+d, {0x57c5951+d, 0x57c59a4+d}, env)
    if end == 0x57c5951+d:  # assume the initialization call returns normally
        assert rip(ins[0x57c598c+d]) == 0x64df9f0
        walk(0x57c5992+d, {0x57c59a4+d}, env)
    flag = env['eax']
    if kind == 21:
        env = {'[r14]':flag, 'r13':1}
        reached = walk(0x57c516b, {0x57c517a, 0x57c52b8}, env)
        return reached == 0x57c52b8 and env['ebp'] == 0
    env = {'[r14]':flag, 'rbp':1, 'rbx':1}
    reached = walk(0x57c4a3e, {0x57c4a51, 0x57c4ba3}, env)
    return reached == 0x57c4ba3 and env['r15d'] == 0


def post(kind, tag, count):
    txs = kind == 21
    ptr = 'rbp' if txs else 'rdx'
    addr = '[' + ptr + ']'
    counter = '[' + ptr + ' + 8]'
    env = {'[r14 + 0x40]':kind, ptr:int(tag >= 0), addr:tag, '[r15]':tag, counter:count,
           '[rsp + 8]':int(tag >= 0)}
    if tag >= 0:
        walk(0x57c52d7 if txs else 0x57c4bc2, {0x57c52e0, 0x57c4bcb}, env)
        env['[rsp + 0x28]' if txs else '[rsp + 0x58]'] = env['al']
    send, drop = (0x57c572d, 0x57c5626) if txs else (0x57c4fb2, 0x57c4ed7)
    reached = walk(0x57c55c5 if txs else 0x57c4e73, {send, drop}, env)
    return tag, env[counter], int(reached == send)


def scan(kind, rows):
    # Raw iterator results are fixtures. Follow the decoded length, bcmp,
    # exact-hit and mask branches. Use the ordinary <=5000 exit.
    env = {'[rsp + 0x20]':kind, '[rsp + 0x1c]':kind-5, 'rbp':2,
           'r12':0, 'bl':0, 'rax':0, '[rsp + 8]':0, '[rsp + 0x10]':0}
    for row in rows:
        env['r13'] = len(row)
        if walk(0x51ebfa1, {0x51ebfaa, 0x51ec031}, env) == 0x51ec031:
            break
        env['eax'] = int(row[:2] != 'ab')
        dest = walk(0x51ebfbb, {0x51ec031, 0x51ebf49, 0x51ebffd}, env)
        if dest == 0x51ec031:
            break
        assert dest == 0x51ebf49
        env['r12'] = min(env['r12'] + 1, 2**64-1)
    env['bl'] &= env['[rsp + 8]']
    walk(0x51ec03b, {0x51ec0ee}, env)
    return env['r13d'], env['r12']


cases = []
for k in (21, 22):
    for lazy in (0, 1):
        assert fresh(k, lazy)
        print('kind', k, 'lazy', lazy, 'bypass')
    cases.append((f'{k} fresh', post(k, -1, 0)))
    for t in range(3):
        for n in (0, 2**64-1):
            cases.append((f'{k} occupied {t} {n}', post(k, t, n)))
    for rows in ([], ['b'], ['ab'], ['aba', 'abb', 'ac'], ['ab', 'aba', 'ac']):
        cases.append((' '.join([str(k), 'vacant', *rows]), post(k, *scan(k, rows))))
output = subprocess.check_output([sys.argv[1]], text=True,
                                 input=''.join(line+'\n' for line, _ in cases))
for (line, expected), result in zip(cases, output.splitlines(), strict=True):
    print(line, '=>', *expected, '| Rust', result)
    assert tuple(map(int, result.split())) == expected

# Corrupt a decoded immediate in memory only, leaving both ELF and index intact.
def changed(pc, bit, test):
    old = ins[pc]
    buf = bytearray(old.bytes)
    assert old.imm_size
    buf[old.imm_offset] ^= bit
    ins[pc], = cs.disasm(bytes(buf), pc)
    try:
        assert test()
        print(f'control {pc:x} imm xor {bit:x}: observed divergence')
    finally:
        ins[pc] = old


changed(0x57c590a, 1, lambda: not fresh(21, 0))
changed(0x57c4bc4, 1, lambda: post(22, 2, 0) != (2, 0, 1))
changed(0x57c561d, 1, lambda: post(21, 0, 0) != (0, 0, 0))


def rejects_redirect():
    other = [ins[i.address] for i in height]
    try:
        twin(tx, other)
    except AssertionError:
        return True
    return False


changed(0x51ebe86, 1, rejects_redirect)
