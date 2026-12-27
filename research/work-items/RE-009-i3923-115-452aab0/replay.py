"""Static only. Run from the repository root with Python -I."""
from hashlib import file_digest, sha256
import json
from pathlib import Path
from struct import unpack_from
import subprocess
import tempfile

import capstone as cs
from elftools.elf.elffile import ELFFile

HERE = Path(__file__).resolve().parent
OLD = Path('research/work-items/RE-009-node115-i3923-step2-b')
VA = 0x452aab0
SHA = 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'


def check(ok, why):
    if not ok:
        raise ValueError(why)


def target():
    with open('artifacts/node/115/hl-node', 'rb') as f:
        check(file_digest(f, 'sha256').hexdigest() == SHA, 'node digest')
        f.seek(0)
        elf = ELFFile(f)

        def read(section, addr, size):
            s = elf.get_section_by_name(section)
            delta = addr - s['sh_addr']
            check(0 <= delta <= s['sh_size'] - size, section)
            f.seek(s['sh_offset'] + delta)
            return f.read(size)

        p = 0x12aa918
        data = read('.eh_frame', p, 80)
        size, back, pc, length, aug, ptr = unpack_from('<IIiIBi', data)
        cie = read('.eh_frame', p + 4 - back, 32)
        check(cie[9:14] == b'zPLR\0' and cie[23:25] == b'\x1b\x1b', 'CIE')
        check((size, p + 8 + pc, length, aug) == (76, VA, 1033, 4), 'FDE')
        table = p + 17 + ptr
        print('RE-009 #3923 #115', SHA, 'FDE', hex(p), data.hex(), 'LSDA', hex(table))
        check(read('.rodata', 0x7d3e30, 37) == b'assertion failed: core.park.is_some()', 'park')
        return read('.text', VA, length), read('.gcc_except_table', table, 116)


def rows(data):
    # These three LSDAs have single-byte header lengths and ULEB128 sites.
    check(data[:2] == b'\xff\x9b' and data[3] == 1 and max(data[2:5]) < 128, 'encoding')
    pos, end = 5, 5 + data[4]

    def number():
        nonlocal pos
        value = 0
        for shift in (0, 7, 14):
            check(pos < end, 'truncated site')
            b = data[pos]
            pos += 1
            value |= (b & 127) << shift
            if b < 128:
                return value
        raise ValueError('oversize')

    result = []
    while pos < end:
        lo, size, pad, action = (number() for _ in range(4))
        check(size and (not result or result[-1][1] <= lo), 'interval')
        result.append((lo, lo + size, pad, action))
    check(data[end:end+2] == b'\x7f\0' and data[3 + data[2]] == 0, 'negative filter')
    return result


def decode(body):
    md = cs.Cs(cs.CS_ARCH_X86, cs.CS_MODE_64)
    md.detail = True
    code = {i.address - VA: i for i in md.disasm(body, VA)}
    check(sum(i.size for i in code.values()) == len(body), 'decode')
    return code


def edge(code, off, mnemonic):
    i = code[off]
    check(i.mnemonic == mnemonic, 'edge')
    op = i.operands[-1]
    if op.type == cs.CS_OP_IMM:
        return op.imm
    check(op.mem.base == cs.x86.X86_REG_RIP, 'RIP')
    return i.address + i.size + op.mem.disp


def landing(code, sites, off):
    ip = off + code[off].size - 1
    [(pad, action)] = [(p, a) for lo, hi, p, a in sites if lo <= ip < hi]
    return pad, action


def ins(code, off, expected):
    i = code[off]
    check(i.mnemonic + ' ' + i.op_str == expected, expected)


def wrapper(body, data, prior=False):
    c, table = decode(body), rows(data)
    if prior:
        calls = [0x145, 0x1e7, 0x362, 0x20a, 0x22a, 0x3e7, 0x43a, 0x3ee]
        tramp, pad, nested, resume, save = 0x3c7, 0x3df, 0x3ee, 0x437, 'r14'
        spill, reload, swap = 0xcb, 0x1ec, 0x201
    else:
        calls = [0x144, 0x1e2, 0x360, 0x204, 0x222, 0x3e2, 0x3fe, 0x3e9]
        tramp, pad, nested, resume, save = 0x3c2, 0x3da, 0x3e9, 0x3fb, 'rbx'
        spill, reload, swap = 0xcb, 0x1e7, 0x1fb
    refs = [0x64e88a8, 0x5ce42f0, 0x64df730, 0x4536b90, 0x37136d0,
            0x4536b90, 0x63f0a50, 0x64df4c0]
    check([edge(c, i, 'call') for i in calls] == refs, 'helper')
    protected = [(tramp, 0), (pad, 0), (pad, 0), (0, 0), (0, 0), (nested, 1), (0, 0)]
    check([landing(c, table, i) for i in calls[:-1]] == protected, 'cleanup')
    check(edge(c, tramp, 'jmp') == VA + pad, 'trampoline')
    worker = 'r12' if prior else 'r13'
    ins(c, spill - (23 if prior else 22), f'mov rcx, qword ptr [{worker} + 0x18]')
    ins(c, reload + 16, f'mov rax, qword ptr [{worker} + 8]')
    ins(c, spill, 'mov qword ptr [rsp + 0x10], rcx')
    ins(c, reload, 'mov rdi, qword ptr [rsp + 0x10]')
    ins(c, reload + 5, 'cmp qword ptr [rdi + 8], 0')
    check(edge(c, reload + 10, 'je') == VA + calls[2] - 19, 'park path')
    check(edge(c, calls[2] - 19, 'lea') == 0x7d3e30, 'assertion')
    ins(c, swap, 'xchg qword ptr [rax + 0x20], rdi')
    ins(c, swap + 4, 'test rdi, rdi')
    check(edge(c, swap + 7, 'je') == VA + calls[3] + 5, 'skip null')
    ins(c, pad, 'mov ' + save + ', rax')
    ins(c, pad + 3, 'mov rdi, qword ptr [rsp + 0x10]')
    check(edge(c, calls[5] + 5, 'jmp') == VA + resume, 'resume route')
    ins(c, resume, 'mov rdi, ' + save)
    return c, calls


def build():
    args = ['rustc', '--target', 'x86_64-unknown-linux-gnu', '--emit=obj',
            '-O', '--crate-type=lib', 'handoff.rs']
    version = subprocess.check_output(['rustc', '-V'], text=True).strip()
    check(version.startswith('rustc 1.95.0 (59807616e '), 'rustc')
    print(version, ' '.join(args))
    with tempfile.TemporaryDirectory() as tmp:
        obj = Path(tmp) / 'handoff.o'
        subprocess.run(args + ['-o', obj], cwd=HERE, check=True)
        with obj.open('rb') as f:
            elf = ELFFile(f)
            body = elf.get_section_by_name('.text.handoff').data()
            data = elf.get_section_by_name('.gcc_except_table.handoff').data()
            rel = elf.get_section_by_name('.rela.text.handoff')
            syms = elf.get_section(rel['sh_link'])
            names = {r['r_offset']: syms.get_symbol(r['r_info_sym']).name
                     for r in rel.iter_relocations()}
            return body, data, names


def probe(body, data, names):
    c, table = decode(body), rows(data)
    calls = [0x2b, 0x23, 0x1b, 0x3c, 0x49, 0x55, 0x5e, 0x63]
    check(len(names) == 8, 'relocations')
    for off, role in zip(calls, ['overflow', 'remote', 'missing_parker', 'release',
                                 'spawn', 'release', '_Unwind_Resume', 'panic_in_cleanup']):
        i = c[off]
        check(i.mnemonic == ('jmp' if role == 'spawn' else 'call')
              and names[off + i.size - 4].endswith(role), role)
    check([landing(c, table, i) for i in calls[:-1]] ==
          [(0x4f, 0)] * 3 + [(0, 0)] * 2 + [(0x63, 1), (0, 0)], 'probe cleanup')
    ins(c, 4, 'mov rbx, rsi')
    ins(c, 7, 'mov r14, rdi')
    ins(c, 0x31, 'xchg qword ptr [r14], rbx')
    ins(c, 0x34, 'test rbx, rbx')
    check(edge(c, 0x37, 'je') == VA + 0x42, 'probe null')
    ins(c, 0x39, 'mov rdi, rbx')
    ins(c, 0x4f, 'mov r14, rax')
    ins(c, 0x52, 'mov rdi, rbx')
    ins(c, 0x5b, 'mov rdi, r14')
    return c, calls


def log(label, body, data, result):
    c, calls = result
    print(label, len(body), sha256(body).hexdigest(), 'LSDA', data.hex())
    print('offsets relative to each start, LSDA half-open', rows(data))
    for off in calls:
        i = c[off]
        print(hex(off), i.bytes.hex(), i.mnemonic, i.op_str)
    if label == 'target':
        for off, i in c.items():
            if 0xb1 <= off <= 0xd0 or 0x1e7 <= off < 0x209 or 0x3c2 <= off < 0x403:
                print(hex(VA + off), i.bytes.hex(), i.mnemonic, i.op_str)
    if label == 'probe':
        print('unplaced text', body.hex())


def reject(label, fn, *args):
    try:
        fn(*args)
    except ValueError as error:
        print('rejected', label, error)
        return
    raise ValueError('accepted ' + label)


def flip(data, index):
    b = bytearray(data)
    b[index] ^= 1
    return bytes(b)


body, data = target()
raw = (OLD / 'records.json').read_bytes()
check(sha256(raw).hexdigest() == 'ce7d1939cf0975a19a12593a84bf52739affc5a2d608bc1233a3cd0b639f8ec0', 'prior')
record = json.loads(raw)
check(record['target_hex'] == body.hex() and record['exception_tables']['target_raw'] == data.hex(), 'original')
check(sha256((OLD / 'compiler.bin').read_bytes()).hexdigest() == record['raw_sha256'], 'compiler')
print('step2-b unplaced', record['raw_sha256'], 'raw_equal', record['raw_equal'],
      'placed_equal', record['placed_equal'])
old = bytes.fromhex(record['placement_hex'])
old_data = bytes.fromhex(record['exception_tables']['compiler_raw'])
log('prior placed', old, old_data, wrapper(old, old_data, True))
log('target', body, data, wrapper(body, data))
a = build()
check(a == build(), 'two builds')
print('probe relocation names', a[2])
log('probe', *a[:2], probe(*a))
for label, index in [('trampoline', 0x3c3), ('saved slot', 0x3e1),
                     ('exchange slot', 0x1fe), ('null branch', 0x203),
                     ('nested destination', 0x3eb), ('resume branch', 0x3e8)]:
    reject(label, wrapper, flip(body, index), data)
reject('overflow landing', wrapper, body, flip(data, 13))
reject('negative filter', wrapper, body, flip(data, 5 + data[4]))
reject('probe action', probe, a[0], flip(a[1], 16), a[2])
print('PASS ownership projection only')
