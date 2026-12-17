"""Static flat descriptor comparison. Never dispatch any target code."""
import hashlib
from pathlib import Path
import struct
import subprocess
import capstone
import elftools
from elftools.elf.elffile import ELFFile

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
TARGET = ROOT / 'artifacts/node/115/hl-node'
SHA = 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
CALLER = 0x28a9db0
MASK = (1 << 64) - 1


def require(ok, msg):
    if not ok:
        raise ValueError(msg)


def decode(raw, start):
    md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    rows = {i.address: i for i in md.disasm(raw, start)}
    require(sum(i.size for i in rows.values()) == len(raw), 'incomplete decode')
    for i in rows.values():
        if i.mnemonic.startswith('j') and i.op_str.startswith('0x'):
            require(int(i.op_str, 16) in rows, f'branch {i.address:x}')
    return rows


def read_target():
    data = TARGET.read_bytes()
    require(hashlib.sha256(data).hexdigest() == SHA, 'target digest')
    print('RE-009 #3923 node #115', SHA, 'capstone', capstone.__version__,
          'pyelftools', elftools.__version__)
    with TARGET.open('rb') as f:
        elf = ELFFile(f)
        eh = elf.get_section_by_name('.eh_frame')
        text = elf.get_section_by_name('.text')
        rows = {}
        for va, start, length in [(0x1154948, CALLER, 670), (0xd51284, 0x2738c80, 511),
                                  (0x10eb614, 0x22bb880, 1177), (0x10eb6b8, 0x22bbe80, 1179)]:
            # These CIEs specify pcrel sdata4 for the initial location.
            off = va - eh['sh_addr'] + eh['sh_offset']
            size, back, delta, span = struct.unpack_from('<IIiI', data, off)
            cie = off + 4 - back
            require(eh['sh_offset'] <= cie < off and off+4+size <= eh['sh_offset']+eh['sh_size'],
                    'frame bounds')
            require(data[cie+4:cie+8] == bytes(4) and (va+8+delta, span) == (start, length), 'FDE')
            pos = start - text['sh_addr'] + text['sh_offset']
            body = data[pos:pos+span]
            if start == CALLER:
                caller = body
            block = decode(body, start)
            print(f'FDE {va:x} {start:x}..{start+span:x} insns={len(block)}')
            rows.update(block)
    for addr, dest in [(0x28a9e8a, 0x22bbe80), (0x28a9e9a, 0x36c7f70),
                       (0x28a9f8b, 0x22bb880), (0x28a9f99, 0x2738c80)]:
        i = rows[addr]
        require((i.mnemonic, i.op_str) == ('call', hex(dest)), 'xref')
    for addr in sorted(rows):
        if (0x28a9dca <= addr <= 0x28a9f99 or
            0x22bbec9 <= addr <= 0x22bbf32 or 0x22bb8cc <= addr <= 0x22bb942 or
            0x22bc0af <= addr <= 0x22bc104 or 0x22bbadb <= addr <= 0x22bbb3b or
            addr in (0x2738ca1, 0x2738e36, 0x2738e55, 0x2738e59, 0x2738e5d)):
            i = rows[addr]
            print(f'{addr:x} {i.bytes.hex()} {i.mnemonic} {i.op_str}')
    return rows, caller


def endpoints(rows, width, cap, head, length):
    # Reduce only the two straight-line arithmetic regions and local branches.
    # Backing address cancels when expressed as byte offsets.
    pc, stop, base = ((0x28a9df9, 0x28a9e67, 0) if width == 104 else
                      (0x28a9eee, 0x28a9f68, 32))
    values = {'rax': cap}
    for k, v in enumerate([0, head, length], 1):
        values[f'qword ptr [r15 + {8 if base+8*k == 8 else hex(base+8*k)}]'] = v
    for _ in range(50):
        if pc == stop:
            require(values['qword ptr [rsp]'] == 2, 'flat tag')
            return [values[f'qword ptr [rsp + {8 if n == 8 else hex(n)}]'] for n in (8, 16, 24, 32)]
        i = rows[pc]
        pc += i.size
        m = i.mnemonic
        dst, *args = i.op_str.split(', ')
        if m in ('je', 'ja', 'jmp'):
            if m == 'jmp' or (m == 'je' and left == right) or (m == 'ja' and left > right):
                pc = int(dst, 16)
            continue
        if dst.startswith('e'):
            dst = 'r' + dst[1:]
        if dst == 'r8d':
            dst = 'r8'
        src = args[0]
        if m == 'xor' and i.op_str.split(', ')[0] == src:
            values[dst] = 0
        elif m == 'mov':
            values[dst] = int(src, 0) if src.isdigit() else values[src]
        elif m == 'test' and dst == src:
            left, right = values[dst], 0
        elif m in ('cmp', 'sub'):
            left, right = values[dst], values[src]
            if m == 'sub':
                values[dst] = (left - right) & MASK
        elif m in ('cmovae', 'cmova'):
            if left > right or (m == 'cmovae' and left == right):
                values[dst] = values[src]
        elif m == 'add':
            values[dst] = (values[dst] + values[src]) & MASK
        elif m == 'imul':
            values[dst] = (values[src] * int(args[1], 0)) & MASK
        elif m == 'lea':
            reg = src[1:4]
            require(src == f'[{reg} + {reg}*2]', 'lea')
            values[dst] = 3 * values[reg]
        elif m == 'shl':
            values[dst] <<= int(src)
        else:
            raise ValueError(i.op_str)
    raise ValueError('span CFG')


def run(*args):
    print('$', *args, flush=True)
    return subprocess.check_output(args, cwd=ROOT, text=True)


def main():
    rows, caller = read_target()
    out = 'work/abci05'
    print(run('rustc', '+1.95.0', '-V').strip())
    flags = ['--locked', '--offline', '-j2', '--manifest-path',
             'src/node115-digest-support-gate/Cargo.toml', '--target-dir', out]
    print(run('cargo', '+1.95.0', 'test', *flags, '--', '--test-threads=1'))
    run('cargo', '+1.95.0', 'build', *flags)
    run('rustc', '+1.95.0', '--edition=2024', str(HERE.relative_to(ROOT)/'probe.rs'),
        '-L', f'dependency={out}/debug/deps', '--extern',
        f'node115_digest_support_gate={out}/debug/libnode115_digest_support_gate.rlib',
        '-o', out+'/probe')
    cases = {}
    for line in run(out+'/probe').splitlines():
        *case, a, b, c, d = map(int, line.split())
        actual = endpoints(rows, *case)
        require(actual == [a,b,c,d], f'mismatch {line} vs {actual}')
        cases[tuple(case)] = actual
    for w, addr in [(104, 0x28a9e0b), (96, 0x28a9f00)]:
        expected = {(w, cap, head, length) for cap in range(17)
                    for head in range(2*cap) for length in range(cap+1)}
        expected.update((w, cap, MASK, 0) for cap in range(17))
        require(expected == {k for k in cases if k[0] == w}, 'probe coverage')
        print(w, 'matched', len(expected), 'wrapped', sum(cases[k][3]>0 for k in expected))
        for key in [(w, 4, 3, 1), (w, 4, 3, 2), (w, 4, 4, 4), (w, 0, MASK, 0)]:
            print(key, cases[key])
        bad = bytearray(caller)
        pos = addr - CALLER + 2
        require(bad[pos] == 0x43, 'cmovae opcode')
        bad[pos] = 0x47
        mutated = decode(bytes(bad), CALLER)
        case = (w, 4, 4, 1)
        wrong = endpoints(mutated, *case)
        require(wrong != cases[case], 'missed corrupt comparison')
        print(f'rejected {addr:x} cmovae -> cmova', case, wrong, 'expected', cases[case])


if __name__ == '__main__':
    main()
