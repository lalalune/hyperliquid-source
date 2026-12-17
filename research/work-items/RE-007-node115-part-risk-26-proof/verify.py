#!/usr/bin/env python3
"""RE-007. Static ELF audit and independent release-build comparison."""
import hashlib
from pathlib import Path
import re
import struct
import subprocess
import sys

import capstone as cs
import elftools
from elftools.elf.elffile import ELFFile

if not __debug__:
    sys.exit("run without -O")
ROOT = Path(__file__).resolve().parents[3]
BIN = ROOT / 'artifacts/node/115/hl-node'
DIGEST = 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
SRC = ROOT / 'src/node115-risk-spot-value'
OUT = ROOT / 'work/r26/build'
md = cs.Cs(cs.CS_ARCH_X86, cs.CS_MODE_64)
md.detail = True


def run(*args):
    return subprocess.check_output(args, cwd=ROOT, text=True)


def decode(path, start, size, fde=None):
    with path.open('rb') as stream:
        elf = ELFFile(stream)
        if fde:
            # These two entries use the same pcrel sdata4 CIE.
            eh = elf.get_section_by_name('.eh_frame')
            stream.seek(eh['sh_offset'] + fde - eh['sh_addr'])
            length, cie, delta, extent = struct.unpack('<IIiI', stream.read(16))
            assert length >= 12 and fde + 4 - cie == 0xca6ed8
            assert (fde + 8 + delta, extent) == (start, size)
        text = elf.get_section_by_name('.text')
        offset = start - text['sh_addr']
        assert 0 <= offset <= text['sh_size'] - size
        stream.seek(text['sh_offset'] + offset)
        data = stream.read(size)
    ins = list(md.disasm(data, start))
    assert sum(i.size for i in ins) == size
    print(f'{path.name} {start:#x} size={size} insns={len(ins)} sha256={hashlib.sha256(data).hexdigest()}')
    return ins, data


def dump(i):
    print(f'{i.address:x} {i.bytes.hex():20} {i.mnemonic} {i.op_str}'.rstrip())


def loops(ins):
    # Locate both market scans by their indexed quote-word comparisons.
    rows = []
    for n, i in enumerate(ins):
        if i.mnemonic != 'cmp' or 'qword ptr' not in i.op_str or not i.op_str.endswith('+ 8], 0'):
            continue
        block = ins[n-8:n+2]
        assert [x.mnemonic for x in block] == [
            'cmp', 'je', 'mov', 'cmp', 'jae', 'mov', 'shl', 'add', 'cmp', 'jne'
        ], 'scan branch sequence'
        assert block[9].operands[0].imm == block[0].address
        assert block[6].operands[1].imm == 5 and block[7].operands[1].imm == 8
        assert block[2].operands[1].mem.index == block[7].operands[0].reg
        assert block[2].operands[0].reg == block[3].operands[0].reg == block[5].operands[1].reg
        assert block[5].operands[0].reg == block[6].operands[0].reg == i.operands[0].mem.index
        # Preserve register equality, memory addressing and constants.
        names = {}
        def rename(m):
            return names.setdefault(m[0], f'v{len(names)}')
        row = []
        for x in block:
            if x.mnemonic.startswith('j'):
                operand = 'back' if x.operands[0].imm < x.address else 'forward'
            else:
                operand = re.sub(r'\br(?:[abcd]x|[sd]i|[bs]p|[89]|1[0-5])\b', rename, x.op_str)
            row.append((x.mnemonic, operand))
        rows.append(row)
    assert len(rows) == 2
    return rows


def main():
    with BIN.open('rb') as f:
        assert hashlib.sha256(f.read()).hexdigest() == DIGEST
    print('RE-007 #115', DIGEST, sys.version.split()[0], cs.__version__, elftools.__version__)
    print(run('readelf', '--version').splitlines()[0])
    caller, _ = decode(BIN, 0x3bf4cb0, 751, 0xe4f7b0)
    route, raw = decode(BIN, 0x3bf61d0, 836, 0xe4f88c)
    by = {i.address: i for i in caller + route}
    rel = run('readelf', '-rW', BIN)
    for addr, slot, dest in [(0x3bf4db2, 0x64e78d0, 0x3bf61d0),
                             (0x3bf4e56, 0x64e71b8, 0x434f790),
                             (0x3bf6406, 0x64e4e90, 0x3c11570),
                             (0x3bf6471, 0x64e4e90, 0x3c11570)]:
        i = by[addr]
        assert i.address + i.size + i.disp == slot and 'rip' in i.op_str
        assert re.search(rf'^0*{slot:x}\s+\S+\s+R_X86_64_RELATIVE\s+{dest:x}$', rel, re.M)
        print(f'{addr:x} -> GOT {slot:x} -> {dest:x}')
    for addr, expected in {
        0x3bf4e3b: 'call r13', 0x3bf4e4d: 'mov rdx, rax', 0x3bf61e1: 'je 0x3bf64b0',
        0x3bf6387: 'je 0x3bf64b0', 0x3bf63d3: 'je 0x3bf640c',
        0x3bf640f: 'je 0x3bf64b0', 0x3bf6415: 'mov rbx, qword ptr [r10]',
        0x3bf6453: 'je 0x3bf64b0', 0x3bf6481: 'call rbp', 0x3bf6483: 'mov r13, rax',
        0x3bf6489: 'mov rsi, rbx', 0x3bf648f: 'call rbp', 0x3bf6491: 'mov rdi, r13',
        0x3bf6494: 'mov rsi, rax', 0x3bf6497: 'mov rdx, rbx',
        0x3bf64ab: 'jmp 0x3c201e0', 0x3bf64b0: 'xor eax, eax'
    }.items():
        i = by[addr]
        assert i.mnemonic + ' ' + i.op_str == expected
    for i in route:
        if i.group(cs.CS_GRP_JUMP) and i.operands[0].type == cs.CS_OP_IMM:
            dest = i.operands[0].imm
            assert dest == 0x3c201e0 or (dest in by and dest >= route[0].address)
        if 0x3bf6481 <= i.address < 0x3bf64ab:
            assert not i.group(cs.CS_GRP_JUMP)
    for i in caller:
        if i.address == 0x3bf4db2 or 0x3bf4e3b <= i.address <= 0x3bf4e56:
            dump(i)
    for i in route:
        dump(i)
    reference = loops(route)
    bad = bytearray(raw)
    at = 0x3bf646f - route[0].address
    assert bad[at] == 0x75
    bad[at] = 0x74
    try:
        loops(list(md.disasm(bytes(bad), route[0].address)))
    except AssertionError as err:
        assert str(err) == 'scan branch sequence'
        print('REJECT 3bf646f jne -> je (second market scan)')
    else:
        raise AssertionError('accepted corrupt scan')
    print(run('rustc', '+1.95.0', '-V').strip(), run('cargo', '+1.95.0', '-V').strip())
    cmd = ['cargo', '+1.95.0', 'test', '-j2', '--locked', '--offline', '--release',
           '--workspace', '--manifest-path', 'src/node115-risk-spot-value/Cargo.toml',
           '--target-dir', 'work/r26/build', '--', '--test-threads=1']
    print(' '.join(cmd))
    print(run(*cmd))
    built = OUT / 'release/spot_value'
    symbols = run('nm', '-CS', built).splitlines()
    for name in ['spot_value', 'token_px']:
        line, = [s for s in symbols if s.endswith('>::' + name)]
        print(line)
        code, data = decode(built, *[int(x, 16) for x in line.split()[:2]])
    print('raw same-offset equal', sum(a == b for a, b in zip(raw, data)), '/', len(raw))
    assert loops(code) == reference
    print('PASS 2 x 10 scan instructions after local register renaming and branch direction normalization')
    for i in code:
        if 0x78 in [o.imm for o in i.operands if o.type == cs.CS_OP_IMM]:
            show = i.address
            break
    for i in code:
        if show - 32 <= i.address < show + 0x140:
            dump(i)


if __name__ == '__main__':
    main()
