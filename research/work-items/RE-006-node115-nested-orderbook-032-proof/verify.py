"""Static #115 reserve diagnostic ownership across cleanup edges."""
import hashlib
import io
from pathlib import Path
import struct
import sys

import capstone
import elftools
from elftools.common.construct_utils import ULEB128
from elftools.elf.elffile import ELFFile

TARGET = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
VALIDATE, UPSERT, DROP = 0x369f950, 0x36a1330, 0x36de8c0
FREE, FORMAT, GROW = 0x64df4a0, 0x64df6e8, 0x64e0c10


def require(ok, detail):
    if not ok:
        raise ValueError(detail)


def verify(data, log):
    elf = ELFFile(io.BytesIO(data))
    md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    md.detail = True
    code = {}
    pads = {}

    def offset(section, va, size):
        s = elf.get_section_by_name(section)
        pos = va - s['sh_addr']
        require(0 <= pos <= s['sh_size'] - size, section)
        return s['sh_offset'] + pos

    def decode(section, start, size):
        pos = offset(section, start, size)
        end = start
        for i in md.disasm(data[pos:pos+size], start):
            code[i.address] = i
            end = i.address + i.size
        require(end == start + size, "incomplete decode")

    for fde, start, end in [(0x11ef1d8, VALIDATE, 0x369ff0e),
                            (0x11ef22c, UPSERT, 0x36a1c1b),
                            (0xe04c0c, DROP, 0x36de93c)]:
        pos = offset('.eh_frame', fde, 21)
        length, back, rel, span, aug = struct.unpack_from('<IIiIB', data, pos)
        cie = offset('.eh_frame', fde+4-back, 25)
        require(fde+8+rel == start and span == end-start and length >= 13+aug, "FDE")
        decode('.text', start, span)
        log(f"FDE {fde:#x} [{start:#x},{end:#x})")
        if start == DROP:
            require(data[cie+8:cie+17] == b'\x01zR\0\x01x\x10\x01\x1b' and not aug, "zR")
            continue
        require(data[cie+8:cie+19] == b'\x01zPLR\0\x01x\x10\x07\x9b'
                and data[cie+23:cie+25] == b'\x1b\x1b' and aug == 4, "zPLR")
        lsda = fde+17+struct.unpack_from('<i', data, pos+17)[0]
        table = offset('.gcc_except_table', lsda, 4)
        require(data[table:table+3] == b'\xff\xff\x01', "LSDA encoding")
        stream = io.BytesIO(data[table+3:table+256])

        def number():
            return ULEB128('').parse_stream(stream)

        n = number()
        limit = stream.tell()+n
        offset('.gcc_except_table', lsda, 3+limit)
        previous = start
        while stream.tell() < limit:
            lo = start+number()
            hi = lo+number()
            landing, action = number(), number()
            pad = start+landing if landing else 0
            require(previous <= lo < hi <= end and not action and lo in code
                    and (hi == end or hi in code) and (not pad or start <= pad < end
                    and pad in code), "cleanup range")
            previous = hi
            calls = [a for a, i in code.items() if lo <= a < hi and i.mnemonic == 'call']
            pads.update(dict.fromkeys(calls, pad))
            log(f"  LSDA {lsda:#x} [{lo:#x},{hi:#x}) -> {pad:#x} calls",
                *(hex(a) for a in calls))
        require(stream.tell() == limit, "LSDA length")

    slots = {FREE: 0x635de30, FORMAT: 0x141e3a0, GROW: 0x5c8b150}
    for r in elf.get_section_by_name('.rela.dyn').iter_relocations():
        if r['r_offset'] in slots:
            require(r['r_info_type'] == 8 and r['r_addend'] == slots.pop(r['r_offset']), "RELATIVE")
    require(not slots, "missing slot")
    decode('.plt', 0x63f0a50, 6)
    plt = elf.get_section_by_name('.rela.plt')
    symbols = elf.get_section(plt['sh_link'])
    require(any(r['r_offset'] == 0x64ee178 and r['r_info_type'] == 7
                and symbols.get_symbol(r['r_info_sym']).name == '_Unwind_Resume'
                for r in plt.iter_relocations()), "resume relocation")

    def path(pc, expected):
        for want in expected.split('|'):
            i = code[pc]
            pc += i.size
            actual = (i.mnemonic+' '+i.op_str).strip()
            if 'qword ptr [rip +' in actual:
                actual = actual.split('qword ptr')[0] + f'@{pc+i.disp:#x}'
            require(actual == want, f"{i.address:#x} expected {want}, got {actual}")
        return pc

    def edge(site, expected):
        require(pads.get(site) == expected, f"wrong cleanup for {site:#x}")
        return expected

    path(0x63f0a50, 'jmp @0x64ee178')
    resume = 'mov rdi, rbx|call 0x63f0a50'
    finish = 'call 0x36de8c0|' + resume
    path(0x369fef9, 'mov rbx, rax|lea rdi, [rsp + 0x10]|'+finish)
    path(0x369fedf, 'xor edx, edx|call @0x64df4a0|lea rdi, [rsp + 0x10]|'+finish)
    path(edge(0x369fa71, 0x369fef9), 'mov rbx, rax')
    path(0x369fa71, 'call 0x4556d70')
    for fmt, temp, pad in [(0x369fc24, 0x110, 0x369fec7),
                           (0x369fd1f, 0x128, 0x369fead),
                           (0x369fe1a, 0x140, 0x369fe93)]:
        edge(fmt, 0x369fef9)
        grow = fmt+0x17
        edge(grow, pad)
        path(fmt-13, f'lea rdi, [rsp + {temp:#x}]|lea rdx, [rsp + 0x68]|call @0x64df6e8|'
             'mov rbx, qword ptr [rsp + 0x20]|cmp rbx, qword ptr [rsp + 0x10]|'
             f'jne {grow+6:#x}|lea rdi, [rsp + 0x10]|call @0x64e0c10')
        path(grow+6, 'mov rax, qword ptr [rsp + 0x18]|lea rcx, [rbx + rbx*2]|'
             f'mov rdx, qword ptr [rsp + {temp+16:#x}]|mov qword ptr [rax + rcx*8 + 0x10], rdx|'
             f'movups xmm0, xmmword ptr [rsp + {temp:#x}]|movups xmmword ptr [rax + rcx*8], xmm0|'
             'inc rbx|mov qword ptr [rsp + 0x20], rbx')
        tail = path(pad, f'mov rbx, rax|mov rsi, qword ptr [rsp + {temp:#x}]|'
                    f'test rsi, rsi|je 0x369fefc|mov rdi, qword ptr [rsp + {temp+8:#x}]')
        if tail != 0x369fedf:
            path(tail, 'jmp 0x369fedf')
        log(f"format {fmt:#x} temp rsp+{temp:#x} growth {grow:#x} cleanup {pad:#x}")

    path(0x369f96a, 'mov qword ptr [rsp + 0xe8], rdi')
    path(0x369fe61, 'mov rax, qword ptr [rsp + 0x20]|mov rcx, qword ptr [rsp + 0xe8]|'
         'mov qword ptr [rcx + 0x10], rax|movups xmm0, xmmword ptr [rsp + 0x10]|'
         'movups xmmword ptr [rcx], xmm0')
    path(0x36a173e, 'lea rdi, [rsp + 0x80]|lea rdx, [rsp + 0xe0]|mov rsi, r15|'
         'mov rcx, qword ptr [rsp + 0x78]|call 0x369f950|mov r15, qword ptr [rsp + 0x90]|'
         'test r15, r15|je 0x36a17c3')
    path(0x36a17c3, 'test r13, r13|je 0x36a1882')
    path(0x36a1882, 'mov rsi, qword ptr [rsp + 0x50]|mov rdi, qword ptr [rsp + 0xc8]|'
         'cmp rsi, qword ptr [rdi + 0x18]|mov r11, qword ptr [rsp + 0x48]|jae 0x36a1bb4')
    path(0x36a1bb4, 'lea rdi, [rip - 0x2edb96e]|lea rdx, [rip + 0x2ddc0c6]|'
         'mov esi, 0x14|call @0x64df770')
    path(0x36a1ae7, 'lea rdi, [rsp + 0x20]|mov rsi, r15|mov rdx, rbx|'
         'mov rcx, qword ptr [rsp + 0x78]|call 0x369f950|mov r14, qword ptr [rsp + 0x30]|'
         'test r14, r14|je 0x36a1b4f')
    path(0x36a1b4f, 'lea rsi, [rsp + 0x1a0]|lea rdi, [rsp + 0x80]|lea rdx, [rsp + 0x1c8]|'
         'call 0x3f1a150|lea rdi, [rsp + 0x80]|call 0x3f1a680|'
         'lea rdi, [rsp + 0x20]|call 0x3da4ab0')
    edge(0x36a1b67, 0x36a1bf9)
    path(edge(0x36a1b74, 0x36a1bf9), 'mov rbx, rax|lea rdi, [rsp + 0x20]|jmp 0x36a1c0e')
    path(edge(0x36a1bc7, 0x36a1c03), 'mov rbx, rax|lea rdi, [rsp + 0x80]|'+finish)
    path(edge(0x36a1b7e, 0x36a1bcf), 'mov rbx, rax|mov rax, qword ptr [rsp + 0x20]|'
         'test rax, rax|je 0x36a1c13|mov rdi, qword ptr [rsp + 0x28]|shl rax, 3|'
         'lea rsi, [rax + rax*2]|xor edx, edx|call @0x64df4a0|'+resume)
    path(DROP, 'push r15|push r14|push r13|push r12|push rbx|mov r14, rdi|'
         'mov rbx, qword ptr [rdi + 8]|mov r15, qword ptr [rdi + 0x10]|test r15, r15|'
         'je 0x36de90e|lea r12, [rbx + 8]|mov r13, @0x64df4a0|jmp 0x36de8f9')
    pops = 'pop rbx|pop r12|pop r13|pop r14|pop r15|'
    path(0x36de8f0, 'add r12, 0x18|dec r15|je 0x36de90e|mov rsi, qword ptr [r12 - 8]|'
         'test rsi, rsi|je 0x36de8f0|mov rdi, qword ptr [r12]|xor edx, edx|call r13|'
         'jmp 0x36de8f0|mov rax, qword ptr [r14]|test rax, rax|je 0x36de932|'
         'shl rax, 3|lea rsi, [rax + rax*2]|mov rdi, rbx|xor edx, edx|'+pops+
         'jmp @0x64df4a0|'+pops+'ret')
    for a, i in code.items():
        if 0x369fe93 <= a < 0x369ff0e or 0x36a1bcf <= a < 0x36a1c1b:
            log(f"{a:x} {i.bytes.hex()} {i.mnemonic} {i.op_str}")


if __name__ == '__main__':
    raw = Path('artifacts/node/115/hl-node').read_bytes()
    require(hashlib.sha256(raw).hexdigest() == TARGET, "wrong node")
    print(TARGET, sys.version.split()[0], capstone.__version__, elftools.__version__)
    verify(raw, print)
    # Mutate private copies after authentication. Both replacement pads are valid
    # instruction boundaries. Only the binding to the live vector distinguishes them.
    for pos, old, new, reason in [
        (0x2ba818, 0xc9, 0xd3, 'wrong cleanup for 0x36a1b67'),
        (0x36a1c0a-0x1000, 0x80, 0x20, '0x36a1c06 expected'),
    ]:
        require(raw[pos] == old, 'mutation precondition')
        damaged = bytearray(raw)
        damaged[pos] = new
        try:
            verify(damaged, lambda *args: None)
        except ValueError as error:
            require(str(error).startswith(reason), str(error))
            print(f"rejected file+{pos:#x} {old:02x}->{new:02x}: {error}")
        else:
            raise ValueError("accepted damaged binding")
    print("PASS")
