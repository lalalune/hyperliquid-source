# SPDX-License-Identifier: MIT
"""Static RE-007 #115 clearinghouse -> user_time_l1 argument proof."""
from collections import defaultdict
from hashlib import sha256
from io import BytesIO
from pathlib import Path
import os
import struct
import subprocess
import tempfile

import capstone as cs
import elftools
from elftools.elf.elffile import ELFFile

assert __debug__, "run without -O"
PACKET = Path(__file__).resolve().parent
NODE = Path("artifacts/node/115/hl-node").read_bytes()
DIGEST = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
assert sha256(NODE).hexdigest() == DIGEST
elf = ELFFile(BytesIO(NODE))
md = cs.Cs(cs.CS_ARCH_X86, cs.CS_MODE_64)
md.detail = True
TOUCH = 0x447ebf0
print(PACKET.name, DIGEST, "capstone", cs.__version__, "pyelftools", elftools.__version__)


def read(image, va, size):
    off, = image.address_offsets(va, size)
    image.stream.seek(off)
    return image.stream.read(size)


def relative(image):
    return {r['r_offset']: r['r_addend'] for r in image.get_section_by_name('.rela.dyn').iter_relocations()
            if r['r_info_type'] == 8 and r['r_info_sym'] == 0}


rela = relative(elf)


def fde(at, start, end):
    # PC-relative signed 32-bit initial_location, four-byte range.
    length, cie, delta, size = struct.unpack('<IIiI', read(elf, at, 16))
    assert length >= 12 and at + 4 - cie == 0x103d604
    assert at + 8 + delta == start and start + size == end
    code = read(elf, start, size)
    print(f'FDE {at:x} [{start:x},{end:x})', sha256(code).hexdigest())
    return code


def rip(i):
    mem = i.operands[-1].mem
    assert i.reg_name(mem.base) == 'rip'
    return i.address + i.size + mem.disp


def asm(i):
    return i.mnemonic + ' ' + i.op_str


def graph(code, start):
    ins = {i.address: i for i in md.disasm(code, start)}
    assert sum(i.size for i in ins.values()) == len(code)
    pred = defaultdict(set)
    todo = [start]
    seen = set()
    while todo:
        a = todo.pop()
        if a in seen:
            continue
        seen.add(a)
        i = ins[a]
        edges = []
        if i.group(cs.CS_GRP_JUMP):
            assert i.operands[0].type == cs.CS_OP_IMM
            edges.append(i.operands[0].imm)
        if i.mnemonic not in ('jmp', 'ret', 'ud2', 'int3'):
            edges.append(a + i.size)
        for b in edges:
            if start <= b < start + len(code):
                assert b in ins
                pred[b].add(a)
                todo.append(b)
    return ins, pred


def origin(ins, pred, start, at, key, trace):
    """All reaching definitions on direct normal edges, tracking full-width copies."""
    pending = [(at, key)]
    visited = set()
    roots = set()
    while pending:
        a, k = pending.pop()
        if (a, k) in visited:
            continue
        visited.add((a, k))
        if a == start:
            roots.add(k)
            continue
        assert pred[a]
        for b in pred[a]:
            i = ins[b]
            ops = i.operands
            source = k
            if isinstance(k, int):
                writes = [o for o in ops if o.type == cs.CS_OP_MEM and o.access & cs.CS_AC_WRITE
                          and i.reg_name(o.mem.base) == 'rsp' and not o.mem.index
                          and o.mem.disp < k+8 and k < o.mem.disp+o.size]
                if writes:
                    assert i.mnemonic == 'mov' and ops[0].size == 8 and ops[0].mem.disp == k
                    assert ops[1].type == cs.CS_OP_REG
                    source = i.reg_name(ops[1].reg)
                    trace.add(b)
            else:
                aliases = {k, k+'d', k+'w', k+'b'}
                if k[1:] in ('ax', 'bx', 'cx', 'dx', 'si', 'di', 'bp'):
                    aliases.update(('e'+k[1:], k[1:], k[1]+'l', k[1]+'h', k[1:]+'l'))
                if i.mnemonic == 'call':
                    assert k in ('rbx', 'rbp', 'r12', 'r13', 'r14', 'r15'), (hex(b), k)
                if aliases.intersection(i.reg_name(r) for r in i.regs_access()[1]):
                    trace.add(b)
                    assert ops[0].type == cs.CS_OP_REG and i.reg_name(ops[0].reg) == k, asm(i)
                    if i.mnemonic == 'mov' and ops[1].type == cs.CS_OP_REG:
                        source = i.reg_name(ops[1].reg)
                    elif i.mnemonic == 'mov' and ops[1].type == cs.CS_OP_MEM and i.reg_name(ops[1].mem.base) == 'rsp':
                        assert not ops[1].mem.index and ops[1].size == 8
                        source = ops[1].mem.disp
                    elif asm(i) in ('lea r8, [r13 + 0x60]', 'imul rcx, rdx, 0x510'):
                        roots.add(b)
                        continue
                    else:
                        raise AssertionError((hex(b), asm(i), k))
            pending.append((b, source))
    return roots


def caller(start, code, loop, site, guard, base, idx, vec, buf, users, producer):
    ins, pred = graph(code, start)
    block = [i for a, i in ins.items() if loop <= a <= site]
    for x, y in zip(block, block[1:]):
        assert pred[y.address] == {x.address}
    assert len(pred[loop]) == 3
    assert all(ins[a].mnemonic == 'je' for a in pred[loop] - {block[4].address})
    # Confirm the same stack frame on all paths to the call.
    ancestors = set()
    todo = [site]
    while todo:
        a = todo.pop()
        if a not in ancestors:
            ancestors.add(a)
            todo.extend(pred[a])
    changes = [asm(i) for a, i in ins.items() if a in ancestors and i.mnemonic != 'call'
               and 'rsp' in (i.reg_name(r) for r in i.regs_access()[1])]
    assert changes == ['push rbp', 'push r15', 'push r14', 'push r13', 'push r12',
                       'push rbx', 'sub rsp, 0xc68'], changes
    expected = [
        f'lea rdi, [rsp + {buf:#x}]', 'lea rsi, [rsp + 0x570]', 'call 0x51e2f00',
        f'cmp qword ptr [rsp + {buf:#x}], 0', f'jne {loop:#x}',
        'mov rcx, qword ptr [rsp + 0x508]', 'mov eax, dword ptr [rcx + 8]',
        'mov dword ptr [rsp + 0x578], eax', 'mov rax, qword ptr [rcx]',
        'mov qword ptr [rsp + 0x570], rax']
    if base == 'rax':
        expected.append('mov rax, qword ptr [rsp + 0x20]')
    cmp_at = block[len(expected)].address
    expected.extend([
        f'cmp {idx}, qword ptr [{base} + {vec+8:#x}]', f'jae {guard:#x}',
        f'mov rbx, qword ptr [{base} + {vec:#x}]', f'mov word ptr [rsp + {buf:#x}], 0x156',
        f'lea rdi, [rsp + {buf:#x}]', 'call 0x44e0810', 'add rbx, qword ptr [rsp + 0x48]',
        f'mov rax, qword ptr [rsp + {users+16:#x}]', f'mov qword ptr [rsp + {buf+16:#x}], rax',
        f'movdqu xmm0, xmmword ptr [rsp + {users:#x}]', f'movdqa xmmword ptr [rsp + {buf:#x}], xmm0',
        f'lea rsi, [rsp + {buf:#x}]', 'lea rdx, [rsp + 0x570]', 'mov rdi, rbx'])
    assert [asm(i) for i in block[:-1]] == expected, 'argument copy or guard'
    assert rip(block[-1]) == 0x64e7a00
    assert block[-1].mnemonic == 'call' and rela[rip(block[-1])] == TOUCH
    trace = set()

    def roots(a, k):
        return origin(ins, pred, start, a, k, trace)

    assert roots(cmp_at, base) == {'rsi'} and roots(cmp_at, idx) == {'rdx'}
    clock, = roots(loop, 0x508)
    stride, = roots(loop, 0x48)
    assert asm(ins[clock]) == 'lea r8, [r13 + 0x60]' and roots(clock, 'r13') == {'rsi'}
    assert asm(ins[stride]) == 'imul rcx, rdx, 0x510' and roots(stride, 'rdx') == {'rdx'}
    calls = [a for a, i in ins.items() if asm(i) == f'call {producer:#x}']
    assert len(calls) == 2
    for a in calls:
        prev, = pred[a]
        assert asm(ins[prev]) == f'lea r9, [rsp + {users:#x}]'
        trace.update((prev, a))
    fail = [i for a, i in ins.items() if a >= guard][:8]
    assert asm(fail[3]).startswith('lea r8, ') and fail[6].mnemonic == 'call'
    assert rip(fail[3]) == 0x648b9a8 and rela[rip(fail[6])] == 0x1680c30
    assert asm(fail[5]) == 'mov esi, 0x2b' and read(elf, rip(fail[1]), 43) == b'called `Result::unwrap()` on an `Err` value'
    assert fail[7].mnemonic == 'jmp' and ins[fail[7].operands[0].imm].mnemonic == 'ud2'
    print(f'{site:x} owner=[RSI+{vec:#x}]+RDX*0x510 time=[RSI+0x60..+0x6c) set=rsp+{users:#x}')
    for a in sorted(trace | {i.address for i in block+fail}):
        print(f'{a:x}', ins[a].bytes.hex(), asm(ins[a]))


assert read(elf, 0x103d604+8, 6) == b'\x01zPLR\x00' and read(elf, 0x103d604+24, 1) == b'\x1b'
target = fde(0x12a54b8, TOUCH, TOUCH+500)
caller(0x54cfa90, fde(0x1354400, 0x54cfa90, 0x54d57a4), 0x54d3a30, 0x54d3ad2,
       0x54d4c0d, 'r13', 'r14', 0x1338, 0xb0, 0x470, 0x54db9a0)
caller(0x54d57b0, fde(0x1354470, 0x54d57b0, 0x54db474), 0x54d96f0, 0x54d9797,
       0x54da8bd, 'rax', 'r13', 0x7c8, 0xa0, 0x460, 0x54dc210)


def binding(table, data):
    assert table[0x64e7a00] == TOUCH, 'touch slot'
    n, line, col = struct.unpack('<QII', data)
    assert (n, line, col) == (37, 17, 33), 'location coordinates'
    assert read(elf, table[0x648b9a8], n) == b'l1/src/dex_registry/clearinghouses.rs', 'location file'


loc = read(elf, 0x648b9a8+8, 16)
binding(rela, loc)
print('R_X86_64_RELATIVE 64e7a00 -> 447ebf0; 648b9a8 ->', hex(rela[0x648b9a8]),
      'clearinghouses.rs:17:33', loc.hex())
for description, table, data in [
        ('touch slot', rela | {0x64e7a00: TOUCH+1}, loc),
        ('location coordinates', rela, loc[:8]+bytes([loc[8]^1])+loc[9:]),
        ('location file', rela | {0x648b9a8: rela[0x648b9a8]+1}, loc)]:
    try:
        binding(table, data)
    except AssertionError as error:
        assert str(error) == description
        print('rejected corrupt', description)
    else:
        raise RuntimeError(description)

sink = {i.address: asm(i) for i in md.disasm(target, TOUCH)}
for a, expected in [(0x447ec01, 'mov rbx, rdx'), (0x447ec04, 'mov r14, rdi'),
                    (0x447ed4e, 'lea rcx, [r14 + 0x60]'), (0x447ed5f, 'call 0x4717ed0'),
                    (0x447ed64, 'mov ecx, dword ptr [rbx + 8]'),
                    (0x447ed67, 'mov dword ptr [rax + 0x70], ecx'),
                    (0x447ed6a, 'mov rcx, qword ptr [rbx]'),
                    (0x447ed6d, 'mov qword ptr [rax + 0x68], rcx')]:
    assert sink[a] == expected
    print(hex(a), sink[a])


def build():
    with tempfile.TemporaryDirectory(dir='work') as tmp:
        cmd = ['cargo', '+1.95.0', 'build', '--quiet', '--offline', '--locked', '--release',
               '-j2', '--manifest-path', 'src/node115-risk-user-time-touch/bin/Cargo.toml']
        subprocess.run(cmd, env=dict(os.environ, CARGO_TARGET_DIR=str(Path(tmp).resolve())), check=True)
        out = Path(tmp)/'release'
        lib, = (out/'deps').glob('libuser_time_l1-*.rlib')
        members = subprocess.check_output(['ar', 't', lib], text=True).splitlines()
        found = []
        for member in members:
            if member.endswith('.o'):
                obj = ELFFile(BytesIO(subprocess.check_output(['ar', 'p', lib, member])))
                for sec in obj.iter_sections():
                    if sec.name.startswith('.rela.text.') and 'Holder5touch' in sec.name:
                        syms = obj.get_section(sec['sh_link'])
                        rows = [(r['r_offset'], r['r_info_type'], r['r_addend'],
                                 syms.get_symbol(r['r_info_sym']).name) for r in sec.iter_relocations()]
                        found.append((obj.get_section(sec['sh_info']).data(), rows))
        one, = found
        return (out/'recon').read_bytes(), one


print(subprocess.check_output(['rustc', '+1.95.0', '--version'], text=True).strip())
binary, (raw, rows) = build()
assert (binary, (raw, rows)) == build()
print('two identical builds recon', sha256(binary).hexdigest())
child = ELFFile(BytesIO(binary))
symbols = list(child.get_section_by_name('.symtab').iter_symbols())


def symbol(part):
    s, = [s for s in symbols if part in s.name and s['st_info']['type'] == 'STT_FUNC']
    return s['st_value'], read(child, s['st_value'], s['st_size'])


entry, main = symbol('5recon4main')
address, linked = symbol('6Holder5touch')
print('main', hex(entry), main.hex())
slots = relative(child)
loads = [rip(i) for i in md.disasm(main, entry) if i.mnemonic == 'mov'
         and i.operands[1].type == cs.CS_OP_MEM]
assert len(loads) == 3
for slot, name in zip(loads, ('6Holder5touch', '11other_entry', '9other_get')):
    assert slots[slot] == symbol(name)[0]
    print('R_X86_64_RELATIVE', hex(slot), hex(slots[slot]), name)
assert len(raw) == len(linked) == len(target) == 500
print('touch object', raw.hex())
print('touch linked', hex(address), linked.hex())
mask = set()
helpers = ['dying_next', 'hash17h', 'find17h', 'or_default', 'dying_next',
           'dying_next', '_Unwind_Resume', 'panic_in_cleanup']
for (off, kind, addend, name), part in zip(rows, helpers, strict=True):
    assert part in name and addend == -4 and kind == (9 if off == 496 else 4)
    mask.update(range(off, off+4))

    def dest(code, start):
        return start + off + 4 + struct.unpack_from('<i', code, off)[0]

    local = dest(linked, address)
    if part not in ('_Unwind_Resume', 'panic_in_cleanup'):
        assert any(s['st_value'] == local and part in s.name for s in symbols)
    print(f'+{off:x} type={kind} addend={addend}', name, 'linked/node field and destination',
          linked[off:off+4].hex(), hex(local), target[off:off+4].hex(), hex(dest(target, TOUCH)))
assert len(mask) == 32
for label, sample in [('object', raw), ('linked', linked)]:
    diff = {j for j in range(500) if sample[j] != target[j]}
    assert diff <= mask
    print(label, 'raw differences', len(diff), '/500 outside relocation fields', len(diff-mask), '/468')
