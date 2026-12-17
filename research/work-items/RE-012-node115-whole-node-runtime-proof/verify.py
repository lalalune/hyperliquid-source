"""Static RE-012 startup comparison. Run from the checkout root."""
import hashlib
import io
import struct
import subprocess
import sys
import tempfile
from pathlib import Path

import capstone as cs
import elftools
from elftools.elf.elffile import ELFFile

sys.path.insert(0, 'tools')
from fde_extents import eh_frame_records

HERE = Path(__file__).resolve().parent
SHA = 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
C_MAIN, NODE, DISPATCH, POLL = 0x2cef8f0, 0x2cd8370, 0x2ae1690, 0x2ae41e0
TABLE, ONCE, SHARED, SHORT = 0x6440b48, 0x292e230, 0x292c5c0, 0x2c7bb70
GOT, RT = 0x64e6c30, 0x5c99970


def require(ok, what):
    if not ok:
        raise ValueError(what)


def check_equal(actual, expected, name):
    require(actual == expected, name)


def reject(data, pos, expected, label):
    bad = bytearray(data)
    bad[pos] ^= 1
    try:
        check_equal(bad, expected, label)
    except ValueError:
        print('rejected', label, hex(pos))
        return
    raise ValueError('accepted corruption')


raw = Path('artifacts/node/115/hl-node').read_bytes()
require(hashlib.sha256(raw).hexdigest() == SHA, 'artifact')
print('RE-012 #3927', SHA, 'capstone', cs.__version__, 'pyelftools', elftools.__version__)
elf = ELFFile(io.BytesIO(raw))
ends = {f['start']: f['end'] for f in eh_frame_records(raw)[1]}
segments = [s for s in elf.iter_segments() if s['p_type'] == 'PT_LOAD']


def read(va, size):
    seg, = [s for s in segments if 0 <= va-s['p_vaddr'] <= s['p_filesz']-size]
    i = va-seg['p_vaddr']+seg['p_offset']
    return raw[i:i+size]


md = cs.Cs(cs.CS_ARCH_X86, cs.CS_MODE_64)
md.detail = True


def decode(start, end=None):
    stop = end or ends[start]
    require(stop <= ends[start], 'outside unwind range')
    ins = list(md.disasm(read(start, stop-start), start))
    require(ins[-1].address + ins[-1].size == stop, 'decode')
    return {i.address: i for i in ins}


def rip(i):
    op = i.operands[-1]
    require(op.type == cs.x86.X86_OP_MEM and op.mem.base == cs.x86.X86_REG_RIP, 'rip')
    return i.address+i.size+op.mem.disp


def sequence(code, start, expected):
    for text in expected:
        i = code[start]
        check_equal(i.mnemonic+' '+i.op_str, text, hex(start)+' '+i.mnemonic+' '+i.op_str)
        start += i.size


dyn = elf.get_section_by_name('.dynsym')
rel = {}
for a, info, add in struct.iter_unpack('<QQq', elf.get_section_by_name('.rela.dyn').data()):
    if TABLE <= a < TABLE+48 or a in (GOT, 0x64df458, 0x64df508):
        require(a not in rel, 'duplicate relocation')
        rel[a] = (info & 0xffffffff, dyn.get_symbol(info >> 32).name, add)
require(elf['e_entry'] == 0x1419300, 'entry')
stub = decode(elf['e_entry'])
require(stub[0x1419318].op_str.startswith('rdi,') and rip(stub[0x1419318]) == C_MAIN
        and rip(stub[0x141931f]) == 0x64df458, 'libc argument')
require(rel[0x64df458] == (6, '__libc_start_main', 0)
        and rel[0x64df508] == (6, 'memcpy', 0)
        and rel[GOT] == (8, '', RT), 'GOT bindings')
runtime = decode(RT)
sequence(runtime, 0x5c999c5, ['mov qword ptr [rbp - 0x60], rdi',
                              'mov qword ptr [rbp - 0x68], rsi'])
sequence(runtime, 0x5c99e19, ['mov rdi, qword ptr [rbp - 0x60]',
                              'mov rax, qword ptr [rbp - 0x68]', 'call qword ptr [rax + 0x28]'])

def reaches(code, start, end):
    pending = [start]
    seen = set()
    while pending:
        a = pending.pop()
        if a == end:
            return True
        if a in seen or a not in code:
            continue
        seen.add(a)
        i = code[a]
        if i.group(cs.CS_GRP_JUMP) and i.operands[0].type == cs.x86.X86_OP_IMM:
            pending.append(i.operands[0].imm)
        if i.mnemonic not in ('jmp', 'ret', 'ud2', 'int3'):
            pending.append(a+i.size)
    return False


require(reaches(runtime, RT, 0x5c999c5) and reaches(runtime, 0x5c999c5, 0x5c99e19),
        'runtime callback CFG')

# Follow one normal CFG path through the dispatcher, requiring all four copies.
code = decode(DISPATCH)
pc = DISPATCH
route = []
while pc != 0x2ae1a47:
    require(pc not in route, 'cycle')
    route.append(pc)
    i = code[pc]
    if pc in (0x2ae1789, 0x2ae185d, 0x2ae19ef) or i.mnemonic == 'jmp':
        require(i.group(cs.CS_GRP_JUMP), 'branch')
        pc = i.operands[0].imm
    else:
        require(i.mnemonic not in ('ret', 'ud2'), 'terminated')
        pc += i.size
sequence(code, 0x2ae16bf, ['mov qword ptr [rsp + 0x18], rdi'])
copies = [a for a in route if code[a].mnemonic == 'call' and
          code[a].op_str.startswith('qword ptr [rip') and rip(code[a]) == 0x64df508]
check_equal(copies, [0x2ae1768, 0x2ae18f1, 0x2ae194c, 0x2ae19cc], 'memcpy path')
for a, dest in zip(copies, (0x86e8, 0x2e68, 0x220, 0x5aa8)):
    prefix = route[:route.index(a)]
    setup = [f'lea rdi, [rsp + {dest:#x}]', 'mov edx, 0x2c40']
    if a == copies[-1]:
        setup = ['lea r12, [rsp + 0x5aa8]', 'mov edx, 0x2c40', 'mov rdi, r12']
    setup.append('mov rsi, qword ptr [rsp + 0x18]')
    sequence(code, prefix[-len(setup)], setup)
sequence(code, 0x2ae1a41, ['mov rdi, r12', 'mov rsi, r13', f'call {POLL:#x}'])
poll = decode(POLL, 0x2ae420b)
sequence(poll, 0x2ae41f4, ['movzx eax, byte ptr [rdi + 0x21a]'])
sequence(poll, 0x2ae4202, ['movsxd rax, dword ptr [rcx + rax*4]', 'add rax, rcx', 'jmp rax'])
base = rip(poll[0x2ae41fb])
require(base == 0x6040e4 and base+struct.unpack('<i', read(base, 4))[0] == 0x2ae420b, 'resume zero')
print('dispatcher', hex(DISPATCH), 'memcpy(0x2c40)', *map(hex, copies),
      'poll', hex(POLL), '+0x21a=0 -> 0x2ae420b')

rustc = ['rustc', '+1.95.0']
print(subprocess.check_output(rustc+['-V'], text=True).strip())
with tempfile.TemporaryDirectory(dir='work') as temp:
    out = Path(temp)/'entry.o'
    subprocess.run(rustc+['-O', '--emit=obj', '-o', out, HERE/'entry.rs'], check=True)
    obj = ELFFile(io.BytesIO(out.read_bytes()))

# Assign roles independently of identical shim opcodes.
locations = {
    '.text.main': C_MAIN, '5entry4main': NODE, '5entry8dispatch': DISPATCH,
    'vtable.shim': ONCE, 'lang_start28': SHARED, '__rust_begin_short_backtrace': SHORT,
    '.data.rel.ro.': TABLE,
}
sections = {}
for token, va in locations.items():
    idx, = [k for k, s in enumerate(obj.iter_sections())
            if s.name.startswith(('.text.', '.data.rel.ro.')) and token in s.name]
    sections[idx] = va


def placed(idx, addr):
    section = obj.get_section(idx)
    data = bytearray(section.data())
    rs = obj.get_section_by_name('.rela'+section.name)
    slots = []
    for r in rs.iter_relocations() if rs else ():
        s = obj.get_section(rs['sh_link']).get_symbol(r['r_info_sym'])
        off, kind, add = r['r_offset'], r['r_info_type'], r['r_addend']
        if kind == 9:
            require(s['st_shndx'] == 'SHN_UNDEF' and '19lang_start_internal' in s.name, 'extern')
            target = GOT
        else:
            target = sections[s['st_shndx']] + s['st_value']
        slots.append((off, kind, target))
        if addr == TABLE:
            require(kind == 1 and add == 0, 'absolute method')
            struct.pack_into('<Q', data, off, target)
        else:
            require(kind in (2, 4, 9) and add == -4, 'rel32')
            struct.pack_into('<i', data, off, target+add-addr-off)
    return bytes(data), slots


for idx, va in sections.items():
    if va == DISPATCH:
        continue
    rebuilt, slots = placed(idx, va)
    if va == TABLE:
        actual = bytearray(read(TABLE, 48))
        for loc, (kind, sym, add) in rel.items():
            if TABLE <= loc < TABLE+48:
                require(kind == 8 and not sym, 'relative method')
                struct.pack_into('<Q', actual, loc-TABLE, add)
        require(slots == [(24, 1, ONCE), (32, 1, SHARED), (40, 1, SHARED)], 'method roles')
        reject(actual, 40, rebuilt, 'corrupt resolved Fn slot')
    else:
        actual = read(va, ends[va]-va)
        body = list(decode(va).values())
        require(body[-1].mnemonic == 'ret' and all(not i.group(cs.CS_GRP_JUMP)
                for i in body), 'linear wrapper')
        if va == SHORT:
            sequence(decode(SHORT), SHORT+1, ['call rdi'])
        if va in (ONCE, SHARED):
            sequence(decode(va), va+1, ['mov rdi, qword ptr [rdi]', f'call {SHORT:#x}'])
        if va == NODE:
            reject(actual, 0x33, rebuilt, 'corrupt dispatcher rel32')
            reject(actual, 0x2c, rebuilt, 'corrupt resume tag')
    check_equal(actual, rebuilt, hex(va))
    print(hex(va), len(rebuilt), "equal", rebuilt.hex(),
          *(f"+{off:#x}/type{kind}->{t:#x}" for off, kind, t in slots))

# Optional moving baseline, separate from the digest-bound replay.
if '--scope' in sys.argv:
    import csv
    import json
    from collections import Counter

    catalogue = json.loads(Path('research/catalogue/byte-coverage.json').read_bytes())
    by_start = {w['start']: w for w in catalogue['windows']}
    mismatches = {w['start'] for w in catalogue['extent_mismatches']}
    with (HERE.parent/'RE-012-node115-node-runtime-mapped-inventory/inventory.tsv').open() as f:
        rows = {int(r['start_va'], 16): int(r['end_va'], 16)
                for r in csv.DictReader(f, delimiter='\t')}
    counts = Counter()
    for a, end in rows.items():
        require(ends[a] == end, 'mapped unwind end')
        if a in mismatches:
            counts['extent mismatch'] += 1
        elif a not in by_start:
            counts['no start'] += 1
        else:
            w = by_start[a]
            require(w['end'] == end, 'catalogue end')
            if w['component'] != 'node-runtime':
                counts['other component'] += 1
            elif w.get('dependency'):
                counts['dependency'] += 1
            else:
                counts['implementation'] += 1
    print('historical map vs catalogue', len(rows), dict(counts))
    for a in (C_MAIN, ONCE, SHARED, SHORT, NODE, RT, DISPATCH, POLL):
        print(hex(a), 'mapped', a in rows, by_start.get(a, {}).get('id', 'unregistered'))
