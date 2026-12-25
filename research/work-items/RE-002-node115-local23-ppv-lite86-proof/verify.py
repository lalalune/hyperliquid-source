"""Offline RE-002 #3929. Run from the checkout root."""
import io
import re
import struct
from hashlib import sha256
from pathlib import Path

from capstone import Cs, CS_ARCH_X86, CS_MODE_64
from elftools.dwarf.callframe import CallFrameInfo
from elftools.dwarf.structs import DWARFStructs
from elftools.elf.elffile import ELFFile


def check(condition, label):
    if not condition:
        raise ValueError(label)


def pin(data, expected):
    check(sha256(data).hexdigest() == expected, expected)
    return data


node = 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
file = open('artifacts/node/115/hl-node', 'rb')
pin(file.read(), node)
print('node115', node)
file.seek(0)
elf = ELFFile(file)
vendor = Path('src/net-utils/vendor')
macro = pin((vendor/'ppv-lite86-0.2.21/src/x86_64/mod.rs').read_bytes(),
            '89827a9d6a310adf8825961df92e1476c4da5012ee46961f26c6bc498065cf27')
guts = pin((vendor/'rand_chacha-0.3.1/src/guts.rs').read_bytes(),
           '898fd129897fb44d15053044227307ee2bf416970adb8e63b4f5eabb7431aa1e')
check(b'dispatch!(m, Mach, {\n    fn refill_wide(' in guts, 'consumer')
features = re.findall(r'is_x86_feature_detected!\("([^"]+)"\)',
                      macro.decode().split('macro_rules! dispatch {')[1].split('#[cfg(not')[0])
check(features == ['avx2', 'avx', 'sse4.1', 'ssse3', 'sse2'], 'macro order')

base = 0x5bba800
eh = elf.get_section_by_name('.eh_frame')
ehva = eh['sh_addr']
raw = eh.data()
hdr = elf.get_section_by_name('.eh_frame_hdr')
h = hdr.data()
hv = hdr['sh_addr']
check(h[:4].hex() == '011b033b', 'header encoding')
delta, count = struct.unpack_from('<iI', h, 4)
check(hv + 4 + delta == ehva and len(h) == 12 + 8*count, 'header size')
index = {(hv+pc, hv+ptr) for pc, ptr in struct.iter_unpack('<ii', h[12:])}


def frames(data):
    return CallFrameInfo(io.BytesIO(data), len(data), ehva,
                         DWARFStructs(True, 32, 8), for_eh_frame=True)


def frame(reader, address, start, size):
    check((start, address) in index, 'header mapping')
    f = reader._parse_entry_at(address - ehva)
    check((f['initial_location'], f['address_range']) == (start, size), 'FDE')
    return f.get_decoded().table


def code(start, size):
    file.seek(next(elf.address_offsets(start, size)))
    return file.read(size)


def decode(start, data):
    decoder = Cs(CS_ARCH_X86, CS_MODE_64)
    decoder.detail = True
    ins = list(decoder.disasm(data, start))
    check(sum(i.size for i in ins) == len(data), 'decode')
    return {i.address: i for i in ins}


reader = frames(raw)
rows = frame(reader, 0xfd7aa8, base, 2096)
caller = frame(reader, 0x13aa1cc, 0x5a70e20, 269)
helper = frame(reader, 0xfe3804, 0x5cadd50, 1674)
body = pin(code(base, 2096), '22a8929e34ff5d1e13f8829269ad2d630b597b9c34981312fddbc163866be0e0')
ref = Path('research/work-items/RE-002-node115-vendor-census/bodies.bin')
source = pin(ref.read_bytes()[72019:72019+2096],
             'cf373b0d4f0490a83e7a402cf9e4578a626351de26e8ccc326043cf1f86f459e')
diff = [i for i in range(len(body)) if source[i] != body[i]]
fields = [0x5bba810, 0x5bba929, 0x5bbae01, 0x5bbae26, 0x5bbaf70, 0x5bbaf93,
          0x5bbafa1, 0x5bbafc6, 0x5bbafd4, 0x5bbaff9, 0x5bbb007, 0x5bbb02c]
normalized = bytearray(body)
for va in fields:
    normalized[va-base:va-base+4] = bytes(4)
check(normalized == source, 'reference comparison')
print('target', sha256(body).hexdigest(), 'reference', sha256(source).hexdigest())
print('raw differing offsets', len(diff), *(hex(i) for i in diff))
bindings = {a: v for a, t, v in struct.iter_unpack('<QQq', elf.get_section_by_name('.rela.dyn').data())
            if t == 8}
ins = decode(base, body)
draw = decode(0x5a70e20, code(0x5a70e20, 269))


def got(i, slot, dest):
    check(i.address + i.size + int.from_bytes(i.bytes[-4:], 'little', signed=True)
          == slot and bindings[slot] == dest, 'GOT')


def seq(mapping, pc, expected):
    for item in expected:
        i = mapping[pc]
        check((i.mnemonic + ' ' + i.op_str).rstrip() == item, hex(pc))
        pc += i.size
    return pc


def cfa(table, pc, offset, saved):
    row = next(r for r in reversed(table) if r['pc'] <= pc)
    check((row['cfa'].reg, row['cfa'].offset) == (7, offset), 'CFA ' + hex(pc))
    for reg, pos in {16: -8, **saved}.items():
        check((row[reg].type, row[reg].arg) == ('OFFSET', pos), 'save rule')


seq(draw, 0x5a70e20, ['push r14', 'push rbx', 'push rax'])
seq(draw, 0x5a70e60, ['lea rax, [r14 + 0x10]', 'lea rdi, [r14 + 0x120]'])
seq(draw, 0x5a70e95, ['mov esi, 6', 'mov rdx, rax'])
check(draw[0x5a70e9d].bytes[:2] == b'\xff\x15', 'draw call')
for pc, i in draw.items():
    if 0x5a70e6b <= pc < 0x5a70e9d:
        written = {i.reg_name(r) for r in i.regs_access()[1]}
        check(not written.intersection({'rax', 'eax', 'rdi', 'edi', 'rsp', 'esp'})
              and i.mnemonic != 'call', 'draw fallthrough')
got(draw[0x5a70e9d], 0x64e0980, base)
cfa(caller, 0x5a70e9d, 32, {3: -24, 14: -16})
cfa(helper, 0x5cadd50, 8, {})
print('draw 0x5a70e9d -> 0x64e0980 -> 0x5bba800 CFA=rsp+32')
seq(ins, base, ['push rbp', 'push r15', 'push r14', 'push rbx', 'sub rsp, 0xa8'])
got(ins[0x5bba80d], 0x64dfa60, 0x6500098)
saved = {3: -40, 14: -32, 15: -24, 6: -16}
expected = [(base + n, d) for n, d in zip([0, 1, 3, 5, 6, 13], [8, 16, 24, 32, 40, 208])]


def epilogue(pc):
    end = seq(ins, pc, ['add rsp, 0xa8', 'pop rbx', 'pop r14', 'pop r15', 'pop rbp'])
    expected.extend((pc+n, d) for n, d in zip([7, 8, 10, 12, 13], [40, 32, 24, 16, 8]))
    return end


check(ins[epilogue(0x5bbaf58)].mnemonic == 'ret', 'baseline')
print('sse2 inline 0x5bba86e ret 0x5bbaf65')
sites = [
    (0x5bba814, 0x5bbaf66, 0x5bbb630, 0xfd7b4c, 868),
    (0x5bba829, 0x5bbaf97, 0x5bbb030, 0xfd7b30, 1530),
    (0x5bba840, 0x5bbafca, 0x5bb9a60, 0xfd7a70, 1722),
    (0x5bba857, 0x5bbaffd, 0x5bba120, 0xfd7a8c, 1758),
]
for k, (hot, cold, dest, fde, size) in enumerate(sites):
    expected.append((cold, 208))
    state, out = ('r15', 'r14') if k < 3 else ('r14', 'rbx')
    call = seq(ins, cold, [f'mov {out}, rdx', f'mov {state}, rdi', 'mov ebp, esi'])
    check(ins[call].bytes[:2] == b'\xff\x15', 'refresh call')
    got(ins[call], 0x64dfa68, 0x5cadd50)
    cfa(rows, call, 208, saved)
    cfa(rows, call+6, 208, saved)
    test = ['test ax, ax', 'test eax, 0x4000', 'test eax, 0x400', 'test eax, 0x200'][k]
    nxt = sites[k+1][0] if k < 3 else 0x5bba86e
    exit_pc = seq(ins, call+6, ['mov esi, ebp', f'mov rdi, {state}', f'mov rdx, {out}',
                               test, ('jns ' if not k else 'je ') + hex(nxt)])
    check(seq(ins, hot, ['mov rax, qword ptr [rbx]', 'test rax, rax', 'je '+hex(cold),
                         test, ('js ' if not k else 'jne ') + hex(exit_pc)]) == nxt, 'join')
    tail = epilogue(exit_pc)
    seq(ins, tail, ['jmp '+hex(dest)])
    cfa(frame(reader, fde, dest, size), dest, 8, {})
    print(features[k], hex(cold), hex(call), ins[call].bytes.hex(), state, 'ebp', out,
          hex(tail), '->', hex(dest), 'FDE', hex(fde))


def validate(table):
    check([r['pc'] for r in table] == [pc for pc, _ in expected], 'row locations')
    for pc, depth in expected:
        cfa(table, pc, depth, saved if depth == 208 else {})


validate(rows)
print('FDE 0xfd7aa8 rows', len(rows), 'refresh CFA=208 tails=8 helper-entry to draw CFA=248')
bad = bytearray(raw)
start = 0xfd7aa8 - ehva
pos = bad.rindex(b'\x0e\xd0\x01', start, start+136) + 1
bad[pos] ^= 8
try:
    validate(frame(frames(bad), 0xfd7aa8, base, 2096))
except ValueError as error:
    check(str(error) == 'CFA 0x5bbaffd', 'unexpected rejection')
    print('control', hex(ehva+pos), 'd0->d8 rejected', error)
else:
    raise ValueError('accepted corrupt CFI')
