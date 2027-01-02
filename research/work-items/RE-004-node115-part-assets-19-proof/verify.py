"""Run at repository root. Read-only static comparison; never load node code."""
import hashlib
import json
import struct
from io import BytesIO
from pathlib import Path

from capstone import Cs, CS_ARCH_X86, CS_MODE_64
from elftools.elf.elffile import ELFFile

if not __debug__:
    raise RuntimeError("assertions required")


def only(seq):
    x, = seq
    return x


def digest(b):
    return hashlib.sha256(b).hexdigest()


def i32(b, n):
    return struct.unpack_from('<i', b, n)[0]


def linked(addr, n):
    for s in segments:
        k = addr - s['p_vaddr']
        if 0 <= k <= s['p_filesz'] - n:
            pos = s['p_offset'] + k
            return data[pos:pos+n]
    raise ValueError(addr)


def relocations(obj, section):
    rel = obj.get_section_by_name('.rela' + section.name)
    syms = obj.get_section(rel['sh_link'])
    for r in rel.iter_relocations():
        sym = syms.get_symbol(r['r_info_sym'])
        name = sym.name or obj.get_section(sym['st_shndx']).name
        yield r['r_offset'], r['r_info_type'], name, r['r_addend']


def row(file, start):
    rows = json.loads(Path('research', file).read_text())['windows']
    x = only(x for x in rows if x['start'] == start and x['target'] == 'node115')
    assert digest(linked(start, x['end']-start)) == x['target_body_sha256']
    return x


base = 0x41c57f0
data = Path('artifacts/node/115/hl-node').read_bytes()
assert digest(data) == 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
print('node115', digest(data))
elf = ELFFile(BytesIO(data))
segments = list(elf.iter_segments(type='PT_LOAD'))

objects = []
for path in sorted(Path('work/a19/x86_64-unknown-linux-gnu/release/deps').glob(
        'hl_wq115_bin-*.hl_wq115_l1-*.rcgu.o.rcgu.o')):
    obj = ELFFile(BytesIO(path.read_bytes()))
    for section in obj.iter_sections():
        if section.name.startswith('.text.') and 'wire_qty_to_string' in section.name:
            objects.append((obj, section))
obj, section = only(objects)
raw = section.data()
assert len(raw) == 915

print(section.name, digest(raw), raw.hex())

cs = Cs(CS_ARCH_X86, CS_MODE_64)
cs.detail = True
ins = list(cs.disasm(raw, base))
assert sum(i.size for i in ins) == len(raw)
by_pc = {i.address: i for i in ins}
for i in ins:
    if i.mnemonic.startswith('j'):
        assert i.operands[0].imm in by_pc
assert by_pc[base+14].mnemonic == 'js'
negative = by_pc[base+14].operands[0].imm
print('instructions', len(ins), 'js', hex(negative))

# Derive GOT addresses from separately registered functions, before reading
# the measured call operands. Require a unique RELATIVE in .got per helper.
got = elf.get_section_by_name('.got')
rel = {p: a for p, t, a in struct.iter_unpack('<QQq', elf.get_section_by_name(
    '.rela.dyn').data()) if t == 8}
helpers = {}
for entry, shard in [(0x5c449c0, 'p20-decimal-display'),
                     (0x1680c30, 'rust-core-01'), (0x635de30, 'native-libraries-02')]:
    helper = row('byte-windows/dep-' + shard + '.json', entry)
    slot = only(p for p, value in rel.items() if value == entry and
                got['sh_addr'] <= p < got['sh_addr'] + got['sh_size'])
    helpers[helper['label'].split()[-1]] = slot
    print(helper['id'], helper['label'].split()[-1], hex(slot), '->', hex(entry), helper['target_body_sha256'])

# JUMP_SLOT identifies the PLT destination independently of the caller.
dyn = elf.get_section_by_name('.dynsym')
jump = only(r['r_offset'] for r in elf.get_section_by_name('.rela.plt').iter_relocations()
            if r['r_info_type'] == 7 and dyn.get_symbol(r['r_info_sym']).name == '_Unwind_Resume')
plt = elf.get_section_by_name('.plt')
resume = only(p for p in range(plt['sh_addr'], plt['sh_addr']+plt['sh_size'], 16)
              if linked(p, 2) == b'\xff\x25' and p+6+i32(linked(p, 6), 2) == jump)
print('JUMP_SLOT', hex(jump), 'PLT', hex(resume))

# Match file and coordinates from the actual compiler Location relocation.
ro = elf.get_section_by_name('.rodata')
rr = elf.get_section_by_name('.data.rel.ro')
blob = rr.data()
predictions = []
open_checks = []
fields = set()
calls = []
for off, kind, name, add in relocations(obj, section):
    assert add == -4 and raw[off:off+4] == bytes(4)
    pc = base + off
    i = only(i for i in ins if i.address+i.size == pc+4)
    assert (i.disp_size == 4 or i.imm_size == 4)
    fields.update(range(off, off+4))
    dest = None
    note = ''
    if kind == 9:
        dest = only(slot for prefix, slot in helpers.items() if name.startswith(prefix))
    elif kind == 4:
        assert name == '_Unwind_Resume'
        dest = resume
    else:
        assert kind == 2
        sec = obj.get_section_by_name(name)
        b = sec.data()
        if len(b) == 24:
            origin, typ, strings, index = only(relocations(obj, sec))
            assert (origin, typ) == (0, 1)
            length, line, col = struct.unpack_from('<QII', b, 8)
            file = obj.get_section_by_name(strings).data()[index:index+length]
            suffix = file.split(b'/library/')[-1]
            candidates = []
            for p in range(0, len(blob)-23, 8):
                if blob[p+16:p+24] != b[16:]:
                    continue
                addr = rr['sh_addr'] + p
                n = struct.unpack_from('<Q', blob, p+8)[0]
                if addr in rel and 0 < n < 4096 and linked(rel[addr], n).endswith(suffix):
                    candidates.append(addr)
            note = f'{suffix.decode()}:{line}:{col} copies={len(candidates)}'
            if file == b'l1/src/wire_qty.rs':
                dest = only(candidates)
                assert linked(dest+8, 16) == b[8:] and linked(rel[dest], length) == file
            else:
                open_checks.append((off, candidates, None))
        elif name.startswith('.rodata'):
            note = f'message copies={ro.data().count(b)}'
            open_checks.append((off, None, b))
        else:
            note = 'vtable unresolved'
    if i.mnemonic == 'call':
        calls.append(i.address)
    if dest is not None:
        predictions.append((off, dest + add - pc))
    print(hex(i.address), i.mnemonic, f'+{off:x}', kind, name, add,
          'predicted '+hex(dest) if dest else 'open', *([note] if note else []))


def check_fields(body):
    for off, value in predictions:
        assert i32(body, off) == value, hex(off)


main = row('byte-windows.json', base)
assert digest(raw) == main['source']['body_sha256'] and main['end'] == base + len(raw)
target = linked(base, len(raw))
check_fields(target)
for off, candidates, msg in open_checks:
    addr = base + off + 4 + i32(target, off)
    if msg:
        assert linked(addr, len(msg)) == msg
    else:
        assert addr in candidates
diff = {j for j, (a, b) in enumerate(zip(raw, target)) if a != b}
covered = {j for off, _ in predictions for j in range(off, off+4)}
assert diff == fields and len(diff) == 48 and len(covered) == 24
assert calls == [i.address for i in ins if i.mnemonic == 'call']
print('raw', len(raw)-len(diff), 'predicted', len(covered), 'remaining', len(diff-covered))


# Locate the FDE via the actual binary search table. Independently locate
# the exception table via the complete compiler record, including alignment.
hdr = elf.get_section_by_name('.eh_frame_hdr')
h = hdr.data()
ha = hdr['sh_addr']
assert h[:4] == bytes.fromhex('011b033b')
assert len(h) == 12 + 8*i32(h, 8)
fde = only(ha+y for x, y in struct.iter_unpack('<ii', h[12:]) if ha+x == base)
eh = obj.get_section_by_name('.eh_frame')
refs = list(relocations(obj, eh))
start = only(off for off, t, sym, a in refs if (t, sym, a) == (2, section.name, 0)) - 8
ls = obj.get_section_by_name('.gcc_except_table' + section.name[5:])
assert (start+17, 2, ls.name, 0) in refs
table = ls.data()
gcc = elf.get_section_by_name('.gcc_except_table')
assert gcc.data().count(table) == 1
lsda = gcc['sh_addr'] + gcc.data().index(table)
frame = eh.data()[start:start+4+i32(eh.data(), start)]
native = linked(fde, 4+i32(linked(fde, 4), 0))
cie = fde+4-i32(native, 4)
source_cie = start+4-i32(frame, 4)
assert (source_cie+19, 2, 'DW.ref.rust_eh_personality', 0) in refs
c = eh.data()[source_cie:source_cie+32]
nc = linked(cie, 32)
assert c[:19] == nc[:19] and c[23:] == nc[23:]
assert c[9:14] == b'zPLR\0' and c[23:25] == b'\x1b\x1b'
assert len(frame) == 68 and len(native) == 64 and frame[64:] == bytes(4)
assert frame[12:17] == native[12:17] == struct.pack('<IB', len(raw), 4)
assert frame[21:64] == native[21:]
print('compiler CIE', c.hex(), 'FDE', frame.hex(), 'LSDA', table.hex())
print('target CIE', hex(cie), nc.hex(), 'FDE', hex(fde), native.hex(), 'unique LSDA', hex(lsda))
print('R_X86_64_PC32', [r for r in refs if r[0] >= source_cie])


def verify_frame(record):
    assert fde+8+i32(record, 8) == base
    assert fde+17+i32(record, 17) == lsda


verify_frame(native)

assert table[:4] == bytes.fromhex('ffff010b') and len(table) == 16



def uleb(stream):
    total = shift = 0
    while True:
        chunk = stream.read(1)
        if not chunk:
            raise ValueError("truncated uleb")
        byte = chunk[0]
        total |= (byte & 127) << shift
        if byte < 128:
            return total
        shift += 7


def decode_ranges(record):
    stream = BytesIO(record[4:15])
    ranges = []
    while stream.tell() < 11:
        offset, size, pad, action = (uleb(stream) for _ in range(4))
        assert action == 0
        ranges.append((base+offset, base+offset+size, base+pad if pad else None))
    assert by_pc[display-10].op_str == "rdi, [rsp + 0x20]"
    assert ranges == [(display-10, fmt_fail+by_pc[fmt_fail].size, landing),
                      (fmt_fail+by_pc[fmt_fail].size, main['end'], None)]
    return ranges


display, fmt_fail, int_fail, free, unwind = calls
landing = int_fail + by_pc[int_fail].size
ranges = decode_ranges(linked(lsda, len(table)))
print('LSDA', [[hex(v) if v else '-' for v in r] for r in ranges])
linked_ins = list(cs.disasm(target, base))
assert [(i.address, i.mnemonic) for i in linked_ins] == [(i.address, i.mnemonic) for i in ins]
for i in linked_ins:
    if i.address >= display-10 or i.address in (base+11, base+14):
        print(hex(i.address), i.mnemonic, *([i.op_str] if i.op_str else []))
assert by_pc[base+11].op_str == 'rsi, rsi' and negative == ranges[1][0]+2
assert [i.mnemonic for i in ins if i.address >= negative][:4] == ['lea']*4
skip = only(i for i in ins if landing <= i.address < free and i.mnemonic == 'je')
assert skip.operands[0].imm == free + by_pc[free].size < unwind


def reject(check, value, off):
    corrupted = bytearray(value)
    corrupted[off] ^= 1
    try:
        check(corrupted)
    except AssertionError:
        return
    raise ValueError('accepted mutation', off)


for off, _ in predictions:
    reject(check_fields, target, off)
for off in (8, 17):
    reject(verify_frame, native, off)
reject(decode_ranges, table, 7)
print('rejected 6 text operand flips, 2 FDE pointer flips and 1 LSDA landing offset flip')
