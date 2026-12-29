"""Offline replay from repository root. No target execution."""
import hashlib
import io
import json
from pathlib import Path
import subprocess
import tempfile

import capstone as cs
import elftools
from elftools.dwarf.callframe import CallFrameInfo
from elftools.elf.elffile import ELFFile

if not __debug__:
    raise RuntimeError("assertions required")
packet = Path(__file__).parent
sha = 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
node = Path('artifacts/node/115/hl-node')
assert hashlib.sha256(node.read_bytes()).hexdigest() == sha
print('node115', sha, 'capstone', cs.__version__, 'pyelftools', elftools.__version__)
elf = ELFFile(node.open('rb'))
sec = elf.get_section_by_name
needed = [t.needed for t in sec('.dynamic').iter_tags('DT_NEEDED')]
lib = 'libc.so.6'
assert needed.count(lib) == 1
syms = sec('.dynsym')
idx, = (i for i, sym in enumerate(syms.iter_symbols()) if sym.name == 'close')
assert syms.get_symbol(idx)['st_shndx'] == 'SHN_UNDEF'
version = sec('.gnu.version').get_symbol(idx)['ndx']
versions = {v['vna_other']: (file.name, v.name)
            for file, aux in sec('.gnu.version_r').iter_versions() for v in aux}
assert versions[version] == (lib, 'GLIBC_2.2.5')
highest = max(tuple(map(int, v[6:].split('.'))) for f, v in versions.values()
              if f == lib and v.startswith('GLIBC_') and v[6].isdigit())
assert highest == (2, 39)
print('NEEDED', lib, 'max GLIBC', highest, 'close dynsym', idx, 'verneed', version, versions[version])


def slot(section, kind):
    r, = [r for r in sec(section).iter_relocations() if r['r_info_sym'] == idx]
    assert r['r_info_type'] == kind and r['r_addend'] == 0
    return r['r_offset']


got = slot('.rela.dyn', 6)
plt = slot('.rela.plt', 7)
assert got != plt
print('close GLOB_DAT', hex(got), 'JUMP_SLOT', hex(plt))
dwarf = elf.get_dwarf_info()
eh = dwarf.eh_frame_sec
frames = CallFrameInfo(eh.stream, eh.size, eh.address, dwarf.structs, for_eh_frame=True)
md = cs.Cs(cs.CS_ARCH_X86, cs.CS_MODE_64)
md.detail = True


def function(frame, start, size):
    entry = frames._parse_entry_at(frame - eh.address)
    assert (entry['initial_location'], entry['address_range']) == (start, size)
    elf.stream.seek(next(elf.address_offsets(start, size)))
    data = elf.stream.read(size)
    code = {i.address: i for i in md.disasm(data, start)}
    assert sum(i.size for i in code.values()) == size
    for i in code.values():
        if i.group(cs.CS_GRP_JUMP) and i.operands[0].type == cs.CS_OP_IMM:
            assert i.operands[0].imm in code
    print('FDE', hex(frame), hex(start), size, 'instructions', len(code))
    return entry, data, code


base = 0x1535fd0
caller, _, ins = function(0x104e31c, base, 1614)
child, target, drop = function(0xcb4c3c, 0x15382f0, 63)
assert child.lsda_pointer is None
lsda = caller.lsda_pointer
assert lsda == 0x178828
elf.stream.seek(next(elf.address_offsets(lsda, 112)))
table = elf.stream.read(112)


def cleanup(raw):
    stream = io.BytesIO(raw)

    def uleb():
        result = 0
        for shift in range(0, 64, 7):
            b = stream.read(1)[0]
            result |= (b & 127) << shift
            if b < 128:
                return result
        raise ValueError('uleb overflow')

    assert stream.read(2) == b'\xff\x9b'
    uleb()  # type table offset
    assert stream.read(1) == b'\x01'
    end = uleb() + stream.tell()
    rows = []
    while stream.tell() < end:
        off, length, pad, action = (uleb() for _ in range(4))
        if off <= 0x15362fa - base < off + length:
            rows.append((base + off, base + off + length, base + pad, action))
    assert stream.tell() == end
    assert rows == [(0x15362f0, 0x1536319, 0x1536538, 0)], 'wait cleanup'
    return rows[0]


lo, hi, landing, action = cleanup(table)
print('LSDA', hex(lsda), 'protected', hex(lo), hex(hi), 'pad', hex(landing), 'action', action)
bad = bytearray(table)
bad[table.index(bytes.fromhex('a00629e80a00')) + 3] ^= 1
try:
    cleanup(bad)
except AssertionError as exc:
    assert str(exc) == 'wait cleanup'
    print('control: corrupt LSDA landing +1 rejected')
else:
    raise AssertionError('accepted corrupt landing')


def check(pc, name, operands):
    i = ins[pc]
    assert (i.mnemonic, i.op_str) == (name, operands), (hex(pc), i.mnemonic, i.op_str)
    return pc + i.size


def close(i):
    assert i.mnemonic in ('call', 'jmp')
    op = i.operands[0]
    assert op.type == cs.CS_OP_MEM and op.mem.base == cs.x86.X86_REG_RIP
    assert i.address + i.size + op.mem.disp == got


pc = check(lo, 'lea', 'rdi, [rsp + 0x20]')
pc = check(pc, 'lea', 'rsi, [rsp + 0x54]')
pc = check(pc, 'call', '0x5c94a80')
pc = check(pc, 'cmp', 'byte ptr [rsp + 0x20], 0')
pc = check(pc, 'je', '0x15363b6')
pc = check(pc, 'mov', 'rsi, qword ptr [rsp + 0x28]')
pc = check(pc, 'lea', 'rdi, [rsp + 0x48]')
assert check(pc, 'call', '0x15366a0') == hi
pc = check(landing, 'mov', 'rbx, rax')
pc = check(pc, 'lea', 'rdi, [rsp + 0x54]')
pc = check(pc, 'call', hex(child['initial_location']))
check(pc, 'jmp', '0x1536594')
print('wait 0x5c94a80 and 0x15366a0 share pad -> 0x1536540 child(rsp+0x54) -> 0x1536594')
for pc in (check(hi, 'mov', 'r14, rax'), check(0x15363b6, 'mov', 'ebx, dword ptr [rsp + 0x24]')):
    sites = []
    for offset in (12, 16, 20, 24):
        pc = check(pc, 'mov', f'edi, dword ptr [rsp + {0x54+offset:#x}]')
        pc = check(pc, 'cmp', 'edi, -1')
        pc = check(pc, 'je', hex(pc + 8))
        close(ins[pc])
        assert ins[pc].mnemonic == 'call' and ins[pc].size == 6
        sites.append(hex(pc))
        pc += 6
    print('inline +12/16/20/24 skip -1 close', *sites)

with tempfile.TemporaryDirectory(dir='work') as tmp:
    obj, script, so = [Path(tmp) / n for n in ('child.o', 'layout.ld', 'child.so')]
    rust = ['rustc', '+1.95.0']
    print(subprocess.check_output(rust + ['-V'], text=True).strip())
    print(subprocess.check_output(['ld', '--version'], text=True).splitlines()[0])
    subprocess.run(rust + ['--crate-type=lib', '--emit=obj', '-O', '--target',
                           'x86_64-unknown-linux-gnu', packet/'child.rs', '-o', obj], check=True)
    o = ELFFile(obj.open('rb'))
    raw = o.get_section_by_name('.text.child').data()
    print('object', raw.hex())
    rels = o.get_section_by_name('.rela.text.child')
    fields = []
    for r in rels.iter_relocations():
        assert o.get_section(rels['sh_link']).get_symbol(r['r_info_sym']).name == 'close'
        assert (r['r_info_type'], r['r_addend']) == (9, -4)
        fields.append(r['r_offset'])
    assert fields == [14, 28, 42, 57]
    print('R_X86_64_GOTPCREL close -4', fields)
    start = child['initial_location']
    def link(address):
        script.write_text(f'SECTIONS {{ .child {start:#x} : {{ *(.text.child) }} .got {address:#x} : {{ *(.got) }} }}', encoding="utf-8")
        subprocess.run(['ld', '-shared', '-T', script, obj, '-o', so], check=True)
        linked = ELFFile(so.open('rb'))
        return linked.get_section_by_name('.child').data()

    body = link(got)
    wrong = link(plt)
    mismatch = [i for i, (x, y) in enumerate(zip(wrong, target)) if x != y]
    assert all(any(pos <= i < pos+4 for i in mismatch) for pos in fields)
    print('control: JUMP_SLOT placement differences', mismatch)
    print('linked', body.hex())
    print('target', target.hex())
    diffs = [i for i, (a, b) in enumerate(zip(raw, target)) if a != b]
    assert len(raw) == len(target) and diffs == [x+j for x in fields for j in range(4)]
    assert body == target
    print('object differences', diffs, 'linked differences 0')
    for off, field in zip((12, 16, 20, 24), fields):
        i = drop[start + field - 2]
        close(i)
        assert i.mnemonic == ('jmp' if off == 24 else 'call')
        end = i.address
        if off == 24:
            end -= 1
            assert (drop[end].mnemonic, drop[end].op_str) == ('pop', 'rbx')
        load = drop[end-8]
        assert load.mnemonic == 'mov' and load.operands[1].mem.disp == off
        assert (drop[end-5].mnemonic, drop[end-5].op_str) == ('cmp', 'edi, -1')
        branch = drop[end-2]
        assert branch.mnemonic == 'je' and branch.operands[0].imm == i.address + i.size
        print(hex(i.address), 'field', off, i.mnemonic, 'close')
