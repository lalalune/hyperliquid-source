"""Offline RE-002 replay. Run at repository root with two pinned crate paths."""
import csv
import hashlib
import json
import struct
import subprocess
import sys
import tarfile
import tempfile
from pathlib import Path

import capstone
from elftools.elf.elffile import ELFFile

packet = Path(__file__).resolve().parent
digest = 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
sha = lambda data: hashlib.sha256(data).hexdigest()
if not __debug__:
    raise SystemExit('assertions required')
binary = Path('artifacts/node/115/hl-node')
data = binary.read_bytes()
assert sha(data) == digest
print('RE-002 #3929 node115', digest, 'capstone', capstone.__version__)
elf = ELFFile(binary.open('rb'))
assert elf['e_machine'] == 'EM_X86_64'
segments = [s for s in elf.iter_segments() if s['p_type'] == 'PT_LOAD']


def read(va, n):
    s, = [s for s in segments if 0 <= va-s['p_vaddr'] <= s['p_filesz']-n]
    pos = va-s['p_vaddr']+s['p_offset']
    return data[pos:pos+n]


def relative(slot):
    return struct.unpack('<i', read(slot, 4))[0] + slot + 4


dyn = {}
for name in ['.rela.dyn', '.rela.plt']:
    section = elf.get_section_by_name(name)
    symbols = elf.get_section(section['sh_link'])
    for r in section.iter_relocations():
        dyn[r['r_offset']] = (r['r_info_type'], r['r_addend'],
                              symbols.get_symbol(r['r_info_sym']).name if r['r_info_sym'] else '')


def pointer(slot):
    typ, value, symbol = dyn[slot]
    assert typ == 8 and not symbol
    return value


md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
md.detail = True
starts = {0x47385a0, 0x474a160, 0x47381a0, 0x4752e40, 0x4752fe0, 0x4744490}
bodies = {}
ins = {}
with open('work/index/node-115-fde.tsv') as f:
    for row in csv.DictReader(f, delimiter='\t'):
        start = int(row['start_va'], 16)
        if start not in starts:
            continue
        # These FDEs use pcrel sdata4 and a four-byte range.
        addr = int(row['fde_va'], 16)
        length, cie, delta, size = struct.unpack('<IIiI', read(addr, 16))
        assert length >= 12 and addr+4-cie == int(row['cie_va'], 16)
        assert addr+8+delta == start and start+size == int(row['end_va'], 16)
        bodies[start] = read(start, size)
        code = list(md.disasm(bodies[start], start))
        assert sum(i.size for i in code) == size
        ins.update((i.address, i) for i in code)
        print('FDE', hex(addr), hex(start), size, sha(bodies[start]))
assert set(bodies) == starts


def edge(site, mnemonic, dest):
    i = ins[site]
    assert i.mnemonic == mnemonic and i.op_str == hex(dest)
    print(hex(site), mnemonic, hex(dest))


def rip(site):
    i = ins[site]
    assert i.operands[-1].mem.base == capstone.x86.X86_REG_RIP
    return site+i.size+i.disp


table = rip(0x47385e9)
assert table == 0x7defa0 and ins[0x47385d8].operands[-1].imm == 16
assert ins[0x47385dd].mnemonic == 'cmovs' and ins[0x47385f7].op_str == 'rax'
assert table + struct.unpack('<i', read(table+16*4, 4))[0] == 0x473874f
assert ins[0x473874f].op_str == 'rax, [rdi + 0x18]'
assert ins[0x4738785].op_str == 'rsi, [rsp + 0x20]'
print('dispatch', hex(table), 'index 16 -> 0x473874f default +24')
edge(0x473878a, 'call', 0x474a160)
assert rip(0x473877e) == 0x6494600 and pointer(0x6494600) == 0x47381a0
assert ins[0x474a176].op_str == 'qword ptr [rax]'
assert ins[0x47381a0].operands[-1].imm == -0x518
assert ins[0x47381c4].disp == -0x518
edge(0x47381cb, 'jmp', 0x4752e40)
assert rip(0x4752f1c) == 0x4752fe0 and pointer(rip(0x4752f26)) == 0x5ca0d20
edge(0x4752ff1, 'call', 0x47426e0)
edge(0x474a17b, 'je', 0x474a354)
edge(0x474a194, 'jae', 0x474a347)
edge(0x474a1b0, 'je', 0x474a2e1)
edge(0x474a1c3, 'call', 0x4744490)
edge(0x474a27f, 'je', 0x474a2f6)
edge(0x474a2cf, 'jne', 0x474a2e1)
edge(0x474a2f4, 'jmp', 0x474a306)
assert ins[0x474a332].op_str == 'qword ptr [rax + 0x48]'
assert all(ins[a].mnemonic == 'dec' and ins[a].op_str == 'qword ptr [rbx]'
           for a in (0x474a335, 0x474a361))
assert dyn[rip(0x474a1f4)] == (6, 0, 'bcmp')
assert read(0x63f0a50, 2) == b'\xff\x25' and dyn[relative(0x63f0a52)] == (7, 0, '_Unwind_Resume')
assert pointer(rip(0x474a34e)) == 0x1680ba0 and pointer(rip(0x474a35b)) == 0x5c9d1c0
location = rip(0x474a347)
path = b'/home/ubuntu/hl/code_Mainnet/z_vendor/log-mdc/src/lib.rs'
assert location == 0x6495178 and pointer(location) == 0x437ea0
assert read(pointer(location), len(path)) == path
assert data.count(b'z_vendor/log-mdc/src/lib.rs') == 1
assert data.index(b'z_vendor/log-mdc/src/lib.rs') == 0x437ebd
assert read(location+8, 16) == struct.pack('<QII', len(path), 140, 22)
assert read(0x43b857, 2) == b'\xc0\0'
print('TLS slot 0x6494600 -> 0x47381a0 FS-0x518; location', hex(location), path.decode(), '140:22')


def source(arg, checksum, member):
    archive = Path(arg)
    assert sha(archive.read_bytes()) == checksum
    with tarfile.open(archive) as t:
        src = t.extractfile(member).read()
    print(member, checksum, 'file', sha(src))
    return src


src = source(sys.argv[1], 'a94d21414c1f4a51209ad204c1776a3d0765002c76c6abcb602a6f09f1e881c7',
             'log-mdc-0.1.0/src/lib.rs')
pattern = source(sys.argv[2], '0816135ae15bd0391cf284eab37e6e3ee0a6ee63d2ceeb659862bd8d0a984ca6',
                 'log4rs-1.3.0/src/encode/pattern/mod.rs')
assert src.splitlines()[139][21:].startswith(b'borrow().get(key)')
assert b'log_mdc::get(key, |v| write!(w, "{}", v.unwrap_or(default)))' in pattern.splitlines()[666]

inventory = json.loads((packet.parent/'RE-002-node115-vendor-inventory/inventory.json').read_text())
fact, = [v for v in inventory['vendored'] if v['directory'] == 'log-mdc']
assert fact['version_in_path'] is None and fact['source_files'] == ['src/lib.rs']
facts = json.loads((packet.parent/'RE-002-build-provenance/provenance-115.json').read_text())['facts']
record, = [r for r in facts if r['value'] == {'dir': 'log-mdc', 'version_in_path': None}]
assert record['evidence']['file_offset'] == '0x437ebd'
lookup = 0x474a160
expected = {100: (4, 'hash_one', 0x4744490), 151: (9, 'bcmp', 0x64df9f8),
            445: (2, 'Display', 0x474fee0), 457: (2, 'anon', 0x43b857),
            490: (2, 'anon', 0x6495178), 496: (9, 'panic_already_mutably_borrowed', 0x64e1090),
            503: (2, 'anon', 0x6495130), 509: (9, 'panic_access_error', 0x64e09a8),
            520: (4, '_Unwind_Resume', 0x63f0a50)}


def compare(obj, target, fields, start):
    assert len(obj) == len(target)
    mask = {pos+i for pos in fields for i in range(4)}
    assert len(mask) == len(fields)*4 and max(mask) < len(obj)
    diff = [i for i, (x, y) in enumerate(zip(obj, target)) if x != y]
    if set(diff)-mask:
        raise ValueError('non-relocation mismatch')
    if start == lookup:
        for pos, (_, _, dest) in expected.items():
            if start+pos+4+struct.unpack_from('<i', target, pos)[0] != dest:
                raise ValueError('wrong relocation destination')
    print(hex(start), 'object', sha(obj), 'raw equal', len(obj)-len(diff),
          'unmasked equal', len(obj)-len(mask), 'diff', diff)


def check_section(e, s, start):
    relocs = e.get_section_by_name('.rela'+s.name)
    table = e.get_section(relocs['sh_link'])
    fields = {}
    for r in relocs.iter_relocations():
        pos, typ = r['r_offset'], r['r_info_type']
        sym = table.get_symbol(r['r_info_sym'])
        name = sym.name or e.get_section(sym['st_shndx']).name
        assert typ in (2, 4, 9) and r['r_addend'] == -4
        fields[pos] = typ
        if start == lookup:
            kind, label, dest = expected[pos]
            assert kind == typ and label in name
            if pos in (457, 490, 503):
                sec = e.get_section(sym['st_shndx'])
                off = sym['st_value']
                if pos == 457:
                    assert sec.data()[off:off+2] == read(dest, 2)
                else:
                    assert sec.data()[off+16:off+24] == read(dest+16, 8)
        print(' ', hex(start), pos, typ, name[:74], '->', hex(relative(start+pos)))
    if start == lookup:
        assert fields.keys() == expected.keys()
    compare(s.data(), bodies[start], fields, start)
    if start == lookup:
        for pos, reason in [(0x34, 'non-relocation mismatch'), (100, 'wrong relocation destination')]:
            corrupt = bytearray(bodies[start])
            corrupt[pos] ^= 1
            try:
                compare(s.data(), corrupt, fields, start)
            except ValueError as error:
                assert str(error) == reason
                print('rejected flip', hex(start+pos), reason)
            else:
                raise AssertionError('accepted corruption')


with tempfile.TemporaryDirectory(dir='work') as tmp:
    root = Path(tmp)
    (root/'lib.rs').write_bytes(src)
    (root/'render.rs').write_bytes((packet/'render.rs').read_bytes())
    def run(*args):
        print(' '.join(args), flush=True)
        subprocess.run(args, cwd=root, check=True)
    rust = ['rustc', '+1.95.0']
    run(*rust, '-V')
    run(*rust, '--crate-name', 'log_mdc', '--crate-type', 'rlib', '-O', 'lib.rs')
    run(*rust, '--crate-type', 'rlib', '-O', '-Ccodegen-units=16', '--extern',
        'log_mdc=liblog_mdc.rlib', 'render.rs')
    run('ar', 'x', 'librender.rlib')
    matched = []
    slow = []
    for file in sorted(root.glob('*.o')):
        with file.open('rb') as handle:
            e = ELFFile(handle)
            for sec in e.iter_sections():
                if not sec.name.startswith('.text.'):
                    continue
                if 'get_or_init_slow' in sec.name:
                    slow.append(sec.data_size)
                for tag, start in [('LocalKey$LT$T$GT$4with', lookup), ('BuildHasher8hash_one', 0x4744490),
                                   ('native4lazy7destroy', 0x4752fe0)]:
                    if tag in sec.name and (start != lookup or sec.data_size > 100):
                        check_section(e, sec, start)
                        matched.append(start)
    assert sorted(matched) == [0x4744490, lookup, 0x4752fe0]
    print('slow candidates', sorted(slow), 'target', len(bodies[0x4752e40]))
    assert len(bodies[0x4752e40]) not in slow
