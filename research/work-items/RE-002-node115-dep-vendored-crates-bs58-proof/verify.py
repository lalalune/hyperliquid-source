"""RE-002 #3929. Run from the repository root with assertions enabled."""
import csv
import hashlib
import io
import json
import os
from pathlib import Path
import struct
import subprocess
import tarfile
import tempfile

import capstone as cs
import elftools
from elftools.elf.elffile import ELFFile
from elftools.dwarf.callframe import CallFrameInfo
from elftools.dwarf.structs import DWARFStructs

if not __debug__:
    raise RuntimeError("assertions required")

P = Path(__file__).resolve().parent
SHA = 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
ARCHIVE = 'bf88ba1141d185c399bee5288d850d63b8369520c1eafc32a0430b5b6c287bf4'
CORE, VEC, CALLER = 0x161b4d0, 0x3d9e6a0, 0x44daf80
digest = lambda data: hashlib.sha256(data).hexdigest()
inv = json.loads((P.parent / 'RE-002-node115-vendor-inventory/inventory.json').read_text())
prov = json.loads((P.parent / 'RE-002-build-provenance/provenance-115.json').read_text())
data = Path(prov['target']).read_bytes()
assert digest(data) == SHA == inv['target']['sha256'] == prov['sha256']
print('RE-002 #3929 node115', SHA, 'capstone', cs.__version__, 'pyelftools', elftools.__version__)
node = ELFFile(io.BytesIO(data))
assert node['e_machine'] == 'EM_X86_64'


def read(va, size):
    off, = node.address_offsets(va, size)
    return data[off:off + size]


path = b'/home/ubuntu/hl/code_Mainnet/z_vendor/bs58/src/decode.rs'
assert data.count(b'z_vendor/bs58/') == 1 and b'z_forks/bs58/' not in data
assert read(0x443028, len(path)) == path
assert [x for x in inv['vendored'] if x['directory'] == 'bs58'] == [
    dict(directory='bs58', crate='bs58', version_in_path=None, source_files=['src/decode.rs'])]
fact, = [x for x in prov['facts'] if x['key'] == 'crate.z_vendor_dir'
         and x['value']['dir'] == 'bs58']
assert fact['value']['version_in_path'] is None
assert int(fact['evidence']['file_offset'], 16) == data.index(b'z_vendor/bs58/')
print('vendor', fact['evidence'], path.decode())
rela = node.get_section_by_name('.rela.dyn')
relative = {v: a for v, t, a in struct.iter_unpack('<QQq', rela.data()) if t == 8}
locations = {v: struct.unpack('<QII', read(v+8, 16))
             for v, a in relative.items() if a == 0x443028}
assert locations == {0x6403fa8: (56, 428, 32), 0x6403f90: (56, 448, 11),
                     0x647a770: (56, 106, 21), 0x647a788: (56, 108, 23),
                     0x647a7a0: (56, 107, 30)}
eh = node.get_section_by_name('.eh_frame')
frames = CallFrameInfo(io.BytesIO(eh.data()), eh.data_size, eh['sh_addr'],
                       DWARFStructs(True, 32, 8), for_eh_frame=True)
md = cs.Cs(cs.CS_ARCH_X86, cs.CS_MODE_64)
md.detail = True
ins = {}
sizes = {CORE: 911, VEC: 376, CALLER: 580}
with open('work/index/node-115-fde.tsv') as fh:
    for row in csv.DictReader(fh, delimiter='\t'):
        start = int(row['start_va'], 16)
        if start not in sizes:
            continue
        size = sizes[start]
        fde = frames._parse_entry_at(int(row['fde_va'], 16) - eh['sh_addr'])
        assert (fde['initial_location'], fde['address_range']) == (start, size)
        assert int(row['end_va'], 16) == start + size
        body = read(start, size)
        code = {i.address: i for i in md.disasm(body, start)}
        assert sum(i.size for i in code.values()) == size
        branches = [i for i in code.values() if i.group(cs.CS_GRP_JUMP)]
        for i in branches:
            assert i.operands[0].type == cs.CS_OP_IMM and i.operands[0].imm in code
        print('FDE', row['fde_va'], hex(start), size, digest(body), 'internal jumps', len(branches))
        ins.update(code)


def rip(i):
    m, = [op.mem for op in i.operands if op.type == cs.CS_OP_MEM]
    assert m.base == cs.x86.X86_REG_RIP
    return i.address + i.size + m.disp


for addr in (0x161b838, 0x161b84a, 0x3d9e7a0, 0x3d9e7fe, 0x3d9e80b):
    assert ins[addr].mnemonic == 'lea'
    dest = rip(ins[addr])
    print(hex(addr), 'lea', hex(dest), locations[dest])
assert ins[0x44daff2].mnemonic == 'call' and ins[0x44daff2].operands[0].imm == VEC
assert ins[0x3d9e74b].mnemonic == 'call'
slot = rip(ins[0x3d9e74b])
assert slot == 0x64e1aa8 and relative[slot] == CORE
assert rip(ins[0x44dafa7]) == 0x7d3118
alphabet = b'123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz'
assert read(0x7d3118, 186) == bytes(alphabet.find(bytes([c])) & 255 for c in range(128)) + alphabet
for addr, imm in [(0x44daf91, 0x44db045), (0x44db04f, 0x7830), (0x44daff7, 0x110006),
                  (0x44db01a, 32), (0x44db020, 0x44db169), (0x3d9e75a, 0x110006)]:
    i = ins[addr]
    assert i.operands[-1].imm == imm
    print(hex(addr), i.mnemonic, i.op_str)
print('0x44daff2 ->', hex(VEC), '0x3d9e74b ->', hex(slot), '->', hex(CORE), 'Bitcoin table 186/186')
target = read(CORE, 911)


def compare(raw, got):
    # These are the only permitted differences. Check both object and linked operands.
    expected = {875: 0x6403fa8, 886: 0x64df570, 893: 0x6403f90, 907: 0x64df570}
    assert len(raw) == len(target)
    assert got[slot] == CORE
    assert got[0x64df570] == 0x16817e0
    for off, dest in expected.items():
        assert raw[off:off+4] == bytes(4)
        assert CORE + off + 4 + struct.unpack_from('<i', target, off)[0] == dest
    assert [i for i, (a, b) in enumerate(zip(raw, target)) if a != b] == [
        off+j for off in expected for j in range(4)]


def build(base, features):
    root = base / 'bs58-0.5.1'
    subprocess.run(['cargo', '+1.95.0', 'build', '--offline', '--locked', '--release',
                    '--lib', '-q', '-j2', '--features', features], cwd=root, check=True,
                   env=dict(os.environ, CARGO_PROFILE_RELEASE_OVERFLOW_CHECKS='true',
                            CARGO_TARGET_DIR=str(base / 'target')))
    lib = base / 'target/release/libbs58.rlib'
    members = subprocess.check_output(['ar', 't', lib], text=True).splitlines()
    found = []
    for member in members:
        if member.endswith('.o'):
            obj = ELFFile(io.BytesIO(subprocess.check_output(['ar', 'p', lib, member])))
            for section in obj.iter_sections():
                if section.name.startswith('.text.') and '11decode_into17h' in section.name:
                    found.append((obj, section))
    (obj, section), = found
    raw = section.data()
    diff = [i for i, (a, b) in enumerate(zip(raw, target)) if a != b]
    print(features, len(raw), digest(raw), 'shared offsets differing', len(diff), 'first', diff[0])
    if features == 'std':
        assert len(raw) == 930 and diff[0] == 11
        return
    syms = obj.get_section_by_name('.symtab')
    rels = list(obj.get_section_by_name('.rela' + section.name).iter_relocations())
    assert [(r['r_offset'], r['r_info_type'], r['r_addend']) for r in rels] == [
        (875, 2, -4), (886, 9, -4), (893, 2, -4), (907, 9, -4)]
    for r in rels:
        sym = syms.get_symbol(r['r_info_sym'])
        if r['r_info_type'] == 9:
            assert sym.name.endswith('16slice_index_fail') and sym['st_shndx'] == 'SHN_UNDEF'
        else:
            loc = obj.get_section(sym['st_shndx'])
            line = (428, 32) if r['r_offset'] == 875 else (448, 11)
            assert struct.unpack('<QQII', loc.data()) == (0, 13, *line)
            ptr, = obj.get_section_by_name('.rela' + loc.name).iter_relocations()
            assert ptr['r_info_type'] == 1 and ptr['r_offset'] == 0
            s = syms.get_symbol(ptr['r_info_sym'])
            k = ptr['r_addend'] + s['st_value']
            assert obj.get_section(s['st_shndx']).data()[k:k+13] == b'src/decode.rs'
    compare(raw, relative)
    return raw


print(subprocess.check_output(['rustc', '+1.95.0', '-V'], text=True).strip())
archive = Path('work/bs58.crate').read_bytes()
assert digest(archive) == ARCHIVE
print('bs58 0.5.1', ARCHIVE)
with tempfile.TemporaryDirectory(dir='work') as tmp:
    base = Path(tmp).resolve()
    with tarfile.open(fileobj=io.BytesIO(archive)) as tar:
        tar.extractall(base, filter='data')
    build(base, 'std')
    raw = build(base, 'check')
    for flags in ['cb58', 'check,cb58']:
        assert build(base, flags) == raw
print('895/895 unmasked bytes equal, PC32 +875,+893 GOTPCREL +886,+907 (4 bytes each)')
for label, buf, got in [('entry opcode', bytes([raw[0] ^ 1]) + raw[1:], relative),
                        ('decoder GOT', raw, relative | {slot: CORE+1}),
                        ('panic GOT', raw, relative | {0x64df570: 0x16817e1})]:
    try:
        compare(buf, got)
    except AssertionError:
        print('rejected corrupt', label)
    else:
        raise AssertionError(label)
assert bytes.fromhex((P / 'decode.hex').read_text()) == raw
