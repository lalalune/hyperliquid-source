"""Offline RE-002 #3929. Invoke from the checkout root."""
import hashlib
import json
from pathlib import Path
import struct
import subprocess
import tempfile

import capstone
import elftools
from elftools.elf.elffile import ELFFile

P = Path(__file__).resolve().parent.relative_to(Path.cwd())
SHA = 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
VA = 0x16bc1a0
TARGET = Path('artifacts/node/115/hl-node')
MASK = {i for off in (12, 48, 88, 96) for i in range(off, off + 4)}
md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
md.detail = True
if not __debug__:
    raise RuntimeError('assertions required')


def sha(b):
    return hashlib.sha256(b).hexdigest()


def packet(path):
    return json.loads((P.parent / ('RE-002-' + path)).read_text())


def build(source, out):
    cmd = ['rustc', '+1.95.0', '--crate-type', 'lib', '--crate-name', 'probe',
           '-O', '--emit=obj', str(source), '-o', str(out)]
    subprocess.run(cmd, check=True)
    with out.open('rb') as f:
        obj = ELFFile(f)
        sy, = [s for s in obj.get_section_by_name('.symtab').iter_symbols()
               if 'alloc4sync16Arc' in s.name and '9drop_slow' in s.name]
        sec = obj.get_section(sy['st_shndx'])
        assert sy['st_value'] == 0 and sy['st_size'] == sec.data_size == 100
        rel = obj.get_section_by_name('.rela' + sec.name)
        tab = obj.get_section(rel['sh_link'])
        fields = []
        for r in rel.iter_relocations():
            sym = tab.get_symbol(r['r_info_sym'])
            name = sym.name or obj.get_section(sym['st_shndx']).name
            fields.append((r['r_offset'], r['r_info_type'], r['r_addend'], name))
        print(source.name, sy.name, fields)
        assert fields[0][3].startswith('.text._ZN5probe7destroy')
        assert fields == [(12, 4, -4, fields[0][3]), (48, 9, -4, 'sdallocx'),
                          (88, 9, -4, 'sdallocx'), (96, 4, -4, '_Unwind_Resume')]
        return sec.data(), obj.get_section_by_name('.gcc_except_table.' + sy.name).data()


def at(addr, length):
    s, = [s for s in sections if s['sh_addr'] <= addr and
          addr + length <= s['sh_addr'] + s['sh_size']]
    i = s['sh_offset'] + addr - s['sh_addr']
    return raw[i:i + length]


def frame(addr, start, length):
    # #115 zPLR CIE with signed PC-relative four-byte LSDA and code pointers.
    size, back, pc, n, aug, lsda = struct.unpack('<IIiIBi', at(addr, 21))
    assert size >= 17 and addr + 4 - back == 0x103d604
    assert at(0x103d604 + 8, 11) == b'\x01zPLR\x00\x01\x78\x10\x07\x9b'
    assert at(0x103d604 + 23, 2) == b'\x1b\x1b'
    assert (addr + 8 + pc, n, aug) == (start, length, 4)
    print('FDE', hex(addr), hex(start), n, 'LSDA', hex(addr + 17 + lsda))
    return addr + 17 + lsda


def decode(data, start):
    ins = list(md.disasm(data, start))
    assert sum(i.size for i in ins) == len(data)
    return {i.address: i for i in ins}


def validate(data):
    assert len(data) == len(source)
    if any(a != b and i not in MASK for i, (a, b) in enumerate(zip(data, source))):
        raise ValueError('non-relocation mismatch')
    ins = decode(data, VA)
    branches = [(a - VA, i.mnemonic, i.operands[0].imm - VA)
                for a, i in ins.items() if i.mnemonic in ('je', 'jne')]
    assert branches == [(20, 'je', 52), (27, 'jne', 52), (67, 'je', 92), (74, 'jne', 92)]
    assert all(VA + t in ins for _, _, t in branches)
    for off, expected in [(12, 0x16bab30), (48, 0x64df4a0),
                          (88, 0x64df4a0), (96, 0x63f0a50)]:
        dest = VA + off + 4 + struct.unpack_from('<i', data, off)[0]
        if dest != expected:
            raise ValueError('redirected edge')
    return ins


print('RE-002 #3929 python3', P / 'verify.py', 'capstone', capstone.__version__,
      'pyelftools', elftools.__version__)
raw = TARGET.read_bytes()
assert sha(raw) == SHA
print(TARGET, SHA)
inv = packet('node115-vendor-inventory/inventory.json')
prov = packet('build-provenance/provenance-115.json')
assert prov['sha256'] == inv['target']['sha256'] == SHA
assert not any(x['directory'] in ('alloc', 'rust-alloc') for x in inv['forks'] + inv['vendored'])
facts = {x['key']: x for x in prov['facts'] if 'rustc' in str(x['value']) or x['key'] == 'rustc.commit_path'}
version = subprocess.check_output(['rustc', '+1.95.0', '-vV'], text=True)
print(version.strip())
for key in ('comment', 'rustc.commit_path'):
    x = facts[key]
    assert raw.startswith((('/rustc/' if key == 'rustc.commit_path' else '') + x['value']).encode(), int(x['evidence']['file_offset'], 16))
assert facts['comment']['value'] == 'rustc version ' + inv['rustc']
assert 'commit-hash: ' + facts['rustc.commit_path']['value'] in version
lib = Path(subprocess.check_output(['rustc', '+1.95.0', '--print', 'target-libdir'], text=True).strip())
for file in sorted(lib.glob('liballoc-*')):
    print(file.name, sha(file.read_bytes()))
with tempfile.TemporaryDirectory(dir='work') as tmp:
    out = Path(tmp) / 'probe.o'
    source, table = build(P / 'probe.rs', out)
    short = Path(tmp) / 'short.rs'
    short.write_text((P / 'probe.rs').read_text().replace('[u64; 26]', '[u64; 22]'))
    control, _ = build(short, out)

with TARGET.open('rb') as f:
    elf = ELFFile(f)
    sections = [s for s in elf.iter_sections() if s['sh_flags'] & 2 and s['sh_type'] != 'SHT_NOBITS']
    slots = {}
    for name in ('.rela.dyn', '.rela.plt'):
        sec = elf.get_section_by_name(name)
        for off, info, add in struct.iter_unpack('<QQq', sec.data()):
            if off in (0x64df4a0, 0x64e21a0, 0x64ee178):
                assert off not in slots
                slots[off] = (info & 0xffffffff, add, elf.get_section(sec['sh_link']).get_symbol(info >> 32).name)
                print(name, hex(off), info & 0xffffffff, hex(add), slots[off][2] or '-')
    assert slots == {0x64df4a0: (8, 0x635de30, ''), 0x64e21a0: (8, VA, ''),
                     0x64ee178: (7, 0, '_Unwind_Resume')}
assert at(0x63f0a50, 2) == b'\xff\x25'
assert 0x63f0a56 + struct.unpack('<i', at(0x63f0a52, 4))[0] == 0x64ee178
lsda = frame(0x106f5dc, VA, 100)
assert at(lsda, len(table)) == table == bytes.fromhex('ffff01080b053c0010540000')
print('LSDA', table.hex())
frame(0x106dd14, 0x16b60b0, 229)
caller = decode(at(0x16b60b0, 229), 0x16b60b0)
for addr in (0x16b6136, 0x16b617b):
    for a in (addr - 11, addr - 7, addr - 5, addr):
        print(hex(a), caller[a].mnemonic, caller[a].op_str)
    assert caller[addr - 11].mnemonic == 'lock dec'
    assert caller[addr - 7].mnemonic == 'jne' and caller[addr - 7].operands[0].imm == addr + 6
    assert caller[addr].bytes[:2] == b'\xff\x15' and addr + 6 + caller[addr].disp == 0x64e21a0
frame(0x106f1a0, 0x16bab30, 201)
for start, length in [(0x16bab30, 32), (0x635de30, 25)]:
    for addr, i in decode(at(start, length), start).items():
        print(hex(addr), i.mnemonic, i.op_str or '-')
target = at(VA, 100)
prior = 'i3929-harness-same-extent-wave2/'
census = packet(prior + 'census.json')
row, = [x for x in census['records'] if x['id'] == 'node115-i3929-hse2-16bc1a0']
pos = row['source_offset']
old = (P.parent / ('RE-002-' + prior) / 'bodies.bin').read_bytes()[pos:pos + 100]
assert sha(old) == row['source_body_sha256'] and sha(target) == row['target_body_sha256']
assert old == control and not row['relocation_qualified']
for label, body in [('target', target), ('prior/short', old), ('probe', source)]:
    diff = [i for i in range(100) if target[i] != body[i]]
    print(label, sha(body), body.hex(), 'raw diff', diff, 'outside', sorted(set(diff) - MASK))
    if label == 'prior/short':
        assert set(diff) - MASK == {30, 77}
ins = validate(target)
for a, i in ins.items():
    print(hex(a), i.mnemonic, i.op_str or '-')
for offset, reason in [(77, 'non-relocation mismatch'), (88, 'redirected edge')]:
    bad = bytearray(target)
    bad[offset] ^= 1
    try:
        validate(bytes(bad))
    except ValueError as err:
        assert str(err) == reason
        print('rejected bit flip at', offset, reason)
    else:
        raise AssertionError('corruption accepted')
print('PASS 84/84 outside four disp32 fields')
