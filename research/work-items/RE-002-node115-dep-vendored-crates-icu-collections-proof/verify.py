"""Offline RE-002 #3929 replay. Run from repository root with the pinned .crate."""
import hashlib
import io
import json
from pathlib import Path
import struct
import subprocess
import sys
import tarfile
import tempfile

import capstone as cs
import elftools
from elftools.elf.elffile import ELFFile

PACKET = Path(__file__).resolve().parent
NODE = 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
CRATE = 'db2fa452206ebee18c4b5c2274dbf1de17008e874b4dc4f0aea9d01ca79e4526'
TRIE = b'/home/ubuntu/hl/code_Mainnet/z_vendor/icu_collections/src/char16trie/trie.rs'
NEXT, VALUE, COMPOSE = 0x2e9c8f0, 0x2e9c7f0, 0x2e9d040
ADD, SUB = 0x1681da0, 0x1681e40
if not __debug__:
    raise SystemExit('assertions required')


def pinned(path, digest):
    data = Path(path).read_bytes()
    assert hashlib.sha256(data).hexdigest() == digest
    print(Path(path).name, digest)
    return data


def build(directory):
    archive = pinned(sys.argv[1], CRATE)
    with tarfile.open(fileobj=io.BytesIO(archive)) as tg:
        source = tg.extractfile('icu_collections-1.5.0/src/char16trie/trie.rs').read()
        cp = tg.extractfile('icu_collections-1.5.0/src/codepointtrie/cptrie.rs').read()
    print('cptrie.rs', hashlib.sha256(cp).hexdigest())
    check_codepoint(cp.splitlines())
    print('trie.rs', hashlib.sha256(source).hexdigest())
    lines = source.decode().splitlines()
    # Preserve source coordinates. Replace ZeroSlice storage only for this reader.
    lines[4:6] = ['pub struct ZeroSlice<T>([T]);',
                  'impl ZeroSlice<u16> { fn get(&self,i:usize)->Option<u16>{self.0.get(i).copied()} }']
    lines[67:99] = [''] * 32  # omit owning ZeroVec type
    lines[193] = '#[inline(always)] ' + lines[193]
    (directory / 'trie.rs').write_text('\n'.join(lines) + '\n')
    rust = ['rustc', '+1.95.0']
    print(subprocess.check_output(rust + ['-V'], text=True).strip(),
          'capstone', cs.__version__, 'pyelftools', elftools.__version__)
    flags = rust + ['-O', '-C', 'overflow-checks=yes', '--edition=2021']
    subprocess.run(flags + ['--crate-type=rlib', '--emit=obj,link', 'trie.rs'],
                   cwd=directory, check=True)
    subprocess.run(flags + ['--crate-type=lib', '--emit=obj', '--extern', 'trie=libtrie.rlib',
                            str(PACKET / 'compose.rs')], cwd=directory, check=True)
    return [ELFFile(io.BytesIO((directory / name).read_bytes()))
            for name in ('trie.o', 'compose.o')]


node = pinned('artifacts/node/115/hl-node', NODE)
elf = ELFFile(io.BytesIO(node))
sections = {s.name: s for s in elf.iter_sections()}


def read(name, va, size):
    s = sections[name]
    delta = va - s['sh_addr']
    assert 0 <= delta <= s['sh_size'] - size
    pos = s['sh_offset'] + delta
    return node[pos:pos+size]


rela = {a: v for a, t, v in struct.iter_unpack('<QQq', sections['.rela.dyn'].data()) if t == 8}
md = cs.Cs(cs.CS_ARCH_X86, cs.CS_MODE_64)
md.detail = True


def body(start, size, fde):
    # #115 zR CIE, signed pcrel sdata4.
    length, back, disp, span = struct.unpack('<IIiI', read('.eh_frame', fde, 16))
    assert length >= 13 and fde + 4 - back == 0xca6ed8
    assert fde + 8 + disp == start and span == size
    code = read('.text', start, size)
    ins = {i.address: i for i in md.disasm(code, start)}
    assert sum(i.size for i in ins.values()) == size
    edges = 0
    for i in ins.values():
        if i.group(cs.CS_GRP_JUMP):
            assert i.operands[0].type == cs.CS_OP_IMM and i.operands[0].imm in ins
            edges += 1
    print(hex(start), 'FDE', size, 'instructions', len(ins), 'internal jumps', edges)
    return code, ins


def rip(i):
    op = i.operands[-1]
    assert op.type == cs.CS_OP_MEM and op.mem.base == cs.x86.X86_REG_RIP
    return i.address + i.size + i.disp


def location(addr, coords, path=TRIE):
    length, line, col = struct.unpack('<QII', read('.data.rel.ro', addr + 8, 16))
    assert read('.rodata', rela[addr], length) == path
    assert (line, col) == coords, 'Location mismatch'


def check_slot(slots, slot, expected):
    assert slots[slot] == expected, 'wrong call destination'


def compare(obj, key, start, size, fde):
    section, = [s for s in obj.iter_sections() if s.name.startswith('.text.') and key in s.name]
    code, ins = body(start, size, fde)
    assert len(section.data()) == size
    fields = {i.address + i.size - 4 - start: i for i in ins.values()
              if i.mnemonic == 'call' or (i.mnemonic == 'lea' and i.disp_size == 4
                                          and i.operands[-1].mem.base == cs.x86.X86_REG_RIP)}
    masked = set()
    locations, calls = [], []
    rel = obj.get_section_by_name('.rela' + section.name)
    for r in rel.iter_relocations():
        off = r['r_offset']
        i = fields.pop(off)
        sym = obj.get_section(rel['sh_link']).get_symbol(r['r_info_sym'])
        assert r['r_addend'] == -4
        if r['r_info_type'] == 2:  # PC32
            assert i.mnemonic == 'lea' and i.op_str.startswith('rdi,')
            record = obj.get_section(sym['st_shndx']).data()
            coords = struct.unpack_from('<II', record, 16)
            location(rip(i), coords)
            locations.append('%d:%d' % coords)
        elif r['r_info_type'] == 4:  # PLT32
            assert 'value_result' in obj.get_section(sym['st_shndx']).name
            assert i.mnemonic == 'call' and i.operands[0].imm == VALUE
            calls.append('direct@%x->%x' % (i.address, VALUE))
        else:
            assert r['r_info_type'] == 9 and i.mnemonic == 'call'
            target, = [v for name, v in [('6next16', NEXT), ('add_overflow', ADD),
                                         ('sub_overflow', SUB)] if name in sym.name]
            check_slot(rela, rip(i), target)
            calls.append('%x->%x' % (i.address, target))
        masked.update(range(off, off+4))
    assert not fields
    diffs = {j for j, (a, b) in enumerate(zip(section.data(), code)) if a != b}
    assert diffs <= masked
    print(key, 'raw equal', size-len(diffs), 'unmasked equal', size-len(masked),
          'of', size, 'relocations', len(masked)//4)
    print('calls', *calls)
    if locations:
        print('Locations', *locations)


def check_codepoint(lines):
    _, ins = body(0x2e9d1d0, 331, 0xd9e188)
    path = TRIE.split(b'/src/')[0] + b'/src/codepointtrie/cptrie.rs'
    for ip, line, col in [(0x2e9d1f2, 254, 13), (0x2e9d301, 314, 13), (0x2e9d30e, 243, 9)]:
        location(rip(ins[ip]), (line, col), path)
        statement = lines[line-1][col-1:]
        if line == 254:
            assert statement.startswith(b'assert!(') and statement.endswith(b');')
            msg = b'assertion failed: ' + statement[8:-2]
            assert read('.rodata', rip(ins[0x2e9d1eb]), len(msg)) == msg
            assert ins[0x2e9d1f9].operands[-1].imm == len(msg)
        else:
            assert statement.startswith(b'self.data.len() as u32 - ')
            check_slot(rela, rip(ins[ip+7]), SUB)
        print(hex(ip), '%d:%d' % (line, col), statement.decode())


def provenance():
    inv = json.loads((PACKET.parent / 'RE-002-node115-vendor-inventory/inventory.json').read_text())
    prov = json.loads((PACKET.parent / 'RE-002-build-provenance/provenance-115.json').read_text())
    assert inv['target']['sha256'] == prov['sha256'] == NODE
    entry, = [e for e in inv['vendored'] if e['directory'] == 'icu_collections']
    fact, = [e for e in prov['facts'] if e['key'] == 'crate.z_vendor_dir'
             and e['value']['dir'] == 'icu_collections']
    assert entry['version_in_path'] is fact['value']['version_in_path'] is None
    prefix = b'z_vendor/icu_collections/'
    offsets = [node.index(prefix + part.encode()) for part in entry['source_files']]
    assert len(offsets) == node.count(prefix) == fact['evidence']['occurrences'] == 2
    assert min(offsets) == int(fact['evidence']['file_offset'], 16)
    print('vendor file offsets', *map(hex, offsets), 'version absent')


provenance()
assert read('.eh_frame', 0xca6ed8 + 8, 9) == bytes.fromhex('017a5200017810011b')
with tempfile.TemporaryDirectory(dir='work') as tmp:
    trie, caller = build(Path(tmp))
compare(caller, 'compose', COMPOSE, 183, 0xd9e128)
compare(trie, '6next16', NEXT, 1436, 0xd9e06c)
helper, ins = body(VALUE, 251, 0xd9e054)
ref, = [s for s in trie.iter_sections() if s.name.startswith('.text.') and 'value_result' in s.name]
print('value_result reference', ref.data_size, 'target', len(helper), 'unmatched')
location(rip(ins[0x2e9c8de]), (480, 13))
check_slot(rela, rip(ins[0x2e9c8e5]), SUB)
for start, fde, verb in [(ADD, 0xcc3294, b'add'), (SUB, 0xcc3320, b'subtract')]:
    _, ins = body(start, 25, fde)
    addr = rip(ins[start+7])
    msg = b'attempt to ' + verb + b' with overflow'
    assert read('.rodata', addr, len(msg)) == msg
    assert rip(ins[start+19]) == 0x64df6b8
    print(hex(addr), msg.decode(), 'shared sink', hex(rela[0x64df6b8]))

# Redirect the real caller GOT relocation to the adjacent helper after digest validation.
raw = bytearray(sections['.rela.dyn'].data())
pos = raw.index(struct.pack('<QQq', 0x64e8a50, 8, NEXT))
struct.pack_into('<q', raw, pos + 16, VALUE)
bad = {a: v for a, t, v in struct.iter_unpack('<QQq', raw) if t == 8}
try:
    check_slot(bad, 0x64e8a50, NEXT)
except AssertionError as error:
    print('corrupt GOT rejected:', error)
else:
    raise AssertionError('accepted substituted helper')
