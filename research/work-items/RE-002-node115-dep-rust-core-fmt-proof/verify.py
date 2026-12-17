"""Offline RE-002. Run from the repository root with Python 3."""
import csv
import hashlib
import io
import json
from pathlib import Path
import struct
import subprocess
import tempfile

import capstone as cs
from elftools.elf.elffile import ELFFile

HERE = Path(__file__).resolve().parent
ROOT = HERE.parent
WORD, SMALL, PAD = 0x5ca9340, 0x1688d50, 0x167e9d0
SHA = 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
COMMIT = '59807616e1fa2540724bfbac14d7976d7e4a3860'
if not __debug__:
    raise RuntimeError('Assertions required')


def digest(data):
    return hashlib.sha256(data).hexdigest()


def read(name):
    return json.loads((ROOT / name).read_text())


def run(*args):
    return subprocess.check_output(args)


def section(elf, name):
    return elf.get_section_by_name(name)


def at(name, va, size):
    sec = section(node, name)
    i = va - sec['sh_addr']
    assert 0 <= i <= sec['sh_size'] - size
    start = sec['sh_offset'] + i
    return image[start:start + size]


def relocations(elf, name):
    rel = section(elf, '.rela' + name)
    assert elf.get_section(rel['sh_info']).name == name
    return list(rel.iter_relocations())


def shape(elf, name):
    return {r['r_offset']: (r['r_info_sym'], r['r_info_type'], r['r_addend'])
            for r in relocations(elf, name)}


def compare(data, predicted):
    if data != predicted:
        raise ValueError('linked bytes differ')


def reject(data, offset, expected):
    changed = bytearray(data)
    changed[offset] ^= 1
    try:
        compare(changed, expected)
    except ValueError:
        print('rejected bit flip at', hex(offset))
        return
    raise AssertionError('accepted corrupt input')


image = Path('artifacts/node/115/hl-node').read_bytes()
assert digest(image) == SHA
node = ELFFile(io.BytesIO(image))
assert node['e_machine'] == 'EM_X86_64' and node['e_type'] == 'ET_DYN'
print('RE-002 #115', SHA)
inv = read('RE-002-node115-vendor-inventory/inventory.json')
prov = read('RE-002-build-provenance/provenance-115.json')
assert inv['target']['sha256'] == SHA
facts = [f['value'] for f in prov['facts']]
comment = section(node, '.comment').data().decode().split('\0')
assert 'rustc version ' + inv['rustc'] in comment and comment[0] in facts
assert COMMIT in facts and ('/rustc/' + COMMIT + '/library/core/src/fmt/').encode() in image
assert any('LLD ' + inv['lld'] in line for line in comment)
assert not any(d['directory'] in ('core', 'rust-core') for d in inv['forks'] + inv['vendored'])
rust = ['rustc', '+1.95.0']
assert COMMIT in run(*rust, '-vV').decode()
source = Path(run(*rust, '--print', 'sysroot').decode().strip()) / (
    'lib/rustlib/src/rust/library/core/src/fmt/num.rs')
source_hash = digest(source.read_bytes())
assert source_hash == '0beb56ce116b6dcee9c25677aca707ec28aa5ff0ec5fd7d5255f212c392022cb'
print('num.rs', source_hash)
census = read('RE-002-node115-std-census/census.json')
rows = {r['start']: r for r in census['records'] if r['start'] in (WORD, SMALL, PAD)}
archive = Path(run(*rust, '--print', 'target-libdir').decode().strip()) / rows[WORD]['rlib']
pin = digest(archive.read_bytes())
assert pin == 'ab33e4effb345047ed8302d2d278518b04ab70d53f21cc9924066394bfc8d4e2'
assert any(r['file'] == archive.name and r['sha256'] == pin for r in census['inputs'])
print(comment[0], archive.name, pin)
obj = ELFFile(io.BytesIO(run('ar', 'p', archive, rows[WORD]['member'])))
symbols = section(obj, '.symtab')
with open('work/index/node-115-fde.tsv') as index:
    fdes = {int(r['start_va'], 16): r for r in csv.DictReader(index, delimiter='\t')
            if int(r['start_va'], 16) in rows}


def body(va):
    row = rows[va]
    name = '.text.' + row['symbol']
    src = section(obj, name).data()
    assert digest(src) == row['source_body_sha256']
    rec = fdes[va]
    f = int(rec['fde_va'], 16)
    length, delta, relative, size = struct.unpack('<IIiI', at('.eh_frame', f, 16))
    assert length >= 12 and f + 4 - delta == int(rec['cie_va'], 16) == 0xca6ed8
    assert f + 8 + relative == va and size == len(src) == int(rec['size'])
    assert va + size == int(rec['end_va'], 16) == row['end']
    print(hex(va), hex(f), size, row['symbol'])
    return src, shape(obj, name)


def target(va):
    data = at('.text', va, rows[va]['end'] - va)
    assert digest(data) == rows[va]['target_body_sha256']
    return data


def check_fixed(src, data, fields):
    masked = set()
    for offset, (_, kind, add) in fields.items():
        assert kind in (2, 4, 9) and add == -4
        masked.update(range(offset, offset + 4))
    assert all(i in masked or a == b for i, (a, b) in enumerate(zip(src, data, strict=True)))
    print('fixed bytes checked', len(src) - len(masked))


word, fields = body(WORD)
small, witness = body(SMALL)
pad, helpers = body(PAD)
check_fixed(pad, target(PAD), helpers)
peer = target(SMALL)
check_fixed(small, peer, witness)
assert len(fields) == len(witness) == len(set(fields.values())) == 5
assert set(fields.values()) == set(witness.values())
relative = [(s, a) for s, info, a in struct.iter_unpack('<QQq', section(node, '.rela.dyn').data())
            if info == 8]
bindings = {}
for i, key in witness.items():
    sym, kind, add = key
    ref = symbols.get_symbol(sym)
    address = SMALL + i + struct.unpack_from('<i', peer, i)[0] - add
    if kind == 2:
        sec = obj.get_section(ref['st_shndx'])
        start = ref['st_value']
        literal = sec.data()[start:start + (ref['st_size'] or sec['sh_size'])]
        assert literal and at('.rodata', address, len(literal)) == literal
        print('literal', hex(address), len(literal), repr(literal[:20]))
    else:
        assert kind == 9 and ref.name == rows[PAD]['symbol']
        assert [s for s, a in relative if a == PAD] == [address]
        at('.got', address, 8)
        print('GOT', hex(address), '->', hex(PAD))
    bindings[key] = address

linked = bytearray(word)
for i, key in fields.items():
    struct.pack_into('<i', linked, i, bindings[key] + key[2] - (WORD + i))
    print('field', hex(i), key, hex(bindings[key]), linked[i:i+4].hex())
actual = target(WORD)
compare(actual, linked)
diff = [i for i, (a, b) in enumerate(zip(word, actual)) if a != b]
print('unlinked differences', diff)
print('raw', len(word) - len(diff), 'linked', len(linked), digest(linked))
assert len(diff) == 19
reject(actual, 395, linked)
reject(actual, 12, linked)

# Incoming method slot. Compare the pre-loader table and its dynamic fixup.
table = '.data.rel.ro..Lanon.58baeeae7d5fe476157d296c9f08f803.274'
layout = section(obj, table).data()
assert layout == struct.pack('<4Q', 0, 8, 8, 0)
slot, = [s for s, a in relative if a == WORD]
entry, = relocations(obj, table)
assert (entry['r_offset'], entry['r_info_type'], entry['r_addend']) == (24, 1, 0)
assert symbols.get_symbol(entry['r_info_sym'])['st_shndx'] == obj.get_section_index(
    '.text.' + rows[WORD]['symbol'])
compare(at('.data.rel.ro', slot - 24, 32), layout)
assert [(s, a) for s, a in relative if slot - 24 <= s < slot + 8] == [(slot, WORD)]
print('method', hex(slot), '->', hex(WORD), layout.hex())

md = cs.Cs(cs.CS_ARCH_X86, cs.CS_MODE_64)
md.detail = True
code = {ins.address: ins for ins in md.disasm(actual, WORD)}
assert sum(i.size for i in code.values()) == len(actual)
pending, seen, calls = [WORD], set(), []
while pending:
    pc = pending.pop()
    if pc in seen:
        continue
    ins = code[pc]
    seen.add(pc)
    if ins.group(cs.CS_GRP_JUMP):
        assert ins.operands[0].type == cs.x86.X86_OP_IMM
        pending.append(ins.operands[0].imm)
        print(hex(pc), ins.mnemonic, ins.op_str)
    if ins.group(cs.CS_GRP_CALL):
        calls.append(pc)
        assert ins.operands[0].mem.base == cs.x86.X86_REG_RIP
        assert pc + ins.size + ins.disp == bindings[fields[395]]
    if ins.mnemonic not in ('jmp', 'ret'):
        pending.append(pc + ins.size)
assert seen == code.keys() and calls == [WORD + 393]
print('reachable instructions', len(seen), 'calls', list(map(hex, calls)))

def flags(buf):
    return [i.bytes.hex() for i in md.disasm(buf, 0) if i.mnemonic == 'test'][:2]


# Independently compiled trait calls exercise the two formatting flag checks.
with tempfile.TemporaryDirectory(dir='work') as tmp:
    out = Path(tmp) / 'dispatch.o'
    command = [*rust, '--crate-type', 'lib', '--emit=obj', '-O', HERE / 'dispatch.rs', '-o', out]
    run(*command)
    first = out.read_bytes()
    run(*command)
    compare(first, out.read_bytes())
    probe = ELFFile(io.BytesIO(first))
    for name, va, typecode in [('word', WORD, 'j'), ('narrow', SMALL, 'm')]:
        sec = '.text.' + name
        data = section(probe, sec).data()
        rels = relocations(probe, sec)
        names = [section(probe, '.symtab').get_symbol(r['r_info_sym']).name for r in rels]
        assert len(names) == 3 and all(r['r_info_type'] == 9 for r in rels)
        for symbol, trait in zip(names, ['Display', 'LowerHex', 'UpperHex']):
            assert typecode + 'Nt' in symbol and trait in symbol
        assert flags(data) == flags(target(va)) == ['a900000002', 'a900000004']
        print(name, 'probe', len(data), data.hex(), 'target', len(target(va)), 'different', names)
