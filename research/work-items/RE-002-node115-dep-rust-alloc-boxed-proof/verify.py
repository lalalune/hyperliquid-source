"""RE-002 #3929. Run from repository root. Static inputs only."""
import hashlib
import io
import json
import struct
import subprocess
import tempfile
from pathlib import Path

from capstone import Cs, CS_ARCH_X86, CS_MODE_64
from elftools.elf.elffile import ELFFile

PACKET = Path(__file__).resolve().parent
SHA = 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
RUST = '59807616e1fa2540724bfbac14d7976d7e4a3860'
# Error table, enclosing caller, one RIP-relative table use per caller
ROWS = [
    (0x6400ec8, 0x15e1140, 0x15e11fc),
    (0x640e338, 0x17419c0, 0x1741a83),
    (0x644b198, 0x2cca4b0, 0x2cca573),
    (0x644b198, 0x2cca640, 0x2cca703),
    (0x644f718, 0x2cf0080, 0x2cf01ff),
    (0x645b0b0, 0x2e86380, 0x2e8643a),
    (0x64c4178, 0x5c700a0, 0x5c7010e),
    (0x64c6838, 0x5cf57b0, 0x5cf57f9),
]


def check(ok, reason):
    if not ok:
        raise ValueError(reason)


def run(*args):
    return subprocess.check_output(args)


def digest(data):
    return hashlib.sha256(data).hexdigest()


def section(obj, sym):
    return obj.get_section(sym['st_shndx'])


def edges(obj, sec):
    syms = obj.get_section_by_name('.symtab')
    rel = obj.get_section_by_name('.rela' + sec.name)
    return {r['r_offset']: (syms.get_symbol(r['r_info_sym']), r['r_info_type'],
                            r['r_addend']) for r in rel.iter_relocations()}


def pc32(body, offset, place, dest):
    return body[:offset] + struct.pack('<i', dest - (place + offset + 4)) + body[offset+4:]


def compare(actual, expected):
    check(actual == expected, 'linked body mismatch')


def reject(actual, expected):
    try:
        compare(actual, expected)
    except ValueError:
        return
    raise ValueError('accepted corruption')


raw = Path('artifacts/node/115/hl-node').read_bytes()
check(digest(raw) == SHA, 'node digest')
node = ELFFile(io.BytesIO(raw))
comment = node.get_section_by_name('.comment').data()
check(RUST.encode() in raw and b'rustc version 1.95.0' in comment
      and b'LLD 22.1.2' in comment and b'alloc/src/boxed' not in raw, 'provenance')
print('RE-002 #3929 node115', SHA)
rustc = ['rustc', '+1.95.0']
version = run(*rustc, '-Vv').decode()
check(RUST in version and 'x86_64-unknown-linux-gnu' in version, 'compiler')
print(version.strip())
root = Path(run(*rustc, '--print', 'sysroot').decode().strip())
src = root / 'lib/rustlib/src/rust/library/alloc/src/boxed/convert.rs'
if src.exists():
    check(digest(src.read_bytes()) == '1534b6cd36659f2753a6633dd4bd25d7f9bbccb0ff1d83e3adc5fb52569fb45e', 'source')
lib = Path(run(*rustc, '--print', 'target-libdir').decode().strip())
archive, = lib.glob('liballoc-*.rlib')
check(digest(archive.read_bytes()) == '74b8a1e7acb9cb7e505d2a212fab58be7691f138349ca5914c875b6efb843368', 'liballoc')
member, = [m for m in run('ar', 't', archive).splitlines() if m.endswith(b'.o')]
alloc = ELFFile(io.BytesIO(run('ar', 'p', archive, member)))
with tempfile.TemporaryDirectory(dir='work') as tmp:
    out = Path(tmp) / 'probe.o'
    run(*rustc, '--crate-type=lib', '-O', '--emit=obj', PACKET / 'witness.rs', '-o', out)
    probe = ELFFile(io.BytesIO(out.read_bytes()))

table = section(probe, edges(probe, probe.get_section_by_name('.text.boxed_string'))[57][0])
slots = edges(probe, table)
check(set(slots) == {0,24,32,40,48,56,64,72,80} and
      all((k,a) == (1,0) for _,k,a in slots.values()), 'Error table relocations')
methods = {i: section(probe, slots[i][0]) for i in [0,40,48,56,64,72,80]}
check('StringError' in methods[0].name and len(table.data()) == 88, 'boxed type')
ro = node.get_section_by_name('.rodata')
pool = ro.data()
predictions = {}
for slot, width in [(56,16),(64,40)]:
    sec = methods[slot]
    (off, (sym, kind, add)), = edges(probe, sec).items()
    check((kind,add) == (2,-4), 'PC32 required')
    start = sym['st_value']
    constant = section(probe, sym).data()[start:start+width]
    count = pool.count(constant)
    check(len(constant) == width and count > 0, 'constant missing')
    dest = ro['sh_addr'] + pool.index(constant)
    if slot == 56:
        check(count == 1, 'ambiguous TypeId')
    print('slot', slot, 'object', sec.data().hex(), 'offset', off,
          'literal', constant.hex(), 'rodata hits', count, 'first', hex(dest))
    predictions[slot] = sec.data(), off, dest, constant

# Only the selected table/field addresses come from the placement hypothesis.
rels = {a:c for a,b,c in struct.iter_unpack('<QQq', node.get_section_by_name('.rela.dyn').data()) if b == 8}
index = {}
for row in Path('work/index/node-115-fde.tsv').read_text().splitlines()[1:]:
    fields = row.split()
    index[int(fields[0],16)] = (int(fields[1],16), int(fields[4],16))
md = Cs(CS_ARCH_X86, CS_MODE_64)
md.detail = True


def read(va, size):
    offset, = node.address_offsets(va, size)
    return raw[offset:offset+size]


def body(va):
    end, fde = index[va]
    length, delta, disp, size = struct.unpack('<IIiI', read(fde,16))
    cie = read(fde+4-delta, 32)
    check(length >= 12 and cie[4:8] == bytes(4) and
          (cie[8:17] == b'\x01zR\0\x01x\x10\x01\x1b' or
           cie[8:12] == b'\x01zPL' and cie[24:25] == b'\x1b'), 'CIE '+cie.hex())
    check(fde+8+disp == va and va+size == end, 'FDE range')
    return read(va,size)


def decode(va):
    data = body(va)
    ins = list(md.disasm(data,va))
    check(sum(i.size for i in ins) == len(data), 'instruction boundary')
    return ins


def rip(i):
    check('rip' in i.op_str, 'RIP reference')
    return i.address+i.size+i.disp


windows = {w['start']:w for w in json.loads(Path('research/catalogue/byte-coverage.json').read_bytes())['windows']
           if w['target'] == 'node115'}
seen = set()
for base, caller, site in ROWS:
    ins = decode(caller)
    use, = [i for i in ins if i.address == site]
    check(use.mnemonic == 'lea' and rip(use) == base, 'caller xref')
    print(f'caller {caller:x}+{site-caller:x} -> {base:x}')
    if base in seen:
        continue
    seen.add(base)
    targets = {i:rels[base+i] for i in slots}
    display = targets[40]
    check(methods[40].data()[8:24] == read(base+8,16) == table.data()[8:24] == read(display+8,16)
          == struct.pack('<QQ',24,8) and rels[display] == targets[0]
          and rels[display+24] == targets[32] and (targets[24],targets[32]) ==
          (0x141e6c0,0x141eae0), 'Display supertrait')
    for slot in [48,72,80]:
        compare(body(targets[slot]), methods[slot].data())
    description_va = rip(decode(targets[64])[0])
    for slot, (code,off,dest,literal) in predictions.items():
        va = targets[slot]
        data = body(va)
        check([i.mnemonic for i in decode(va)] == (
            ['mov','movups','movups','ret'] if slot == 56 else ['lea','mov','ret']),
            'straight-line CFG')
        if slot == 64:
            dest = description_va
            compare(read(dest,len(literal)), literal)
        predicted = pc32(code,off,va,dest)
        compare(data,predicted)
        check(digest(data) == windows[va]['target_body_sha256'], 'catalogue')
        if slot == 56:
            damaged = bytearray(data)
            damaged[off] ^= 1
            reject(damaged,predicted)
            print(f'{va:x} {data.hex()} prior={windows[va]["raw_equal_bytes"]}/14 '
                  f'description={targets[64]:x}->{description_va:x} drop={targets[0]:x}')
    drop = decode(targets[0])
    print('drop edge', hex(rip(drop[-2])), '->', hex(rels[rip(drop[-2])]))
    check(len(body(targets[0])) == 21 and drop[2].mnemonic == 'je'
          and drop[2].operands[0].imm == drop[-1].address and drop[-1].mnemonic == 'ret'
          and drop[-3].op_str == 'edx, edx' and drop[-3].mnemonic == 'xor'
          and drop[-2].mnemonic == 'jmp' and rip(drop[-2]) in rels, 'drop CFG')

    check(rels[rip(drop[-2])] == 0x635de30, 'shared drop helper')
helper_code = decode(0x635de30)
check(helper_code[3].op_str == 'edx, edx' and helper_code[3].mnemonic == 'test'
      and helper_code[4].mnemonic == 'jne' and helper_code[4].operands[0].imm == 0x635ded0,
      'third argument branch')
for i in helper_code[:7]:
    print(f'{i.address:#x} {i.mnemonic} {i.op_str}'.rstrip())
print('probe drop', methods[0].data().hex(), 'target example',body(targets[0]).hex())
check(len(methods[0].data()) == 24 and b'\xba\x01\0\0\0' in methods[0].data(), 'probe drop')
for slot,va in [(24,0x141e6c0),(32,0x141eae0)]:
    name = slots[slot][0].name
    check('11StringError' in name, 'formatter identity')
    formatter = alloc.get_section_by_name('.text.'+name)
    (off,(sym,k,a)), = edges(alloc,formatter).items()
    check((off,k,a) == (16,9,-4) and len(body(va)) == 20, 'GOTPCREL')
    changes = [i for i in range(off) if body(va)[i] != formatter.data()[i]]
    check(changes == ([] if slot == 24 else [2,5,9]), 'formatter differences')
    print("object", formatter.data().hex(), "target", body(va).hex(),
          "nonrel differences", changes, "prior", windows[va]['raw_equal_bytes'])
    tail = decode(va)[-1]
    check(tail.mnemonic == 'jmp', 'formatter tail')
    got = rip(tail)
    helper = rels[got]
    check(digest(body(helper)) == windows[helper]['target_body_sha256'], 'helper hash')
    check(('5Debug3fmt' if slot == 24 else '9Formatter3pad') in windows[helper]['label'],
          'helper attribution')
    print(f'{va:x} {sym.name} GOT={got:x} -> {helper:x} size={len(body(helper))}',
          windows[helper]['id'])
print('PASS 7 TypeId PC32 predictions, 7 rejected displacement mutations, 7 description checks')
