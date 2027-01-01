"""Run from repository root. Optional pinned source rebuild uses work/arc."""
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

def _strict_object_pairs_262_2234(pairs):
    obj = {}
    for key, value in pairs:
        if key in obj:
            raise ValueError("duplicate JSON key: %r" % (key,))
        obj[key] = value
    return obj



BASE = Path(__file__).resolve().parent
SHA = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
PINS = {
    "1.7.0": "7b3d0060af21e8d11a926981cc00c6c1541aa91dd64b9f881985c3da1094425f",
    "1.7.1": "69f7f8c3906b62b754cd5326047894316021dcfe5a194c8ea52bdd94934a3457",
}
if not __debug__:
    raise RuntimeError("assertions required")
sha = lambda data: hashlib.sha256(data).hexdigest()
blob = Path("artifacts/node/115/hl-node").read_bytes()
assert sha(blob) == SHA
print("RE-002 #115", SHA, "capstone", cs.__version__, "pyelftools", elftools.__version__)
elf = ELFFile(io.BytesIO(blob))
assert elf['e_machine'] == 'EM_X86_64'
sections = [elf.get_section_by_name(n) for n in ('.text', '.rodata', '.data.rel.ro', '.eh_frame', '.plt')]


def read(va, size):
    for s in sections:
        i = va - s['sh_addr']
        if 0 <= i <= s['sh_size'] - size:
            p = s['sh_offset'] + i
            return blob[p:p+size]
    raise ValueError(hex(va))


rel = {a: v for a, typ, v in struct.iter_unpack('<QQq', elf.get_section_by_name('.rela.dyn').data())
       if typ == 8}
paths = {}
for name in ('list', 'fast', 'helping'):
    path = f'/home/ubuntu/hl/code_Mainnet/z_vendor/arc-swap/src/debt/{name}.rs'.encode()
    addr = blob.index(path)
    assert read(addr, len(path)) == path
    paths[addr] = name, len(path)
assert blob.count(b'z_vendor/arc-swap/') == 3 and min(paths)+29 == 0x432da3
locations = {}
for addr, v in rel.items():
    if v in paths:
        name, size = paths[v]
        length, line, col = struct.unpack('<QII', read(addr+8, 16))
        assert length == size
        locations[addr] = (name, line, col)
assert len(locations) == 9
md = cs.Cs(cs.CS_ARCH_X86, cs.CS_MODE_64)
md.detail = True
starts = {0x4740320, 0x4740630, 0x4740700, 0x474f6a0, 0x474b310, 0x474b5a0,
          0x474fb00, 0x474fcb0, 0x474eb40, 0x474f800, 0x1457500, 0x14574a0, 0x4752f70,
          0x1681da0, 0x167bbb6}
catalogue = {w['start']: w for w in json.load(open('research/catalogue/byte-coverage.json'), object_pairs_hook=_strict_object_pairs_262_2234)['windows']
             if w['start'] in starts}
code = {}
refs = {}
reachable = set()
for row in open('work/index/node-115-fde.tsv'):
    if not row.startswith('0x'):
        continue
    fields = row.split()
    start, end, fde, cie = (int(fields[k], 0) for k in (0, 1, 4, 5))
    if start not in starts:
        continue
    # Both observed CIEs use signed PC-relative 32-bit initial locations.
    back, delta, size = struct.unpack('<IiI', read(fde+4, 12))
    assert cie == fde+4-back and cie in (0xca6ed8, 0x103d604)
    assert (fde+8+delta, start+size) == (start, end)
    body = read(start, size)
    w = catalogue[start]
    assert w['end'] == end and sha(body) == w['target_body_sha256']
    ins = {i.address: i for i in md.disasm(body, start)}
    assert sum(i.size for i in ins.values()) == size
    code.update(ins)
    for a, i in ins.items():
        for op in i.operands:
            if op.type == cs.CS_OP_MEM and op.mem.base == cs.x86.X86_REG_RIP:
                refs[a] = a+i.size+op.mem.disp
    pending = [start]
    while pending:
        a = pending.pop()
        if a in reachable:
            continue
        i = ins[a]
        reachable.add(a)
        if a == 0x474f8b2:
            table = refs[0x474f844]
            assert refs[0x474f949] == table == 0x7dfa7c
            assert read(a-10, 12).hex() == '83e10349630c8a4c01d1ffe1'
            tags = [table+d for d in struct.unpack('<4i', read(table, 16))]
            assert tags == [0x474f8b4, 0x474f8bd, 0x474f920, 0x474fa83]
            assert read(tags[2], 7).hex() == '488b45504839d0'
            assert ins[0x474f927].mnemonic == 'jne' and ins[0x474f927].operands[0].imm == 0x474fa10
            print('control & 3', *map(hex, tags))
            pending.extend(tags)
        if i.group(cs.CS_GRP_JUMP) and i.operands[0].type == cs.CS_OP_IMM:
            dst = i.operands[0].imm
            if start <= dst < end:
                pending.append(dst)
        if i.mnemonic not in ('jmp', 'ret', 'ud2') and a+i.size < end:
            pending.append(a+i.size)
    print(f'{start:x}..{end:x} fde={fde:x} {w["id"]}')
assert starts <= reachable
assert 'overflow_panic3add' in catalogue[0x1681da0]['label']
assert 'assert_failedjj' in catalogue[0x167bbb6]['label']
assert read(0x63f0a50, 6).hex() == 'ff2522d70f00'
plt = elf.get_section_by_name('.rela.plt')
resume, = [r for r in plt.iter_relocations() if r['r_offset'] == 0x64ee178]
assert resume['r_info_type'] == 7
assert elf.get_section(plt['sh_link']).get_symbol(resume['r_info_sym']).name == '_Unwind_Resume'
print('63f0a50 -> 64ee178 _Unwind_Resume')
for a, t in sorted(refs.items()):
    if t in locations:
        print(f'{a:x} -> {t:x}', *locations[t])
assert set(locations) <= set(refs.values())


def edge(a, dst, raw=None):
    i = next(md.disasm(raw or bytes(code[a].bytes), a))
    assert i.mnemonic in ('call', 'jmp')
    assert a in reachable or a == 0x14574f8  # cleanup after ud2
    if i.operands[0].type == cs.CS_OP_IMM:
        actual = i.operands[0].imm
    else:
        assert i.operands[0].mem.base == cs.x86.X86_REG_RIP
        actual = rel[a+i.size+i.operands[0].mem.disp]
    if actual != dst:
        raise ValueError(f'{a:x} reached {actual:x}, expected {dst:x}')
    print(f'{a:x} {i.mnemonic} -> {dst:x}')


for a, slot in [(0x4740342, 8), (0x474064e, 24), (0x4740721, 24), (0x474f6c9, 16)]:
    arg = bytes.fromhex('4883c010 48894424') + bytes([slot]) + bytes.fromhex('488d7c24') + bytes([slot])
    assert read(a-14, 14) == arg
    if slot != 16:
        assert read(a-17, 3) == bytes.fromhex('488b07')
    edge(a, 0x474fb00)
for dst, sites in [
    (0x474fb00, [0x474f944]), (0x474fcb0, [0x474b36e, 0x474b5f7]),
    (0x474eb40, [0x474fc0a, 0x474fc59]), (0x474f800, [0x474fdcc, 0x474fe39]),
    (0x1457500, [0x474fc3e, 0x474fe09]), (0x14574a0, [0x474fc69, 0x474fe43]),
    (0x4752d60, [0x474fc27, 0x474fdf5]), (0x167bbb6, [0x14574e8, 0x474eddb, 0x4752fc4]),
    (0x63f0a50, [0x14574f8]), (0x1681da0, [0x474edea]),
]:
    for site in sites:
        edge(site, dst)
for a in (0x1457501, 0x474fb2e, 0x474fce7, 0x474f831):
    assert refs[a] == 0x64dfc48 and rel[refs[a]] == 0x64ffe48
assert refs[0x1457576] == refs[0x474fbb4] == 0x4545b0
assert struct.unpack('<QQ', read(0x4545b0, 16)) == (3, 3)
assert refs[0x14574d1] == 0x459280 and int.from_bytes(read(0x459280, 8), 'little') == 1
assert locations[refs[0x14574d8]] == ('list', 117, 9)
assert locations[refs[0x474ede3]] == ('fast', 50, 21)
print('shared head 64dfc48 -> 64ffe48, vector 4545b0 = 3,3')
bad = bytearray(code[0x474fc3e].bytes)
bad[2:] = struct.pack('<i', 0x64dfc38 - 0x474fc44)
try:
    edge(0x474fc3e, 0x1457500, bytes(bad))
except ValueError as exc:
    print('rejected redirected GOT call', exc)
else:
    raise AssertionError('accepted wrong helper')


def section(data, needle):
    obj = ELFFile(io.BytesIO(data))
    sec, = [s for s in obj.iter_sections() if s.name.startswith('.text.') and needle in s.name]
    return sec.data(), obj.get_section_by_name('.rela'+sec.name)


def build(version, checked, tmp):
    archive = Path('work/arc', version+'.crate').read_bytes()
    assert sha(archive) == PINS[version]
    with tarfile.open(fileobj=io.BytesIO(archive)) as tar:
        tar.extractall(tmp, filter='data')
    src = tmp / ('arc-swap-'+version) / 'src'
    for name, line, col in locations.values():
        token = (src / 'debt' / (name+'.rs')).read_text().splitlines()[line-1][col-1:]
        assert token.startswith(('assert_eq!', 'expect(', 'unwrap(', 'unreachable!', '(i + offset', 'i + offset')), token
    flags = ['rustc', '+1.95.0', '--edition=2018', '-Copt-level=3', '-Coverflow-checks='+checked]
    subprocess.run(flags + ['--crate-name=arc_swap', '--crate-type=rlib', '--emit=obj,link',
                            '-Cembed-bitcode=yes', '--cap-lints=allow', str(src/'lib.rs')], cwd=tmp, check=True)
    drop, reloc = section((tmp/'arc_swap.o').read_bytes(), 'LocalNode$u20$as')
    assert [(r['r_offset'], r['r_info_type'], r['r_addend']) for r in reloc.iter_relocations()] == [
        (52, 2, -4), (59, 2, -4), (74, 9, -4), (89, 4, -4)]
    symbols = reloc.elffile.get_section(reloc['sh_link'])
    names = [symbols.get_symbol(r['r_info_sym']).name for r in reloc.iter_relocations()]
    assert 'assert_failedjj' in names[2] and names[3] == '_Unwind_Resume'
    target = read(0x14574a0, 93)
    diff = [i for i, (a, b) in enumerate(zip(drop, target)) if a != b]
    row = catalogue[0x14574a0]
    assert len(drop) == 93 and len(diff) == row['bytes'] - row['raw_equal_bytes']
    assert row['non_relocation_difference_offsets'] == []  # and every difference is in an operand field:
    assert all(any(off <= i < off+4 for off in (52, 59, 74, 89)) for i in diff)
    subprocess.run(flags + ['--crate-type=staticlib', '-Clto=thin', '--extern', 'arc_swap=libarc_swap.rlib',
                            str(BASE/'probe.rs')], cwd=tmp, check=True)

    def member(prefix):
        names = subprocess.check_output(['ar', 't', 'libprobe.a'], cwd=tmp).decode().splitlines()
        name, = [n for n in names if n.startswith(prefix)]
        return subprocess.check_output(['ar', 'p', 'libprobe.a', name], cwd=tmp)

    get, _ = section(member('probe.arc_swap.'), '4Node3get')
    load, reloc = section(member('probe.probe.'), 'InnerStrategy')
    print(version, 'overflow='+checked, 'drop diff', diff, 'get', len(get), '/208 load', len(load), '/723', sha(load))
    ins = list(md.disasm(load, 0))
    if checked == 'no':
        assert len(load) != 723 and not any('panic_const_add_overflow' in s.name for s in
            reloc.elffile.get_section(reloc['sh_link']).iter_symbols())
        return
    # From offset load through pointer recheck, ending before its conditional branch.
    block = load[0x16:0x10e]
    native = read(0x474eb59, len(block))
    assert not any(0x16 <= r['r_offset'] < 0x10e for r in reloc.iter_relocations())
    branches = [i for i in ins if 0x16 <= i.address < 0x10e and i.group(cs.CS_GRP_JUMP)
                and i.operands[0].imm > 0x133]
    assert len(branches) == 7
    mask = set()
    for i in branches:
        t = code[0x474eb43+i.address]
        assert i.mnemonic == t.mnemonic and t.operands[0].imm == 0x474ede3
        assert i.operands[0].imm == 0x27d and i.imm_size == 4
        mask.update(range(i.address+i.imm_offset-0x16, i.address+i.size-0x16))
    assert any(r['r_offset'] == 0x286 and 'panic_const_add_overflow' in
               reloc.elffile.get_section(reloc['sh_link']).get_symbol(r['r_info_sym']).name
               for r in reloc.iter_relocations())
    diff = [i for i, (a, b) in enumerate(zip(block, native)) if a != b]
    assert len(block) == 248 and set(diff) <= mask
    assert diff == [37, 67, 97, 123, 124, 150, 176, 202]
    print('scan raw diff', diff, 'masked offsets', sorted(mask), 'equal outside mask', len(block)-len(mask))


if sys.argv[1:] == ['--build']:
    print(subprocess.check_output(['rustc', '+1.95.0', '-V'], text=True).strip())
    for v, checks in [('1.7.1', 'yes'), ('1.7.0', 'yes'), ('1.7.1', 'no')]:
        with tempfile.TemporaryDirectory(dir=Path('work/arc').resolve()) as d:
            build(v, checks, Path(d))
else:
    assert len(sys.argv) == 1
print('PASS')
