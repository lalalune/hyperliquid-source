"""RE-004 #3908. Offline only. Run from the repository root."""
import csv
import hashlib
import json
from pathlib import Path
import struct
import subprocess
import tempfile
import capstone as cs
from elftools.elf.elffile import ELFFile

HERE = Path(__file__).resolve().parent
BASE = 0x22b3160
SHA = 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
if not __debug__:
    raise RuntimeError("checks require normal Python")
node = Path('artifacts/node/115/hl-node')
assert hashlib.sha256(node.read_bytes()).hexdigest() == SHA
print('RE-004 #3908 node115', SHA, 'capstone', cs.__version__)
elf = ELFFile(node.open('rb'))
loads = [p for p in elf.iter_segments() if p['p_type'] == 'PT_LOAD']


def read(a, n):
    if n < 0:
        raise ValueError('negative read length')
    p, = [p for p in loads if p['p_vaddr'] <= a and a+n <= p['p_vaddr']+p['p_filesz']]
    elf.stream.seek(p['p_offset'] + a - p['p_vaddr'])
    return elf.stream.read(n)


def unpack(a, fmt):
    return struct.unpack('<'+fmt, read(a, struct.calcsize('<'+fmt)))


def rows(path):
    with open(path) as f:
        return list(csv.DictReader(f, delimiter='\t'))


index = {int(r['start_va'], 16): r for r in rows('work/index/node-115-fde.tsv')}
inventory = HERE.parent / 'RE-004-node115-assets-mapped-inventory/inventory.tsv'
mapped = {(int(r['start_va'], 16), int(r['end_va'], 16)) for r in rows(inventory)}
assert all(int(index[a]['end_va'], 16) == b for a, b in mapped)
windows = json.loads(Path('research/catalogue/byte-coverage.json').read_bytes())['windows']
qualified = {(w['start'], w['end']) for w in windows if w['relocation_qualified']}
assets = {(w['start'], w['end']) for w in windows
          if w['component'] == 'assets' and w['relocation_qualified']}
print('mapped, assets overlap, sibling only, unmatched, additional assets',
      len(mapped), len(mapped & assets), len((mapped & qualified)-assets),
      len(mapped-qualified), len(assets-mapped))
assert (BASE, BASE+312) in mapped


def fde(a):
    row = index[a]
    f = int(row['fde_va'], 16)
    length, back, delta, size = unpack(f, 'IIiI')
    assert length >= 12 and f+4-back == int(row['cie_va'], 16)
    assert f+8+delta == a and a+size == int(row['end_va'], 16)
    assert row['section'] == '.text'
    return read(a, size)


md = cs.Cs(cs.CS_ARCH_X86, cs.CS_MODE_64)
md.detail = True


def decode(a, data):
    ins = list(md.disasm(data, a))
    assert sum(i.size for i in ins) == len(data)
    return {i.address: i for i in ins}


def trace(a, first, end, expected):
    body = decode(a, fde(a))
    assert first in body and end in body
    actual = '|'.join((i.mnemonic+' '+i.op_str).replace('qword ptr ', '')
                      for pc, i in body.items() if first <= pc < end and i.mnemonic != 'nop')
    assert actual == expected, actual
    print(hex(a), hex(first), actual)


trace(0x2913750, 0x2913eb4, 0x2913f3c,
      'mov rcx, [rax + 0x10]|mov [rsp + 0x1f0], 0|mov [rsp + 0x1f8], rcx|'
      'mov [rsp + 0x1e8], rax|lea rdi, [rsp + 0x80]|lea rsi, [rsp + 0x1e8]|'
      'call 0x22b3160|mov [rsp], r15|mov rax, [rsp + 0x80]|mov [rsp + 8], rax|'
      'mov rbp, [rsp + 0x88]|mov r13, [rsp + 0x90]|shl r13, 3|xor r15d, r15d|'
      'cmp r13, r15|je 0x2913fe9|mov rsi, [rbp + r15]|add r15, 8|mov rdi, r14|'
      'call 0x2bee760|jmp 0x2913f20')
trace(0x2bdf8f0, 0x2be0848, 0x2be0879,
      'mov rax, [rsp + 0x70]|mov [rsp + 0x3f8], 0|mov [rsp + 0x400], rax|'
      'mov [rsp + 0x3f0], rbp|mov rdi, r13|lea rsi, [rsp + 0x3f0]|call 0x22b3160')
trace(0x2bee760, 0x2bee771, 0x2bee7a9,
      'movabs rcx, 0x346dc5d63886594b|mov rax, rsi|mul rcx|mov r14, rdx|'
      'shr r14, 0xb|cmp r14, [rdi + 0x7d0]|jae 0x2beebd5|mov r12, rsi|'
      'mov rbx, rdi|mov r13, [rdi + 0x7c8]|imul r15, r14, 0x510')
# For n=10000*q+r the error term n*excess/2^75 is less than one.
excess = 10000*0x346dc5d63886594b - 2**75
assert 0 <= excess*(2**64-1) < 2**75
print('u64 reciprocal excess', excess)

target = fde(BASE)
assert len(target) == 312
ins = decode(BASE, target)
for i in ins.values():
    if i.group(cs.CS_GRP_JUMP):
        assert i.operands[0].imm in ins
f = int(index[BASE]['fde_va'], 16)
aug, delta = unpack(f+16, 'Bi')
lsda = f+17+delta
assert aug == 4 and lsda == 0x208f88
# Omitted LPStart/type table, ULEB128 call site table.
assert read(lsda, 4) == bytes.fromhex('ffff0110')
it = iter(read(lsda+4, 16))


def uleb():
    n = shift = 0
    while True:
        x = next(it)
        n |= (x & 127) << shift
        if x < 128:
            return n
        shift += 7


sites = [tuple(uleb() for _ in range(4)) for _ in range(3)]
assert sites == [(0, 231, 0, 0), (231, 28, 278, 0), (259, 53, 0, 0)]
assert BASE+278 in ins
print('LSDA', hex(lsda), sites)
rela = {a: v for a, t, v in struct.iter_unpack('<QQq', elf.get_section_by_name('.rela.dyn').data())
        if t == 8}
assert unpack(0x64443f8, 'QII') == (19, 32, 14)
assert read(rela[0x64443f0], 19) == b'l1/src/asset/pdi.rs'
print('Location', hex(rela[0x64443f0]), 'l1/src/asset/pdi.rs:32:14')
for a, msg in [(0x1681da0, b'add'), (0x1681dc0, b'multiply')]:
    ref = decode(a, fde(a))[a+7]
    expected = b'attempt to '+msg+b' with overflow'
    assert ref.mnemonic == 'lea' and read(a+14+ref.disp, len(expected)) == expected
    print(hex(a), expected)
plt = elf.get_section_by_name('.rela.plt')
slot = 0x63f0a56 + unpack(0x63f0a52, 'i')[0]
assert read(0x63f0a50, 2) == b'\xff%'
jump, = [r for r in plt.iter_relocations() if r['r_offset'] == slot]
assert jump['r_info_type'] == 7
assert elf.get_section(plt['sh_link']).get_symbol(jump['r_info_sym']).name == '_Unwind_Resume'

cmd = ['rustc', '+1.95.0', '--crate-type', 'cdylib', '-O', '-C', 'overflow-checks=yes',
       '-C', 'lto=thin', '-C', 'save-temps', str(HERE/'pdi.rs')]
print(subprocess.check_output(cmd[:2]+['-V'], text=True).strip())
with tempfile.TemporaryDirectory(dir='work') as tmp:
    subprocess.run(cmd, cwd=tmp, check=True)
    obj, = Path(tmp).glob('pdi.pdi.*.rcgu.o')
    with obj.open('rb') as fp:
        rust = ELFFile(fp)
        section, = [s for s in rust.iter_sections()
                    if s.name.startswith('.text.') and '6gather' in s.name]
        built = section.data()
        table = rust.get_section_by_name('.rela'+section.name)
        sym = rust.get_section(table['sh_link'])
        fields = {}
        for r in table.iter_relocations():
            s = sym.get_symbol(r['r_info_sym'])
            name = s.name or rust.get_section(s['st_shndx']).name
            assert r['r_addend'] == -4
            fields[r['r_offset']] = (r['r_info_type'], name)

# Source offset, target offset, ELF type, symbol fragment, effective destination.
edges = [
    (77, 77, 9, 'handle_error', 0x141e264),
    (98, 97, 9, '_rjem_malloc', 0x6355830),
    (234, 234, 2, '.data.rel.ro.', 0x64443f0),
    (240, 240, 9, 'panic_const_mul_overflow', 0x1681dc0),
    (249, 249, 2, '.data.rel.ro.', 0x64443f0),
    (255, 255, 9, 'panic_const_add_overflow', 0x1681da0),
    (274, 274, 9, 'handle_error', 0x141e264),
    (300, 300, 9, '_rjem_sdallocx', 0x635de30),
    (308, 308, 4, '_Unwind_Resume', 0x63f0a50),
]
assert set(fields) == {s for s, *_ in edges}
assert len(built) == len(target)
src = decode(BASE, built)


def destinations(data):
    for s, t, typ, name, dest in edges:
        kind, symbol = fields[s]
        assert kind == typ and name in symbol
        for code, off in [(src, s), (ins, t)]:
            op, = [i for i in code.values() if i.address+i.size == BASE+off+4]
            assert op.mnemonic == ('lea' if typ == 2 else 'call')
            assert (op.imm_size if typ == 4 else op.disp_size) == 4
        address = BASE+t+4+struct.unpack_from('<i', data, t)[0]
        if typ == 9:
            address = rela[address]
        assert address == dest, 'wrong destination'


destinations(target)
for s, t, typ, name, dest in edges:
    label = ''
    if typ == 9:
        body = fde(dest)
        w, = [w for w in windows if w['start'] == dest and w['end'] == dest+len(body)]
        assert w['raw_equal'] and hashlib.sha256(body).hexdigest() == w['target_body_sha256']
        assert name in w['label'] or (dest == 0x1681da0 and 'overflow_panic3add' in w['label'])
        label = w['id']
    print('reloc', hex(s), hex(t), typ, name, hex(dest), *([label] if label else []))

# Model the two actual spill schedules. Only MOVs can occur around the
# allocator, except for a null test and its failure edge.
def allocation(code):
    state = {k: k for k in ('rdi', 'rsi', 'r15', 'rbx', 'r12', 'r13')}
    called = tested = branched = False
    for pc, i in code.items():
        if not BASE+0x56 <= pc < BASE+0x90:
            continue
        if i.mnemonic == 'call':
            assert not called and state['rdi'] == 'r15'
            called = True
            del state['rdi'], state['rsi']
            state['rax'] = 'ptr'
        elif i.mnemonic == 'test':
            assert i.op_str == 'rax, rax' and state['rax'] == 'ptr'
            tested = True
        elif i.mnemonic == 'je':
            assert tested and i.operands[0].imm == BASE+0x105
            assert state['r15'] == 'r15'
            branched = True
        elif i.mnemonic == 'mov' and i.op_str != 'r8, r12':
            left, right = i.op_str.split(', ')
            assert left in ('rbp', 'r14', 'rsi', 'rdi', 'qword ptr [rsp]')
            state[left] = state[right]
        else:
            assert branched and i.op_str == 'r8, r12'
            assert [state[k] for k in ('rdi', 'rsi', 'r14', 'r12', 'r13', 'rbx')] == [
                'rdi', 'rsi', 'ptr', 'r12', 'r13', 'rbx']
            return pc
    raise AssertionError('missing join')


def compare(data):
    for lo, hi in [(0, 0x56), (0x90, 0x138)]:
        mask = {k for s, t, *_ in edges if s == t for k in range(s, s+4)}
        assert all(data[j] == built[j] for j in range(lo, hi)
                   if j not in mask and j != 0xc7), 'body mismatch'
    for code in [decode(BASE, data), src]:
        join = allocation(code)
        tail = [(i.mnemonic, i.op_str) for pc, i in code.items()
                if join <= pc < BASE+0x90 and i.mnemonic != 'nop']
        assert tail == [('mov', 'r8, r12'), ('sub', 'r8, r13'), ('jae', '0x22b3228'),
                        ('mov', 'rsi, qword ptr [rsi]'), ('xor', 'ecx, ecx')]
        branch = code[BASE+0xc6]
        assert branch.mnemonic == 'jb' and branch.operands[0].imm == next(pc for pc, i in code.items()
            if join <= pc < BASE+0x90 and i.op_str == 'rsi, qword ptr [rsi]')
    destinations(data)


compare(target)
for lo, hi in [(0, 0x56), (0x90, 0xc6), (0xc8, 0x138)]:
    assert BASE+lo in ins and BASE+lo in src
    assert hi == len(target) or (BASE+hi in ins and BASE+hi in src)
    n = sum(1 for s, t, *_ in edges if lo <= s == t < hi)
    print('fragment', hex(BASE+lo), hex(BASE+hi), 'raw equal',
          sum(x == y for x, y in zip(target[lo:hi], built[lo:hi])),
          'nonreloc equal', hi-lo-4*n, 'relocation bytes', 4*n)
diff = [i for i in range(312) if built[i] != target[i]]
print('raw equal', 312-len(diff), '/312; differences', *map(hex, diff))
print('compiled body sha256', hashlib.sha256(built).hexdigest())
print('target sha256', hashlib.sha256(target).hexdigest())
for off, reason in [(0x91, 'body mismatch'), (0xf0, 'wrong destination')]:
    bad = bytearray(target)
    if off == 0x91:
        bad[off] ^= 1
    else:
        struct.pack_into('<i', bad, off, 0x64df520-(BASE+off+4))
    try:
        compare(bytes(bad))
    except AssertionError as exc:
        assert str(exc) == reason
        print('rejected', hex(off), reason)
    else:
        raise AssertionError('corruption accepted')
