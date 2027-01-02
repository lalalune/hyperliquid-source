"""Compare independent compiler sections with complete #115 FDEs."""
import csv
import hashlib
import io
import struct
import sys
from pathlib import Path

import capstone as cs
from elftools.elf.elffile import ELFFile

if not __debug__:
    raise RuntimeError('assertions required')
sha = lambda b: hashlib.sha256(b).hexdigest()
raw = Path('artifacts/node/115/hl-node').read_bytes()
assert sha(raw) == 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
print('node115', sha(raw), 'capstone', cs.__version__)
elf = ELFFile(io.BytesIO(raw))
segments = [s for s in elf.iter_segments() if s['p_type'] == 'PT_LOAD']


def va(a, n):
    if isinstance(n, bool) or n <= 0:
        raise ValueError("va length must be positive")
    off, = [s['p_offset'] + a - s['p_vaddr'] for s in segments
            if s['p_vaddr'] <= a and a+n <= s['p_vaddr']+s['p_filesz']]
    return raw[off:off+n]


index = {}
with open('work/index/node-115-fde.tsv') as f:
    for row in csv.DictReader(f, delimiter='\t'):
        index[int(row['start_va'], 0)] = (int(row['fde_va'], 0), int(row['size']))


def extent(a):
    f, n = index[a]
    length, cie, delta, size = struct.unpack('<IIiI', va(f, 16))
    assert length >= 12 and f+8+delta == a and size == n
    assert va(f+4-cie+4, 4) == bytes(4)
    return f, n


md = cs.Cs(cs.CS_ARCH_X86, cs.CS_MODE_64)
md.detail = True


def cfg(a, data):
    ins = list(md.disasm(data, a))
    assert sum(i.size for i in ins) == extent(a)[1] == len(data)
    starts = {i.address for i in ins}
    calls = []
    for i in ins:
        if i.group(cs.CS_GRP_JUMP):
            assert i.operands[0].type == cs.CS_OP_IMM and i.operands[0].imm in starts
        if i.group(cs.CS_GRP_CALL) and i.operands[0].type == cs.CS_OP_IMM:
            calls.append(i.operands[0].imm)
    return calls


rel = {a: v for a, t, v in struct.iter_unpack('<QQq', elf.get_section_by_name('.rela.dyn').data())
       if t == 8}
assert rel[0x64df520] == 0x1681da0
extent(0x1681da0)
for loc in [0x643b688, 0x6440bd8]:
    assert rel[loc] == 0x439c31 and va(rel[loc], 37) == b'z_forks/bincode-fork/src/enc/write.rs'
    assert struct.unpack('<QII', va(loc+8, 16)) == (37, 78, 9)
print('overflow locations 643b688 6440bd8 -> 439c31 write.rs 78:9 GOT 64df520 -> 1681da0')

names = dict(measure_second=0x24e8860, measure_first=0x24e82a0,
             composite=0x2702730, write_record=0x2702610,
             varint_u64_ordered=0x29360e0, **{'5LimbsyENt': 0x2788050})
edges = dict(size_tree_a=0x2455c00, size_tree_b=0x2455870,
             write_tree=0x2455520, write_a=0x24e84c0, write_b=0x24e8690,
             do_reserve_and_handle=0x231e050, panic_const_add_overflow=0x64df520)
for a in [0x2455c00, 0x2455870, 0x2455520, 0x24e84c0, 0x24e8690]:
    f, n = extent(a)
    calls = cfg(a, va(a, n))
    assert calls == ([0x29360e0, 0x2788050, 0x2788050] if n == 900 else
                     [0x2935e30, 0x2787fd0, 0x2cd80f0])
    for b in calls:
        extent(b)
    print('edge', hex(a), hex(f), n, *map(hex, calls))

# The writer branch identifies the two intervening FDEs independently.
def next_aligned(a):
    return (a + extent(a)[1] + 15) & ~15


writer = names['write_record']
wc = cfg(writer, va(writer, extent(writer)[1]))
assert wc == [edges[k] for k in ('write_tree','write_a','write_tree','write_b','do_reserve_and_handle')]
assert next_aligned(names['measure_first']) == wc[1]
assert next_aligned(wc[1]) == wc[3]
predicted = next_aligned(wc[3])
assert next_aligned(writer) == names['composite']
parent = names['composite']
pc = cfg(parent, va(parent, extent(parent)[1]))
assert pc == [edges['size_tree_a'], names['measure_first'], edges['size_tree_b'], predicted]
assert predicted == names['measure_second']
print('aligned successor', hex(predicted), 'confirmed from', hex(parent), *map(hex,pc))
profile = Path(sys.argv[1]).name
assert profile in ('default', 'sink')
print('profile', profile)
objects = {}
for path in sorted(Path(sys.argv[1]).glob('record.record.*.rcgu.o')):
    obj = ELFFile(io.BytesIO(path.read_bytes()))
    for s in obj.iter_sections():
        if not s.name.startswith('.text.'):
            continue
        for key, a in names.items():
            if key in s.name:
                assert a not in objects
                objects[a] = path.name, obj, s
assert set(objects) == set(names.values())
symbols = {objects[a][2].name[6:]: a for a in objects}


def compare(a, target, placed):
    assert cfg(a, target) == cfg(a, placed)
    if a == (0x24e82a0 if profile == 'sink' else 0x24e8860):
        # Preserve the losing profile for each loop, with no normalization.
        start, reg = (406, 'rsi') if profile == 'sink' else (407, 'r8')
        def triplet(buf):
            return [(i.mnemonic, i.op_str) for i in md.disasm(buf[start:start+10], a+start)]
        step = [('add', 'rbx, 0x60')]
        count = [('inc', 'rax'), ('mov', f'qword ptr [{reg}], rax')]
        expected = [step+count, count+step]
        if profile == 'default':
            expected.reverse()
        assert [triplet(target), triplet(placed)] == expected
        assert [i for i in range(len(target)) if target[i] != placed[i]] == list(range(start+1,start+10))
    else:
        assert target == placed


for a, (file, obj, sec) in sorted(objects.items()):
    f, n = extent(a)
    target = va(a, n)
    original = sec.data()
    assert len(original) == n
    print(file, sec.name, hex(a), n, 'fde', hex(f))
    print('unplaced', sha(original), original.hex())
    placed = bytearray(original)
    table = obj.get_section_by_name('.symtab')
    frame = obj.get_section_by_name('.eh_frame').data()
    ref, = [r for r in obj.get_section_by_name('.rela.eh_frame').iter_relocations()
            if table.get_symbol(r['r_info_sym'])['st_shndx'] == obj.get_section_index(sec.name)]
    assert ref['r_info_type'] == 2 and ref['r_addend'] == 0
    start = ref['r_offset']-8
    length = struct.unpack_from('<I', frame, start)[0]+4
    cfi = frame[start:start+length]
    tf = va(f, length)
    assert cfi[:4] == tf[:4] and cfi[12:] == tf[12:]
    print('CFI', length, 'range and instructions equal')
    for r in obj.get_section_by_name('.rela'+sec.name).iter_relocations():
        sym = table.get_symbol(r['r_info_sym']).name
        off, k, add = r['r_offset'], r['r_info_type'], r['r_addend']
        assert add == -4 and placed[off:off+4] == bytes(4)
        if sym.startswith('anon.'):
            dest = 0x6440bd8 if a == 0x29360e0 else 0x643b688
            assert k == 2
        else:
            dest = symbols.get(sym)
            if dest is None:
                dest, = [v for key, v in edges.items() if key in sym]
            assert k == (9 if dest == 0x64df520 else 4)
            if k == 4:
                extent(dest)
        print('rel', hex(off), k, add, sym, hex(dest))
        struct.pack_into('<i', placed, off, dest+add-a-off)
    compare(a, target, placed)
    print('target', sha(target), 'placed', sha(placed), 'raw differences',
          sum(x != y for x, y in zip(original, target)), 'placed offsets',
          [i for i in range(n) if target[i] != placed[i]])
    if a == 0x24e8860:
        for off in [45, 348, 376, 408, 416, 526]:
            bad = bytearray(target)
            bad[off] ^= 1
            try:
                compare(a, bytes(bad), placed)
            except AssertionError:
                print('rejected target mutation', hex(a+off))
            else:
                raise ValueError(off)
