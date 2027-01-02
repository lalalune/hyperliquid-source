"""Static RE-001 #11362 comparison. Run from repository root."""
import importlib.util
import re
import struct
import sys
from pathlib import Path

spec = importlib.util.spec_from_file_location(
    'amount', Path(__file__).resolve().parents[1] / 'direct-amount/replay.py')
a = importlib.util.module_from_spec(spec)
spec.loader.exec_module(a)

field, reserve, collect, parent = 0x260fa80, 0x231e050, 0x22521f0, 0x25ddf30
slot, grow = 0x64df498, 0x231dc90


def compare(part, va, size, plan):
    obj, sec, name = a.function(part)
    raw = sec.data()
    if not (len(raw) == size):
        raise AssertionError()
    print('source', name, a.sha(raw), raw.hex())
    a.trace(a.body(va, size))
    linked = bytearray(raw)
    fixed = set(range(size))
    for (off, typ, add, sym), (offset, dest, token) in zip(a.relocations(obj, sec), plan, strict=True):
        if not ((off, typ, add) == (offset, 9 if dest == slot else 4, -4)):
            raise AssertionError()
        if not (raw[off:off+4] == bytes(4) and token in sym.name):
            raise AssertionError()
        if dest in (collect, reserve):
            if not (sym.name == a.function(token)[2]):
                raise AssertionError()
        print(off, typ, sym.name, hex(dest))
        fixed.difference_update(range(off, off+4))
        struct.pack_into('<i', linked, off, dest-va-off-4)
    target = a.image[va-4096:va-4096+size]
    if not (linked == target):
        raise AssertionError()
    hits = [s for s, f in a.frames.items() if f['end']-s == size and
            all(raw[i] == a.image[s-4096+i] for i in fixed)]
    print('fixed candidates', len(hits), 'contains selected VA', va in hits)
    if not (va in hits):
        raise AssertionError()
    if not (len(hits) == (1 if va == field else 35)):
        raise AssertionError()
    for i in range(size):
        bad = linked.copy()
        bad[i] ^= 1
        if not (bad != target):
            raise AssertionError()
    print('raw', sum(x == y for x,y in zip(raw, target)), 'placed', size, 'rejected', size)
    return raw


seq, growth = '11collect_seq', '21do_reserve_and_handle'
code = compare('8children17', field, 192, [
    (6, collect, seq), (83, collect, seq), (119, reserve, growth), (170, reserve, growth)])
compare(growth, reserve, 142, [
    (19, slot, '12handle_error'), (96, grow, '11finish_grow'), (138, slot, '12handle_error')])
rel, = [r for r in a.elf.get_section_by_name('.rela.dyn').iter_relocations() if r['r_offset'] == slot]
if not ((rel['r_info_type'], rel['r_addend']) == (8, 0x141e264)):
    raise AssertionError()
for dest in [rel['r_addend'], grow]:
    w = a.windows[dest]
    if not (a.sha(a.image[dest-4096:w['end']-4096]) == w['target_body_sha256']):
        raise AssertionError()
    print(hex(dest), w['id'], w['label'])

refs = [m.start()+4096 for m in re.finditer(b"[\xe8\xe9]", a.image)
        if 0x1418300 <= m.start() < 0x63efa00 and
        m.start()+4101+struct.unpack_from("<i", a.image, m.start()+1)[0] == field]
if not (refs == [0x25de22e]):
    raise AssertionError()
order = a.body(parent, 1401)
a.call(order, refs[0], field)
args = [i for i in order if 0x25de224 <= i.address < refs[0]]
a.trace(args)
if not (args[0].op_str == 'rdx, [r14 + 0x30]'):
    raise AssertionError()
loop = a.body(collect, 844)
for site in (0x22522b3, 0x22522e9, 0x22523ed, 0x225241b):
    a.call(loop, site, parent)
stride = [i for i in loop if i.mnemonic in ('imul', 'add') and i.op_str.endswith(', 0xa8') and 'rsp' not in i.op_str]
if not ([i.address for i in stride] == [0x2252211, 0x22522fc, 0x2252443]):
    raise AssertionError()
a.trace(stride)
o, s, _ = a.function(seq)
print('local collector bytes', s.data_size)
orders = [(off, sym.name) for off, _, _, sym in a.relocations(o, s) if 'Order$u20' in sym.name]
print('local Order references', orders)
if not (orders):
    raise AssertionError()
a.objects = [a.ELFFile(a.io.BytesIO(p.read_bytes())) for p in
             Path(sys.argv[2]).glob('target/x86_64-unknown-linux-gnu/release/deps/alt*.alt*rcgu.o')]
bad = a.function('8childrex17')[1].data()
if not (len(bad) == len(code)):
    raise AssertionError()
diff = [i for i, pair in enumerate(zip(code, bad)) if pair[0] != pair[1]]
print('childrex differences', diff)
if not (diff == [64] and code[57:65] == b'children' and bad[57:65] == b'childrex'):
    raise AssertionError()
