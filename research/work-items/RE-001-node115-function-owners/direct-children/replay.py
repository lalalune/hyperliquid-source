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
    assert len(raw) == size
    print('source', name, a.sha(raw), raw.hex(), flush=True)
    a.trace(a.body(va, size))
    linked = bytearray(raw)
    fixed = set(range(size))
    for (off, typ, add, sym), (offset, dest, token) in zip(a.relocations(obj, sec), plan, strict=True):
        assert (off, typ, add) == (offset, 9 if dest == slot else 4, -4)
        assert raw[off:off+4] == bytes(4) and token in sym.name
        if dest in (collect, reserve):
            assert sym.name == a.function(token)[2]
        print(off, typ, sym.name, hex(dest), flush=True)
        fixed.difference_update(range(off, off+4))
        struct.pack_into('<i', linked, off, dest-va-off-4)
    target = a.image[va-4096:va-4096+size]
    assert linked == target
    hits = [s for s, f in a.frames.items() if f['end']-s == size and
            all(raw[i] == a.image[s-4096+i] for i in fixed)]
    print('fixed candidates', len(hits), 'contains selected VA', va in hits, flush=True)
    assert va in hits
    assert len(hits) == (1 if va == field else 35)
    for i in range(size):
        bad = linked.copy()
        bad[i] ^= 1
        assert bad != target
    print('raw', sum(x == y for x,y in zip(raw, target)), 'placed', size, 'rejected', size, flush=True)
    return raw


seq, growth = '11collect_seq', '21do_reserve_and_handle'
code = compare('8children17', field, 192, [
    (6, collect, seq), (83, collect, seq), (119, reserve, growth), (170, reserve, growth)])
compare(growth, reserve, 142, [
    (19, slot, '12handle_error'), (96, grow, '11finish_grow'), (138, slot, '12handle_error')])
rel, = [r for r in a.elf.get_section_by_name('.rela.dyn').iter_relocations() if r['r_offset'] == slot]
assert (rel['r_info_type'], rel['r_addend']) == (8, 0x141e264)
for dest in [rel['r_addend'], grow]:
    w = a.windows[dest]
    assert a.sha(a.image[dest-4096:w['end']-4096]) == w['target_body_sha256']
    print(hex(dest), w['id'], w['label'], flush=True)

refs = [m.start()+4096 for m in re.finditer(b"[\xe8\xe9]", a.image)
        if 0x1418300 <= m.start() < 0x63efa00 and
        m.start()+4101+struct.unpack_from("<i", a.image, m.start()+1)[0] == field]
assert refs == [0x25de22e]
order = a.body(parent, 1401)
a.call(order, refs[0], field)
args = [i for i in order if 0x25de224 <= i.address < refs[0]]
a.trace(args)
assert args[0].op_str == 'rdx, [r14 + 0x30]'
loop = a.body(collect, 844)
for site in (0x22522b3, 0x22522e9, 0x22523ed, 0x225241b):
    a.call(loop, site, parent)
stride = [i for i in loop if i.mnemonic in ('imul', 'add') and i.op_str.endswith(', 0xa8') and 'rsp' not in i.op_str]
assert [i.address for i in stride] == [0x2252211, 0x22522fc, 0x2252443]
a.trace(stride)
o, s, _ = a.function(seq)
print('local collector bytes', s.data_size, flush=True)
orders = [(off, sym.name) for off, _, _, sym in a.relocations(o, s) if 'Order$u20' in sym.name]
print('local Order references', orders, flush=True)
assert orders
a.objects = [a.ELFFile(a.io.BytesIO(p.read_bytes())) for p in
             Path(sys.argv[2]).glob('target/x86_64-unknown-linux-gnu/release/deps/alt*.alt*rcgu.o')]
bad = a.function('8childrex17')[1].data()
assert len(bad) == len(code)
diff = [i for i, pair in enumerate(zip(code, bad)) if pair[0] != pair[1]]
print('childrex differences', diff, flush=True)
assert diff == [64] and code[57:65] == b'children' and bad[57:65] == b'childrex'
