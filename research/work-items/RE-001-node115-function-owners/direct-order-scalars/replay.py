"""RE-001 #11362. Static comparisons from the repository root."""
import importlib.util
import re
import struct
import sys
from pathlib import Path

spec = importlib.util.spec_from_file_location(
    'amount', Path(__file__).resolve().parents[1] / 'direct-amount/replay.py')
a = importlib.util.module_from_spec(spec)
spec.loader.exec_module(a)

stamp, flag, parent = 0x260f980, 0x260fb40, 0x25ddf30
uint, reserve, string, marker = 0x25e9f10, 0x231e050, 0x25e8bf0, 0x25eab50
names = {uint: '10write_uint', reserve: '21do_reserve_and_handle',
         string: '9write_str', marker: '5to_u8', 0x64df508: 'memcpy'}


def compare(part, va, size, plan):
    obj, sec, name = a.function(part)
    raw = sec.data()
    if not (len(raw) == size):
        raise AssertionError()
    print('source', name, a.sha(raw), raw.hex())
    a.trace(a.body(va, size))
    fixed = set(range(size))
    placed = bytearray(raw)
    rels = list(a.relocations(obj, sec)) if plan else []
    if not plan:
        if not (obj.get_section_by_name('.rela' + sec.name) is None):
            raise AssertionError()
    for (off, typ, add, sym), (offset, dest) in zip(rels, plan, strict=True):
        label = sym.name or obj.get_section(sym['st_shndx']).name
        if not (names[dest] in label):
            raise AssertionError()
        if not ((off, typ, add) == (offset, 9 if dest == 0x64df508 else 4, -4)):
            raise AssertionError()
        if not (raw[off:off+4] == bytes(4)):
            raise AssertionError()
        print(off, typ, label, hex(dest))
        fixed.difference_update(range(off, off+4))
        struct.pack_into('<i', placed, off, dest-va-off-4)
    target = a.image[va-4096:va-4096+size]
    if not (placed == target):
        raise AssertionError()
    hits = [s for s, f in a.frames.items() if f['end']-s == size and
            all(raw[i] == a.image[s-4096+i] for i in fixed)]
    print('fixed candidates', len(hits), 'selected', hex(va))
    if not (va in hits):
        raise AssertionError()
    if va in (stamp, flag):
        if not (hits == [va]):
            raise AssertionError()
    for i in range(size):
        bad = placed.copy()
        bad[i] ^= 1
        if not (bad != target):
            raise AssertionError()
    print('raw', sum(x == y for x,y in zip(raw, target)), 'placed', size, 'rejected', size)
    return raw


def callers(dest, sites):
    refs = [m.start()+4096 for m in re.finditer(b"[\xe8\xe9]", a.image)
            if 0x1418300 <= m.start() < 0x63efa00 and
            m.start()+4101+struct.unpack_from("<i", a.image, m.start()+1)[0] == dest]
    if not (refs == sites):
        raise AssertionError()
    for site in refs:
        a.call(order, site, dest)


def load(path):
    a.objects = [a.ELFFile(a.io.BytesIO(p.read_bytes())) for p in
                 Path(path).glob('target/x86_64-unknown-linux-gnu/release/deps/alt*.alt*rcgu.o')]


order = a.body(parent, 1401)
callers(stamp, [0x25de191])
args = [i for i in order if 0x25de187 <= i.address < 0x25de191]
a.trace(args)
if not (args[0].op_str == 'rdx, qword ptr [r14 + 0x78]'):
    raise AssertionError()
code = compare('5stamp17', stamp, 248, [(99, uint), (174, reserve), (225, reserve)])
for dest in [uint, reserve]:
    a.body(dest)
print('local write_uint size', a.function('10write_uint')[1].data_size)
print('initial flag size', a.function('4flag17')[1].data_size)
load(sys.argv[2])
bad = a.function('5stamp17')[1].data()
diff = [i for i, (x, y) in enumerate(zip(code, bad, strict=True)) if x != y]
print('timestamx differences', diff)
if not (diff == [76] and code[76] == ord('p') and bad[76] == ord('x')):
    raise AssertionError()
