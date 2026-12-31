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

flag, parent = 0x260fb40, 0x25ddf30
reserve, string, marker = 0x231e050, 0x25e8bf0, 0x25eab50
names = {0x64df498: '12handle_error', 0x231dc90: '11finish_grow', reserve: '21do_reserve_and_handle',
         string: '9write_str', marker: '5to_u8', 0x64df508: 'memcpy'}


def compare(part, va, size, plan):
    obj, sec, name = a.function(part)
    raw = sec.data()
    assert len(raw) == size
    print('source', name, a.sha(raw), raw.hex(), flush=True)
    a.trace(a.body(va, size))
    fixed = set(range(size))
    placed = bytearray(raw)
    rels = list(a.relocations(obj, sec)) if plan else []
    if not plan:
        assert obj.get_section_by_name('.rela' + sec.name) is None
    for (off, typ, add, sym), (offset, dest) in zip(rels, plan, strict=True):
        label = sym.name or obj.get_section(sym['st_shndx']).name
        assert names[dest] in label
        assert (off, typ, add) == (offset, 9 if dest in (0x64df508, 0x64df498) else 4, -4)
        assert raw[off:off+4] == bytes(4)
        print(off, typ, label, hex(dest), flush=True)
        fixed.difference_update(range(off, off+4))
        struct.pack_into('<i', placed, off, dest-va-off-4)
    target = a.image[va-4096:va-4096+size]
    assert placed == target
    hits = [s for s, f in a.frames.items() if f['end']-s == size and
            all(raw[i] == a.image[s-4096+i] for i in fixed)]
    print('fixed candidates', len(hits), 'selected', hex(va), flush=True)
    assert va in hits
    for i in range(size):
        bad = placed.copy()
        bad[i] ^= 1
        assert bad != target
    print('raw', sum(x == y for x,y in zip(raw, target)), 'placed', size, 'rejected', size, flush=True)
    return raw


def callers(dest, sites):
    refs = [m.start()+4096 for m in re.finditer(b"[\xe8\xe9]", a.image)
            if 0x1418300 <= m.start() < 0x63efa00 and
            m.start()+4101+struct.unpack_from("<i", a.image, m.start()+1)[0] == dest]
    assert refs == sites
    for site in refs:
        a.call(order, site, dest)


def load(path):
    a.objects = [a.ELFFile(a.io.BytesIO(p.read_bytes())) for p in
                 Path(path).glob('target/x86_64-unknown-linux-gnu/release/deps/alt*.alt*rcgu.o')]


order = a.body(parent, 1401)
sites = [0x25de1eb, 0x25de257, 0x25de280]
callers(flag, sites)
writer, fields, _ = a.function('emit_flags')
relocs = list(a.relocations(writer, fields))
assert len(relocs) == 6
keys = (b'isTrigger', b'isPositionTpsl', b'reduceOnly')
for offset, site, key in zip(range(145, 148), sites, keys, strict=True):
    i = 2 * (offset-145)
    off, typ, add, sym = relocs[i]
    data = writer.get_section(sym['st_shndx'])
    assert (typ, add, data.data()) == (2, -4, key)
    pos, kind, delta, callee = relocs[i+1]
    assert (kind, delta) == (4, -4)
    assert callee['st_shndx'] == a.function('4flag17')[0].get_section_index(
        a.function('4flag17')[1].name)
    print('compiled key PC32', off, 'flag PLT32', pos, key.hex(), flush=True)
    args = [i for i in order if site-26 <= i.address < site]
    a.trace(args)
    assert args[0].op_str == f'r8d, byte ptr [r14 + {offset:#x}]'
    addr = a.ref(args[1])
    assert args[3].op_str.startswith('ecx, ') and args[3].operands[1].imm == len(key)
    assert a.image[addr:addr+len(key)] == key
    print(hex(addr), key.hex(), key.decode(), flush=True)

obj, sec, symbol = a.function('4flag17')
raw = sec.data()
assert len(raw) == 129
print(symbol, len(raw), a.sha(raw), raw.hex(), flush=True)
source = list(a.md.disasm(raw, 0))
a.trace(source)
target = a.body(flag, 130)
a.trace(target)
assert len(source) == len(target) and source[-1].address + source[-1].size == 129
for (off, typ, add, sym), (expected, dest) in zip(a.relocations(obj, sec),
        [(32, string), (53, marker), (119, reserve)], strict=True):
    assert (off, typ, add) == (expected, 4, -4)
    label = sym.name or obj.get_section(sym['st_shndx']).name
    assert names[dest] in label and raw[off:off+4] == bytes(4)
    index = next(k for k, ins in enumerate(source) if ins.address == off-1)
    assert source[index].mnemonic == 'call'
    a.call(target, target[index].address, dest)
    print('source PLT32', off, label, flush=True)
for s, t in zip(source, target, strict=True):
    if s.mnemonic.startswith('j'):
        assert s.mnemonic == t.mnemonic
        def branch(seq, i):
            return next(k for k, x in enumerate(seq) if x.address == i.operands[0].imm)
        assert branch(source, s) == branch(target, t)
        print('branch', s.address, 'instruction index', branch(source, s), flush=True)
    elif s.mnemonic != 'call' and s.address not in (45, 49):
        assert s.bytes == t.bytes
assert raw[45:52].hex() == '400fb6fd83cfc2'
assert a.image[flag-4096+45:flag-4096+53].hex() == '4080cdc2400fb6fd'
for value in (0, 1):
    src = value | 0xffffffc2
    dst = value | 0xc2
    assert src & 255 == dst and 0xc0 <= dst < 0xe0
    print('bool', value, 'edi', hex(src), hex(dst), 'low byte', hex(dst), flush=True)
conversion = compare('5to_u817', marker, 78, [])
assert conversion[:17].hex() == '89f80fb6c88d9140ffffff83fa207301c3'
print('local string size', a.function('9write_str')[1].data_size, flush=True)
load(sys.argv[2])
compare('9write_str', string, 650, [(267, 0x64df508)] +
        [(i, reserve) for i in (318,361,403,448,494,539,585,630)])
rela = a.elf.get_section_by_name('.rela.dyn')
r, = [r for r in rela.iter_relocations() if r['r_offset'] == 0x64df508]
sym = a.elf.get_section(rela['sh_link']).get_symbol(r['r_info_sym'])
assert (r['r_info_type'], sym.name, r['r_addend']) == (6, 'memcpy', 0)
print('0x64df508 GLOB_DAT', sym.name, flush=True)
compare('21do_reserve_and_handle', reserve, 142,
        [(19, 0x64df498), (96, 0x231dc90), (138, 0x64df498)])
load(sys.argv[3])
bad = a.function('4flag17')[1].data()
print('inverted', len(bad), a.sha(bad), bad.hex(), flush=True)
assert len(bad) == len(raw) and bad[45:52].hex() == '400fb6fd83f7c3'
assert bad[:45] == raw[:45] and bad[52:] == raw[52:]
for value in (0, 1):
    assert (value ^ 0xc3) != (value | 0xc2)
print('inverted marker rejected for both booleans', flush=True)
