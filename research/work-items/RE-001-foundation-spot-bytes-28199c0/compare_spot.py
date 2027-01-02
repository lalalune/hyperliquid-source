"""MIT. RE-001 #3906. Check the copied-byte specialization in the spot probe."""
import capstone
import json
from pathlib import Path
import struct
import sys

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent / 'RE-001-node115-spot-levels-27ccc70'))
import levels as lv

SHA = 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
c = lv.c


def element_error(t, reader, other):
    # Each scalar is presented to a visitor expecting a key/value pair.
    decoder = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    for a, vt in [(reader, 0x6435b50), (other, 0x6434b50)]:
        code = t.read(a, t.fde[a]-a)
        instructions = list(decoder.disasm(code, a))
        if not (len(code) == sum(i.size for i in instructions) == 126):
            raise AssertionError()
        if not ([i.mnemonic for i in instructions] == [
            'push', 'sub', 'mov', 'movzx', 'mov', 'mov', 'add', 'lea', 'mov',
            'lea', 'mov', 'lea', 'mov', 'mov', 'mov', 'lea', 'mov', 'lea',
            'mov', 'lea', 'lea', 'call', 'mov', 'mov', 'add', 'pop', 'ret']):
            raise AssertionError()
        if not (code[8:22].hex() == '400fb6c64889442440c644243801'):
            raise AssertionError()
        if not (lv.lea(t, a+0x24) == vt and t.rel[vt+24] == 0x26a13d0):
            raise AssertionError()
        if not (lv.lea(t, a+0x5c) == 0x44f07a):
            raise AssertionError()
        lv.edge(t, a, a+0x68, 0x18be120)
        if not (code[0x6d:0x75].hex() == '48c7430802000000'):
            raise AssertionError()
        print('element', hex(a), hex(vt), code.hex())
    if not (t.read(0x44f07a, 29) == b'\x0einvalid type: \xc0\x0b, expected \xc0'):
        raise AssertionError()
    method = t.read(0x26a13d0, 25)
    text = lv.lea(t, 0x26a13d0+11)
    if not (method[18:].hex() == 'ba11000000ffe0'):
        raise AssertionError()
    if not (t.read(text, 17) == b'a tuple of size 2'):
        raise AssertionError()
    print('expected', hex(0x26a13d0), method.hex(), hex(text), t.read(text, 17))
    for site, data in [
        (0x1b5cdfd, '48894424284c894c243048c744243800000000488d7424284889fb'),
        (0x2819ac5, '488b8424300100004883f8020f84d7010000'),
        (0x2819cce, '48c70301000000'),
    ]:
        if not (t.read(site, len(data)//2).hex() == data):
            raise AssertionError()
        print('error path', hex(site), data)


def run(deps):
    t = c.Target()
    if not (lv.sha(t.raw) == SHA):
        raise AssertionError()
    print('RE-001 #3906 Linux x86-64 node #115', SHA)
    lv.anchors(t)
    lv.cleanup_paths(t)
    frames = {f['start']: f for f in lv.fde_extents.eh_frame_records(t.raw)[1]}
    size, (a, site, reader), (other, alt_site, alt_reader) = lv.CASES[lv.BYTE]
    if not ((a, site, reader) == (0x28199c0, 0x1b5ce18, 0x2648a20)):
        raise AssertionError()
    caller = lv.CHAINS[0][-1]
    lv.edge(t, caller, site, a)
    lv.edge(t, lv.CHAINS[2][-1], alt_site, other)
    if not (t.fde[a] == frames[a]['end'] == a+size == 0x2819de3):
        raise AssertionError()
    if not (t.fde[other] == other+size):
        raise AssertionError()
    target = t.read(a, size)
    print('FDE', hex(frames[a]['fde']), hex(a), hex(a+size), 'caller', hex(caller), hex(site))
    for off, expected in [(0x21, '483d1e1e0000'), (0xc3, 'ba88000000'),
                          (0xea, '4d85e40f8498020000'), (0xf3, '410fb67500')]:
        if not (target[off:off+len(expected)//2].hex() == expected):
            raise AssertionError()
        print(hex(a+off), expected)
    element_error(t, reader, alt_reader)
    t.bylen.clear()
    t.bylen[size].append(a)
    [(obj, fn)] = c.candidates(t, deps, 'map_rows')[a]
    body = fn[1]
    name, = c.demangle([fn[0]])
    print(name)
    if not (len(body) == size):
        raise AssertionError()
    if not (all(s in name for s in ('small_map::de::MapVisitor', 'NonZero<i64>',
                                    'Level<alt_state_decode::book::SpotMarket>', 'visit_seq', lv.BYTE))):
        raise AssertionError()
    counts, bad, literals = c.operand_check(t, obj, fn, a)
    if not (not bad and b'duplicate key' in literals):
        raise AssertionError()
    want = lv.destinations(lv.BYTE, reader, 0)
    rel = lv.bindings(t, obj, fn, a, target, want)
    comp = c.byte_progress.compare(body, target, rel)
    if not (comp['relocation_qualified']):
        raise AssertionError()
    symbols = {}
    mask = set()
    for r, dst in zip(rel, want, strict=True):
        off = r['offset']
        print(hex(off), r['type'], hex(dst), r.get('pointee', '-'))
        if not (not mask.intersection(range(off, off+4))):
            raise AssertionError()
        mask.update(range(off, off+4))
        if dst in (*lv.LINKS[0], reader, 0x2778250, 0x22ffc20):
            if not ('SpotMarket' in r['symbol']):
                raise AssertionError()
            if not (symbols.setdefault(dst, r['symbol']) == r['symbol']):
                raise AssertionError()

    def matches(data):
        return (len(data) == size and
                all(data[i] == b or i in mask for i, b in enumerate(body)) and
                all(a+r['offset']+4+struct.unpack_from('<i', data, r['offset'])[0] == dst
                    for r, dst in zip(rel, want, strict=True)))

    if not (matches(target)):
        raise AssertionError()
    for data in [target[:-1], target+b'\0', t.read(a+1, size)]:
        if not (not matches(data)):
            raise AssertionError()
    for i in range(size):
        bad = bytearray(target)
        bad[i] ^= 1
        if not (not matches(bad)):
            raise AssertionError()
    twin = t.read(other, size)
    alternate = lv.destinations(lv.BYTE, alt_reader, 1)
    if not (c.byte_progress.compare(body, twin, rel)['relocation_qualified']):
        raise AssertionError()
    lv.bindings(t, obj, fn, other, twin, alternate)
    changed = [(x, y) for x, y in zip(want, alternate, strict=True) if x != y]
    if not (changed == list(zip([reader, *lv.LINKS[0]], [alt_reader, *lv.LINKS[1]], strict=True))):
        raise AssertionError()
    for i, (dst, alt) in enumerate(zip(want, alternate, strict=True)):
        if dst == alt:
            continue
        bad = bytearray(target)
        off = rel[i]['offset']
        struct.pack_into('<i', bad, off, alt-a-off-4)
        if not (c.byte_progress.compare(body, bad, rel)['relocation_qualified'] and not matches(bad)):
            raise AssertionError()
        print('wrong market rejected', hex(off), hex(dst), hex(alt))
    eh = lv.unwind(t, obj, fn, frames[a])
    lv.builder(t, deps, frames, 0, symbols)
    lv.helpers(t, deps, symbols)
    print('raw', comp['raw_equal_bytes'], size, 'outside fields', comp['equal_non_relocation_bytes'],
          'relocations', len(rel), 'LSDA', len(eh['lsda_hex'])//2, 'shift, size and all bit-0 flips rejected')
    row = dict(start=a, end=a+size, caller=hex(caller), call_site=hex(site),
               component='foundation', dependency=None, rust_symbol=name,
               symbol='SmallMap<NonZeroI64, Level<SpotMarket>>::visit_seq copied bytes layout model',
               body_sha256=lv.sha(body), target_body_sha256=lv.sha(target), offset=0,
               raw_equal_bytes=comp['raw_equal_bytes'], comparison=comp, operands=dict(counts),
               relocations=rel, unwind=eh)
    doc = dict(target_sha256=SHA, crate='map_rows', windows_total=1, bytes_total=size,
               raw_equal_bytes=row['raw_equal_bytes'], unique_bodies=1, windows=[row])
    for path, data in [('bodies.bin', body), ('census.json', (json.dumps(doc, indent=2)+'\n').encode())]:
        if '--write' in sys.argv:
            (HERE / path).write_bytes(data)
        if not ((HERE / path).read_bytes() == data):
            raise AssertionError()
        print(path, lv.sha(data))


if __name__ == '__main__':
    if not __debug__:
        raise SystemExit('Assertions required')
    run(Path(sys.argv[1]))
