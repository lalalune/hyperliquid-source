"""Check two complementary linked cleanup paths. Never run either ELF."""
from pathlib import Path
from edges import node, exe, symbols, read, dest, target, built
from elftools.elf.elffile import ELFFile
from capstone import Cs, CS_ARCH_X86, CS_MODE_64
import struct
import sys

# Reuse the object/FDE comparator without imposing the outer send size on
# the inner build. In that build send actually calls an inlined drop copy.
hdr = node.get_section_by_name('.eh_frame_hdr')
base = hdr['sh_addr']
assert hdr.data()[:4].hex() == '011b033b'
frames = {base+x: base+y for x, y in struct.iter_unpack('<ii', hdr.data()[12:])}


def frame(va, n):
    f = frames[va]
    b = read(node, f, 16)
    delta, length = struct.unpack_from('<iI', b, 8)
    assert (f+8+delta, length) == (va, n)
    print('FDE', hex(f), b.hex(), hex(va), n)


def fields(name):
    for path in sorted(Path(sys.argv[1]).parent.glob('deps/*.block_events.*.rcgu.o.rcgu.o')):
        with path.open('rb') as stream:
            obj = ELFFile(stream)
            rel = obj.get_section_by_name('.rela.text.' + name)
            if rel is None:
                continue
            syms = obj.get_section(rel['sh_link'])
            offsets = []
            for r in rel.iter_relocations():
                assert r['r_info_type'] in (2, 4, 9) and r['r_addend'] == -4
                offsets.append(r['r_offset'])
                print('rel', r['r_offset'], r['r_info_type'], syms.get_symbol(r['r_info_sym']).name or 'section')
            return offsets
    raise ValueError(name)


def compare(va, sym):
    pc, n = sym['st_value'], sym['st_size']
    print(sym.name, hex(pc), n)
    frame(va, n)
    a, b = read(node, va, n), read(exe, pc, n)
    offsets = fields(sym.name)
    mask = {i for x in offsets for i in range(x, x+4)}
    diff = [i for i in range(n) if a[i] != b[i]]
    print(a.hex(), b.hex())
    print('raw', n-len(diff), n, 'outside', n-len(mask), 'mismatches', sorted(set(diff)-mask))
    assert set(diff) <= mask
    return {x: (dest(va, a, x), dest(pc, b, x)) for x in offsets}

def table(field, fn, sym, expected):
    n = len(expected)
    blocks = {ins.address-fn for ins in Cs(CS_ARCH_X86, CS_MODE_64).disasm(
        read(node,fn,sym['st_size']),fn)}
    assert set(expected) <= blocks
    for elf,base,start in [(node,field[0],fn),(exe,field[1],sym['st_value'])]:
        data = read(elf,base,4*n)
        def offsets(raw):
            return [base+d-start for d, in struct.iter_unpack('<i',raw)]
        assert offsets(data) == expected
        print('table',hex(base),data.hex(),offsets(data))
        for i in range(len(data)):
            bad = bytearray(data)
            bad[i] ^= 1
            assert offsets(bad) != expected
        assert offsets(data[:-4]) != expected
        print('rejected',len(data),'byte mutations and omitted last selector')


def free(pair):
    t,u = pair
    assert target[t]==0x635de30
    s, = [s for s in symbols if s.name=='_rjem_sdallocx']
    assert built[u]==s['st_value']
    print('sdallocx',hex(t),hex(target[t]),hex(u),hex(built[u]))


send, = [s for s in symbols if '9MiscEventE4send' in s.name]
if sys.argv[2]=='outer':
    calls = compare(0x51ca4e0,send)
    sites = [482,640,669,690,703,722]
    assert [x for x in calls if calls[x][0]==0x51c15a0]==sites
    assert len({calls[x] for x in sites})==1
    for x in sites:
        for elf,start,want in [(node,0x51ca4e0,calls[x][0]),(exe,send['st_value'],calls[x][1])]:
            pc = start+x-1
            ins = read(elf,pc,5)
            assert ins[0] in (232,233) and dest(pc,ins,1)==want
            bad = bytearray(ins)
            bad[1] ^= 1
            assert dest(pc,bad,1)!=want
            print('cleanup',hex(pc),ins.hex(),hex(want),'redirect rejected')
    drop, = [s for s in symbols if s['st_value']==calls[482][1] and '9MiscEvent' in s.name]
else:
    assert sys.argv[2]=='inner'
    drop, = [s for s in symbols if s['st_size']==296 and 'drop_in_place' in s.name and '9MiscEvent' in s.name]
    print('inner build send extent',send['st_size'])
    other = [s for s in symbols if 'drop_in_placeNtCs' in s.name and '9MiscEvent' in s.name]
    for s in other:
        print('copy',hex(s['st_value']),s['st_size'])
    def references(s, wanted):
        pc = s['st_value']
        return [ins.address for ins in Cs(CS_ARCH_X86, CS_MODE_64).disasm(
            read(exe,pc,s['st_size']),pc) if ins.mnemonic in ('call','jmp')
            and len(ins.bytes)==5 and ins.bytes[0] in (232,233)
            and dest(ins.address,ins.bytes,1)==wanted['st_value']]
    expanded, = [s for s in other if s['st_size']==598]
    hits = references(send,expanded)
    assert len(hits)==6 and not references(send,drop)
    print('expanded send references',list(map(hex,hits)))
    vec, = [s for s in symbols if 'drop_in_place' in s.name and '3Vec' in s.name
            and '9MiscEvent' in s.name and '5Group' not in s.name and references(s,drop)]
    print('separate drop references',vec.name,list(map(hex,references(vec,drop))))
edges = compare(0x51c15a0,drop)
assert set(edges)=={52,123,147,237,258,292}
assert edges[52][0]==0x91d8c0 and edges[123][0]==0x5246190
assert any(s['st_value']==edges[123][1] and '8BTreeMap' in s.name for s in symbols)
table(edges[52],0x51c15a0,drop,[65,65,65,216,93,127,65])
for i in (147,237,292):
    free(edges[i])
a,b = edges[258]
assert a==0x51c1890
inner, = [s for s in symbols if s['st_value']==b and 'drop_in_place' in s.name]
print('nested',hex(a),hex(b),inner.name,inner['st_size'])
if sys.argv[2]=='inner':
    assert '6ledger5Event' in inner.name
    nested = compare(a,inner)
    assert nested[49][0]==0x91d8dc and len(nested)==9
    table(nested.pop(49),a,inner,[353]*8+[84,84,127,62,353,353,353,228,62,62,62,62,62,264,62,84])
    for pair in nested.values():
        free(pair)
else:
    assert '5Delta' in inner.name and inner['st_size']!=363
print('PASS',sys.argv[2])
