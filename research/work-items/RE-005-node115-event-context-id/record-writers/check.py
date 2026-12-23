"""Compare linked ledger specializations and trace both direct branches."""
from pathlib import Path
from edges import node, exe, symbols, read, dest, target, built
from elftools.elf.elffile import ELFFile
import struct
import sys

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

send, = [s for s in symbols if '9MiscEventE4send' in s.name]
calls = compare(0x51ca4e0, send)
for field, addr, line, group in [(153,0x4e3c5a0,0x50e24f0,False),(630,0x4e3be20,0x50e1d60,True)]:
    a,b = calls[field]
    assert a == addr
    sym, = [s for s in symbols if s['st_value']==b and '6Writer5write' in s.name]
    assert '9MiscEvent' in sym.name and ('5GroupA' in sym.name)==group
    edges = compare(a,sym)
    expected = {
        66:(0x1546570,'6Writer6rolled'),110:(0x635de30,'_rjem_sdallocx'),
        197:(0x14c3b30,'5Liner3new'),205:(0x4e507b0,'7records5LinerE'),
        317:(line,'7records3put'),355:(0x64ffe50,'7metrics5FLUSH'),
        375:(0x14c3950,'5Liner4file'),383:(0x1533e80,'9flush_buf'),
        403:(0x14c4d00,'5error5ErrorE'),473:(0x63f0a50,'_Unwind_Resume')}
    assert edges.keys() == expected.keys()
    for i,(t,u) in edges.items():
        addr,name = expected[i]
        if i in (66,110,197,355):
            print('RELATIVE',hex(t),hex(u))
            t,u = target[t],built[u]
        assert t == addr
        if i == 473:
            for elf,pc in [(node,t),(exe,u)]:
                jump = read(elf,pc,6)
                assert jump[:2]==b'\xff\x25'
                slot = dest(pc,jump,2)
                rel, = [r for r in elf.get_section_by_name('.rela.plt').iter_relocations()
                        if r['r_offset']==slot]
                assert elf.get_section_by_name('.dynsym').get_symbol(rel['r_info_sym']).name == name
        else:
            match, = [s for s in symbols if s['st_value']==u and name in s.name]
            if i == 317:
                frame(t,388)
                assert '9MiscEvent' in match.name and ('5GroupA' in match.name)==group
        print(i,hex(t),hex(u),name)
    for start,offset,other in [(0x51ca4e0,field,calls[630 if field==153 else 153][0]),
                               (a,317,0x50e24f0 if group else 0x50e1d60)]:
        pc = start+offset-1
        data = read(node,pc,5)
        assert data[0]==232
        wanted = a if start==0x51ca4e0 else line
        def accepts(buf):
            return len(buf)==5 and buf[0]==232 and dest(pc,buf,1)==wanted
        assert accepts(data) and not accepts(data[:-1])
        assert not accepts(b'\xe8'+struct.pack('<i',other-pc-5))
        for j in range(5):
            bad = bytearray(data)
            bad[j] ^= 1
            assert not accepts(bad)
        print('controls',hex(pc),data.hex(),'swap truncation five flips rejected')
print('PASS send and two typed writers')
