"""MIT. RE-008 #3926 weighted selection frame and landing-pad comparison."""
import contextlib
import io
import runpy
import struct
from pathlib import Path

p = Path(__file__).parent.parent
with contextlib.redirect_stdout(io.StringIO()) as log:
    build = runpy.run_path(str(p/'quorum-selection-callees/check.py'))
assert log.getvalue() == (p/'quorum-selection-callees/trace.log').read_text(encoding="utf-8")
ctx = build['old']['ctx']
read, refs, u32, disp, index, eh, h, cleanup, slot = (
    ctx[k] for k in ('read','relocations','u32','disp','index','eh','h','cleanup','slot'))
print('RE-008 #3926',ctx['digest'],'selection replay passed')
print('header',hex(h),'frame',hex(eh),'personality CIE',hex(cleanup),'slot',hex(slot))
seen = {}


def match(at, src, linked):
    actual = read(at,len(src))
    assert actual == linked
    if at in seen:
        assert seen[at] == actual
        return
    seen[at] = actual
    for i in range(len(src)):
        bad = bytearray(linked)
        bad[i] ^= 1
        assert bad != actual
    print(hex(at),len(src),'raw',sum(a==b for a,b in zip(actual,src)),
          src.hex(),'placed',actual.hex())


def dispatch(table, pc):
    assert table[:4] == bytes.fromhex('ffff010b')
    data = iter(table[4:15])

    def leb():
        x = next(data)
        return x if x < 128 else (x & 127) + 128*leb()

    rows = [tuple(leb() for _ in range(4)) for _ in range(2)]
    assert list(data) == [] and rows[0][0]+rows[0][1] == rows[1][0]
    (pad,action), = [(pad,a) for start,n,pad,a in rows if start <= pc < start+n]
    return pad,action


def check_calls(table, va):
    first = 517 if va == 0x5138730 else 652
    second = first+15
    for ret, pad in [(first,second),(second,0)]:
        code = read(va+ret-6,8)
        assert code == b'\xff\x15'+disp(0x64df830,va+ret)+b'\x0f\x0b'
        assert dispatch(table,ret-1) == (pad,0)
        print('call',hex(va+ret-6),code.hex(),'pad',hex(va+pad) if pad else 'none')
    assert dispatch(table,first) == (0,0)
    for i in [7,9,13,14]:
        bad = bytearray(table)
        bad[i] ^= 1
        assert [dispatch(bad,r-1) for r in (first,second)] != [(second,0),(0,0)]
    print('four pad/action mutations rejected')


def record(data, off):
    return data[off:off+4+u32(data,off)]


def frame(objects, name, va):
    obj, sec, sym = build['find'](objects,name)
    (target, entry), = index[va]
    print(hex(va),name)
    pair = disp(va,h)+disp(target,h)
    match(entry,pair,pair)
    frame = obj.get_section_by_name('.eh_frame').data()
    reloc = list(refs(obj,'.eh_frame'))
    pos, = [off-8 for off,t,label,a in reloc if (t,label,a)==(2,sec.name,0)]
    fde = record(frame,pos)
    assert u32(fde,12) == sec.data_size == sym['st_size']
    origin = pos+4-u32(fde,4)
    cie = record(frame,origin)
    tree = va in (0x5138730,0x4e406f0)
    assert fde[16] == (4 if tree else 0)
    base = cleanup if tree else eh
    out = bytearray(fde)
    out[4:12] = struct.pack('<I',target+4-base)+disp(va,target+8)
    expected = [(pos+8,2,sec.name,0)]
    linked = bytearray(cie)
    personality = 'DW.ref.rust_eh_personality'
    assert [r for r in reloc if origin <= r[0] < origin+len(cie)] == (
        [(origin+19,2,personality,0)] if tree else [])
    if tree:
        assert list(refs(obj,'.data.'+personality)) == [(0,1,'rust_eh_personality',0)]
        linked[19:23] = disp(slot,base+19)
        label = '.gcc_except_table.'+name
        table = obj.get_section_by_name(label).data()
        expected.append((pos+17,2,label,0))
        at = 0x38f4d4 if va == 0x5138730 else 0x37d3c4
        out[17:21] = disp(at,target+17)
        match(at,table,table)
        check_calls(table,va)
    assert [r for r in reloc if pos <= r[0] < pos+len(fde)] == expected
    match(base,cie,linked)
    if va == 0x4e406f0:
        full = read(target,4+u32(read(target,4),0))
        assert len(fde) == 40 and len(full) == 36
        print('unmatched FDE',hex(target),'source',fde.hex(),'placed',out.hex(),'target',full.hex())
        assert u32(full,4) == target+4-base
        assert full[8:12] == disp(va,target+8) and u32(full,12) == sec.data_size
        assert full[16] == 4 and full[17:21] == disp(at,target+17)
        # Decode the CFI opcode sequence up to the final DW_CFA_nop run.
        ops = bytes.fromhex('410e108302037d020e08410e10')
        for data in (out,full):
            assert data[21:] == ops + bytes(len(data)-21-len(ops))
        return
    match(target,fde,out)


objects = build['objects']
stake = build['old']['bindings'][0x4d3e1a0]


def callee(objects,name,offset):
    obj,sec,_ = build['find'](objects,name)
    key, = [label for i,t,label,a in refs(obj,sec.name) if (i,t,a)==(offset,4,-4)]
    return key


selected = callee(objects,stake,120)
for name,va in [(stake,0x4d3e1a0),(selected,0x4e44c00),
                (callee(objects,selected,73),0x5138730),
                (callee(objects,selected,423),0x57f54e0)]:
    frame(objects,name,va)
print('separate total build')
total = build['archive']('total')
frame(total,callee(total,stake,320),0x4e406f0)
print('unique bytes and rejected flips',sum(map(len,seen.values())))
