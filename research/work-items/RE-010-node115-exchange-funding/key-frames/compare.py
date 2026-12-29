"""Bind Rust .eh_frame relocations to code and exception tables."""
from pathlib import Path
from hashlib import sha256
from struct import unpack_from, pack_into, iter_unpack
import sys

sys.path.insert(0, str(Path(__file__).resolve().parents[1]/'key-unwind'))
from pads import img, slots, data, metadata, vector, inline

work = Path(sys.argv[1])
cie_va = 0x103d604
personality = 0x64efa28
assert slots[personality] == 0x5cad7b0
print('RE-010 #3919 #115', sha256(img.blob).hexdigest())
print('indirect personality', hex(personality), hex(slots[personality]), img.exact_fde(slots[personality]))


def objects(files, body, symbol):
    for path in sorted(files):
        obj = path.read_bytes()
        if body not in obj:
            continue
        assert obj[:6] == b'\x7fELF\x02\x01'
        off, = unpack_from('<Q', obj, 40)
        width, count, names = unpack_from('<HHH', obj, 58)
        assert width == 64
        rows = [unpack_from('<IIQQQQIIQQ', obj, off+i*width) for i in range(count)]
        def section(i):
            start,size = rows[i][4:6]
            return obj[start:start+size]
        def string(i, pos):
            table = section(i)
            return table[pos:table.index(0,pos)].decode()
        labels = [string(names,row[0]) for row in rows]
        for code,name in enumerate(labels):
            if symbol and name != ".text."+symbol:
                continue
            if not name.startswith('.text.') or section(code) != body:
                continue
            rel = labels.index('.rela.eh_frame')
            sym = rows[rel][6]
            assert labels[rows[rel][7]] == '.eh_frame'
            refs = {}
            for field,info,add in iter_unpack('<QQq', section(rel)):
                index,kind = divmod(info,1<<32)
                pos,_,_,idx,value,_ = unpack_from('<IBBHQQ', section(sym), index*24)
                assert field not in refs
                refs[field] = (kind,idx,value+add,string(rows[sym][6],pos))
            pc, = [i for i,(kind,idx,v,_) in refs.items() if (kind,idx,v)==(2,code,0)]
            kind,idx,v,_ = refs[pc+9]
            assert (kind,v)==(2,0) and labels[idx]=='.gcc_except_table.'+name[6:]
            eh = section(rows[rel][7])
            f = pc-8
            size,back = unpack_from('<II',eh,f)
            common = f+4-back
            assert refs[common+19][::2] == (2,0)
            assert refs[common+19][3] == 'DW.ref.rust_eh_personality'
            length, = unpack_from('<I',eh,common)
            print('section',name,sha256(body).hexdigest())
            print('PC32',hex(common+19),hex(pc),hex(pc+9),labels[idx])
            yield eh[common:common+4+length],eh[f:f+4+size],section(idx)


def compare(va,label,pattern,faddr,laddr):
    frame,table = metadata(va)
    assert frame == data(faddr,len(frame)) and table == data(laddr,len(table))
    assert faddr+4-int.from_bytes(frame[4:8],'little') == cie_va
    size = img.exact_fde(va)[1]-va
    lines = (work/label).read_text(encoding="utf-8").splitlines()
    bodies = {bytes.fromhex(row[4:]) for row in lines if row.startswith('raw ') and len(row)==4+size*2}
    body, = bodies
    assert 'linked '+data(va,size).hex() in lines
    symbol = None
    if label == "vector":
        symbol, = {s.split()[1] for s in lines if s.startswith("object ") and s.endswith(sha256(body).hexdigest())}
    (common,raw,lsda), = objects(work.glob(pattern),body,symbol)
    print('VA',hex(va),'object',common.hex(),raw.hex(),lsda.hex())
    print('target',data(cie_va,32).hex(),frame.hex(),table.hex())
    assert len(common)==32 and common[19:23]==raw[8:12]==raw[17:21]==bytes(4)
    assert lsda == table and len(table) == table[3]+4
    placed = bytearray(common)
    pack_into('<i',placed,19,personality-(cie_va+19))
    assert placed == data(cie_va,32)
    linked = bytearray(raw)
    pack_into('<I',linked,4,faddr+4-cie_va)
    pack_into('<i',linked,8,va-(faddr+8))
    pack_into('<i',linked,17,laddr-(faddr+17))
    print('placed',placed.hex(),linked.hex())
    # Both CFI programs end in def_cfa_offset 0x130 or 0xb0.
    end = bytes([14,144,2] if va == inline else [14,176,1])
    used = linked.rindex(end)+len(end)
    assert not any(linked[used:])
    packed = linked[:used]+bytes(-used%4)
    pack_into('<I',packed,0,len(packed)-4)
    print('packed',packed.hex(),'extent',len(raw),len(frame),'padding',len(raw)-used,len(packed)-used)
    assert packed == frame
    # Negative placements preserve the instruction stream and augmentation sizes.
    for field,other in [(4,cie_va+4),(8,va+1),(17,laddr+4)]:
        bad = packed.copy()
        if field == 4:
            pack_into('<I',bad,field,faddr+field-other)
        else:
            pack_into('<i',bad,field,other-(faddr+field))
        assert bad[21:] == frame[21:] and bad != frame
        print('wrong referent', field, hex(other), bad[:21].hex())
    assert len(raw) == (88 if va==inline else 84)
    assert (linked == frame) == (va != inline)
    print('equal LSDA',len(lsda),'CFI including linked padding',len(frame)-21)
    for what, actual, expected, offsets in [
            ('CIE',placed,data(cie_va,32),[19,23]),
            ('FDE',packed,frame,[0,4,8,12,17,21,used-1]),
            ('LSDA',lsda,table,[3,9,len(table)-1])]:
        for i in offsets:
            bad = bytearray(actual)
            bad[i] ^= 1
            assert bad != expected
        print('detected',what,offsets)


compare(inline,'inline','collector/release/deps/exch.exch.*.rcgu.o',0x10ebc48,0x2098e8)
pattern = 'vec/release/deps/p05_keyset_collect-*.p05_keyset_collect-*-cgu.*.rcgu.o.rcgu.o'
compare(vector,'vector',pattern,0x13c23a4,0x3f9268)
compare(0x5b6fa00,'vector',pattern,0x13bf384,0x3f78f4)
