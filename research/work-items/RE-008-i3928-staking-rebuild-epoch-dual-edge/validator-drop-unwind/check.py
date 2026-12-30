"""MIT. RE-008 #3928. Predict exception ranges from the two destructor layouts."""
import contextlib
import io
from pathlib import Path
import runpy
import struct
import subprocess
from elftools.elf.elffile import ELFFile

root = Path(__file__).resolve().parent.parent
out = Path('work/i3928/pair')
with contextlib.redirect_stdout(io.StringIO()) as report:
    flow = runpy.run_path(str(root/'validator-drop-flow/check.py'))
assert report.getvalue() == (root/'validator-drop-flow/offline.log').read_text(encoding="utf-8")
node,sha,decode,ep = (flow[k] for k in ('node','sha','decode','ep'))
print('RE-008 #3928 #115',flow['ds']['pair']['r']['DIGEST'],'flow replay',sha(report.getvalue().encode()))


def word(data,p):
    return struct.unpack_from('<i',data,p)[0]


def record(data,p):
    return data[p:p+4+word(data,p)]


def ar(*args):
    return subprocess.check_output(['ar',*args],cwd=out)


def uleb(n):
    result = bytearray()
    while n >= 128:
        result.append(128 | (n & 127))
        n >>= 7
    return result+bytes([n])


def check(addr,original,expected):
    actual = node.read(addr,len(expected))
    print(hex(addr),'object',original.hex(),'predicted',expected.hex(),'target',actual.hex())
    assert expected == actual and original != actual
    assert actual[:-1] != expected
    for i in range(len(actual)):
        bad = bytearray(actual)
        bad[i] ^= 1
        assert bad != expected


def table(raw,shift,code,va):
    # Both LSDA formats omit LPStart. Snapshot has an indirect type table.
    assert raw[:2] in (b'\xff\xff',b'\xff\x9b')
    h = 2 if raw[1] == 255 else 3
    assert raw[h] == 1 and raw[h+1] < 128
    end = h+2+raw[h+1]
    stream = iter(raw[h+2:end])
    def number():
        value = 0
        for bit in range(0,35,7):
            b = next(stream)
            value |= (b & 127) << bit
            if b < 128:
                return value
        raise ValueError('bad ULEB')
    expected = bytearray(raw[:h+2])
    previous = 0
    pads = []
    while len(expected) < end:
        start,length,pad,action = [number() for _ in range(4)]
        assert action in (0,1) and start >= previous and length
        previous = start+length
        a,b,c = map(shift,(start,previous,pad))
        assert a in code and (b in code or b == sum(i.size for i in code.values())) and c in code
        print('range',start,previous,pad,action,'->',hex(va+a),hex(va+b),hex(va+c) if c else '-')
        if c:
            pads.append(c)
            calls = [i for p,i in code.items() if a <= p < b and i.mnemonic=='call']
            assert calls
            for i in calls:
                print('protected',hex(va+i.address),i.bytes.hex(),i.op_str)
            print('landing',hex(va+c),code[c].bytes.hex(),code[c].mnemonic)
        expected += uleb(a)+uleb(b-a)+uleb(c)+uleb(action)
    assert next(stream,None) is None and len(expected)==end
    assert pads == ([1063] if h==2 else [1227,1222,1275,1269])
    assert raw[end:] == (bytes(1) if h==2 else bytes([127])+bytes(8))
    return expected+raw[end:]


def inspect(obj,field,va,name,body,lsda):
    src,dst,fields,delta = body
    emitted = obj.get_section_by_name('.text.'+name).data()
    assert len(emitted)==len(src)
    plain = bytearray(src)
    for p in fields:
        plain[p:p+4] = bytes(4)
    assert plain == emitted
    print(name,sha(emitted),ep['frames'][va])
    code = decode(dst)
    # The final common suffix begins at the final cleanup region.
    boundary = 992+delta
    extra = len(dst)-len(src)
    assert extra==16 and src[boundary:] == dst[boundary+extra:]
    def shift(pc):
        assert pc==0 or boundary <= pc <= len(src)
        return pc+extra if pc else 0
    data = obj.get_section_by_name('.eh_frame').data()
    off = field-8
    raw = record(data,off)
    cie = off+4-word(raw,4)
    common = record(data,cie)
    c = 0x103d604
    assert common[18:25] == bytes.fromhex('9b000000001b1b')
    personality = bytearray(common)
    struct.pack_into('<i',personality,19,0x64efa28-c-19)
    assert node.relative(0x64efa28)==0x5cad7b0
    check(c,common,personality)
    section = '.gcc_except_table.'+name
    rel = obj.get_section_by_name('.rela.eh_frame')
    labels = []
    for item in rel.iter_relocations():
        p = item['r_offset']
        if off <= p < off+len(raw) or cie <= p < cie+len(common):
            sym = obj.get_section(rel['sh_link']).get_symbol(item['r_info_sym'])
            label = sym.name or obj.get_section(sym['st_shndx']).name
            labels.append((p,item['r_info_type'],item['r_addend'],label))
    print('RELA',labels)
    assert labels == [(cie+19,2,0,'DW.ref.rust_eh_personality'),(field,2,0,'.text.'+name),(off+17,2,0,section)]
    f = int(ep['frames'][va]['fde_va'],16)
    assert word(raw,8)==0 and word(raw,12)==len(src) and raw[16:21]==bytes([4,0,0,0,0])
    expected = bytearray(raw)
    struct.pack_into('<ii',expected,4,f+4-c,va-f-8)
    struct.pack_into('<i',expected,17,lsda-f-17)
    print('placement only',expected.hex())
    # Seven compact prologue advances before DW_CFA_advance_loc2.
    assert raw[21:39:3] == bytes.fromhex('414242424241') and raw[39]==0x44
    assert raw[55]==3
    prologue = sum(raw[i]-64 for i in range(21,40,3))
    advance = struct.unpack_from('<H',raw,56)[0]
    pc = prologue+advance
    assert pc in decode(emitted) and shift(pc) in code
    print('epilogue CFA change',pc,shift(pc),code[shift(pc)].mnemonic)
    struct.pack_into('<I',expected,12,shift(len(src)))
    struct.pack_into('<H',expected,56,shift(pc)-prologue)
    check(f,raw,expected)
    assert obj.get_section_by_name('.rela'+section) is None
    tab = obj.get_section_by_name(section).data()
    check(lsda,tab,table(tab,shift,code,va))


wanted = {flow['tree']:(ep['tree'],flow['t'],0x2d52dc),ep['name']:(ep['snapshot'],flow['s'],0x2d26ac)}
for m in ar('t','libwriter.rlib').decode().splitlines():
    if not m.endswith('.o'):
        continue
    obj = ELFFile(io.BytesIO(ar('p','libwriter.rlib',m)))
    rel = obj.get_section_by_name('.rela.eh_frame')
    for r in rel.iter_relocations():
        sym = obj.get_section(rel['sh_link']).get_symbol(r['r_info_sym'])
        name = obj.get_section(sym['st_shndx']).name.removeprefix('.text.')
        if name in wanted:
            va,body,lsda = wanted.pop(name)
            inspect(obj,r['r_offset'],va,name,body,lsda)
assert not wanted
print('PASS two layout-adjusted FDEs and LSDAs, one shared CIE, truncation and every byte flip')
