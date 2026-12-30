"""MIT. RE-008 #3928. Extend signer-unwind to std/alloc payload records."""
import contextlib
import io
from pathlib import Path
import runpy
import struct

here = Path(__file__).resolve().parent
prior = here.parent/'signer-reserve-branches'
with contextlib.redirect_stdout(io.StringIO()) as log:
    g = runpy.run_path(str(prior/'check.py'))
assert log.getvalue() == (prior/'offline.log').read_text(encoding="utf-8")
v, node, frames = (g[k] for k in ('v','node','frames'))
print('RE-008 #3928 #115', v['old']['DIGEST'])
with contextlib.redirect_stdout(io.StringIO()) as log:
    u = runpy.run_path(str(here.parent/'signer-unwind/check.py'))
assert log.getvalue() == (here.parent/'signer-unwind/offline.log').read_text(encoding="utf-8")
word, record, target, compare, uleb = (u[k] for k in ('word','record','target','compare','uleb'))
md = u['w']['md']


def trace(instructions, entry, end):
    by_pc = {i.address:i for i in instructions}
    routes = []
    pending = [(entry,(),())]
    while pending:
        pc, path, calls = pending.pop()
        assert pc not in path
        i = by_pc[pc]
        path += (pc,)
        after = pc+i.size
        if i.mnemonic in ('je','jle','jmp'):
            dest = i.operands[0].imm
            assert pc < dest < end
            pending.append((dest,path,calls))
            if i.mnemonic == 'jmp':
                continue
        elif i.mnemonic == 'call':
            if i.bytes[0] == 0xe8:
                assert i.operands[0].imm == 0x63f0a50 and after == end
                routes.append(calls)
                print('cleanup route',*[hex(p) for p in path],'calls',calls,'_Unwind_Resume')
                continue
            assert i.bytes[:2] == b'\xff\x15' and after+i.disp == 0x64df4a0
            calls += ('sdallocx',)
        else:
            assert i.mnemonic in ('mov','test','xor')
        pending.append((after,path,calls))
    assert sorted(routes) == [(),('sdallocx',)]

tables = {0x5c812d0:0x3feeec, 0x5caa170:0x40003c, 0x5caa0d0:0x400030}
total = raw_equal = intervals = cleanups = 0
rows = list(v['ranges'].items())[-23:]
assert rows[0][1][0] == 0x5c78380 and set(tables) <= {a for _,(a,n) in rows}
for symbol,(a,size) in rows:
    elf = g['objects'].get(symbol,g['std'])
    sec = elf.get_section_by_name('.text.'+symbol) or g['env']['section'](elf,symbol)
    name = sec.name.removeprefix('.text.')
    assert sec['sh_size'] == size
    print(frames[a])
    data = elf.get_section_by_name('.eh_frame').data()
    rs = v['relocs'](elf, '.eh_frame')
    field, = [p for p,k,b,s in rs if (k,b,s)==(2,0,name)]
    off = field - 8
    raw = record(data, off)
    base = off + 4 - word(raw, 4)
    cie = record(data, base)
    f = int(frames[a]['fde_va'], 16)
    c = 0x103d604 if a in tables else 0xca6ed8
    print(hex(a), name, 'object FDE/CIE offsets', hex(off), hex(base))
    expected = bytearray(raw)
    assert word(raw, 8) == 0 and word(raw, 12) == size
    struct.pack_into('<ii', expected, 4, f+4-c, a-f-8)
    personality = bytearray(cie)
    fields = [(field, 2, 0, name)]
    common = []
    if a in tables:
        assert raw[16:21] == bytes([4,0,0,0,0])
        assert cie[18:25] == bytes.fromhex('9b000000001b1b')
        common.append((base+19,2,0,'DW.ref.rust_eh_personality'))
        assert v['relocs'](elf,'.data.DW.ref.rust_eh_personality') == [(0,1,0,'rust_eh_personality')]
        assert node.relative(0x64efa28) == 0x5cad7b0
        struct.pack_into('<i', personality, 19, 0x64efa28-c-19)
        print('DW.ref.rust_eh_personality -> 0x64efa28 RELATIVE -> 0x5cad7b0')
        section = '.gcc_except_table.' + name
        fields.append((off+17,2,0,section))
        addr = tables[a]
        struct.pack_into('<i', expected, 17, addr-f-17)
        ls = elf.get_section_by_name(section).data()
        assert not v['relocs'](elf, section)
        compare('LSDA', addr, ls, node.read(addr,len(ls)), ls)
        assert ls[:3] == bytes.fromhex('ffff01')
        length, pos = uleb(ls, 3)
        end = pos + length
        ins = list(md.disasm(node.read(a,size),a))
        assert sum(i.size for i in ins) == size
        starts = {i.address-a for i in ins} | {size}
        last = 0
        while pos < end:
            start, pos = uleb(ls, pos)
            span, pos = uleb(ls, pos)
            pad, pos = uleb(ls, pos)
            action, pos = uleb(ls, pos)
            assert last <= start and span and action == 0
            last = start + span
            assert {start,last,pad} <= starts
            intervals += 1
            cleanups += bool(pad)
            calls = [hex(i.address) for i in ins if i.mnemonic == "call" and start <= i.address-a < last]
            print("calls",calls)
            if pad:
                assert calls and pad < size
                trace(ins,a+pad,a+size)
            print('range', hex(a+start), hex(a+last), 'cleanup', hex(a+pad) if pad else 'none')
        assert pos == end and not any(ls[end:])
    else:
        assert raw[16] == 0
    assert [r for r in rs if off <= r[0] < off+len(raw)] == fields
    assert [r for r in rs if base <= r[0] < base+len(cie)] == common
    print('RELA', common, fields)
    compare('CIE', c, cie, target(c), personality)
    actual = target(f)
    compare('FDE',f,raw,actual,expected)
    total += len(raw)
    raw_equal += sum(x==y for x,y in zip(raw,actual,strict=True))
    for pos, *_ in fields:
        bad = bytearray(expected)
        struct.pack_into('<i',bad,pos-off,word(expected,pos-off)+1)
        assert bad != actual
assert (intervals,cleanups) == (7,4)
print('PASS',len(rows),'FDEs raw',raw_equal,'placed',total,'intervals',intervals,'pads',cleanups)
