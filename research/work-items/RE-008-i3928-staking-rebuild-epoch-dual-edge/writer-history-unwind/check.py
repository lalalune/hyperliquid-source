"""MIT. RE-008 #3928. Adapt sibling signer-unwind to the actual epoch writer."""
import io
from pathlib import Path
import runpy
import struct
import subprocess
import capstone
from elftools.elf.elffile import ELFFile

here = Path(__file__).resolve().parent
r = runpy.run_path(str(here.parent/'replay.py'))
node = r['Image'](Path('artifacts/node/115/hl-node'))
md = capstone.Cs(capstone.CS_ARCH_X86,capstone.CS_MODE_64)
out = Path('work/i3928/pair')
print('RE-008 #3928 #115',r['DIGEST'],capstone.__version__)
for crate,expected in [('ty','bd490f53f2165a907cb171afef2964e55627d2cb93d4da5cd793758cdad1acb1'),
                       ('writer','e04fcad957baae221b0df3a846bcbb6dc4c992b07774f444f7e908e4f20ce0e3')]:
    src = crate+'.rs'
    assert r['sha']((out/src).read_bytes())==expected
    args = ['rustc','+1.95.0','--edition=2024','--crate-type=rlib','-Copt-level=3',
            '-Coverflow-checks=yes','-Ccodegen-units=16','-Crelocation-model=pie',
            '--crate-name='+crate]
    if crate=='writer':
        args += ['--extern','ty=libty.rlib']
    args += [src,'-o','lib'+crate+'.rlib']
    print(expected,' '.join(args))
    subprocess.run(args,cwd=out,check=True)

def relocs(elf,sec):
    rs = elf.get_section_by_name('.rela'+sec)
    if rs is None:
        return []
    tab = elf.get_section(rs['sh_link'])
    result = []
    for item in rs.iter_relocations():
        sym = tab.get_symbol(item['r_info_sym'])
        label = sym.name
        if not label:
            assert sym['st_info']['type']=='STT_SECTION' and sym['st_value']==0
            label = elf.get_section(sym['st_shndx']).name
        result.append((item['r_offset'],item['r_info_type'],item['r_addend'],label))
    return result

def ar(*args):
    return subprocess.check_output(['ar',*args],cwd=out)

objects = {}
for member in ar('t','libwriter.rlib').decode().splitlines():
    if member.endswith('.o'):
        elf = ELFFile(io.BytesIO(ar('p','libwriter.rlib',member)))
        for s in elf.iter_sections():
            if s.name.startswith('.text.'):
                objects.setdefault(s.name[6:],[]).append(elf)

def obj(name):
    e, = objects[name]
    return e

def edge(name,p):
    dest, = [s for q,k,a,s in relocs(obj(name),'.text.'+name) if (q,k,a)==(p,4,-4)]
    print('edge',name,p,dest)
    return dest.removeprefix('.text.')

writer = 'maybe_snapshot'
insert = edge(writer,642)
tree,rows = edge(insert,269),edge(insert,351)
assert rows==edge(insert,362) and tree==edge(insert,587)
names = [writer,tree,rows,edge(rows,285)]
ranges = dict(writer=(0x36cab90,1564),tree=(0x3932f00,205),rows=(0x4536920,308),pair=(0x4536170,225))
r['RANGES'].update(ranges)
frames = node.fdes()
tables = dict(writer=0x2bb140,tree=0x2d51e0,rows=0x33f674,pair=0x33f5e8)

def changed(data,i):
    return data[:i]+bytes([data[i]^1])+data[i+1:]

def word(data, at):
    return struct.unpack_from('<i', data, at)[0]

def record(data, at):
    length = 4 + word(data, at)
    raw = data[at:at+length]
    assert len(raw) == length >= 16
    return raw

def target(at):
    return node.read(at, 4 + word(node.read(at, 4), 0))

def compare(kind, addr, source, actual, expected):
    print(kind, hex(addr), 'object', source.hex(), 'node', actual.hex())
    assert expected == actual and actual[:-1] != expected
    assert all(changed(actual, i) != expected for i in range(len(actual)))

def uleb(data, pos):
    value = 0
    for shift in range(0, 35, 7):
        byte = data[pos]
        pos += 1
        value |= (byte & 127) << shift
        if byte < 128:
            return value, pos
    raise ValueError('overlong LSDA field')

plan = runpy.run_path(str(here.parents[1]/'RE-008-i3928-staking-snapshot-step-115/verify.py'))['PLAN']
step,value,guard,inner,span = 0x3906900,0x38f6d60,0x38f2e30,0x3934c80,0x452bde0
free,panic,resume = 0x64df4a0,0x64df4c0,0x63f0a50
destinations = dict(writer=[v[4] for v in plan],tree=[step,value,step,guard,resume,panic],
                    rows=[free,inner,span,span,span,free,panic,0x4536170,resume,panic],
                    pair=[inner,span,span,free,span,free,resume,panic])
for (label,(a,size)),name in zip(ranges.items(),names,strict=True):
    elf = obj(name)
    code = elf.get_section_by_name('.text.'+name).data()
    actual = node.read(a,size)
    assert len(code)==size
    print(frames[a],code.hex(),actual.hex())
    placed = bytearray(code)
    refs = relocs(elf,'.text.'+name)
    for i,((p,k,b,s),dest) in enumerate(zip(refs,destinations[label],strict=True)):
        assert k in (2,4,9) and code[p:p+4]==bytes(4)
        if label=='writer':
            assert (p,k,b)==plan[i][:3] and plan[i][3] in s
        else:
            assert b==-4 and k==(9 if dest in (free,panic) else 4)
        print('operand',p,k,b,s,hex(dest))
        struct.pack_into('<i',placed,p,dest-a-p-4)
    assert placed==actual
    data = elf.get_section_by_name('.eh_frame').data()
    rs = relocs(elf, '.eh_frame')
    field, = [p for p,k,b,s in rs if (k,b,s)==(2,0,'.text.'+name)]
    off = field - 8
    raw = record(data, off)
    base = off + 4 - word(raw, 4)
    cie = record(data, base)
    f = int(frames[a]['fde_va'], 16)
    c = 0x103d604
    print(label, name, 'object FDE/CIE offsets', hex(off), hex(base))
    expected = bytearray(raw)
    assert word(raw, 8) == 0 and word(raw, 12) == size
    struct.pack_into('<ii', expected, 4, f+4-c, a-f-8)
    personality = bytearray(cie)
    fields = [(field, 2, 0, '.text.'+name)]
    common = []
    assert raw[16:21] == bytes([4,0,0,0,0])
    assert cie[18:25] == bytes.fromhex('9b000000001b1b')
    common.append((base+19,2,0,'DW.ref.rust_eh_personality'))
    assert relocs(elf,'.data.DW.ref.rust_eh_personality') == [(0,1,0,'rust_eh_personality')]
    assert node.relative(0x64efa28) == 0x5cad7b0
    struct.pack_into('<i', personality, 19, 0x64efa28-c-19)
    print('DW.ref.rust_eh_personality -> 0x64efa28 RELATIVE -> 0x5cad7b0')
    section = '.gcc_except_table.' + name
    fields.append((off+17,2,0,section))
    addr = tables[label]
    struct.pack_into('<i', expected, 17, addr-f-17)
    ls = elf.get_section_by_name(section).data()
    assert not relocs(elf, section)
    compare('LSDA', addr, ls, node.read(addr,len(ls)), ls)
    assert ls[:2]==bytes.fromhex('ff9b') and ls[3]==1 and ls[2]+7==len(ls)
    length, pos = uleb(ls, 4)
    end = pos + length
    ins = list(md.disasm(actual,a))
    assert sum(i.size for i in ins)==size
    starts = {i.address-a for i in ins} | {size}
    pads = 0
    last = 0
    while pos < end:
        start, pos = uleb(ls, pos)
        span, pos = uleb(ls, pos)
        pad, pos = uleb(ls, pos)
        action, pos = uleb(ls, pos)
        assert last <= start and span and action in (0,1)
        last = start + span
        assert {start,last,pad} <= starts
        if pad:
            call, = [i for i in ins if start <= i.address-a < last and i.mnemonic=='call']
            assert call.bytes[0]==232 and call.address+call.size==a+last
            print('protected',hex(call.address),call.bytes.hex(),call.op_str)
            pads += 1
            if action:
                landing, = [i for i in ins if i.address==a+pad]
                assert landing.bytes[:2]==bytes.fromhex('ff15')
                assert landing.address+6+word(landing.bytes,2)==panic
                print('panic slot',landing.bytes.hex(),hex(panic))
        print('range', hex(a+start), hex(a+last), 'cleanup', hex(a+pad) if pad else 'none',action)
    assert pos == end and ls[end:end+2]==b'\x7f\0' and not any(ls[end+2:])
    assert [r for r in rs if off <= r[0] < off+len(raw)] == fields
    assert [r for r in rs if base <= r[0] < base+len(cie)] == common
    print('RELA', common, fields)
    compare('CIE', c, cie, target(c), personality)
    assert pads==dict(writer=6,tree=2,rows=5,pair=3)[label]
    if label=='writer':
        linked = target(f)
        print('extent mismatch',hex(f),raw.hex(),expected.hex(),linked.hex())
        assert len(raw)==88 and len(linked)==84 and expected!=linked
        assert expected[4:84]==linked[4:] and expected[84:]==bytes(4)
    else:
        compare('FDE',f,raw,target(f),expected)
assert node.relative(panic)==0x1680cab
print('PASS four LSDAs, 16 protected calls, one CIE, three placed FDEs, writer extent mismatch')
