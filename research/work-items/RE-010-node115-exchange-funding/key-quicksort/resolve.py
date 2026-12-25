"""Place the funding auxiliary quicksort from sibling data and compiled callees."""
from pathlib import Path
import sys
import struct
import subprocess
import tempfile
from hashlib import sha256

sys.path.insert(0, str(Path(__file__).resolve().parents[1]/'long-key-sort'))
from compare import digest, deps, img, slots, body, quick, drift, raw, source, unique_slot, report, census

print('RE-010 #3919 Linux x86-64 #115', digest)
name, code, rows = source(quick)
drift_name = source(drift)[0]
objects = list(deps.glob('hl_v2_bin-*.hl_v2q4_lib-*.rcgu.o'))


def owner(section):
    obj, = [o for o in objects if section.encode()+b'\0' in o.read_bytes()]
    return obj


def section_data(obj, sec):
    with tempfile.TemporaryDirectory(dir='work') as tmp:
        out = Path(tmp)/'section'
        subprocess.run(['objcopy','-O','binary','-j',sec,obj,out],check=True)
        return out.read_bytes()


def sibling(site, opcode):
    ins = raw(site,7)
    assert img.fde(site)[0] == 0x4e7c400 and ins[:3] == bytes.fromhex(opcode)
    dest = site+7+int.from_bytes(ins[3:], 'little', signed=True)
    print('sibling',hex(site),ins.hex(),hex(dest))
    return dest


obj = owner('.text.'+name)
message = sibling(0x4e7c9ff,'488d3d')
locations = [sibling(0x4e7ca06,'488d15'),sibling(0x4e7ca18,'488d0d')]
got = unique_slot(quick)
assert slots[0x64df6b8] == 0x1680e80 and slots[0x64df570] == 0x16817e0
placed = bytearray(code)
before = bytearray(code)
for field, kind, expression in rows:
    off = int(field,16)
    symbol, addend = expression.rsplit('-',1)
    assert int(addend,16) == 4
    prior = False
    if kind == 'R_X86_64_GOTPCREL':
        dest = {name:got, 'memcpy':0x64df508,
                '_RNvNtCsgEmfK2I1SDS_4core9panicking9panic_fmt':0x64df6b8,
                '_RNvNtNtCsgEmfK2I1SDS_4core5slice5index16slice_index_fail':0x64df570}[symbol]
        prior = symbol != name
    elif kind == 'R_X86_64_PLT32':
        if symbol == drift_name:
            dest = drift
        elif 'median3_recTRyu' in symbol:
            dest = 0x4e66b80
            pivot = section_data(obj,symbol)
            assert pivot == body(dest)
            print('pivot raw',pivot.hex())
        else:
            assert 'small_sort_general_with_scratchTRyu' in symbol
            dest = 0x541a7a0
            sec = '.text.'+symbol
            small = section_data(owner(sec),sec)
            rec, = [r for r in census if r['start']==dest]
            assert sha256(small).hexdigest() == rec['source_body_sha256']
            assert sha256(body(dest)).hexdigest() == 'c78eed30f161ef29540619b3e503299996d05692851fab5ae108be430dcd0ca6'
            print('small sort census',rec['source_body_sha256'])
    else:
        assert kind == 'R_X86_64_PC32'
        data = section_data(obj,symbol)
        if symbol.startswith('.rodata.'):
            dest = message
            assert data == b'mid > len'
        else:
            rel = subprocess.check_output(['objdump','-r','-j',symbol,obj],text=True)
            entry, = [line.split() for line in rel.splitlines() if line.startswith('0000')]
            assert entry == ['0000000000000000','R_X86_64_64','.rodata.str1.1']
            assert len(data)==24
            dest, = [a for a in locations if raw(a,24)==data]
            path = section_data(obj,entry[2]).split(b'\0',1)[0]
            assert len(path)==int.from_bytes(data[8:16],'little')
            assert raw(slots[dest],len(path))==path
            print('location',hex(dest),hex(slots[dest]),path.hex(),img.location(dest,slots))
        assert data == raw(dest,len(data))
        print('data',hex(dest),data.hex())
    disp = struct.pack('<i',dest-4-(quick+off))
    print(field,kind,expression,hex(dest),disp.hex())
    placed[off:off+4] = disp
    if prior:
        before[off:off+4] = disp
    else:
        assert struct.pack('<i',dest+8-4-(quick+off)) != raw(quick+off,4)
        print('rejected shifted binding',hex(off))
assert sha256(before).hexdigest()=='1d039bd36f31c1edea9da956a2126e5b254eef386387955e55cd5e8b2091beb8'
report(quick,code,placed,before)
