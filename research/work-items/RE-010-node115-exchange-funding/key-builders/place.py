"""Resolve the two funding set builders using the compiled bulk_push referent."""
from hashlib import sha256
from pathlib import Path
import struct
import subprocess
import sys
import tempfile

sys.path.insert(0, str(Path(__file__).resolve().parents[1]/'long-key-sort'))
from compare import img, deps, digest, census, report, edge, slots, body

print('RE-010 #3919 Linux x86-64 node #115', digest)
records = {r['start']: r for r in census}
objects = list(deps.glob('hl_v2_bin-*.hl_v2q8_lib-*.rcgu.o'))


def compiled(name):
    sec = '.text.' + name
    obj, = [o for o in objects if sec.encode()+b'\0' in o.read_bytes()]
    with tempfile.TemporaryDirectory(dir='work') as tmp:
        file = Path(tmp)/'section'
        subprocess.run(['objcopy','-O','binary','-j',sec,obj,file],check=True)
        code = file.read_bytes()
    lines = subprocess.check_output(['objdump','-r','-j',sec,obj],text=True)
    rows = [s.split() for s in lines.splitlines() if s.startswith('0000')]
    print('compiled', name, len(code), sha256(code).hexdigest())
    return code, rows


fills = {0x4ca9df0: ('sysroot-peer-relocations/placed.bin',724010),
         0x1cf0b40: ('hashbrown-residual-collect-link/linked-code.bin',4084)}
prior = {0x51d1410: ('sysroot-imports-link/linked-code.bin',1052796),
         0x243c5e0: ('sysroot-peer-relocations/placed.bin',127080)}


def previous(pair, size):
    path, off = pair
    data = Path('research/work-items/RE-002-node115-'+path).read_bytes()[off:off+size]
    print(path, off, size, sha256(data).hexdigest())
    return data


edge(0x54b79fb,0x5346dd0)
edge(0x2be0c2b,0x22c06b0)
edge(0x5346e51,0x51d1410)
edge(0x22c0844,0x243c5e0)
symbol = records[0x51d1410]['symbol']
code, rows = compiled(symbol)
push = rows[1][2].rsplit('-',1)[0]
assert '9bulk_push' in push and 'SetValZST' in push
callee, fields = compiled(push)
for va, pair in fills.items():
    linked = previous(pair, len(callee))
    assert body(va) == linked
    assert sha256(linked).hexdigest() == records[va]['target_body_sha256']
    offsets = {i for f,_,_ in fields for i in range(int(f,16),int(f,16)+4)}
    assert len(callee) == 1625 and len(offsets) == 4*len(fields)
    assert all(a == b or i in offsets for i,(a,b) in enumerate(zip(callee,linked)))
    print('bulk_push outside compiler fields', len(callee)-len(offsets), sorted(offsets))

got = {'_rjem_malloc':0x64df480, '_rjem_sdallocx':0x64df4a0,
       '_RNvNtCslNYArtu3iFV_5alloc5alloc18handle_alloc_error':0x64df490}
assert [slots[v] for v in got.values()] == [0x6355830,0x635de30,0x141e251]
for va, pair in prior.items():
    assert records[va]['symbol'] == symbol
    assert sha256(code).hexdigest() == records[va]['source_body_sha256']
    fill, other = sorted(fills,key=lambda addr: abs(addr-va))
    before = previous(pair,len(code))
    placed = bytearray(code)
    assert len(rows) == 5
    for field, kind, expr in rows:
        name, add = expr.rsplit('-',1)
        off = int(field,16)
        assert int(add,16) == 4
        dest = (got if kind == 'R_X86_64_GOTPCREL' else
                {push:fill,'_Unwind_Resume':0x63f0a50})[name]
        assert kind in ('R_X86_64_GOTPCREL','R_X86_64_PLT32')
        struct.pack_into('<i',placed,off,dest-va-off-4)
        print(hex(va+off),kind,expr,hex(dest))
    assert [i for i in range(len(code)) if placed[i]!=before[i]] == list(range(143,147))
    report(va,code,placed,before)
    struct.pack_into('<i',placed,143,other-va-147)
    assert placed != body(va)
    print('rejected opposite fill',hex(other))
