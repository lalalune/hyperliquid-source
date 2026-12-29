"""Rebuild the stable sort reached by both funding auxiliary collectors."""
from hashlib import sha256
import json
from pathlib import Path
import struct
import subprocess
import tempfile
import sys

sys.path.insert(0, 'tools')
from bole_rate115 import load_image

digest = 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
img = load_image(expected=digest)
slots = img.relative()
base = Path('research/work-items/RE-002-node115-sysroot-residual-census')
census = json.loads((base/'census.json').read_text(encoding="utf-8"))['records']
deps = Path(sys.argv[1])/'x86_64-unknown-linux-gnu/release/deps'
drift, quick = 0x4f619f0, 0x4ec44f0


def raw(va, size):
    start = img.offset(va)
    return img.blob[start:start+size]


def body(va):
    start, end = img.exact_fde(va)
    print('FDE', hex(start), hex(end))
    return raw(start, end-start)


def edge(site, expected):
    start, end = img.fde(site)
    op = raw(site, 2)
    assert op[:1] == b'\xe8' or op == b'\xff\x15'
    size = 5 if op[0] == 232 else 6
    ins = raw(site, size)
    dest = site+size+int.from_bytes(ins[-4:], 'little', signed=True)
    print('edge', hex(start), hex(end), hex(site), ins.hex(), hex(dest), hex(expected))
    assert site+size <= end and (dest if size == 5 else slots[dest]) == expected


def unique_slot(target):
    got = img.named['.got']
    found = [a for a, k, value, sym in img.relocations()
             if k == 8 and not sym and value == target and
             got['address'] <= a < got['address']+got['size']]
    slot, = found
    print('RELATIVE', hex(slot), hex(target))
    return slot


def source(va):
    rec, = [r for r in census if r['start'] == va]
    assert rec['harness'] == 'rsc5_nearfix_rv2'
    name = rec['symbol']
    section = '.text.'+name
    path, = [p for p in deps.glob('hl_v2_bin-*.hl_v2q4_lib-*.rcgu.o')
             if section.encode()+b'\0' in p.read_bytes()]
    with tempfile.TemporaryDirectory(dir='work') as work:
        out = Path(work)/'body'
        subprocess.run(['objcopy', '-O', 'binary', '-j', section, path, out], check=True)
        data = out.read_bytes()
    assert sha256(data).hexdigest() == rec['source_body_sha256']
    print('compiler', rec['demangled'], len(data), sha256(data).hexdigest())
    rels = subprocess.check_output(['objdump','-r','-j',section,path], text=True)
    rows = [line.split() for line in rels.splitlines() if line.startswith('0000')]
    assert len(rows) == len(rec['relocations'])
    return name, data, rows


def report(va, original, placed, before):
    target = body(va)
    assert len(original) == len(target) == len(placed)
    print('raw', original.hex())
    print('target', target.hex())
    print('linked', placed.hex())
    print('equal raw / prior / linked / size',
          *(sum(a == b for a,b in zip(data,target)) for data in (original,before,placed)),len(target))
    print('linked sha256', sha256(placed).hexdigest())
    assert placed == target
    for i in (0, len(target)-1):
        bad = bytearray(placed)
        bad[i] ^= 1
        assert bad != target
        print('rejected bit flip', hex(va+i))


if __name__ == '__main__':
    print('RE-010 #3919 node #115', digest)
    for site, collect, test, call in [(0x54b79fb,0x5346dd0,0x5346e8f,0x5346ead),
                                      (0x2be0c2b,0x22c06b0,0x22c086f,0x22c08a7)]:
        edge(site, collect)
        assert img.exact_fde(collect) == img.fde(call)
        branch = raw(test,6)
        print('threshold',hex(test),branch.hex(),raw(test+6+branch[-1],call-test-6-branch[-1]).hex())
        assert branch[:3] in (bytes.fromhex('4983ff'), bytes.fromhex('4983fe'))
        assert branch[3:5] == b'\x15\x73' and test+6+branch[5] == call-11
        edge(call, 0x4f3a3e0)
    edge(0x4f3a488, drift)
    quick_name, _, _ = source(quick)
    _, original, rows = source(drift)
    quick_slot = unique_slot(quick)
    dyn = subprocess.check_output(['readelf','-rW','artifacts/node/115/hl-node'], text=True)
    memcpy, = [int(line.split()[0],16) for line in dyn.splitlines()
               if 'R_X86_64_GLOB_DAT' in line and ' memcpy@GLIBC_2.14 ' in line]
    placed = bytearray(original)
    before = bytearray(original)
    for field, kind, expr in rows:
        off = int(field,16)
        name, add = expr.rsplit('-',1)
        assert kind == 'R_X86_64_GOTPCREL' and int(add,16) == 4
        assert name in ('memcpy',quick_name)
        slot = memcpy if name == 'memcpy' else quick_slot
        disp = struct.pack('<i',slot-4-(drift+off))
        print(field, kind, expr, hex(slot), disp.hex())
        placed[off:off+4] = disp
        if name == 'memcpy':
            before[off:off+4] = disp
        else:
            assert struct.pack('<i',slot+8-4-(drift+off)) != raw(drift+off,4)
            print('rejected neighboring GOT slot',hex(off))
    assert sha256(before).hexdigest() == '5b7857f8cec2dbaff034102f7333c701ebf2eeb4648ccfd8a09e310539ca8972'
    report(drift, original, placed, before)
