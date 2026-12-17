"""Compare independent Rust writes against static #115 instruction-derived vectors."""
from hashlib import sha256
from pathlib import Path
import struct
import subprocess
import sys
import tempfile

packet = Path(__file__).resolve().parent
sys.path.insert(0, str(packet.parent / "duration-owners"))
from replay import data, decode, secs, text, validate

assert __debug__
roles = [
    (0x2d4f0a0, 0x227e5c0, 0x226a3b0, 0x25e8bf0, 0x642c1f8),
    (0x38dbef0, 0x41b0e20, 0x41997b0, 0x41c6610, 0x64820f8),
    (0x4d9cfe0, 0x5307170, 0x52f0170, 0x57cf5d0, 0x64a46e0),
]
slots = {0x64e1158: 0x1628bc0, 0x64e1160: 0x162a760,
         0x642c218: 0x21f3630, 0x6482118: 0x41258d0, 0x64a4700: 0x526e1a0}
rela, = [s for s in secs if s["name"] == ".rela.dyn"]
seen = {}
for off in range(rela['offset'], rela['offset']+rela['size'], 24):
    addr, kind, dest = struct.unpack_from('<QQq', data, off)
    if addr in slots:
        assert kind == 8 and addr not in seen
        seen[addr] = dest
        print("RELATIVE", hex(addr), hex(dest), data[off:off+24].hex())
assert slots == seen


def dump(start):
    ins = decode(start)
    for i in ins:
        print(hex(i.address), i.bytes.hex(), (i.mnemonic+' '+i.op_str).rstrip())
    return ins


for value, fmt, nil, string, table in roles:
    v = dump(value)
    validate(v, fmt, [0x144, 0x182])
    validate(v, nil, [0x220])
    f = dump(fmt)
    validate(f, string, [0xa8])
    refs = {i.address-fmt: i.address+i.size+i.disp for i in f if 'rip' in i.op_str}
    assert (refs[0x3f], refs[0x59], refs[0x89]) == (table, 0x64e1158, 0x64e1160)
    assert any(i.op_str == 'esi, 0x54' for i in f)
    assert any(i.op_str == 'qword ptr [rax + 0x20]' for i in f)
    n = dump(nil)
    assert any(i.op_str.endswith(', 0xc0') for i in n)
    s = dump(string)
    assert all(any(i.mnemonic == 'cmp' and i.op_str.endswith(', '+hex(limit)) for i in s)
               for limit in (32, 256, 65536))
    if string == 0x41c6610:
        validate(s, 0x3d52310, [0x35])
        dump(0x3d52310)


def read(va, size=1):
    pos = va-text["address"]+text["offset"]
    return data[pos:pos+size]


# Earlier tuple-consumers and pair-and-scalar packets identify these immediate stores.
prefix = b''.join(read(a) for a in (0x228805f, 0x25d6884, 0x25d689f, 0x25d68b3, 0x2751d53))
prefix += read(0x2751d6a, 8)
assert prefix == b'\x92\x81\xa1s\xa8nativePx'
base = 0x2d4f0a0
labels = (read(base+0x59)+read(base+0x70, 8)+read(base+0x80, 4),
          read(base+0xe0)+read(base+0x106, 8)+read(base+0xf9, 6),
          read(base+0x1d4)+read(base+0x1fa, 8)+read(base+0x1ee, 5))
assert read(0x2d4f157, 3) == bytes.fromhex("490fcc")  # bswap r12
markers = [read(a) for a in (0x25e8c08, 0x25e8c48, 0x25e8c82, 0x25e8cc0)]
assert markers == [b'\xa0', b'\xd9', b'\xda', b'\xdb']


def framed(payload):
    size = len(payload)
    for limit, marker, width in zip((32, 256, 65536, 2**32), markers, (0, 1, 2, 4)):
        if size < limit:
            header = marker+size.to_bytes(width, 'big') if width else bytes([marker[0] | size])
            return header+payload
    raise ValueError(size)


def vectors():
    for named in (0, 1):
        head = bytes([((named ^ read(base+0x22)[0]) << read(base+0x26)[0]) | read(base+0x2a)[0]])
        for bits in (0, 1 << 63, 0x7ff8000000001234, 0x3ff0000000000000):
            for mask in range(4):
                for size in (19, 31, 32, 255, 256, 65535, 65536):
                    values = (read(0x2d4f142)+struct.pack('>Q', bits),
                              framed(b'x'*size) if mask & 1 else read(0x2d4f24a),
                              framed(b'2000-01-01T00:00:00') if mask & 2 else read(0x226a3c8))
                    yield prefix+head+b''.join((k if named else b'')+v for k, v in zip(labels, values))


src = Path("src/node115-spot-mark-codec/src/lib.rs")
print(subprocess.check_output(['rustc', '--version'], text=True).strip())
with tempfile.TemporaryDirectory(dir='work') as folder:
    lib = folder+'/libcodec.rlib'
    exe = folder+'/probe'
    flags = ['rustc', '--edition=2021', '-O']
    subprocess.run(flags+['--crate-name=node115_spot_mark_codec', '--crate-type=rlib',
                          str(src), '-o', lib], check=True)
    subprocess.run(flags+[str(packet/'probe.rs'), '--extern', 'node115_spot_mark_codec='+lib,
                          '-o', exe], check=True)
    actual = subprocess.check_output([exe])
offset = 0
for count, expected in enumerate(vectors(), 1):
    got = actual[offset:offset+len(expected)]
    assert got == expected, (count, got[:90].hex(), expected[:90].hex())
    bad = bytearray(got)
    bad[-1] ^= 1
    assert bad != expected
    if count in (1, 50, 113, 150):
        print("sample", count, got[:90].hex())
    offset += len(expected)
assert offset == len(actual)
print("PASS", count, "vectors and flipped final bytes rejected", offset, sha256(actual).hexdigest())
