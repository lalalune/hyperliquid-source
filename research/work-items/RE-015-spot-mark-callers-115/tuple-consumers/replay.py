"""Static incoming price-key edges, tuple framing, and linked value names."""
from hashlib import sha256
import platform
import re
import struct
import sys
import capstone as cs

sys.path.insert(0, "tools")
from re015_spot_mark_callers_115 import TARGET, TARGET_SHA256, sections, eh_frame_records

data = TARGET.read_bytes()
assert sha256(data).hexdigest() == TARGET_SHA256
print("RE-015 #115", TARGET_SHA256, platform.python_version(), platform.machine(), cs.__version__)
secs = sections(data)
text, = [s for s in secs if s["name"] == ".text"]
rela, = [s for s in secs if s["name"] == ".rela.dyn"]
_, frames = eh_frame_records(data, secs)
md = cs.Cs(cs.CS_ARCH_X86, cs.CS_MODE_64)
md.detail = True
slot = 0x64df4a0
rel, = [data[p:p+24] for p in range(rela['offset'], rela['offset']+rela['size'], 24)
        if struct.unpack_from("<Q", data, p)[0] == slot]
assert struct.unpack("<QQq", rel) == (slot, 8, 0x635de30)
print("RELATIVE", hex(slot), rel.hex(), "-> 0x635de30")

# Tuple entry and value serializer ordered by field family, not address.
groups = [
    (0x25d67b0, 0x2296980, 0x25e7c10, 0x25eab50, 0x25e9f10, 0x231e050,
     [(0x2287dd0, 0x2d214b0), (0x2288020, 0x2d4f0a0), (0x228a3a0, 0x2753230)]),
    (0x3671210, 0x41d1d00, 0x3d50540, 0x3d52310, 0x3d51450, 0x43bd910,
     [(0x41c2790, 0x3672db0), (0x41be5b0, 0x38dbef0), (0x41c0c40, 0x4208860)]),
    (0x50bc2b0, 0x5322cf0, 0x57cee80, 0x57d0b20, 0x57cfd20, 0x5963a10,
     [(0x5315f60, 0x5a02f70), (0x5319a20, 0x4d9cfe0), (0x53139b0, 0x4d74060)]),
]
expected = {}
for key, bridge, _, _, _, _, pairs in groups:
    expected[key] = [bridge+0xe2]
    expected[bridge] = sorted(a+0x78 for a, v in pairs)
found = {va: [] for va in expected}
code = data[text['offset']:text['offset']+text['size']]
for m in re.finditer(b'[\xe8\xe9]', code[:-4]):
    site = text['address']+m.start()
    dest = site+5+struct.unpack_from('<i', code, m.start()+1)[0]
    if dest in found:
        found[dest].append(site)
        print("candidate", hex(site), hex(dest))
assert found == expected
refs = {}


def body(role, start, length):
    f, = [f for f in frames if f['start'] <= start < f['end']]
    assert (f['start'], f['end']) == (start, start+length)
    off = start-text['address']
    raw = code[off:off+length]
    norm = bytearray(raw)
    print(role, hex(start), hex(start+length), hex(off+text['offset']), sha256(raw).hexdigest())
    ins = list(md.disasm(raw, start))
    assert sum(i.size for i in ins) == length
    starts = {i.address for i in ins}
    edges = {}
    for i in ins:
        dest = None
        if i.mnemonic.startswith("j") and i.operands[0].imm not in starts:
            assert role == 'bridge' and i.bytes[0] == 0xe9
            dest = i.operands[0].imm
        if i.mnemonic == 'call':
            if i.bytes[0] == 0xe8:
                dest = i.operands[0].imm
            else:
                assert i.bytes[:2] == b'\xff\x15'
                dest = i.address+i.size+i.disp
                assert dest == slot
        if dest is not None:
            at = i.address-start
            edges[at] = dest
            norm[at+i.size-4:at+i.size] = bytes(4)
        if role not in refs or dest is not None:
            print(hex(i.address), i.bytes.hex(), (i.mnemonic+" "+i.op_str).rstrip(),
                  hex(dest) if dest is not None else "-")
    assert refs.setdefault(role, norm) == norm, role
    return raw, edges


def names(raw):
    assert [raw[p] for p in (0x59, 0xe0, 0x1d4)] == [0xac, 0xae, 0xad]
    fields = [raw[0x70:0x78]+raw[0x80:0x84],
              raw[0x106:0x10e]+raw[0xf9:0xff],
              raw[0x1fa:0x202]+raw[0x1ee:0x1f3]]
    assert fields == [b'err_duration', b'first_err_time', b'last_err_time'], fields
    return fields


for key, bridge, array, marker, uint, grow, pairs in groups:
    _, edges = body("bridge", bridge, 0x122)
    assert edges == {0x47: array, 0x8b: uint, 0xb2: slot, 0xe2: key}
    _, edges = body("array", array, 0x123)
    assert list(edges.values()) == [marker, grow, grow, grow]
    body("marker", marker, 0x4e)
    for index, (entry, value) in enumerate(pairs):
        raw, edges = body("tuple", entry, 0x243)
        assert (edges[0x78], edges[0xab], edges[0xee], edges[0x138]) == (bridge, array, uint, value)
        assert raw[0x3f] == 0x92 and raw[0x6a:0x6e] == bytes([2,0,0,0])
        if index == 1:
            value_raw, _ = body("duration", value, 0x3c4)
            print("named", names(value_raw))
            for at in (0x70, 0x106, 0x1fa):
                bad = bytearray(value_raw)
                bad[at] ^= 1
                try:
                    names(bad)
                except AssertionError:
                    print("rejected name mutation", hex(value+at))
                else:
                    raise ValueError('accepted corrupted label')
print("PASS 12 incoming transfers, 21 FDEs, 9 rejected mutations")
