"""MIT. Static #115 exception metadata and landing pad comparison."""
import contextlib
import io
from pathlib import Path
import runpy
import struct

assert __debug__
here = Path(__file__).resolve().parent
with contextlib.redirect_stdout(io.StringIO()) as log:
    p = runpy.run_path(str(here.parent / "error-dispatch/replay.py"))
print(log.getvalue().splitlines()[0])
read, check, show = (p[k] for k in ("read", "check", "show"))
probe, = [bytes.fromhex(line.split()[-1]) for line in
          (here.parent / "table-bundle-clone/offline.log").read_text(encoding="utf-8").splitlines()
          if line.startswith("exception section ")]


def table(data, body):
    # These three LSDAs use omitted LPStart and ULEB call-site fields.
    assert data[:2] == b"\xff\x9b" and data[3] == 1
    assert data[2]+7 == len(data) and data[4] < 128
    end = 5 + data[4]
    assert data[end:end+2] == b"\x7f\x00" and data[end+2:] == bytes(len(data)-end-2)
    base = min(body)
    rows = []
    i = 5
    while i < end:
        fields = []
        for _ in range(4):
            v = data[i]
            i += 1
            if v >= 128:
                assert data[i] < 128
                v = v-128 + 128*data[i]
                i += 1
            fields.append(v)
        off, n, landing, action = fields
        lo, hi = base+off, base+off+n
        pad = base+landing if landing else 0
        assert lo in body and hi <= base+sum(x.size for x in body.values())
        assert not pad or pad in body
        assert action in (0, 1)
        rows.append((lo, hi, pad, action))
    assert i == end
    return rows


def inspect(fde, start, size, address, length):
    body = p["frame"](fde, start, size, address)
    raw = read(address, length)
    print("LSDA", hex(address), raw.hex())
    if start == 0x232ae70:
        assert raw == probe
        print("Rust exception bytes equal", len(raw))
    rows = table(raw, body)
    for row in rows:
        print("range", *map(hex, row))
    return body, rows


c, cr = inspect(0x10f8fb4, 0x232ae70, 507, 0x2108b8, 40)
l, lr = inspect(0x1169384, 0x2a06530, 471, 0x24e7d8, 40)
d, dr = inspect(0x11640ec, 0x29e4c10, 190, 0x24c0bc, 36)
show(c, 0x232b015)
show(l, 0x2a06603, 0x2a06612)
show(l, 0x2a066cd)
show(d)


def route(body, rows, site, expected):
    ins = body[site]
    assert ins.mnemonic == "call"
    pc = site+ins.size-1
    result, = [(pad, action) for lo, hi, pad, action in rows if lo <= pc < hi]
    assert result == expected
    print("call", hex(site), "=>", hex(result[0]), result[1])


for body, rows, sites in [
    (c, cr, [(0x232b01d, 0), (0x232b02b, 0x232b052), (0x232b03b, 0x232b043)]),
    (l, lr, [(0x2a0654c, 0), (0x2a06603, 0x2a066e9), (0x2a0660f, 0x2a066e9),
             (0x2a066d5, 0)]),
    (d, dr, [(0x29e4c39, 0x29e4ca8), (0x29e4c62, 0x29e4ca3)]),
]:
    for site, pad in sites:
        route(body, rows, site, (pad, 0))

for body, rows, sites, pad in [(c, cr, [0x232b04b, 0x232b058], 0x232b065),
                               (l, lr, [0x2a066f4], 0x2a06701),
                               (d, dr, [0x29e4caf, 0x29e4cbb], 0x29e4cc8)]:
    for site in sites:
        route(body, rows, site, (pad, 1))
    call = body[pad]
    assert call.mnemonic == "call" and pad+call.size+call.disp == 0x64df4c0

for body, sequence in [
    (c, [(0x232b046, "lea rdi, [rsp + 0x28]"), (0x232b04b, "call 0x22fc9b0"),
         (0x232b050, "jmp 0x232b055"), (0x232b055, "mov rdi, rsp"),
         (0x232b058, "call 0x22fc9b0"), (0x232b060, "call 0x63f0a50")]),
    (l, [(0x2a066ec, "lea rdi, [rsp + 0x90]"), (0x2a066f4, "call 0x29e4c10"),
         (0x2a066fc, "call 0x63f0a50")]),
    (d, [(0x29e4ca6, "jmp 0x29e4cb4"), (0x29e4cab, "lea rdi, [rbx + 0x28]"),
         (0x29e4caf, "call 0x29f5570"), (0x29e4cb4, "add rbx, 0x50"),
         (0x29e4cb8, "mov rdi, rbx"), (0x29e4cbb, "call 0x29f5570"),
         (0x29e4cc3, "call 0x63f0a50")]),
]:
    for site, text in sequence:
        check(body, site, text)

# A valid alternative pad is structurally decodable but changes ownership.
for body, rows, address, length, site, alt in [
    (c, cr, 0x2108b8, 40, 0x232b02b, 0x232b043),
    (l, lr, 0x24e7d8, 40, 0x2a06603, 0x2a06701),
    (d, dr, 0x24c0bc, 36, 0x29e4c39, 0x29e4ca3),
]:
    original, = [(pad, act) for lo, hi, pad, act in rows if lo <= site < hi]
    def encode(pad):
        delta = pad - min(body)
        return bytes([128 | (delta & 127), delta >> 7])
    raw = read(address, length)
    assert raw.count(encode(original[0])) == 1
    changed = table(raw.replace(encode(original[0]), encode(alt)), body)
    p["reject"]("redirect " + hex(site), route, body, changed, site, original)
    p["reject"]("truncated LSDA " + hex(address), table, raw[:-1], body)

for site in (0x29e4c39, 0x29e4c62):
    assert site+d[site].size+d[site].disp == 0x64e20f0
check(l, 0x2a066cd, "lea rdi, [rsp + 0x90]")
check(l, 0x2a066d5, "call 0x29e4c10")
print("PASS 15 rows, 14 call routes, 6 controls")
