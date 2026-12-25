"""Replay list draining and vector return in the #115 fee driver."""
import hashlib
import runpy
import struct
from pathlib import Path
from types import SimpleNamespace

s = SimpleNamespace(**runpy.run_path("research/work-items/RE-004-i3913-daily-ledger-settlement/verify.py"))
x = s.x
blob = Path("artifacts/node/115/hl-node").read_bytes()
assert hashlib.sha256(blob).hexdigest() == s.SHA == "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
print("#", s.SHA)
image = x.Image(blob)
for entry, a, b in [(0x54c7b10, 0x54c7e41, 0x54c7e81), (0x5b33d50, 0x5b33d50, 0x5b3408a),
                    (0x5963a10, 0x5963a10, 0x5963a86), (0x4dbfd70, 0x4dbfd70, 0x4dbfda1),
                    (0x5b359e0, 0x5b35c32, 0x5b35c9e)]:
    start, end = image.exact_fde(entry)
    assert start <= a < b <= end
    print("# FDE", hex(start), hex(end), hex(a), blob[image.offset(a):image.offset(b)].hex())


def drain(parts, patches=None):
    run = s.Run(image, dict(variant="0x54c7b10", records=[], users=[], tfc=s.tfc([(0, 0)], 1)), patches)
    m = run.m
    mem, r = m.memory, m.regs
    frame, out, nodes, data = s.FRAME-0xe0, s.FRAME+0x228, s.H+0x3100, s.H+0x5000
    r[x.RSP], r[x.RBX] = s.FRAME, s.EX
    def put(addr, *words):
        mem.put_bytes(addr, struct.pack("<%dQ" % len(words), *words))
    put(s.EX+0x970, s.H+0x9000, sum(map(len, parts)))
    links = [nodes+40*i for i in range(len(parts))]

    expected_frees = []
    rows = []
    for i, part in enumerate(parts):
        n = len(part)
        put(links[i], n, data, n, links[i+1] if i+1 < len(parts) else 0, links[i-1] if i else 0)
        run.fixture_blocks[links[i]] = 40
        run.fixture_blocks[data] = n*48
        expected_frees.extend([links[i], data])
        for owner in part:
            row = s.user_key(int(owner))+bytes(4)+struct.pack("<3Q", 1, s.H+0x10000+152*len(rows), 1)
            mem.put_bytes(data, row)
            run.fixture_blocks[s.H+0x10000+152*len(rows)] = 152
            rows.append(row)
            data += 48
    pc = 0x54c7e41
    for _ in range(150000):
        if pc == 0x5b33da6:
            assert x.decode(m.read_code, pc).target == 0x5bbd780
            tls = s.H+0x3800
            put(tls, tls+8)
            put(tls+8+0x110, tls+512)
            put(tls+512+0x208, 1)
            r[x.RAX], pc = tls, 0x5b33dab
        elif pc == 0x5b33e02:
            assert x.decode(m.read_code, pc).target == 0x5b359e0
            assert r[x.RDI] == frame+0x70
            put(r[x.RDI], links[0] if links else 0, links[-1] if links else 0, len(links))
            pc = 0x5b33e07
        elif pc == 0x54c7e71:
            assert r[x.R14] == out
            cap, ptr, length = struct.unpack("<3Q", mem.bytes_at(out, 24))
            assert length == len(rows) <= cap and run.frees == expected_frees
            assert all(mem.bytes_at(ptr+i*48, 48) == row for i, row in enumerate(rows)), "flattened bytes"
            pc = m.step(x.decode(m.read_code, pc))
        elif pc == 0x4dbfda1:
            assert r[x.R14] == out and mem.read(out, 8) == cap and mem.read(out+8, 8) == ptr
            kept = [rows.index(mem.bytes_at(ptr+i*48, 48)) for i in range(mem.read(out+16, 8))]
            return cap, kept
        elif pc in (0x5b2e1b0, 0x5b2e2ae):
            assert m.read_code(pc, 4).hex() == "660fdbd1"
            m.xmm[2] &= m.xmm[1]
            pc += 4
        else:
            pc = m.step(x.decode(m.read_code, pc))
    raise AssertionError("step limit")


for spec in ["-", "1", "1/2", "11/2", "212/1", "1/212", "3/12/21", "11/1/11", "0/1/2/3/4/5/6/7/8/9",
             "0123456789/9876543210", "0123456789/9876543210/0", "0/0123456789/9876543210",
             "12345678/90123456/78901234/56789012", "12345678/" * 8 + "1",
             "0123456789/" * 8 + "012345"]:
    cap, kept = drain([] if spec == "-" else spec.split("/"))
    print(spec, cap, *kept)

parts = ["212", "1"]
changed = drain(parts, {0x5b2e1bd: 0x75})
assert changed != drain(parts)
print("# mutation 0x5b2e1bd 75", changed)
try:
    drain(parts, {0x5b33f4e: 3})
except AssertionError as error:
    assert str(error) == "flattened bytes"
    print("# mutation 0x5b33f4e 03", error)
else:
    raise AssertionError("short copy survived")
