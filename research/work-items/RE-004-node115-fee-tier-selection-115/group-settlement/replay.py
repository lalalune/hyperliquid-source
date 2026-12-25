"""Interpret the compact driver from flattened output through final credit."""
import hashlib
import runpy
import struct
from pathlib import Path
from types import SimpleNamespace

root = Path(__file__).resolve().parents[2]
s = SimpleNamespace(**runpy.run_path(str(root / "RE-004-i3913-daily-ledger-settlement/verify.py")))
x = s.x
blob = Path("artifacts/node/115/hl-node").read_bytes()
assert hashlib.sha256(blob).hexdigest() == s.SHA == "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
print("#", s.SHA)
img = x.Image(blob)
for entry, a, b in [(0x54c7b10, 0x54c7e71, 0x54c85e8), (0x580a550, 0x580a550, 0x580a6af)]:
    start, end = img.exact_fde(entry)
    assert start <= a < b <= end
    print("# FDE", hex(start), hex(end), hex(a), hex(b), blob[img.offset(a):img.offset(b)].hex())


def replay(groups, balances, initial, patches=None):
    records = [(tag, 40+i, user) for i, (_, entries) in enumerate(groups) for tag, user in entries]
    run = s.Run(img, dict(variant="0x54c7b10", records=records,
                          users=[(i, s.deque([0], 1, t=[v]), 9) for i, v in enumerate(balances)],
                          tfc=s.tfc([(0, initial)], 1)), patches)
    m = run.m
    mem, r = m.memory, m.regs
    header, data = s.H+0x3000, s.H+0x3100
    n = len(groups)
    mem.put_bytes(header, struct.pack("<3Q", n, data, n))
    run.fixture_blocks[data] = n*48
    ptr = s.RECORDS
    for i, (owner, entries) in enumerate(groups):
        length = len(entries)
        mem.put_bytes(data+48*i, s.user_key(owner)+bytes(4)+struct.pack("<3Q", length, ptr, length))
        run.fixture_blocks[ptr] = length*152
        for tag, user in entries:
            words = [100*i+j+1 for j in range(15)]
            words[13] = 0 if tag == 2 else 123+i
            if tag == 2:
                words[5:13] = [0]*8
            mem.put_bytes(ptr+8, struct.pack("<15Q", *words))
            ptr += 152
    r[x.RSP], r[x.RBX], r[x.R14] = s.FRAME, s.EX, header
    mem.write(s.FRAME+0x10, 8, s.EX)
    pc = 0x54c7e71
    for _ in range(50000):
        if pc == 0x54c85e8:
            break
        if pc in (0x5b2e1b0, 0x5b2e2ae):
            assert m.read_code(pc, 4).hex() == "660fdbd1"
            m.xmm[2] &= m.xmm[1]
            pc += 4
        else:
            pc = m.step(x.decode(m.read_code, pc))
    else:
        raise AssertionError("step limit")
    assert r[x.RSP] == s.FRAME
    result = [str(dict(s.read_amounts(mem, s.EX+s.TFC))[0]), str(len(run.reports))]
    for user, at in zip(run.order, run.order_addrs()):
        assert mem.bytes_at(at+0xe8, 20) == s.user_key(user)
        state = struct.unpack("<16Q", mem.bytes_at(at, 128))
        assert state[0] == 1
        cell = dict(s.read_ledger(mem, at+0xa0)[1]).get(0, (0,)*6)
        result.append(",".join(map(str, [user, mem.read(at+0xc0, 4), cell[1], cell[5], *state[1:]])))
    return " ".join(result)


for spec in ["20:2 00:10 32:1", "20:2 01:10 32:1 00:10", "11:10 02:3 20:2",
             "03:01 10:12", "00:0 11:1 20:2", "02:0 12:1 22:2"]:
    groups = [(int(row[0]), [(int(row[1]), int(user)) for user in row[3:]]) for row in spec.split()]
    for balances, initial in [([7, 11, 13], 17), ([s.U64, 1, 0], 1), ([0, s.U64, 2], 0), ([7, 11, 13], s.U64)]:
        print(spec.replace(" ", "/"), *balances, initial, replay(groups, balances, initial))
groups = [(0, [(0, 1)]), (1, [(0, 0)])]
for va, val in [(0x54c8286, 0), (0x54c8049, 0)]:
    control = replay(groups, [7, 11], 0)
    changed = replay(groups, [7, 11], 0, {va: val})
    assert changed != control
    print("# mutation", hex(va), val, changed)
