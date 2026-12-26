"""Feed interpreted #115 records through two daily maker-rate decisions."""
import importlib.util
from pathlib import Path
import struct


def load(name, folder, file="verify.py"):
    spec = importlib.util.spec_from_file_location(name, Path("research/work-items") / folder / file)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


select = load("select_115", "RE-004-node115-fee-tier-selection-115", "selection_emu.py")
fill = load("fill_115", "RE-004-i3913-perp-fill-trial-ledger")
x = fill.x
image = x.load_image(x.BINARY, fill.SHA)
print("node115", fill.SHA)
jan = 0xfc8011
dec = 0xfc76df
select.USER = fill.BOB
vip = ((0.0004, 0.00012, 0.0006, 0.0003, 100_000, 0.25),)
mm = ((0.75, -0.00001),)
writer = fill.Fill(image, 1, 0, fill.side_record(2, 0, 0, 0), fill.ledgers())
m = writer.m
mem = m.memory
assert image.relative()[fill.lane.DATE_SLOT] == 0x16290d0
mem.write(fill.FILL + 0x268, 4, jan)
for address, ptr, first in [(fill.ENTRY + 0x28, fill.ROWS, 0), (fill.DEX + 0x2f8, fill.AGG_ROWS, 7)]:
    mem.put_bytes(address, struct.pack("<4Q", 4, ptr, 0, 3))
    for i, (date, amount) in enumerate([(dec-13*16, first), (dec, 11), (jan, 0)]):
        mem.put_bytes(ptr+24*i, struct.pack("<iIQQ", date, 0, amount, 0))


def quote(today):
    maker = m.run(fill.lane.USER_READER, {x.RDI: fill.ENTRY + 0x28, x.RSI: today, x.RDX: 14})
    taker = m.regs[x.RDX]
    total = m.run(fill.lane.DEX_READER, {x.RDI: fill.DEX, x.RSI: today, x.RDX: 14})
    print("window", hex(today), maker, taker, total)
    assert (maker, taker, total) == ((11, 0, 18) if today == jan else (9259270, 0, 9259270))
    select.TODAY = today
    case = ("maker", (), vip, mm, (), (maker, taker), total, None, [], "selected")
    result, _ = select.run_cases(image, "0x54c2af0", cases=[case])[0]
    row, = result["records"]
    assert row["user"] == fill.BOB and not result["reports"]
    def value(bits):
        return struct.unpack("<d", struct.pack("<Q", bits))[0]
    cross, add, _, _ = map(value, row["rates"])
    inputs = (fill.BOB[0], 0, fill.NOTIONAL, 0, 0, 0, 1, cross, add, 0., 0.,
              value(row["level"]), 0., value(row["factor"]), 0., 0., 0., 0)
    data, fields = fill.quote_output(image, inputs)
    print("quote", cross, add, fields)
    assert len(data) == 0x88
    return data, fields


record, before = quote(jan)
mem.put_bytes(fill.FILL + 0x120 + 0x30, record)
result = writer.run()
print(result["outcome"], fill.fmt_ledger(result["after"][fill.BOB]), result["reports"])
assert result["outcome"] == "ok" and not result["reports"]
_, after = quote(jan+16)
assert before == (14_814_814, 0, 0, 0, 14_814_814, 0, 0)
assert after == (0, 1_234_567, 0, 0, -1_234_567, 0, 0)
assert fill.fmt_ledger(result["after"][fill.BOB]) == "deque/0:9259259:0:0:0:0:0"
