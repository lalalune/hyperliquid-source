#!/usr/bin/env python3
"""Offline #115 selector from its FDE entry to return, including collateral capacity."""
import hashlib
import importlib.util
from pathlib import Path
import struct
import sys

if not __debug__:
    raise SystemExit("requires Python checks")
HERE = Path(__file__).resolve().parent
ROOT = Path.cwd()
SIBLING = ROOT / "research/work-items/RE-004-i3908-spot-send-fee-paid/emulate.py"
spec = importlib.util.spec_from_file_location("paid", SIBLING)
P = importlib.util.module_from_spec(spec)
spec.loader.exec_module(P)
X, B, R = P.X, P.B, P.R2
SHA = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
DEX = X.HEAP_BASE + 0x300000
ENTRY = X.HEAP_BASE + 0x320000
S = 1 << 63
M = 2 * S - 1
LIMIT = 0x68DB8BAC710CB
SPECIAL = bytes.fromhex("010461c14e146ac35fe42271bdc1134ee31c703a")
# Rows contain the native marker, PDI, collateral, signed base, reserve and
# optional signed position size. A position uses key 10000, divisor 7, oracle 13, cap 4.
def prepare(body, c, form, poison):
    _, _, _, _, q, balances, dexes, edits, user = c
    R.reset(body.mach)
    m = body.m
    mem = m.memory
    B.put_state(body, {"qts": q, "qform": form, "users": {user: balances}, "form": form})
    mem.put_bytes(R.SENDER, user)
    mem.put_bytes(R.OUT, bytes([poison]) * 112)
    for token, sz, wei in edits:
        mem.put_bytes(R.ROWS + R.ROW * token + 0x48, bytes([sz, wei]))
    w = mem.write
    w(P.EXCH + 0x7C8, 8, DEX)
    w(P.EXCH + 0x7D0, 8, len(dexes))
    for i, (marker, pdi, collateral, base, hold, size) in enumerate(dexes):
        d = DEX + 0x510 * i
        account = ENTRY + 0x400 * i
        reserve, position, oracle = account + 0x100, account + 0x200, account + 0x300
        mem.put_bytes(d, bytes(0x510))
        mem.put_bytes(account, bytes(0x400))
        w(d + 0x378, 8, marker)
        w(d + 0x50, 8, pdi)
        w(d + 0x58, 8, collateral)
        w(d + 0x509, 1, 4)
        # Singleton maps, entries carry the user's 20-byte key.
        for offset, row, key, value in [(0x60, account, 0x80, base), (0xA8, reserve, 0x58, hold)]:
            mem.put_bytes(d + offset, struct.pack("<QQQ", 1, row, 1))
            w(row + 0x48, 8, value & M)
            mem.put_bytes(row + key, user)
        mem.put_bytes(account, struct.pack("<QQQQ", 1, position, 0, int(size != 0)))
        mem.put_bytes(position, struct.pack("<QIIQq", 10_000, 0, 7, 0, size))
        mem.put_bytes(d + 0x148, struct.pack("<QQQ", 1, oracle, 1))
        w(oracle + 0x20, 8, 13)
    return m

def observe(body, c, form="tree", poison=0xCC):
    fee, flag, sent, amount, _, _, _, _, user = c
    m = prepare(body, c, form, poison)
    mem = m.memory
    m.seen.clear()
    try:
        m.run(P.PAY, {X.RDI: R.OUT, X.RSI: P.EXCH, X.RDX: R.SENDER, X.RCX: fee,
                      X.R8: flag, X.R9: amount}, stack=(sent, 0))
    except R.Panic as exc:
        return str(exc)
    def rd(offset, size=8):
        return mem.read(R.OUT + offset, size)
    tag = rd(0, 2)
    if tag == 0x154:
        return "154"
    if tag == 0x105:
        assert rd(24) <= rd(8) and rd(48) <= rd(32) and rd(48) <= 10
        name = mem.bytes_at(rd(16), rd(24)) if rd(24) else b""
        rows = [struct.unpack("<QQ", mem.bytes_at(rd(40) + 16*i, 16)) for i in range(rd(48))]
        return "105/" + name.hex() + "/" + ",".join(f"{t}:{u}" for t, u in rows)
    assert tag == 0x1A2, hex(tag)
    kind = rd(8, 1)
    assert kind in (0, 1, 2)
    result = f"1a2/{kind}/{rd(40, 1)}"
    if kind:
        result += f"/{rd(9, 1)}/{rd(16)}/{rd(24)}"
    if kind == 2:
        result += f"/{rd(32)}"
    return result

def cases():
    def row(name, fee=1_000_000, sent=2, amount=400, q=None, balances=None, dexes=(), edits=(),
            user=B.SENDER, flag=1):
        return name, (fee, flag, sent, amount, {2: 0} if q is None else q,
                      {2: (400, 0)} if balances is None else balances, dexes, edits, user)
    def dex(pdi, base, reserve=0, size=0, token=2, form=S):
        return (form, pdi, token, base, reserve, size)

    yield row("free", fee=0, q={42: 0})
    yield row("free_flag0", fee=0, flag=0, q={})
    yield row("empty", q={})
    yield row("disabled", q={2: 1, 0: 1}, dexes=[dex(0, 100)])
    yield row("missing_user_token", balances={})
    yield row("empty_name", sent=7, q={7: 0})
    yield row("only_sent", q={2: 0, 0: 0}, balances={0: (10**12, 0)})
    yield row("usdc", q={0: 0})
    yield row("other_name", q={1: 0})
    yield row("many_unpaid", sent=9, q={i: 0 for i in range(7)}, balances={})
    yield row("earlier_perp", sent=1, q={0: 0, 2: 0}, balances={2: (500, 0)},
              dexes=[dex(7, 1_000_000, token=0), dex(8, 1)])
    yield row("next_spot", sent=1, q={0: 0, 2: 0}, balances={2: (100, 0)},
              dexes=[dex(4, 999_999, token=0)])
    yield row("next_perp", sent=1, q={0: 0, 2: 0}, balances={2: (99, 0)},
              dexes=[dex(4, 999_999, token=0), dex(9, 1)])
    yield row("disabled_sent", q={2: 1, 0: 0}, balances={0: (10**8, 0)})
    yield row("spot_exact", balances={2: (600, 100)}, dexes=[dex(5, 10)])
    yield row("spot_one_less", balances={2: (599, 100)}, dexes=[dex(5, 1)])
    yield row("spot_hold_carry", balances={2: (M, M-499)}, dexes=[dex(5, 1)])
    yield row("spot_sum_max", amount=M-100, balances={2: (M, 0)})
    yield row("spot_sum_carry", amount=M-99, balances={2: (M, 0)}, dexes=[dex(5, 1)])
    yield row("first_eligible", fee=1_010_000, dexes=[
        dex(7, 99, form=0), dex(6, 99, form=S+1), dex(5, 99, token=1), dex(4, 1),
        dex(2, 2), dex(1, 3)])
    yield row("no_pooling", fee=1_010_000, dexes=[dex(7, 1), dex(1, 1)])
    yield row("reserved", dexes=[dex(3, 1, 1)])
    yield row("reserve_floor", dexes=[dex(3, 1, 2)])
    yield row("special", user=SPECIAL, dexes=[dex(3, 1, 1)])
    yield row("zero_base", dexes=[dex(5, 0)])
    yield row("negative_base", dexes=[dex(3, -1)])
    for size in (-3, -1, 1, 3):
        # Mode 4 index 10000 -> oracle 0. Exact and one-short after risk deductions.
        net = size * 13
        for left in (0, 1):
            base = left - net + abs(net)//4 + 1
            yield row(f"position_{size}_{left}", dexes=[dex(9, base, 1, size)])
    for fee in [1, 9999, 10_000, 10_001, 999_999, 1_000_000, 1_000_001, 1_009_999,
                1_010_000, 2_000_000, 2_010_000, LIMIT-1, LIMIT, LIMIT+1, M]:
        for flag in (0, 1):
            yield row(f"fee_{fee}_{flag}", fee=fee, flag=flag, dexes=[dex(5, S-1)])
    yield row("huge_empty", q={}, fee=M)
    yield row("huge_missing", q={42: 0}, fee=M)
    yield row("huge_price_first", edits=[(2, 9, 10)], fee=LIMIT+1)
    yield row("huge_before_scale", edits=[(2, 1, 0)], fee=LIMIT+1)
    yield row("missing", q={42: 0})
    yield row("price_underflow", edits=[(2, 9, 9)])
    yield row("price_power", edits=[(0, 8, 20)])
    yield row("scale_underflow", edits=[(2, 1, 0)])
    yield row("scale_power", edits=[(2, 0, 20)])
    yield row("scale_max", edits=[(2, 0, 19)], balances={2: (M, 0)})
    yield row("scale_quotient_max", edits=[(2, 0, 19)], fee=1_844_674,
              dexes=[dex(1, S-1)])
    yield row("scale_quotient_over", edits=[(2, 0, 19)], fee=1_844_675,
              dexes=[dex(1, S-1)])
    yield row("early_spot", sent=1, q={0: 0, 42: 0}, balances={0: (10**8, 0)})
    yield row("early_perp", sent=1, q={0: 0, 42: 0}, dexes=[dex(3, 1_000_000, token=0)])
    yield row("later_invalid", sent=1, q={0: 0, 42: 0}, dexes=[dex(3, 999_999, token=0)])

def fmt(rows):
    return ",".join(":".join(map(str, r)) for r in rows) or "-"

def fixture(c):
    fee, flag, sent, amount, q, balances, dexes, edits, user = c
    return [str(fee), str(flag), str(sent), str(amount), fmt(sorted(q.items())),
            fmt((t, *v) for t, v in sorted(balances.items())), fmt(dexes), fmt(edits),
            "special" if user == SPECIAL else "user"]

def generate(image):
    body = P.make_body(image)
    out = ["case\tfee\tflag\ttoken\tamount\tquotes\tbalances\tdexes\tedits\tuser\tresult"]
    seen = set()
    for name, c in cases():
        result = observe(body, c)
        seen.update(body.m.seen)
        assert observe(body, c, "deque", 0xA5) == result, name
        seen.update(body.m.seen)
        out.append("\t".join([name, *fixture(c), result]))
    return "\n".join(out) + "\n", seen

# Each mutation must change a defined output, never just halt the interpreter.
CONTROLS = [
    ("dollar boundary", "fee_1000000_1", 0x2BFC768, 0x93, 0x97),
    ("largest valid fee", f"fee_{LIMIT}_0", 0x2BFC7C7, 0x86, 0x82),
    ("fee multiplier", "spot_exact", 0x2BFC911, 0x64, 0x65),
    ("same token carry", "spot_sum_carry", 0x2BFCAD9, 0x82, 0x83),
    ("hold result", "spot_hold_carry", 0x2BFCB20, 0x85, 0x84),
    ("ceil remainder", "no_pooling", 0x2BFCB5C, 0x97, 0x96),
    ("DEX form", "first_eligible", 0x2BFCBC1, 0x75, 0x74),
    ("collateral", "first_eligible", 0x2BFCBC7, 0x75, 0x74),
    ("exact capacity", "spot_one_less", 0x2BFCBF6, 0x72, 0x76),
    ("reserve offset", "reserved", 0x446BE89, 0x48, 0x40),
    ("position base", "position_-1_1", 0x3BEBA26, 0x48, 0x40),
]

def main():
    image = X.load_image(expected=SHA)
    print("RE-004-i3908-pair23-A-spot", SHA)
    print("python3 -B research/work-items/RE-004-i3908-pair23-A-spot/replay.py")
    ranges = {
        0x2BFC4E0: 0x2BFCECD, 0x2BFD360: 0x2C0045A, 0x3BF4FA0: 0x3BF511A,
        0x3C49360: 0x3C49433, 0x4217E60: 0x4217F8B, 0x63EFEC0: 0x63EFF7E,
        0x446BDD0: 0x446BF59, 0x3BEB980: 0x3BEBD62, 0x421A520: 0x421A67B,
        0x4716BE0: 0x4716CB6, 0x47171F0: 0x47172BD, 0x3D71740: 0x3D71A56,
        0x4556D70: 0x4556E91, 0x2C94F00: 0x2C9524A,
    }
    def read(va, length):
        off = image.offset(va)
        return image.blob[off:off+length]
    for va in (0x2BFDEA2, 0x2BFFF48):
        insn = read(va, 5)
        assert image.fde(va)[0] == 0x2BFD360
        assert insn[0] == 0xE8 and va+5+int.from_bytes(insn[1:], "little", signed=True) == P.PAY
        print("caller", hex(va), insn.hex())
    for slot, va in [(0x64E7168, 0x3C49360), (0x64E64A0, 0x3BF4FA0),
                     (0x64DFAF8, 0x63EFEC0), (0x64E5078, 0x446BDD0),
                     (0x64E6D20, 0x3BEB980), (0x64E5AE8, 0x421A520)]:
        assert image.relative()[slot] == va
        print("relative", hex(slot), hex(va))
    table, seen = generate(image)
    # Keep the executed addresses and the unvisited blocks distinguishable.
    starts = set()
    pc = P.PAY
    while pc < P.PAY_END:
        starts.add(pc)
        insn = X.decode(read, pc)
        assert insn.size > 0
        pc += insn.size
    reached = {pc for pc in seen if P.PAY <= pc < P.PAY_END}
    assert pc == P.PAY_END and reached <= starts
    print("selector instructions", len(reached), "of", len(starts))
    print("unvisited", " ".join(map(hex, sorted(starts - reached))))
    for start, end in ranges.items():
        assert image.exact_fde(start)[1] == end
        visits = sum(start <= va < end for va in seen)
        assert visits or start == 0x2BFD360
        print("FDE", hex(start), hex(end), end-start, "visited PCs", visits,
              hashlib.sha256(read(start, end-start)).hexdigest())
    assert (HERE/"cases.tsv").read_text(encoding="utf-8") == table
    expected = {line.split("\t")[0]:line.split("\t")[-1] for line in table.splitlines()[1:]}
    inputs = dict(cases())
    assert len(inputs) == len(expected) == len(table.splitlines()) - 1 == 79
    print("cases.tsv", hashlib.sha256(table.encode()).hexdigest(), len(expected), "tree and deque")
    mutant = P.make_body(image)
    for label, key, va, old, new in CONTROLS:
        assert read(va, 1)[0] == old, label
        mutant.m.patches = {va:new}
        mutant.m.cache.clear()
        result = observe(mutant, inputs[key])
        assert result != expected[key], label
        print("rejected", label, hex(va), f"{old:02x}->{new:02x}", key, expected[key], "=>", result)
    print("differing outcomes", len(CONTROLS), "of", len(CONTROLS))

if __name__ == "__main__":
    main()
