"""Data-only traces of the two strict-margin wrappers, with synthetic callees."""
from pathlib import Path
import struct
import sys

sys.path.insert(0, str(Path(__file__).resolve().parents[3] / "tools"))
import order_gate_checks_115 as c


def check(ok):
    if not ok:
        raise ValueError("wrong top-up branch or argument")


class TopUp(c.Machine):
    def two_byte(self, insn, key, bits, rexr, here):
        if insn.rep != 0xf2 or key not in ((15, 16), (15, 17)):
            return super().two_byte(insn, key, bits, rexr, here)
        # The six movsd sites transfer the low qword between xmm0 and memory.
        operand = self.operand(insn)
        check(operand[0] == "m" and not rexr and self.image.data[insn.modrm] & 56 == 0)
        address = self.address(operand)
        if key[1] == 16:
            self.xmm[0] = struct.pack("<QQ", self.load(address, 8), 0)
        else:
            self.store(address, 8, int.from_bytes(self.xmm[0][:8], "little"))

    def call(self, target, where):
        check(target in self.hooks)
        self.log.append(target)
        super().call(target, where)


CASES = [
    # Leaf, length, expected error, number of external calls.
    ("market", 101, 0x195, 1), ("spot", 101, 0x174, 1),
    ("long", 101, 0x158, 1), ("long", c.U64, 0x158, 1),
    ("parse", 0, 0xb0, 2), ("parse", 100, 0xb0, 2),
    ("convert", 4, 0xaf, 3), ("exchange", 4, 0x36, 5),
    ("success", 4, None, 5), ("success", 100, None, 5),
]


def probe(image, start, dest, case):
    mode, length, error, n = case
    user = bytes(range(20))
    index = 0x1122_3344
    # Only the copy of the decimal is tested. No decimal operation is
    # simulated inside either parser hook.
    decimal = bytes(range(16))
    leverage = struct.pack("<d", -2.5)
    payload = bytes((i * 17 + 7) % 256 for i in range(112))

    def reply(m, code):
        at = m.get(c.RDI, 64)
        c.put(m, at, payload)
        c.put_word(m, at, code, 2)
        return at

    def market(m):
        check(m.get(c.RSI, 32) == 110_007)
        check(m.get(c.RDX, 64) == c.STATE + 0x7c0 and m.get(c.RCX, 64) == c.STATE + 0x90)
        at = reply(m, 0x195 if mode == "market" else 0x1a2)
        if mode != "market":
            c.put_word(m, at + 8, int(mode == "spot"))
            c.put_word(m, at + 16, index)
        return at

    def parse(m):
        check(m.get(c.RSI, 64) == c.REC2 and m.get(c.RDX, 64) == length)
        at = reply(m, 0xb0 if mode == "parse" else 0x1a2)
        if mode != "parse":
            c.put(m, at + 4, decimal)
        return at

    def convert(m):
        check(m.load(m.get(c.RDI, 64), 16) == int.from_bytes(decimal, "little"))
        m.xmm[0] = leverage + bytes(8)
        return int(mode != "convert")

    def drop(m):
        check(m.load(m.get(c.RDI, 64), 2) == 0xaf)
        m.xmm[0] = None

    def exchange(m):
        check(m.get(c.RSI, 64) == c.STATE and m.get(c.RCX, 64) == index)
        copied = m.get(c.RDX, 64)
        check(copied != c.KEYP and m.load(copied, 20) == int.from_bytes(user, "little"))
        check(m.xmm[0][:8] == leverage)
        return reply(m, 0x36 if mode == "exchange" else 0x1a2)

    hooks = {0x46aac00: market, 0x43099f0: parse, 0x5c44b40: convert, 0x42320d0: drop, dest: exchange}
    m = TopUp(image, hooks)
    m.set_reg(c.cpu.RSP, c.cpu.STACK)
    m.store(c.cpu.STACK, 8, c.cpu.RETURN_MARK)
    for reg, arg in [(c.RDI, c.OUT), (c.RSI, c.REC1), (c.RDX, c.KEYP), (c.RCX, c.STATE)]:
        m.set_reg(reg, arg)
    c.put(m, c.KEYP, user)
    c.put_word(m, c.REC1 + 8, c.REC2)
    c.put_word(m, c.REC1 + 16, length)
    c.put_word(m, c.REC1 + 24, 110_007, 4)
    check(c.run(m, start) == "ret" and m.log == list(hooks)[:n])
    check(m.load(c.OUT, 1) == (15 if error else 14))
    if error:
        check(m.load(c.OUT + 16, 2) == error)
    if mode in ("spot", "long"):
        check(m.load(c.OUT + 24, 8) == (index if mode == "spot" else c.REC1))
    if mode in ("market", "parse", "exchange"):
        check(m.load(c.OUT + 18, 110) == int.from_bytes(payload[2:], "little"))
    return m.seen


def verify(blob, wrappers):
    image = c.cpu.Image(blob)
    rows = {}
    for start, dest, expected in wrappers:
        seen = set()
        for case in CASES:
            seen.update(probe(image, start, dest, case))
        check(expected == seen)
        rows[hex(start)] = dict(cases=CASES, instructions=len(seen))
    return rows
