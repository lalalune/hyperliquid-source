"""Static #115 follower amount reads, including errors propagated through Vault."""
import hashlib
import sys
from collections import Counter
from pathlib import Path

ROWS = Path(__file__).resolve().parents[1] / "vault-rows"
sys.path.insert(0, str(ROWS))
from readback import Populated, check, p, text, user, vault, x  # noqa: E402

FRACTION = b"\xcb\x3f\xd0" + bytes(6)
BASIS, NET = b"\x04", b"\xff"


class Reader(Populated):
    def bad_type(self, m):
        template = {0x446A6B: "invalid_value:", 0x44F07A: "invalid_type:"}[m.regs[x.RSI]]
        arg = m.memory.read(m.regs[x.RDX], 8)
        self.error = template + p.scalar.unexpected(m.memory.bytes_at(arg, 24))
        m.memory.write(m.regs[x.RDI], 1, 6)

    def refusal(self):
        mem = self.memory
        tag = mem.read(p.OUT + 8, 1)
        if tag == 2:
            marker = p.scalar.marker(mem.read(p.OUT + 9, 1), mem.read(p.OUT + 10, 1))
            return f"marker:{marker:02x}"
        if tag == 4:
            return f"length_mismatch:{mem.read(p.OUT + 12, 4)}"
        check(tag == 6, "unknown error", tag)
        if self.error:
            return self.error
        address, size = mem.read(p.OUT + 24, 8), mem.read(p.OUT + 32, 8)
        check(0 < size < 100, "string length", size)
        return mem.bytes_at(address, size).decode()

    def decode(self, data):
        self.next_address = x.HEAP_BASE + 0x5000
        mem = self.memory
        mem.reset(0x9000)
        mem.put_bytes(p.BUF, data)
        mem.put_bytes(p.CURSOR, bytes(48))
        mem.write(p.CURSOR + 16, 8, p.BUF)
        mem.write(p.CURSOR + 24, 8, len(data))
        mem.write(p.CURSOR + 32, 1, 1)
        mem.write(p.CURSOR + 34, 2, 32)
        self.seen.clear()
        self.error = None
        self.run(p.VAULT, {x.RDI: p.OUT, x.RSI: p.CURSOR})
        check({0x195D050, 0x1949FC0} <= self.seen, "wrong follower arm")
        if mem.read(p.OUT, 8) == 3:
            return self.refusal()
        check(mem.read(p.OUT, 8) == 0 and mem.read(p.CURSOR + 24, 8) == 0, "incomplete")
        check({0x1C46FA0, p.NUMBER, 0x17D4770, 0x17CB550} <= self.seen, "missing helper")
        check(mem.read(p.OUT + 0x68, 8) == 1 and mem.read(p.OUT + 0x60, 8) == 0, "single row")
        slot = mem.read(p.OUT + 0x58, 8)
        check(mem.bytes_at(slot, 20) == user(7)[2:], "address")
        fraction, basis, net = (mem.read(slot + off, 8) for off in (24, 32, 40))
        net = net - (1 << 64) if net >> 63 else net
        return f"ok:{fraction:016x}:{basis}:{net}"


def inputs():
    for named in (False, True):
        data = vault(named, named, named, False, b"\x14", "00:00:00.000000015")
        before = ((text("f") if named else b"") + FRACTION +
                  (text("b") if named else b"") + BASIS + (text("n") if named else b"") + NET)
        check(data.count(before) == 1, "input shape")
        for i, values in enumerate((
            "00 ff cf7fffffffffffffff cfffffffffffffffff d38000000000000000 "
            "ca80000000 ca3f000000 caff812345 cb0000000000000001 cb8000000000000000 "
            "cb7ff0000000000000 cbfff0000000000000 cb7ff0123456789abc cbfff8abcdef123456 "
            "c0 c2 9101 c1",
            "00 7f ccff cdffff ceffffffff cfffffffffffffffff d07f d17fff d27fffffff "
            "d37fffffffffffffff ff d38000000000000000 9100 91ff 91cfffffffffffffffff "
            "92cdcdef8101920304 9301c000 90 cb0000000000000000 c1",
            "00 7f ccff cdffff ceffffffff cf7fffffffffffffff cf8000000000000000 "
            "cfffffffffffffffff e0 d080 d18000 d280000000 d38000000000000000 "
            "d37fffffffffffffff 91ff 91cf8000000000000000 91d38000000000000000 "
            "92fe819001 9301c000 90 cb3ff0000000000000 c0 c1",
        )):
            for code in values.split():
                parts = [FRACTION, BASIS, NET]
                parts[i] = bytes.fromhex(code)
                after = b"".join((text(k) if named else b"") + v for k, v in zip("fbn", parts))
                yield "fbn"[i] + ":" + code, data.replace(before, after)
    for aliases in (False, True):
        data = vault(True, True, True, aliases, b"\x14", "00:00:00.000000015")
        names = ("fraction", "basis", "net_ledger_change", "ownership") if aliases else "fbno"
        f, b, n = [text(k) + v for k, v in zip(names, (FRACTION, BASIS, NET))]
        o = text(names[3]) + b"\x82" + f + b
        yield "alias" if aliases else "short", data
        for count, left, right, a, z in ((2, f, b, "f", "b"), (4, o, n, "o", "n")):
            before = bytes([0x80 + count]) + left + right
            check(data.count(before) == 1, "alias shape")
            for key, kept in ((a, right), (z, left)):
                yield "missing:" + key, data.replace(before, bytes([0x7F + count]) + kept)
                # The second spelling need not have a well-typed value.
                after = bytes([0x81 + count]) + left + right + text(key) + b"\xc0"
                yield "duplicate:" + key, data.replace(before, after)


def main():
    image = x.load_image()
    digest = hashlib.sha256(image.blob).hexdigest()
    check(digest == p.DIGEST, "wrong target")
    print("target", digest, file=sys.stderr)
    relocations = image.relative()
    for slot, target in ((0x64E2228, p.NUMBER), (0x64E2660, 0x33EE380), (0x64E2628, 0x33F75A0)):
        check(relocations.get(slot) == target, "relocation", hex(slot))
        print(f"{slot:#x} -> {target:#x}", file=sys.stderr)
    for va in (p.VAULT, 0x195D050, 0x1949FC0, 0x1C46FA0, p.NUMBER,
               0x17D4770, 0x33EE380, 0x2D114A0, 0x348E980, 0x17CB550,
               0x33F75A0, 0x23BB7A0, 0x3433AA0, 0x41FCFF0):
        start, end = image.exact_fde(va)
        pos = image.offset(start)
        digest = hashlib.sha256(image.blob[pos:pos + end - start]).hexdigest()
        print(f"{start:#x}..{end:#x} {digest}", file=sys.stderr)
    seen, counts = set(), Counter()
    reader = Reader(image)
    print("case\tvault\tresult")
    controls = {}
    for label, data in inputs():
        result = reader.decode(data)
        seen.update(reader.seen)
        counts["accepted" if result.startswith("ok:") else "refused"] += 1
        print(label, data.hex(), result, sep="\t")
        controls[label] = (data, result)
    for va in (0x194A204, 0x194A810, 0x1C47918, 0x1C48019, 0x1C47217, 0x1C48055,
               0x194A2E9, 0x194A85F, 0x33EE380, 0x348E980, 0x33F75A0, 0x3433AA0):
        check(va in seen, "missing path", hex(va))
    print(dict(counts), file=sys.stderr)
    for va, old, new, case in (
        (0x194A21B, 8, 16, "short"),
        (0x194A228, 16, 8, "short"),
        (0x33F77DC, 0x78, 0x79, "n:cf8000000000000000"),
    ):
        check(image.blob[image.offset(va)] == old, "mutation site", hex(va))
        data, original = controls[case]
        changed = Reader(image, {va: new}).decode(data)
        check(changed != original, "ineffective control", hex(va))
        print(f"{va:#x} {old:02x}->{new:02x} {original} -> {changed}", file=sys.stderr)


if __name__ == "__main__":
    main()
