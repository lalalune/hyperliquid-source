"""Exercise the #115 builder account-value gate and its approval writer."""
from pathlib import Path
import hashlib
import importlib.util
import struct

HERE = Path(__file__).resolve().parent
spec = importlib.util.spec_from_file_location(
    "machine", HERE.parent / "RE-004-i3908-spot-amount-text-to-units/emulate.py")
driver = importlib.util.module_from_spec(spec)
spec.loader.exec_module(driver)
X = driver.X
SHA = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
EX = X.HEAP_BASE + 0x100000
HOUSE, ACCOUNT = EX + 0x8000, EX + 0xB000
BUILDER, OWNER, OUT = ACCOUNT + 0x400, ACCOUNT + 0x500, ACCOUNT + 0x1000
POSITIONS, PRICES = ACCOUNT + 0x2000, ACCOUNT + 0x5000
MAP = EX + 0x888
GATE, SUMMARY, ENTRY, WRITE = 0x55F43A0, 0x3BEB980, 0x448B800, 0x3C1A510


def need(ok, reason):
    if not ok:
        raise ValueError(reason)


class Gate:
    def __init__(self, image, patch=None):
        self.vm = driver.build_machine(image, patch)
        # Lazy default for the account lookup, even on a hit.
        self.lo = image.named[".data"]["address"]
        size = image.named[".data"]["size"]
        p = image.offset(self.lo)
        self.data = bytearray(image.blob[p:p+size])
        for slot, addr in image.relative().items():
            if self.lo <= slot < self.lo+size:
                struct.pack_into("<Q", self.data, slot-self.lo, addr)
        self.initial = bytes(self.data)
        locate = self.vm.memory.locate

        def writable(a, n):
            if self.lo <= a and a+n <= self.lo+size:
                return self.data, a-self.lo
            return locate(a, n)

        self.vm.memory.locate = writable
        # The overflow reporter returns. Retain its Location argument.
        self.vm.calls[0x4524E40] = lambda m: self.alerts.append(m.regs[X.RSI])
        original = self.vm.step

        def observe(row):
            if row.va == 0x55F4456:
                self.value, = struct.unpack("<q", self.vm.memory.bytes_at(self.vm.regs[X.RSP]+32, 8))
            return original(row)

        self.vm.step = observe

    def run(self, cash, fee, positions, flip_prices=False):
        m = self.vm
        self.value = None
        self.alerts = []
        self.data[:] = self.initial
        m.arena.next = driver.ARENA
        m.seen.clear()
        mem = m.memory
        mem.reset()
        mem.put_bytes(EX, bytes(0x18000))
        mem.put_bytes(EX+0x7C8, struct.pack("<QQ", HOUSE, 1))
        mem.put_bytes(MAP, struct.pack("<9Q", 0, 8, 0, 0x450150, 0, 0, 0, 123, 456))
        mem.put_bytes(HOUSE+0x60, struct.pack("<3Q", 1, ACCOUNT, 1))
        n = len(positions)
        mem.put_bytes(HOUSE+0x148, struct.pack("<3Q", n, PRICES, n))
        mem.put_bytes(BUILDER, bytes([0x21])*20)
        mem.put_bytes(OWNER, bytes([0x45])*20)
        mem.put_bytes(ACCOUNT+0x80, mem.bytes_at(BUILDER, 20))
        mem.write(ACCOUNT+0x48, 8, cash)
        mem.put_bytes(ACCOUNT, struct.pack("<4Q", n, POSITIONS, 0, n))
        for asset, (mode, leverage, isolated, size, mark, oracle) in enumerate(positions):
            if flip_prices:
                mark, oracle = oracle, mark
            mem.write(PRICES + 96*asset, 8, oracle)
            mem.write(PRICES + 96*asset + 32, 8, mark)
            mem.put_bytes(POSITIONS + 72*asset, struct.pack("<QIIqq", asset, mode, leverage, isolated, size))

        def state():
            return (mem.bytes_at(HOUSE, OUT-HOUSE), mem.bytes_at(POSITIONS, 72*n),
                    mem.bytes_at(PRICES, 96*n))

        before = state()
        m.run(GATE, {X.RDI: OUT, X.RSI: EX, X.RDX: OWNER, X.RCX: BUILDER, X.R8: fee})
        tag = mem.read(OUT, 2)
        need(before == state(), "changed clearinghouse")
        need((SUMMARY in m.seen) == (fee != 0), "summary guard")
        need((ENTRY in m.seen) == (fee != 0 and n > 0), "position path")
        need((WRITE in m.seen) == (tag == 0x1A2), "writer reachability")
        stored = 0
        if tag == 0x1A2:
            need(mem.read(MAP+16, 8) == 1, "approval row")
            row = mem.read(MAP+8, 8)
            need(mem.bytes_at(row+0xE8, 20) == mem.bytes_at(OWNER, 20), "approval owner")
            cap, ptr, head, length = struct.unpack("<4Q", mem.bytes_at(row+0x80, 32))
            need(length == int(fee != 0), "approval count")
            if length:
                need(head < cap, "invalid approval head")
                addr = ptr + 32*head
                need(mem.bytes_at(addr, 20) == mem.bytes_at(BUILDER, 20), "wrong builder")
                stored = mem.read(addr+24, 8)
                need(stored == fee, "wrong approval amount")
        else:
            need(tag == 0x138 and mem.read(MAP+16, 8) == 0, "rejection wrote approval")
        return self.value, tag, stored


def cases():
    long = (0, 7, 0, 3, 13, 101)
    short = (0, 13, 0, -2, 17, 89)
    gain = (1, 4, 53, 2, 11, 97)
    loss = (1, 6, -17, -3, 19, 23)
    for rows in ([], [long], [short], [gain], [loss], [(1, 5, 31, 0, 3, 47)],
                 [long, loss], [gain, short], [long, short, gain, loss]):
        contribution = sum(mark*size + (raw if mode else 0)
                           for mode, _, raw, size, mark, _ in rows)
        yield 0, 0, rows
        for delta in (-1, 0, 1):
            yield 100_000_000 - contribution + delta, 7, rows
    maximum = (1 << 63) - 1
    pair = [(0, 4, 0, 1, 10, 7), (1, 3, 100_000_000 - maximum, -1, 1, 7)]
    yield maximum, 7, pair
    yield maximum, 7, pair[::-1]


def render(image):
    table = ["cash\tfee\tpositions\tvalue\ttag\tstored"]
    gate = Gate(image)
    for cash, fee, rows in cases():
        value, tag, stored = gate.run(cash, fee, rows)
        expected = [0x64765B8] if cash == (1 << 63) - 1 and rows[0][0] == 0 else []
        need(gate.alerts == expected, "unexpected overflow report")
        fields = ";".join(",".join(map(str, row)) for row in rows) or "-"
        table.append(f"{cash}\t{fee}\t{fields}\t{value if fee else '-'}\t{tag:#x}\t{stored}")
    return "\n".join(table) + "\n"


def main():
    root = HERE.parents[2]
    files = [HERE / n for n in ("README.md", "cases.tsv", "offline.log", "verify.py")]
    manifest = "".join(
        f"{hashlib.sha256(path.read_bytes()).hexdigest()}  {path.relative_to(root).as_posix()}\n"
        for path in files
    )
    need((HERE / "MANIFEST.sha256").read_bytes() == manifest.encode(), "builder evidence manifest")
    image = X.load_image(expected=SHA)
    need(image.relative()[0x64E6D20] == SUMMARY, "account summary destination")
    need(image.relative()[0x64E7E90] == WRITE, "approval writer destination")
    for handler, site in [(0x5533140, 0x55338E0), (0x5520CA0, 0x55212EC)]:
        calls = [r.va for r in X.decode_range(image, *image.exact_fde(handler))
                 if r.op == "call" and r.target == GATE]
        need(calls == [site], "shared approval caller")
    for start, end in ((GATE, 0x55F457F), (SUMMARY, 0x3BEBD62),
                       (ENTRY, 0x448B967), (WRITE, 0x3C1AE41)):
        need(image.exact_fde(start) == (start, end), "unexpected FDE")
    rows = render(image)
    need((HERE / "cases.tsv").read_bytes() == rows.encode(), "observations differ")
    need(len(rows.splitlines()) == 39, "case count")
    print("38 approvals matched through the writer or rejection")

    def changed(addr, old, new):
        need(image.blob[image.offset(addr)] == old, "control original")
        return Gate(image, {addr: new})

    good = Gate(image)
    fail, ok = (0x138, 0), (0x1A2, 7)
    edge = 99_999_999, 7, []
    need(good.run(*edge)[1:] == fail, "balance below threshold")
    need(changed(0x55F445B, 0xFF, 0xFE).run(*edge)[1:] == ok, "threshold control")
    print("99,999,999 rejected, accepted after lowering the bound by one")
    short = 100_000_034, 7, [(0, 13, 0, -2, 17, 89)]
    need(good.run(*short) == (100_000_000, *ok), "short mark")
    need(good.run(*short, flip_prices=True) == (99_999_856, *fail), "price control")
    print("short position, mark 17 -> 89: 100000000 -> 99999856, rejected")
    mixed = 99_999_959, 7, [(1, 4, 53, 2, 11, 97), (0, 13, 0, -2, 17, 89)]
    need(good.run(*mixed) == (100_000_000, *ok), "including isolated")
    without = changed(0x55F4444, 1, 0).run(*mixed)
    need(without == (99_999_925, *fail), "isolation control")
    print("excluded isolated position: 100000000 -> 99999925, rejected")

    class Unwrap(Exception):
        pass

    def panic(m):
        raise Unwrap(m.regs[X.RDI])

    good.vm.calls[0x1680C10] = panic
    need(good.run(100_000_000, 7, [(0, 3, 0, 1, 0, 1)]) == (100_000_000, *ok), "zero mark")
    for mark, size in [(1 << 63, 1), ((1 << 63) - 1, 2)]:
        try:
            good.run(100_000_000, 7, [(0, 3, 0, size, mark, 1)])
        except Unwrap as exc:
            need(exc.args == (0x648BE00,) and 0x448B928 in good.vm.seen, "unexpected panic")
            need(WRITE not in good.vm.seen, "writer after panic")
        else:
            raise ValueError("out-of-range mark or product accepted")
    print("zero mark accepted, out-of-range mark and product stop before the writer")


if __name__ == "__main__":
    main()
