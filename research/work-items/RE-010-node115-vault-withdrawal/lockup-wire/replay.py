"""Interpret #115 Vault.lockup_duration. Never load the artifact as executable code."""
import hashlib
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[4]
sys.path.insert(0, str(ROOT / "research/work-items/RE-012-i11358-state-file-scalars"))
import verify as scalar
from emulate import X as x, _f32_block, _symbols, LIBC

WRITE, READ, SEQUENCE, NUMBER = 0x293D950, 0x2787A20, 0x18B8400, 0x3423120
OUT, CURSOR, BUF, ACCESS = (x.HEAP_BASE + i * 0x100 for i in range(1, 5))

DIGEST = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
VAULT = 0x1AEC430
WORDS = (
    0, 1, 0x8000000000000000, 0x8000000000000001, 0x000FFFFFFFFFFFFF, 0x0010000000000000,
    0x3F50000000000000, 0x3F68000000000000, 0x3FF123456789ABCD, 0x4034000000000000,
    0x40F5180000000000, 0x41F0000000000000, 0x43EFFFFFFFFFFFFF, 0x43F0000000000000,
    0x7FEFFFFFFFFFFFFF, 0x7FF0000000000000, 0xFFF0000000000000, 0x7FF0123456789ABC,
    0xFFF8ABCDEF123456, 0xBFF0000000000000,
)


def check(cond, *reason):
    if not cond:
        raise ValueError(reason)


class Wire(x.Machine):
    def __init__(self, image, patches=None):
        super().__init__(image, patches)
        self.real = {READ, NUMBER, 0x37DD6E0, 0x37D0510}
        self.memory.statics[0x64E2228] = NUMBER
        self.calls = {0x18BDB30: self.custom, 0x3046740: self.bad_type}

    def step(self, row):
        # Same two SSE extensions as RE-012-i11358-state-file-scalars.
        if row.va == 0x3423163:
            return _f32_block(self, row)
        if row.va in (0x3423281, 0x34232D8):
            v = self.get(row.b, 4)
            self.set_low(0, x.to_bits(float(v - (1 << 32) if v >> 31 else v)))
            return row.next
        return super().step(row)

    def custom(self, m):
        check(m.regs[x.RSI] == 0x452A10 and m.regs[x.RDX] == 16, "custom error literal")
        self.error = "custom:" + m.memory.bytes_at(m.regs[x.RSI], m.regs[x.RDX]).decode()
        m.memory.write(m.regs[x.RDI], 1, 6)

    def bad_type(self, m):
        check(m.regs[x.RSI] == 0x44F07A, "type error literal")
        arg = m.memory.read(m.regs[x.RDX], 8)
        self.error = "invalid_type:" + scalar.unexpected(m.memory.bytes_at(arg, 24))
        m.memory.write(m.regs[x.RDI], 1, 6)

    def read(self, data, sequence=False):
        mem = self.memory
        mem.reset(0x500)
        mem.put_bytes(BUF, data)
        mem.put_bytes(CURSOR, bytes(48))
        mem.write(CURSOR + 16, 8, BUF)
        mem.write(CURSOR + 24, 8, len(data))
        mem.write(CURSOR + 32, 1, 1)
        mem.write(CURSOR + 34, 2, 32)
        mem.write(ACCESS, 8, CURSOR)
        mem.write(ACCESS + 8, 4, 1)
        self.error = None
        self.run(SEQUENCE if sequence else READ, {x.RDI: OUT, x.RSI: ACCESS if sequence else CURSOR})
        cat = mem.read(OUT, 1)
        if cat == 9:
            shift = 8
            if sequence:
                check(mem.read(OUT + 8, 8) == 1 and mem.read(ACCESS + 8, 4) == 0, "sequence")
                shift = 16
            used = len(data) - mem.read(CURSOR + 24, 8)
            check(mem.read(CURSOR + 16, 8) == BUF + used, "cursor")
            return f'{mem.read(OUT + shift, 8):016x}', str(used)
        if cat == 2:
            m = scalar.marker(mem.read(OUT + 1, 1), mem.read(OUT + 2, 1))
            return f"marker:{m:02x}", "-"
        if cat == 6:
            check(self.error, "error")
            return self.error, "-"
        check(cat in (0, 1), "unexpected error tag", cat)
        return ("eof_marker", "eof_data")[cat], "-"

    def write(self, bits, named=False):
        mem = self.memory
        mem.reset(0x500)
        mem.write(CURSOR, 8, 64)
        mem.write(CURSOR + 8, 8, BUF)
        mem.write(CURSOR + 16, 8, 3)
        mem.write(CURSOR + 27, 1, int(named))
        mem.put_bytes(BUF, b"abc")
        self.run(WRITE, {x.RDI: OUT, x.RSI: CURSOR, x.RDX: bits})
        end = mem.read(CURSOR + 16, 8)
        check(mem.read(OUT, 8) == (1<<63) + 4, "write tag")
        check(mem.bytes_at(BUF, 3) == b"abc" and mem.read(BUF + end, 1) == 0xa5, "canary")
        return mem.bytes_at(BUF + 3, end - 3)


def copy(m):
    m.memory.copy(m.regs[x.RDI], m.regs[x.RSI], m.regs[x.RDX])
    m.regs[x.RAX] = m.regs[x.RDI]


class Parent(Wire):
    """Follow the actual Vault reader with empty strings and no followers."""
    def __init__(self, image):
        super().__init__(image)
        self.memory.statics.update(image.relative())
        libc = {**LIBC, "memcpy": copy}
        for slot, symbol in _symbols(image).items():
            if symbol in libc:
                self.memory.statics[slot] = slot
                self.slots[slot] = libc[symbol]

    def step(self, row):
        if row.op in ("call", "calli"):
            addr = row.target if row.op == "call" else self.get(row.a, 8)
            if addr not in self.calls and addr not in self.slots and addr not in self.real:
                check(self.image.exact_fde(addr)[0] == addr, "unbound callee", hex(addr))
                self.real.add(addr)
        return super().step(row)

    def record(self, data, named):
        mem = self.memory
        mem.reset(0x500)
        mem.put_bytes(BUF, data)
        mem.put_bytes(CURSOR, bytes(48))
        mem.write(CURSOR + 16, 8, BUF)
        mem.write(CURSOR + 24, 8, len(data))
        mem.write(CURSOR + 32, 1, 1)
        mem.write(CURSOR + 34, 2, 32)
        self.error = None
        self.seen.clear()
        self.run(VAULT, {x.RDI: OUT, x.RSI: CURSOR})
        check((0x1AED4A5 if named else 0x1AEF1B5) in self.seen, "wrong field arm")
        check(READ in self.seen and NUMBER in self.seen, "missing helper")
        if mem.read(OUT, 8) == 3:
            check(mem.read(OUT + 8, 1) == 6 and self.error == "custom:invalid Duration", "refusal")
            return self.error
        check(mem.read(OUT, 8) == 0 and mem.read(CURSOR + 24, 8) == 0, "record incomplete")
        return f"{mem.read(OUT + 120, 8):016x}"


    def expiry(self):
        # Keep the decoded vault (including +0x78) intact apart from replacing
        # the empty follower map with one synthetic follower at the epoch.
        mem = self.memory
        for offset, value in ((0x50, 1), (0x58, ACCESS), (0x60, 0), (0x68, 1)):
            mem.write(OUT + offset, 8, value)
        mem.put_bytes(ACCESS, bytes(72))
        mem.write(ACCESS + 0x3c, 4, 0xf6401a)
        mem.put_bytes(BUF, bytes(20))
        self.seen.clear()
        self.run(0x44ACDC0, {x.RDI: CURSOR, x.RSI: OUT, x.RDX: BUF})
        check(0x15ED960 in self.seen, "no duration read")
        return ":".join(str(mem.read(CURSOR + offset, 4)) for offset in (0, 4, 8))


def record(field, named):
    # Independent synthetic inputs for the other twelve fields.
    def text(s):
        return bytes([0xa0 + len(s)]) + s.encode()

    user = b"\xc4\x14" + bytes(20)
    parts = (
        ("name", b"\xa0"), ("description", b"\xa0"), ("create_time", text("1970-01-01T00:00:00")),
        ("vault_user", user), ("leader", user), ("user_states", b"\x90"),
        ("leader_commission", b"\x00"), ("is_closed", b"\xc2"), ("", field),
        ("allow_deposits", b"\xc3"), ("relationship", b"\x81\xa4type\xa6normal"),
        ("always_close_on_withdraw", b"\xc2"), ("s", text("D")),
    )
    return bytes([0x8d if named else 0x9d]) + b"".join(
        (text(k) if named and k else b"") + v for k, v in parts
    )


def inputs():
    yield b""
    for marker in range(256):
        yield bytes([marker]) + bytes.fromhex("0123456789abcdef")
    for code in scalar.VALUES:
        if code != "-":
            yield bytes.fromhex(code)
    for marker, width in zip(range(0xca, 0xd4), (4, 8, 1, 2, 4, 8, 1, 2, 4, 8)):
        for n in range(width):
            yield bytes([marker]) + bytes(n)
    for bits in WORDS:
        yield b"\xcb" + bits.to_bytes(8, "big")


def run(out):
    image = x.load_image()
    digest = hashlib.sha256(image.blob).hexdigest()
    check(digest == DIGEST, "target digest")
    print("target", digest)
    check(image.relative().get(0x64E2228) == NUMBER, "number relocation")
    for start, end in ((0x28B9990, 0x28B9E21), (WRITE, 0x293DAD7), (VAULT, 0x1AF01A2),
                       (READ, 0x2787B66), (SEQUENCE, 0x18B847E), (NUMBER, 0x34233B4),
                       (0x44ACDC0, 0x44AD02C), (0x15ED960, 0x15EDB81)):
        check(image.exact_fde(start) == (start, end), "FDE", hex(start))
        offset = image.offset(start)
        print(f"{start:#x}..{end:#x} {hashlib.sha256(image.blob[offset:offset + end - start]).hexdigest()}")
    for va, code in ((0x28B9BFA, "498b57784889e74c89f6e8473d0800"),
                     (0x1AED4A5, "e876a5c900"), (0x1AEF1B5, "e84692dcff")):
        at = image.offset(va)
        check(image.blob[at:at + len(code) // 2].hex() == code, "binding", hex(va))

    out.mkdir(parents=True, exist_ok=True)
    machine, parent = Wire(image), Parent(image)
    outcomes = {}
    with (out / "records.tsv").open("w") as f:
        print("input\tbits_or_error\tused", file=f)
        for payload in dict.fromkeys(inputs()):
            direct = machine.read(payload)
            check(direct == machine.read(payload, True), "seq disagreement", payload.hex())
            result, used = direct
            bucket = result.split(":")[0] if used == "-" else "accepted"
            outcomes[bucket] = outcomes.get(bucket, 0) + 1
            print(payload.hex(), result, used, sep="\t", file=f)
    print(sum(outcomes.values()), "map and sequence field reads", outcomes)
    with (out / "writers.tsv").open("w") as f:
        print("bits\tsequence\tnamed\texpiry", file=f)
        for bits in WORDS:
            pair, outcomes = [], []
            for named in (False, True):
                encoded = machine.write(bits, named)
                expected = (b"\xaflockup_duration" if named else b"") + b"\xcb" + bits.to_bytes(8, "big")
                check(encoded == expected, "wire", hex(bits), named)
                pair.append(encoded.hex())
                decoded = parent.record(record(encoded, named), named)
                check(decoded == machine.read(encoded[-9:])[0], "vault read", hex(bits), named)
                outcomes.append("-" if decoded == "custom:invalid Duration" else parent.expiry())
            check(outcomes[0] == outcomes[1], "expiry mismatch", hex(bits))
            print(f"{bits:016x}", *pair, outcomes[0], sep="\t", file=f)
    print(len(WORDS) * 2, "field writes and full record comparisons")
    for va, old, new, bits in (
        (0x293D9C1, 0xcb, 0xca, 1),
        (0x293D998, 0x6c, 0x6d, 1),
        (0x293D9D4, 0xca, 0xcb, 1),
        (0x2787B0F, 0x74, 0x75, 0xbff0000000000000),
        (0x2787AE5, 0x94, 0x95, 0x8000000000000000),
    ):
        check(image.blob[image.offset(va)] == old, "control byte", hex(va))
        bad = Wire(image, {va: new})
        if va >= WRITE:
            result, changed = machine.write(bits, True).hex(), bad.write(bits, True).hex()
        else:
            data = machine.write(bits)
            result, changed = machine.read(data), bad.read(data)
        check(result != changed, "ineffective control", hex(va))
        print(f"{va:#x} {old:02x}->{new:02x} {result} -> {changed}")


if __name__ == "__main__":
    run(Path(sys.argv[1]))
