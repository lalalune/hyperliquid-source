#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""RE-012 #11361: what eth_call and eth_estimateGas of #115 answer for a transaction that fails.

The part of the eth_call poll that maps the executor's result (0x2a2ab85), the whole adapter of
eth_estimateGas (0x2a07040) and the whole error converter 0x5bdbf30 with its formatting code are
interpreted; the pinned ELF is read as data and never executed. Prints observations.txt and writes
halt-vectors.tsv and revert-vectors.tsv.
"""
import importlib.util
import json
import pathlib

HERE = pathlib.Path(__file__).resolve().parent
spec = importlib.util.spec_from_file_location(
    "estimate_gas_search", HERE.parent / "RE-012-i11361-estimate-gas-search" / "verify.py")
E = importlib.util.module_from_spec(spec)
spec.loader.exec_module(E)
V, X, H, require = E.V, E.X, E.H, E.require

POLL, CONVERT, CONVERT_SLOT = 0x2A2AB85, 0x5BDBF30, 0x64E2238
REC, OUT, DATA, TABLE = H + 0x49000, H + 0x48000, H + 0x4A000, H + 0x4B000
MSB = 1 << 63
REASONS = [(0, d) for d in range(6)] + [(n, 0) for n in range(1, 20) if n != 10]


class Converter(V.Machine):
    """The big-number display code takes `bsr` of zero limbs and then discards the result with a
    `cmov`; here such a result is a poison value, so a run that did use it would stop or differ."""
    def step(self, row):
        if row.op == "bsr" and self.get(row.b, row.width) == 0:
            self.zf = True
            self.unsupported_flags.discard("zf")
            self.unsupported_flags.update(("cf", "of", "sf", "pf"))
            self.put(row.a, row.width, X.POISON & (1 << 8 * row.width) - 1)
            return row.next
        return super().step(row)


def heap(m):
    """malloc 0x6355830, realloc 0x635a7a0 and the two free entries, and the processor
    feature probe 0x5cadd50, which answers "none"."""
    mem, m.top = m.memory, V.ARENA

    def malloc(m):
        m.regs[X.RAX] = m.top
        m.top += (m.regs[X.RDI] + 31) // 16 * 16

    def realloc(m):
        data = mem.bytes_at(m.regs[X.RDI], m.regs[X.RSI])
        m.regs[X.RDI] = m.regs[X.RSI]
        malloc(m)
        mem.put_bytes(m.regs[X.RAX], data)
    for va, hook in ((0x6355830, malloc), (0x635A7A0, realloc), (0x635C6D0, lambda m: None),
                     (0x635DE30, lambda m: None), (0x5CADD50, lambda m: m.regs.__setitem__(X.RAX, 0))):
        m.calls[va] = m.slots[va] = hook
    m.real, mem.relocated, m.step_limit = V.Everything(m), True, 10 ** 6


def table(m):
    """A Bytes vtable whose drop (+0x20) does nothing; any other entry stops the run."""
    m.slot(TABLE + 0x20, lambda m: None)
    m.memory.write(TABLE + 0x20, 8, m.memory.statics[TABLE + 0x20])


def convert(img, record, output=b"", patches=None):
    """Run the converter on an error record. Returns the code, the message and the data text."""
    m = V.machine(img, patches)
    m.__class__ = Converter
    heap(m)
    table(m)
    mem = m.memory
    mem.put_bytes(OUT, bytes(0x40))
    mem.put_bytes(REC, record)
    if output:
        mem.put_bytes(DATA, output)
    m.run(CONVERT, {X.RDI: OUT, X.RSI: REC})
    word = lambda at: mem.read(OUT + at, 8)
    require(mem.read(OUT + 0x30, 4) == 7, "server error tag")
    message = mem.bytes_at(word(0x20), word(0x28)).decode()
    code = mem.read(OUT + 0x34, 4)
    data = "-" if word(0) == 2 else mem.bytes_at(word(8), word(0x10)).decode()
    return code - (1 << 32) if code >> 31 else code, message, data


def call_record(img, tag, reason=0, detail=0, gas=(0, 0, 0), output=b"", patches=None):
    """Run the eth_call poll from the point where it holds the executor's result: tag r14, words
    +0x20 and +0x28 in r15 and rdi, the rest on the stack. Returns the record given to the converter."""
    m = V.machine(img, patches)
    table(m)
    stack = [0] * 0x200
    spent, refunded, floor = gas
    put = lambda at, value: stack.__setitem__(at // 8 - 1, value)
    if tag == E.HALT:
        r15, rdi = MSB | reason, detail
        put(0xB8, spent), put(0xC8, refunded), put(0xD0, floor)
    else:
        r15, rdi = TABLE, DATA
        put(0xB0, len(output))
    seen = []

    def converter(m):
        seen.append(m.memory.bytes_at(m.regs[X.RSI], 0x60))
        raise V.Stop
    m.slot(CONVERT_SLOT, converter)
    try:
        m.run(POLL, {X.R14: tag, X.R15: r15, X.RDI: rdi, X.R12: 0, X.R13: 0, X.RBP: 0, X.RBX: H + 0x4C000}, stack)
    except V.Stop:
        pass
    require(len(seen) == 1 and seen[0][0] == 0xF, "error record")
    return seen[0]


def estimate_record(img, limit, **options):
    record = []
    E.search(img, lambda gas: ("halt", gas, 0, 0), cap=limit, record=record, **options)
    require(len(record) == 1, "one record")
    return record[0]


def words(record):
    return [int.from_bytes(record[i:i + 8], "little") for i in range(0x10, 0x28, 8)]


def text(value):
    size = (len(value) + 31) // 32 * 32
    return (32).to_bytes(32, "big") + len(value).to_bytes(32, "big") + value.ljust(size, b"\0")


ERROR, PANIC = bytes.fromhex("08c379a0"), bytes.fromhex("4e487b71")
REVERTS = [
    b"", ERROR + text(b"cannot estimate"), ERROR + text(b""), ERROR + text("prix élevé".encode()),
    ERROR + text(b"bad \xff byte"), ERROR, ERROR + bytes(31), ERROR + bytes(32), ERROR + text(b"cut")[:-32],
    ERROR + b"\x01" + text(b"x")[1:], ERROR + text(b"tail") + b"\x07" * 5, ERROR + text(b"no padding")[:-22],
    *(PANIC + n.to_bytes(32, "big") for n in (0, 1, 0x11, 0x12, 0x21, 0x22, 0x31, 0x32, 0x41, 0x51, 2, 0x100, 1 << 255)),
    PANIC + (0x11).to_bytes(32, "big") + b"\0", PANIC + bytes(31), b"plain text", b"\x01", b"\x80",
    bytes.fromhex("deadbeef"), bytes.fromhex("12345678") + bytes(32), b"quote \" and \\ and \n", b"\xf0\x9f\x98\x80",
]


def main():
    img = X.load_image()
    lines = [f"Linux x86-64 node #115 {X.SHA256}", "# halts: reason, detail, error kind and first word, code, message"]
    halts = []
    for reason, detail in REASONS:
        one = call_record(img, E.HALT, reason, detail, (50_000, 7_000, 21_000))
        two = estimate_record(img, 43_000, reason=reason, detail=detail)
        kind, first, _ = words(one)
        require(kind in (2, 23) or first == 43_000, "gas word")
        a, b = convert(img, one), convert(img, two)
        require(a == b, f"both methods agree on reason {reason}")
        code, message, data = a
        require(data == "-", "no data")
        lines.append(f"{reason}\t{detail}\t{kind}\t{first:#x}\t{code}\t{message}")
        halts.append([reason, detail, code, message.replace("43000", "{gas}") if reason == 0 else message])
    lines.append("# gas that eth_call reports for a halt: spent, refunded, floor, figure")
    for gas in ((50_000, 0, 0), (50_000, 7_000, 0), (50_000, 7_000, 48_000), (5, 7, 0), (5, 7, 21_000), (21_000, 0, 21_000)):
        figure = words(call_record(img, E.HALT, 0, 0, gas))[1]
        require(figure == max(gas[0] - gas[1], 0, gas[2]), "figure")
        lines.append("\t".join(map(str, (*gas, figure))))
    lines.append("# other error kinds: kind, words, code, message")
    for kind, values in ((6, [50_000]), (8, []), (17, [50_000]), (5, [30, 0, 0, 0, 20, 0, 0, 0]),
                         (5, [5, 1 << 63, 0, 1, 0, 0, 0, 0]), (4, []), (24, [])):
        record = bytearray(0x60)
        record[0], record[0x10] = 0xF, kind
        for i, value in enumerate(values):
            record[0x18 + 8 * i:0x20 + 8 * i] = value.to_bytes(8, "little")
        code, message, data = convert(img, bytes(record))
        lines.append(f"{kind}\t{values}\t{code}\t{message}")
    reverts = []
    for output in REVERTS:
        record = call_record(img, E.REVERT, output=output)
        kind, first, _ = words(record)
        require(kind == 22 and (first == 0) == (not output), "revert record")
        reverts.append([output.hex() or "-", *convert(img, record, output)])
    lines.append(f"# reverts: {len(reverts)} outputs through both (revert-vectors.tsv), codes {sorted({r[1] for r in reverts})}")

    lines.append("# controls")
    base = [r[1:] for r in reverts]
    for label, patches, probe in (
        ("eth_call halt figure cmovae -> cmovb", {0x2A2AC76: 0x0F, 0x2A2AC77: 0x42},
         lambda p: words(call_record(img, E.HALT, 0, 0, (50_000, 7_000, 0), patches=p))[1] == 43_000),
        ("out-of-gas table index -> 0", {0x2A2ACB1: 0x31, 0x2A2ACB2: 0xC0, 0x2A2ACB3: 0x90, 0x2A2ACB4: 0x90},
         lambda p: words(call_record(img, E.HALT, 0, 2, (1, 0, 0), patches=p))[0] == 18),
    ):
        try:
            same = probe(patches)
        except (X.Halt, X.EvidenceError, SystemExit):
            same = False
        require(not same and probe(None), f"control {label}")
        lines.append(f"control {label}: rejected")
    require(convert(img, call_record(img, E.REVERT, output=REVERTS[1]), REVERTS[1].replace(b"cannot", b"canno7"))
            != tuple(base[1]), "control output byte")
    lines.append("control one byte of a revert output: rejected")

    def write(name, head, rows):
        (HERE / name).write_text("\n".join([head] + ["\t".join(map(str, row)) for row in rows]) + "\n", encoding="utf-8")
    write("halt-vectors.tsv", "reason\tdetail\tcode\tmessage", halts)
    write("revert-vectors.tsv", "output\tcode\tmessage as JSON\tdata",
          [[output, code, json.dumps(message), data] for output, code, message, data in reverts])
    print("\n".join(lines))


if __name__ == "__main__":
    main()
