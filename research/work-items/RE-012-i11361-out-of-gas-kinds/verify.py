#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""RE-012 #11361: which out-of-gas text eth_call and eth_estimateGas give in #115.

The status byte of a frame decides the text. 0x299c6d0 turns it into the reason and detail of a
halt, 0x5be6a80 gives it for a precompile, and the opcode handlers return it. All three, and the
memory expansion 0x45244c0, are interpreted from the pinned ELF, which is read as data and never
executed. Prints observations.txt and writes vectors.tsv.
"""
import importlib.util
import pathlib
import struct

HERE = pathlib.Path(__file__).resolve().parent
PACKETS = HERE.parent
spec = importlib.util.spec_from_file_location(
    "state_overrides", PACKETS / "RE-012-i11361-state-overrides" / "verify.py")
O = importlib.util.module_from_spec(spec)
spec.loader.exec_module(O)
V, X, H, OUT, require = O.V, O.X, O.H, O.OUT, O.require

# Reached only after the operands: the choice of the keccak code, and the callee's account of a CALL.
HASH, CALLEE = 0x5C81950, 0x3ED7040
REASON, PRECOMPILE, EXPAND, EXPAND_SLOT = 0x299C6D0, 0x5BE6A80, 0x45244C0, 0x64E6DE0
TABLES = (0x6441210, 0x6441F00, 0x6485EF8, 0x6486C60, 0x649EEA0)
STATUSES = range(0x20, 0x38)
FRAME, HOST, PRICES, BUFFER, STACK, REC = (H + 0x60000 + 0x1000 * n for n in range(6))
GAS, WORDS = 0x188, 0x170
NICHE = 1 << 63
# Prices of the handlers used here, by offset in the table that the host points to at +0x250:
# copy, log byte, log topic, second copy, keccak, memory word, memory divisor, init code word.
PRICE = {0x28: 3, 0x30: 8, 0x38: 375, 0x40: 3, 0x48: 6, 0x50: 3, 0x58: 512, 0x60: 2}


class Paid(Exception):
    """The operands and the gas for them are accepted: the expansion succeeded or the work starts."""


def paid(m):
    raise Paid


def reasons(img, patches=None):
    rows = {}
    for status in STATUSES:
        m = O.machine(img, patches)
        m.memory.put_bytes(OUT, bytes(0x20))
        m.run(REASON, {X.RDI: OUT, X.RSI: status})
        reason, detail = m.memory.read(OUT, 8), m.memory.read(OUT + 8, 1)
        require(reason >> 63 == 1, "a halt")
        rows[status] = (reason & 0xFF, detail)
    return rows


def texts():
    rows = (PACKETS / "RE-012-i11361-simulation-errors" / "halt-vectors.tsv").read_text(encoding="utf-8").splitlines()[1:]
    return {(int(r[0]), int(r[1])): r[3] for r in (row.split("\t") for row in rows)}


def precompile(img, first, used=0, patches=None):
    """The status for a precompile's result: `first` is the word that marks an error, 0x24 above the
    niche for a result."""
    m = O.machine(img, patches)
    O.S.heap(m)
    mem = m.memory
    mem.put_bytes(OUT, bytes(0x60))
    mem.put_bytes(REC, struct.pack("<3Q", first, BUFFER, 8) + bytes(0x48))
    mem.put_bytes(BUFFER, bytes(0x40))
    vtable = BUFFER + 0x20
    mem.write(REC + 0x18, 8, vtable)
    mem.write(REC + 0x38, 8, used)
    m.slot(vtable + 0x20, lambda m: None)
    mem.write(vtable + 0x20, 8, mem.statics[vtable + 0x20])
    m.run(PRECOMPILE, {X.RDI: OUT, X.RSI: REC, X.RDX: 100})
    return mem.read(OUT + 0x58, 1)


def expand(img, m, patches):
    """The expansion in a machine of its own, on a copy of the gas record and the buffer record."""
    inner = O.machine(img, patches)
    O.S.heap(inner)
    a, b, mem = m.memory, inner.memory, m.regs
    for at in (FRAME, HOST, PRICES, BUFFER):
        b.put_bytes(at, a.bytes_at(at, 0x300))
    inner.run(EXPAND, {r: mem[r] for r in (X.RDI, X.RSI, X.RDX, X.RCX)})
    status = inner.regs[X.RAX] & 0xFF
    if not status:
        raise Paid
    a.put_bytes(FRAME, b.bytes_at(FRAME, 0x300))
    m.regs[X.RAX] = status


def handler(img, va, operands, gas, patches=None):
    """Run an opcode handler with `operands`, the first popped first, in a new frame with `gas` left
    after the opcode's fixed price. Returns the status byte, or "paid"."""
    m = O.machine(img, patches)
    O.S.heap(m)
    mem = m.memory
    for at in (FRAME, HOST, PRICES, BUFFER, STACK):
        mem.put_bytes(at, bytes(0x400))
    for at, price in PRICE.items():
        mem.write(PRICES + at, 8, price)
    mem.write(HOST + 0x250, 8, PRICES)
    mem.write(HOST + 0x200, 8, 1)                               # code size limit: twice this for init code
    mem.write(HOST + 0x208, 8, 0x6000)
    mem.write(FRAME + 0x10, 8, BUFFER)
    mem.write(BUFFER + 0x20, 8, BUFFER + 0x200)
    mem.write(FRAME + 0x28, 8, STACK)
    mem.write(FRAME + 0x30, 8, len(operands))
    mem.write(FRAME + GAS, 8, gas)
    mem.write(FRAME + 0x1A9, 1, 0xD)
    mem.put_bytes(STACK, b"".join(v.to_bytes(32, "little") for v in reversed(operands)))
    m.slot(EXPAND_SLOT, lambda m: expand(img, m, patches))
    for later in (HASH, CALLEE):
        m.calls[later] = m.slots[later] = paid
    try:
        m.run(va, {X.RDI: FRAME, X.RSI: HOST})
    except Paid:
        return "paid"
    status = m.regs[X.RAX] & 0xFF
    return f"{status:#x}" if status >= 0x20 else "paid"         # 0, 2 (return) and 0x10 (revert)


# Opcode, name and operands for an offset `o` and a length `n`.
OPCODES = [
    (0x20, "KECCAK256", lambda o, n: (o, n)), (0x37, "CALLDATACOPY", lambda o, n: (o, 0, n)),
    (0x39, "CODECOPY", lambda o, n: (o, 0, n)), (0x3E, "RETURNDATACOPY", lambda o, n: (o, 0, n)),
    (0x5E, "MCOPY to", lambda o, n: (o, 0, n)), (0x5E, "MCOPY from", lambda o, n: (0, o, n)),
    (0xA1, "LOG1", lambda o, n: (o, n, 1)), (0xF0, "CREATE", lambda o, n: (0, o, n)),
    (0xF1, "CALL input", lambda o, n: (0, 0, 0, o, n, 0, 0)), (0xF1, "CALL output", lambda o, n: (0, 0, 0, 0, 0, o, n)),
    (0xF3, "RETURN", lambda o, n: (o, n)), (0xFD, "REVERT", lambda o, n: (o, n)),
    (0x51, "MLOAD", lambda o, n: (o,)), (0x52, "MSTORE", lambda o, n: (o, 0)), (0x53, "MSTORE8", lambda o, n: (o, 0)),
]
OFFSETS = (0, 31, 4096, 1 << 40, (1 << 64) - 1, 1 << 64, 1 << 255)
LENGTHS = (0, 1, 33, 4096, 49_153, 1 << 40, (1 << 64) - 1, 1 << 64, 1 << 255)
GASES = (0, 9, 1000, 3_000_000)


def vectors(img, table=2, patches=None, offsets=OFFSETS, lengths=LENGTHS, gases=GASES):
    rows, functions = [], img.relative()
    for opcode, name, operands in OPCODES:
        va = functions[TABLES[table] + 8 * opcode]
        for offset in offsets:
            for length in lengths if opcode not in (0x51, 0x52, 0x53) else (0,):
                for gas in gases:
                    rows.append([f"{opcode:#x}", name, offset, length, gas,
                                 handler(img, va, operands(offset, length), gas, patches)])
    return rows


def main():
    img = X.load_image()
    lines = [f"Linux x86-64 node #115 {X.SHA256}", f"# status byte to halt, {REASON:#x}"]
    known, halts = texts(), reasons(img)
    for status, key in halts.items():
        lines.append(f"{status:#x}: reason {key[0]} detail {key[1]}: {known.get(key, '-')}")
    lines.append(f"# result of a precompile, {PRECOMPILE:#x}")
    cases = [("out of gas", NICHE | 1, 0), ("another error of its own", NICHE | 2, 0), ("an error text", 8, 0),
             ("a result that costs all gas", NICHE | 0x24, 100), ("a result that costs more", NICHE | 0x24, 101)]
    results = [precompile(img, first, used) for _, first, used in cases]
    lines += [f"{name}: status {status:#x}" for (name, _, _), status in zip(cases, results)]
    lines.append("# handlers")
    rows = vectors(img)
    counts = {r[5]: sum(q[5] == r[5] for q in rows) for r in rows}
    lines.append(f"{len(rows)} runs of {len({r[0] for r in rows})} opcodes from table {TABLES[2]:#x} (vectors.tsv): "
                 + ", ".join(f"{counts[k]} {k}" for k in sorted(counts)))
    small = dict(offsets=(0, 4096, 1 << 40, 1 << 64), lengths=(33, 1 << 40, 1 << 64), gases=(9, 3_000_000))
    base = vectors(img, **small)
    for table in (0, 1, 3, 4):
        require(vectors(img, table, **small) == base, f"table {TABLES[table]:#x}")
    lines.append(f"the other four tables give the same status in {len(base)} runs each")
    lines.append("# controls")
    for label, same in (
        ("expansion status 0x21 -> 0x20", lambda: vectors(img, patches={0x452452D: 0x20}, **small) == base),
        ("wide length of CALLDATACOPY 0x24 -> 0x20", lambda: vectors(img, patches={0x4333C77: 0x20}, **small) == base),
        ("precompile out of gas 0x23 -> 0x20", lambda: precompile(img, NICHE | 1, 0, {0x5BE6B31: 0x20}) == results[0]),
    ):
        require(not same(), f"control {label}")
        lines.append(f"control {label}: vectors differ")
    head = "\t".join(("opcode", "name", "offset", "length", "gas", "status"))
    (HERE / "vectors.tsv").write_text("\n".join([head] + ["\t".join(map(str, r)) for r in rows]) + "\n", encoding="utf-8")
    print("\n".join(lines))


if __name__ == "__main__":
    main()
