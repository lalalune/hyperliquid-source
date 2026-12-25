#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""RE-012 #11361: the gas search of eth_estimateGas in #115.

The adapter 0x2a07040 is interpreted whole; the pinned ELF is read as data and never executed.
The transaction executor 0x2962aa0 is replaced by a model transaction (gas needed, spent, refund,
floor, outcome), so the result is the search itself: which gas limits it tries, in which order,
and which value it returns. Prints observations.txt and writes vectors.tsv.
"""
import importlib.util
import pathlib
import struct

HERE = pathlib.Path(__file__).resolve().parent
spec = importlib.util.spec_from_file_location(
    "simulation_context", HERE.parent / "RE-012-i11361-simulation-context" / "verify.py")
V = importlib.util.module_from_spec(spec)
spec.loader.exec_module(V)
X, H, U64, require = V.X, V.H, V.U64, V.require

ADAPTER, RETRY, OUT = 0x2A07040, 0x2A05AC0, H + 0x50000
RATIO = 0x4596B0
REVERT, HALT, ERROR = (1 << 63), (1 << 63) + 1, (1 << 63) + 2
KECCAK_EMPTY = bytes.fromhex("c5d2460186f7233c927e7db2dcc703c0e500b653ca82273b7bfad8045d85a470")
CAP = 30_000_000
BYTES_TABLE = H + 0x44000                          # drop at +0x20
DROPS = (0x29F4EB0, 0x29F27A0, 0x29EF330, 0x29E2FC0, 0x29F0370, 0x29ECB50, 0x29F0D70, 0x29E7050, 0x29E7280,
         0x2327FD0, 0x29EC970)


class Ratio:
    """0x2a08a49..0x2a08a9b: (highest - lowest) / highest against the constant, as doubles.
    The interpreter has no packed-double conversion, so this block is one step here; its bytes are
    decoded and compared in `ratio_code`."""
    va, size, next, op = 0x2A08A49, 0x52, 0x2A08A9B, "ratio"


RATIO_CODE = [
    "movq xmm0, rax", "movq xmm2, qword ptr [rip - 0x25b7846]", "punpckldq xmm0, xmm2",
    "movapd xmm3, xmmword ptr [rip - 0x25b88f2]", "subpd xmm0, xmm3", "movapd xmm1, xmm0", "unpckhpd xmm1, xmm0",
    "addsd xmm1, xmm0", "movq xmm0, rbx", "punpckldq xmm0, xmm2", "subpd xmm0, xmm3", "movapd xmm2, xmm0",
    "unpckhpd xmm2, xmm0", "addsd xmm2, xmm0", "divsd xmm1, xmm2", "movsd xmm0, qword ptr [rip - 0x25af3e7]",
    "ucomisd xmm0, xmm1", "ja 0x2a0922e"]


class Machine(V.Machine):
    def step(self, row):
        if row.op != "ratio":
            return super().step(row)
        return 0x2A0922E if self.ratio > float(self.regs[X.RAX]) / float(self.regs[X.RBX]) else 0x2A08AA1


Ratio.next = 0x2A08AA1


def ratio_code(img, lines):
    rows = [i for i in V.code(img, ADAPTER) if Ratio.va <= i.address < 0x2A08AA1]
    require([f"{i.mnemonic} {i.op_str}" for i in rows] == RATIO_CODE, "ratio code")
    at = img.offset(RATIO)
    value = struct.unpack("<d", img.blob[at:at + 8])[0]
    magic = struct.unpack("<2d", img.blob[img.offset(0x2A08A62 - 0x25B88F2):][:16])
    require(magic == (2.0 ** 52, 2.0 ** 84), "u64 to double constants")
    lines.append(f"search stops when (highest - lowest) / highest < {value} (constant {RATIO:#x})")
    return value


def search(img, tx, *, gas=None, cap=CAP, price=False, transfer=None, allowance=None, patches=None, ratio=0.015,
           reason=3, detail=0, record=None):
    """Run the adapter on model transaction `tx(gas) -> (kind, spent, refunded, floor)`, kind one of
    "ok", "revert", "halt" or an executor error number; `reason` and `detail` are the halt's.
    Returns the tried limits and the result; `record` receives the result's bytes."""
    machine_class, V.Machine = V.Machine, Machine
    try:
        m = V.machine(img, patches)
    finally:
        V.Machine = machine_class
    m.ratio = ratio
    m.cache[Ratio.va] = Ratio
    m.step_limit = 10 ** 6
    mem = m.memory
    req = H + 0x40000
    mem.put_bytes(req, bytes(0x218))
    if gas is not None:
        mem.write(req + 0x80, 8, 1)
        mem.write(req + 0x88, 8, gas)
    if price:
        mem.write(req, 8, 1)
        mem.write(req + 0x10, 8, 1)
    server = H + 0x42000
    mem.write(req + 0x210, 8, server)
    mem.put_bytes(server, bytes(0x40))
    mem.put_bytes(OUT, bytes(0x80))
    tried = []
    arc = H + 0x43000
    mem.write(arc, 8, 1000)

    def build(m):
        fill = bytearray(0x210)
        fill[0x30:0x38] = (1).to_bytes(8, "little")
        fill[0x90:0x98] = cap.to_bytes(8, "little")
        fill[0x98:0xA0] = (100_000_000).to_bytes(8, "little")
        fill[0x130:0x138] = arc.to_bytes(8, "little")
        fill[0x208:0x210] = arc.to_bytes(8, "little")
        m.memory.put_bytes(m.regs[X.RDI], bytes(fill))

    def prepare(m):                     # TxEnv: data +0x40, gas price +0x50, gas limit +0xd8, kind +0xfc, to +0xfd
        fill = bytearray(0x120)
        fill[:8] = (1).to_bytes(8, "little")
        fill[0x40:0x48] = (0 if transfer else 4).to_bytes(8, "little")
        fill[0x50:0x58] = int(price).to_bytes(8, "little")
        fill[0xD8:0xE0] = (cap if gas is None else gas).to_bytes(8, "little")
        fill[0xFC] = 1
        m.memory.put_bytes(m.regs[X.RDI], bytes(fill))

    def account(m):                     # Option<AccountInfo>: code hash at +0x20 of the value
        out = m.regs[X.RDI]
        info = bytearray(0x60)
        if transfer == "empty account":
            info[0] = 1
            info[8 + 0x20:8 + 0x40] = KECCAK_EMPTY
        elif transfer == "contract":
            info[0] = 1
            info[8 + 0x20:8 + 0x40] = b"\x11" * 32
        m.memory.put_bytes(out, bytes(info))

    def balance(m):
        m.memory.put_bytes(m.regs[X.RDI], struct.pack("<QQ", 0, U64 if allowance is None else allowance) + bytes(48))

    def execute(m):
        limit = m.memory.read(m.regs[X.R8] + 0xD8, 8)
        kind, spent, refunded, floor = tx(limit)
        tried.append(limit)
        out = bytearray(0xA0)
        if kind == "ok":
            tag, at = 0, 0x50
        elif kind == "revert":
            tag, at = REVERT, 0x40
            out[0x20:0x28] = BYTES_TABLE.to_bytes(8, "little")    # output: a Bytes with no data
        elif kind == "halt":
            tag, at = HALT, 0x38
            out[0x20:0x28], out[0x28] = (1 << 63 | reason).to_bytes(8, "little"), detail
        else:
            tag, at = ERROR, None
            out[0x10] = 0xF
            out[0x20:0x28] = kind.to_bytes(8, "little")
        out[:8] = tag.to_bytes(8, "little")
        if at is not None:
            for offset, value in ((0, spent), (0x10, refunded), (0x18, floor)):
                out[at + offset:at + offset + 8] = value.to_bytes(8, "little")
        m.memory.put_bytes(m.regs[X.RDI], bytes(out))

    def clone(size):
        return lambda m: m.memory.copy(m.regs[X.RDI], m.regs[X.RSI], size)

    m.real = frozenset({RETRY})
    m.slot(BYTES_TABLE + 0x20, lambda m: None)
    mem.write(BYTES_TABLE + 0x20, 8, mem.statics[BYTES_TABLE + 0x20])
    m.slot(0x64E6E10, build)
    m.slot(0x64E6F58, lambda m: m.memory.put_bytes(m.regs[X.RDI], bytes(0x90)))
    m.calls.update({0x2A04660: prepare, 0x294E890: account, 0x2A2FD10: balance, 0x2962AA0: execute,
                    0x2A00BE0: clone(0x120), 0x2A18F20: clone(0x150)})
    for va in DROPS:
        m.calls[va] = lambda m: None
    m.run(ADAPTER, {X.RDI: OUT, X.RSI: req, X.RDX: H + 0x10000})
    if record is not None:
        record.append(mem.bytes_at(OUT, 0x60))
    tag = mem.read(OUT, 1)
    if tag == 0x25:
        result = str(mem.read(OUT + 8, 8))
    else:
        result = f"error {tag:#x}" + (f" kind {mem.read(OUT + 0x10, 8)}" if tag == 0xF else "")
    return tried, result


def request_fields(img):
    """Run the request reader 0x1e26230 on one member at a time and find the word that becomes 1."""
    def read(text):
        m = V.machine(img)
        m.memory.put_bytes(OUT, bytes(0x1E0))
        return m.memory.bytes_at(V.reader(m, text, 0x1E26230, OUT), 0x1E0)
    empty, rows = read("{}"), []
    for name in ("gasPrice", "maxFeePerGas", "maxPriorityFeePerGas", "gas"):
        got = read(f'{{"{name}":"0x1234"}}')
        value = next(i for i in range(8, 0x98, 8) if got[i:i + 8] == (0x1234).to_bytes(8, "little"))
        present = [i for i in range(0, value, 8) if (empty[i], got[i]) == (0, 1)]
        require(len(present) == 1, "presence word")
        rows.append(f"{name}: present at +{present[0]:#x}, value at +{value:#x}")
    return rows


def need(limit, spent=None, refunded=0, floor=0, below="halt"):
    """A transaction that succeeds from gas limit `limit` up and spends `spent`."""
    spent = limit if spent is None else spent

    def tx(gas):
        return ("ok", spent, refunded, floor) if gas >= limit else (below, gas, 0, floor)
    return tx


def sweep():
    """Model transactions: name, limit needed, spent, refunded, floor, outcome below the limit."""
    rows = []
    for limit in (21_000, 21_204, 26_000, 43_106, 47_000, 53_000, 100_000, 999_999, 5_000_000, 28_000_000, 29_999_999, CAP):
        rows.append((limit, limit, 0, 21_000, "halt"))                          # needs what it spends
    for limit, spent in ((120_000, 90_000), (60_000, 30_000), (2_000_000, 1_000_000), (9_000_000, 25_000),
                         (52_300, 50_000), (52_301, 50_000), (30_000_000, 21_000)):
        rows.append((limit, spent, 0, 21_000, "revert"))                        # call gas reserve
    for limit, spent, refunded, floor in ((23_560, 22_024, 0, 23_560), (60_000, 60_000, 12_000, 21_000), (60_000, 60_000, 4_800, 58_000),
                                          (40_000, 24_000, 0, 40_000), (40_000, 24_000, 4_000, 40_000),
                                          (21_000, 0, 0, 0), (21_000, 1, 5, 0)):
        rows.append((limit, spent, refunded, floor, "halt"))
    return rows


def main():
    img = X.load_image()
    lines = [f"Linux x86-64 node #115 {X.SHA256}", "# constants"]
    ratio_code(img, lines)
    table = []

    def row(limit, spent, refunded, floor, below, **options):
        tried, result = search(img, need(limit, spent, refunded, floor, below), **options)
        gas = options.get("gas")
        table.append([limit, spent, refunded, floor, below, "-" if gas is None else gas,
                      " ".join(map(str, tried)), result])
        return tried, result
    for item in sweep():
        row(*item)
    for gas in (30_000, 45_000, 100_000, CAP, CAP + 1, U64):
        row(45_000, 40_000, 0, 21_000, "halt", gas=gas)
    lines.append("# search: needed, spent, refunded, floor, below, request gas, tried limits, result")
    lines += ["\t".join(map(str, r)) for r in table]

    lines.append("# executor errors by number: at the first run, the second run and in the loop")
    for kind in (7, 8, 9, 10, 11):
        first = search(img, lambda gas, kind=kind: (kind, 0, 0, 0))
        priced = search(img, lambda gas, kind=kind: (kind, 0, 0, 0), gas=50_000)
        second = search(img, need(9_000_000, 25_000, 0, 21_000, kind))
        require(len(second[0]) == 2, "second run ends the search")

        def later(gas, kind=kind):      # 27733 is the optimistic limit, 83199 the first middle
            return ("ok", 25_000, 0, 21_000) if gas >= 9_000_000 else ("halt" if gas == 27_733 else kind, gas, 0, 0)
        loop = search(img, later)
        lines.append(f"kind {kind}: first run {first[1]}; with request gas {priced[1]} after "
                     f"{' '.join(map(str, priced[0]))}; second run {second[1]}; "
                     f"middle of the interval {loop[1]} after {' '.join(map(str, loop[0]))}")
    lines.append("# first run halts or reverts; the executor's result at a higher limit is the second word")
    for name in ("halt", "revert"):
        for later in ("ok", "revert", "halt", 11):
            for options in ({}, {"gas": 50_000}, {"price": True, "allowance": 60_000}):
                tried, got = search(img, lambda gas, name=name, later=later: (
                    name if gas <= 60_000 or later == name else later, gas, 0, 0), cap=CAP if options else 60_000, **options)
                lines.append(f"{name}, {later}, {options or 'no gas limit and no price'}: {got}, runs {tried}")
    lines.append("# plain transfer (no data, a call), 21000 gas tried first")
    for target in ("no account", "empty account", "contract"):
        lines.append(f"{target}: {search(img, need(21_000), transfer=target)}")
    lines.append(f"empty account, request gas 10000: {search(img, need(21_000), transfer='empty account', gas=10_000)}")
    lines.append(f"empty account that needs 30000: {search(img, need(30_000), transfer='empty account')}")
    lines.append("# balance allowance, read only with a nonzero price")
    for price, allowance in ((True, 25_000), (True, CAP * 2), (False, 25_000)):
        got = search(img, need(21_500), price=price, allowance=allowance)
        lines.append(f"price {int(price)}, allowance {allowance}: first run {got[0][0]}, result {got[1]}")

    lines.append("# request fields: JSON member, offset of its presence word")
    lines += request_fields(img)

    base = [search(img, need(*item)) for item in sweep()]
    lines.append("# controls")
    for label, patches in (
        ("halving of the interval shr r15, 1 -> shr r15, 2", {0x2A0917C: 0x49, 0x2A0917D: 0xC1, 0x2A0917E: 0xEF}),
        ("stipend 2300 -> 2301", {0x2A081CB: 0x03}),
        ("three times the gas used -> two", {0x2A089F6: 0x02}),
        ("success keeps the upper bound cmovns -> cmovs", {0x2A09149: 0x0F, 0x2A0914A: 0x48}),
    ):
        try:
            changed = [search(img, need(*item), patches=patches) for item in sweep()] != base
            how = "values differ"
        except (X.Halt, X.EvidenceError, SystemExit) as err:
            changed, how = True, f"run failed: {str(err)[:50]}"
        require(changed, f"control {label}")
        lines.append(f"control {label}: rejected ({how})")
    changed = [search(img, need(*item), ratio=0.0) for item in sweep()] != base
    require(changed, "control ratio")
    lines.append("control ratio 0 (exact search): rejected (values differ)")
    head = "needed\tspent\trefunded\tfloor\tbelow\trequest_gas\ttried\tresult"
    (HERE / "vectors.tsv").write_text("\n".join([head] + ["\t".join(map(str, r)) for r in table]) + "\n")
    print("\n".join(lines))


if __name__ == "__main__":
    main()
