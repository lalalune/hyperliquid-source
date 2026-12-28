#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""RE-012 #11361: what the read precompiles find during eth_call and eth_estimateGas in #115.

Both adapters are interpreted up to the executor 0x2962aa0 with a model of the environment builder
0x433dc40, and the builder itself is interpreted whole, so each word of the read context is followed
from the node state to the executor. Then the callbacks of 0x0801, 0x0803, 0x0805 and 0x0809 run from
that context on small states. The pinned ELF is read as data and never executed. Prints
observations.txt and writes vectors.tsv.
"""
import importlib.util
import pathlib
import struct

HERE = pathlib.Path(__file__).resolve().parent
spec = importlib.util.spec_from_file_location(
    "state_overrides", HERE.parent / "RE-012-i11361-state-overrides" / "verify.py")
O = importlib.util.module_from_spec(spec)
spec.loader.exec_module(O)
spec = importlib.util.spec_from_file_location(
    "gas_search", HERE.parent / "RE-012-i11361-estimate-gas-search" / "verify.py")
G = importlib.util.module_from_spec(spec)
spec.loader.exec_module(G)
G.V = O.V                                              # one copy of the shared helpers
V, X, H, require = O.V, O.X, O.H, O.require

STATE = H + 0x10000                                    # `search` gives this as the node state
EXECUTOR, BUILDER_SLOT = 0x2962AA0, 0x64E6E10
TABLE, NICHE = 0x646E4E0, 1 << 63
PARAMS, CONTEXT, FLAG = 11, 0x1B0, 0x50               # builder parameters, context in its result
TAG = 0x5A5A0000
NAMES = {0x4630: "not followed", 0x1330: "DEXes", 0x80: "spot", 0x1588: "vaults", 0x18F8: "staking", 0x4648: "not followed", 0: "height at +0x28",
         0x4DC0: "disabled precompiles", 0x14D8: "users", 0x670: "not followed"}


def words(data):
    return struct.unpack(f"<{len(data) // 8}Q", data)


def adapter(img, entry):
    """The builder parameters as state offsets, and whether the executor gets the builder's context."""
    seen, plain = {}, V.machine

    def watched(img, patches=None):
        m = plain(img, patches)
        run = m.run

        def start(va, regs):
            build = m.slots[m.memory.statics[BUILDER_SLOT]]

            def builder(m):
                at = m.regs[X.RDX]
                seen["params"] = words(m.memory.bytes_at(at, 8 * PARAMS))
                seen["evm"], seen["big"] = m.regs[X.RCX], m.regs[X.RSI]
                out = m.regs[X.RDI]
                build(m)
                m.memory.put_bytes(out + CONTEXT, struct.pack("<10Q", *(TAG + n for n in range(10))) + b"\1" + bytes(7))

            def execute(m):
                seen["context"] = m.memory.bytes_at(m.regs[X.RSI] + 8, 0x51)
                raise V.Stop
            m.slots[m.memory.statics[BUILDER_SLOT]] = builder
            m.calls[EXECUTOR] = execute
            return run(va, regs)
        m.run = start
        return m
    V.machine, G.ADAPTER, kept = watched, entry, G.ADAPTER
    try:
        G.search(img, G.need(21_000))
    except V.Stop:
        pass
    finally:
        V.machine, G.ADAPTER = plain, kept
    require(seen["context"] == struct.pack("<10Q", *(TAG + n for n in range(10))) + b"\1", "context handed on")
    require(seen["evm"] == STATE + 0x1C78 and seen["big"] == 1, "builder arguments")
    return [w - STATE for w in seen["params"]]


def builder(img):
    """Which parameter each word of the context is."""
    plain, seen = V.machine, {}

    def watched(img, patches=None):
        m = plain(img, patches)
        run = m.run

        def start(va, regs):
            m.memory.put_bytes(V.CTX + 8, struct.pack("<10Q", *(TAG + n for n in range(1, PARAMS))))
            seen["m"] = m
            return run(va, regs)
        m.run = start
        return m
    V.machine = watched
    try:
        V.env(img, **V.ENV_CASES[1])
    finally:
        V.machine = plain
    got = words(seen["m"].memory.bytes_at(V.OUT + CONTEXT, 0x50))
    return [0 if w == V.STATE else w - TAG for w in got]


def callback(img, suffix):
    """The dispatch table: 21 rows of a 20-byte address and a function."""
    for n in range(21):
        at = TABLE + 0x20 * n
        mem = V.machine(img).memory
        if int.from_bytes(mem.bytes_at(at, 20), "big") == suffix:
            return img.relative()[at + 24]
    raise SystemExit("FAIL table row")


USER, OTHER = bytes(range(1, 21)), b"\x77" * 20
CTX, ROOM = H + 0x60000, H + 0x61000
SPOT, STAKING, NODE_STATE, DEXES, INPUT = ROOM, ROOM + 0x1000, ROOM + 0x2000, ROOM + 0x3000, ROOM + 0x3800
LEAF = [ROOM + 0x4000 + 0x1000 * n for n in range(8)]
WITHDRAWABLE = 0x446BDD0
LAZY, LAZY_ONCE = 0x64FD958, 0x64FD9A8


def tree(mem, at, node, count):
    mem.put_bytes(at, struct.pack("<4Q", NICHE, node if count else 0, 0, count))


def leaf(mem, node, keys, keys_at, len_at, values, values_at):
    mem.put_bytes(node, bytes(0x400))
    size = len(values[0])
    for n, (key, value) in enumerate(zip(keys, values)):
        mem.put_bytes(node + keys_at + len(key) * n, key)
        mem.put_bytes(node + values_at + size * n, value)
    mem.write(node + len_at, 2, len(keys))


def world(mem, state):
    """Node state with one user: spot rows {token: (total, hold, entry)}, the count of tokens, free
    stake, pending withdrawals (wei, count) and stakes by validator."""
    mem.put_bytes(ROOM, bytes(0xC000))
    mem.put_bytes(CTX, bytes(0x58))
    for at, value in ((0x08, DEXES), (0x10, SPOT), (0x20, STAKING), (0x30, NODE_STATE)):
        mem.write(CTX + at, 8, value)
    mem.put_bytes(DEXES, struct.pack("<3Q", 1, 0xDE8, 1))
    mem.write(NODE_STATE + 0x28, 8, state["height"])
    mem.write(SPOT + 0x38, 8, state["tokens"])
    rows = state["spot"]
    if rows is not None:                                        # one row of 0x70 bytes, no hashing
        mem.put_bytes(SPOT + 0x370, struct.pack("<3Q", 1, LEAF[0], 1))
        tree(mem, LEAF[0], LEAF[1], len(rows))
        mem.put_bytes(LEAF[0] + 0x58, USER)
        if rows:
            leaf(mem, LEAF[1], [struct.pack("<Q", k) for k in sorted(rows)], 8, 0x16A,
                 [struct.pack("<3Q", *rows[k]) for k in sorted(rows)], 0x60)
    for at, keys_at, len_at, values_at, value in (
            (0x268, 0xB8, 0x196, 0, state["pending"] and struct.pack("<2Q", *state["pending"])),
            (0x228, 0x110, 0x1EE, 8, state["free"] is not None and struct.pack("<3Q", state["free"], 0, 0))):
        node = LEAF[2 if at == 0x268 else 3]
        tree(mem, STAKING + at, node, 1 if value else 0)
        if value:
            leaf(mem, node, [USER], keys_at, len_at, [value], values_at)
    stakes = state["stakes"]
    tree(mem, STAKING + 0xF0, LEAF[4], 1 if stakes else 0)
    if stakes:                                                  # a ring of 0x30-byte rows, wei at +0x18
        leaf(mem, LEAF[4], [USER], 0x168, 0x246, [struct.pack("<4Q", len(stakes), LEAF[5], 0, len(stakes))], 0)
        for n, wei in enumerate(stakes):
            mem.put_bytes(LEAF[5] + 0x30 * n, bytes(0x18) + struct.pack("<3Q", wei, 0, 0))


def read(img, suffix, state, data, gas=1_000_000, patches=None):
    m = O.machine(img, patches)
    O.S.heap(m)
    mem = m.memory
    world(mem, state)
    mem.put_bytes(INPUT, data)

    def withdrawable(m):
        require(m.regs[X.RDI] == 0xDE8, "first DEX")
        m.regs[X.RAX] = state["withdrawable"] if mem.bytes_at(m.regs[X.RSI], 20) == USER else 0
    m.slot(0x64E5078, withdrawable)
    mem.statics[LAZY], mem.statics[LAZY + 8], mem.statics[LAZY_ONCE] = NICHE, 0, 0
    m.run(callback(img, suffix), {X.RDI: O.OUT, X.RSI: CTX, X.RDX: INPUT, X.RCX: len(data), X.R8: gas})
    table, first, second, _, used = words(mem.bytes_at(O.OUT, 0x28))
    if table:
        return "ok", mem.bytes_at(first, second).hex(), used
    if first == NICHE | 1:
        return "out of gas", "-", "-"
    return mem.bytes_at(second, words(mem.bytes_at(O.OUT + 0x18, 8))[0]).decode(), "-", "-"


def word(value):
    return value.to_bytes(32, "big") if isinstance(value, int) else value.rjust(32, b"\0")


EMPTY = dict(height=0, tokens=1, spot=None, withdrawable=0, free=None, pending=None, stakes=())
FULL = dict(height=1234, tokens=3, spot={0: (5_000, 700, 0), 2: (1 << 63, 1, 9)}, withdrawable=123_456,
            free=1_000, pending=(300, 2), stakes=(40, 2))
STATES = [
    ("empty", EMPTY), ("full", FULL),
    ("no balances", FULL | dict(spot={}, free=None, stakes=())),
    ("pending over free", FULL | dict(free=200)),
    ("no pending", FULL | dict(pending=None)),
    ("stakes over 64 bits", FULL | dict(stakes=((1 << 64) - 1, 1))),
]


# Address of one operand byte, its new value.
CONTROLS = (
    ("height +0x28 -> +0x20", {0x38E3BA4: 0x20}),
    ("token count +0x38 -> +0x30", {0x38E4B72: 0x30}),
    ("free stake below pending gives 0: cmovb -> cmovae", {0x3C3B247: 0x43}),
    ("staking state at context +0x20 -> +0x10", {0x38E7D00: 0x10}),
)


def calls():
    """(precompile, input)."""
    rows = [(0x0809, b""), (0x0809, b"\xff" * 40)]
    for suffix in (0x0803, 0x0805):
        rows += [(suffix, word(who)) for who in (USER, OTHER)] + [(suffix, word(USER) + b"\1")]
        rows += [(suffix, b""), (suffix, word(USER)[:31]), (suffix, b"\1" + word(USER)[1:])]
    rows += [(0x0801, word(who) + word(token)) for who in (USER, OTHER) for token in (0, 1, 2)]
    rows += [(0x0801, word(USER) + word(token)) for token in (3, 99_999_999, 100_000_002, 1 << 32, 1 << 64)]
    return rows + [(0x0801, word(USER)), (0x0801, word(USER) + word(2) + b"\7")]


def vectors(img, patches=None):
    rows = [[name, f"{suffix:#06x}", data.hex() or "-", 1_000_000, *read(img, suffix, state, data, patches=patches)]
            for name, state in STATES for suffix, data in calls()]
    for suffix, data in ((0x0809, b""), (0x0803, word(USER)), (0x0805, word(USER)), (0x0801, word(USER) + word(0))):
        need = 1000 + 33 * (len(data) + {0x0805: 128, 0x0801: 96}.get(suffix, 32))
        for gas in (999 + 33 * len(data), 1000 + 33 * len(data), need - 1, need):
            rows.append(["full", f"{suffix:#06x}", data.hex() or "-", gas, *read(img, suffix, FULL, data, gas, patches)])
    return rows


def main():
    img = X.load_image()
    lines = [f"Linux x86-64 node #115 {X.SHA256}", "# read context of the executor"]
    call, estimate = (adapter(img, entry) for entry in (O.CALL, O.ESTIMATE))
    require(call == estimate, "same builder parameters")
    order = builder(img)
    lines.append("both adapters pass the builder the same addresses in the node state, and the executor the context it returns")
    for n, at in enumerate(order):
        lines.append(f"context +{8 * n:#04x}: state +{call[at]:#x} ({NAMES[call[at]]})")
    lines.append("# callbacks")
    for suffix in (0x0801, 0x0803, 0x0805, 0x0809, 0x0810):
        lines.append(f"{suffix:#06x}: {callback(img, suffix):#x}")
    rows = vectors(img)
    lines.append(f"{len(rows)} calls (vectors.tsv): " + ", ".join(
        f"{sum(r[4] == k for r in rows)} {k}" for k in sorted({r[4] for r in rows})))
    lines.append("# controls")
    for label, patches in CONTROLS:
        try:
            same = vectors(img, patches) == rows
        except (X.Halt, X.EvidenceError, SystemExit, struct.error) as err:
            lines.append(f"control {label}: stopped ({str(err)[:40]})")
            continue
        require(not same, f"control {label}")
        lines.append(f"control {label}: vectors differ")
    head = "\t".join(("state", "precompile", "input", "gas", "result", "output", "gas_used"))
    (HERE / "vectors.tsv").write_text("\n".join([head] + ["\t".join(map(str, r)) for r in rows]) + "\n", encoding="utf-8")
    print("\n".join(lines))


if __name__ == "__main__":
    main()
