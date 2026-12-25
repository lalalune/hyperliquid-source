#!/usr/bin/env python3
"""RE-008 #3928: the end-of-block staking step 0x3c3f780 of node #115 on target bytes, over several blocks."""
import argparse
import importlib.util
import math
import pathlib
import struct
import sys

sys.dont_write_bytecode = True
HERE = pathlib.Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.path.insert(0, str(ROOT / "tools"))

from x86_115 import R8, R9, RAX, RCX, RDI, RDX, RSI, RSP, SHA256, Halt, Insn, decode_range, load_image, to_bits, to_float  # noqa: E402


def _load(name, rel):
    spec = importlib.util.spec_from_file_location(name, HERE.parent / rel)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


# State layout, allocator, clock and metrics stand-ins of the delegation harness.
dl = _load("reward_delegation_emulation", "RE-008-i3928-reward-delegation-emulation/emulate.py")
sw = _load("signer_weights_emulation", "RE-008-i3928-signer-weights-emulation/emulate.py")
rd, jb = dl.rd, dl.jb

BODY = (0x3C3F780, 0x3C403F7)
CHILDREN = {
    0x422C320: "stage", 0x422ABF0: "distribute", 0x420BBA0: "jailed history", 0x420B9C0: "history row",
    0x3BE6F50: "epoch lookup", 0x3D6C410: "expired signers", 0x422A630: "decay",
}
VECTORS = HERE / "vectors.tsv"
HEADER = "case\tstep\tinput\tcalls\tstaged\tdelegated\tstate"
MIN = 1 << 63
U64 = (1 << 64) - 1
T0 = (739_000, 43_200, 0)
addr = dl.addr

# Callees executed on target bytes besides those of the two loaded harnesses.
REAL = {
    0x3C38360: "reward rate", 0x434F110: "checked sum of current stakes",
    0x3BCB810: "collect of the staged rows", 0x3DCE3C0: "iterator over the stakes of the epoch",
    0x3D66500: "reward of one validator", 0x3CCDF00: "L1Map::entry, staged rewards (+0x208)",
    0x3F16C10: "entry or_insert default, staged rewards", 0x454DC60: "VecDeque insert, staged rewards",
    0x455F500: "VecDeque grow, staged rewards", 0x4370660: "sort of the staged rows",
    0x3D99E80: "dedup of the staged rows", 0x4568770: "ring of the staged rows",
    0x3926E50: "clone of the jailed set", 0x3CE1720: "L1Map insert, jailed history (+0x150)",
    0x4558EB0: "ring search, jailed history", 0x454AD70: "VecDeque insert, jailed history",
    0x456E250: "VecDeque wrap_copy, jailed history", 0x3CEB040: "pop_first, jailed history",
    0x392EA10: "drop of a jailed set", 0x457F2F0: "clone of the active stakes", 0x4508F80: "clone of a ring",
    0x3CDBA10: "L1Map insert, stake history (+0x48)", 0x4555C40: "ring search, stake history",
    0x454AC30: "VecDeque insert, stake history", 0x4575C60: "VecDeque wrap_copy, stake history",
    0x4560A40: "VecDeque grow, stake history", 0x43BC0C0: "RawVec grow_one, stake history",
    0x3CEB5A0: "pop_first, stake history", 0x4233CD0: "drop of a history row", 0x39094E0: "drop of a B-tree set",
    0x4506CB0: "iterator over the active stakes (decay)", 0x455A9E0: "ring search, retired signers (+0x1e8)",
    0x4577220: "VecDeque wrap_copy, retired signers", 0x39038F0: "B-tree set remove, jailed signers (+0x180)",
    0x35BAC20: "B-tree remove", 0x359FF90: "B-tree leaf remove",
}
CONTROLS = (
    ("stage_on_equal_bucket", 0x3C3F8E6, 0x97, 0x93),          # seta -> setae
    ("distribute_on_equal_bucket", 0x3C3FA9C, 0x97, 0x93),     # seta -> setae
    ("decay_on_equal_bucket", 0x3C402E8, 0x97, 0x93),          # seta -> setae
    ("history_row_strict", 0x3C3FC78, 0x72, 0x76),             # jb -> jbe
    ("jailed_row_strict", 0x420BCF5, 0x82, 0x86),              # jb -> jbe
    ("retired_in_epoch", 0x3D6C4F9, 0x77, 0x73),               # ja -> jae
    ("stage_flag_inverted", 0x422C343, 0x84, 0x85),            # je -> jne
    ("decay_direction", 0x422A7AD, 0x72, 0x73),                # jb -> jae
)

LOCAL_ROWS = {}
for _va, _slot in ((0x422C48E, 0x58), (0x422A8AB, 0x38)):
    LOCAL_ROWS[_va] = (bytes([0xF2, 0x0F, 0x2A, 0x44, 0x24, _slot]), "cvtsi2sd32", ("x", 0),
                       ("m", RSP, None, 1, _slot, False), 4)
for _va in (0x422C4E2, 0x422C6E2, 0x422C92B):
    LOCAL_ROWS[_va] = (bytes.fromhex("f0410fb04d00"), "cmpxchg", ("m", 13, None, 1, 0, False), ("r", RCX), 1)
for _va in (0x422A878, 0x422A930, 0x422AB4B, 0x422ABBF):
    LOCAL_ROWS[_va] = (bytes.fromhex("f00fb04d00"), "cmpxchg", ("m", 5, None, 1, 0, False), ("r", RCX), 1)


LOCAL_ROWS[0x3C3850D] = (bytes.fromhex("f20f51c0"), "sqrtsd", ("x", 0), ("x", 0), 8)

# paddq, both lanes: the iterator of 0x422c320 takes state + 0xd0 and state + 0x180 this way.
LOCAL_ROWS[0x422C785] = (bytes.fromhex("660fd4c8"), "paddq", ("x", 1), ("x", 0), 16)
LOCAL_ROWS[0x422C789] = (bytes.fromhex("660fd4057f8322fc"), "paddq", ("x", 0),
                         ("m", None, None, 1, 0x454B10, False), 16)


def local_row(image, va):
    data, op, a, b, width = LOCAL_ROWS[va]
    at = image.offset(va)
    if image.blob[at:at + len(data)] != data:
        raise SystemExit("FAIL: bytes at %#x are not %s" % (va, data.hex()))
    row = Insn(va, len(data), op, a, b, width)
    row.data = data
    return row


class EndMachine(dl.HookMachine):
    def step(self, row):
        if row.op == "sqrtsd":
            value = to_float(self.low(row.b))
            assert value >= 0
            self.set_low(row.a[1], to_bits(math.sqrt(value)))
            return row.next
        if row.op == "paddq":
            left, right = self.xmm[row.a[1]], self.vector(row.b)
            low = (left + right) & U64
            self.xmm[row.a[1]] = ((left >> 64) + (right >> 64) & U64) << 64 | low
            return row.next
        return super().step(row)


rd.BodyMachine = EndMachine      # rd.Harness builds its machine from this name


def at(ms, base=T0):
    total = base[1] * 1000 + base[2] // 1_000_000 + ms
    return (base[0] + total // 86_400_000, total % 86_400_000 // 1000, total % 1000 * 1_000_000)


def millis(t):
    return ((t[0] - 719_163) * 86_400 + t[1]) * 1000 + t[2] // 1_000_000


HOUR = 3_600_000
SUPPLY = 400_000_000 * 10 ** 8
V, W = 0x61, 0x62
A, B = 0x31, 0x32


def base(**kw):
    old = (738_000, 0, 0)
    c = dict(
        chain=2, limit=24, anchor=1_000, period=500, n_keep=4, history=[],
        jail_period=500, jail_keep=3, jail_anchor=1_000, jail_history=[],
        # Half-hour stages, hourly distribution, six-hourly decay in the fixtures only.
        stage=(HOUR // 2, millis(T0) // (HOUR // 2)), distribute=(HOUR, millis(T0) // HOUR),
        decay=(6 * HOUR, millis(T0) // (6 * HOUR)),
        active={V: (0, 6 * 10 ** 15), W: (0, 2 * 10 ** 15)},
        signers={V: 0x81, W: 0x82}, commission={V: 1_000, W: 0},
        profiles={V: 0, W: 0}, runtime={V: 0, W: 0},
        balances={A: 0, B: 5}, lockups={}, pending={},
        dlg={V: {V: (10 ** 15, old)}, A: {V: (5 * 10 ** 15, old), W: (5 * 10 ** 14, old)},
             B: {W: (15 * 10 ** 14, old)}},
        vals={V: (6 * 10 ** 15, {V: (10 ** 15, 0, 0), A: (5 * 10 ** 15, 0, 0)}),
              W: (2 * 10 ** 15, {A: (5 * 10 ** 14, 0, 0), B: (15 * 10 ** 14, 0, 0)})},
        reserve=10 ** 16, staged={}, jailed=[], retired={}, clock=0, spare=4, rounds=[],
        blocks=[],
    )
    c.update(kw)
    return c


def cases():
    out = []

    def case(name, blocks, **kw):
        out.append((name, base(blocks=blocks, **kw)))

    def every(ms, first, step, n, supply=SUPPLY, start=0):
        return [(first + i * step, at(start + i * ms), supply) for i in range(n)]

    row = {V: (5 * 10 ** 15, 6 * 10 ** 15), W: (10 ** 15, 2 * 10 ** 15)}
    hist = [(1_000, 24, row)]
    # From no history: the first stage has no epoch, then a row, stages, a distribution and a decay.
    case("from_start", every(HOUR // 2, 1_000, 300, 13))
    case("seeded", every(HOUR // 2, 1_500, 400, 5, start=HOUR // 2), history=hist)
    case("no_supply", every(HOUR // 2, 1_500, 400, 3, supply=None, start=HOUR // 2), history=hist)
    case("zero_supply", every(HOUR // 2, 1_500, 400, 3, supply=0, start=HOUR // 2), history=hist)
    case("same_bucket", every(1_000, 1_500, 1, 3), history=hist)
    case("clock_goes_back", [(1_500, at(HOUR), SUPPLY), (1_501, at(0), SUPPLY), (1_502, at(HOUR), SUPPLY),
                             (1_503, at(2 * HOUR), SUPPLY)], history=hist)
    case("jailed_signer", every(HOUR // 2, 1_500, 400, 4, start=HOUR // 2), history=hist, jailed=[0x82])
    case("limit_one", every(HOUR // 2, 1_500, 400, 4, start=HOUR // 2), history=[(1_000, 1, row)], limit=1)
    case("no_reserve", every(HOUR // 2, 1_500, 400, 3, start=HOUR // 2), history=hist, reserve=None)
    case("small_reserve", every(HOUR // 2, 1_500, 400, 4, start=HOUR // 2), history=hist, reserve=1_000)
    case("lockup", every(HOUR // 2, 1_500, 400, 5, start=HOUR // 2), history=hist,
         lockups={A: at(3 * HOUR // 2), B: at(9 * HOUR)})
    case("staged_without_epoch", every(HOUR, 1_000, 300, 3, start=HOUR), staged={V: 77})
    case("staged_and_stage_together", every(HOUR, 1_500, 300, 3, start=HOUR), history=hist, staged={V: 777, W: 10})
    case("disabled_profile", every(HOUR, 1_500, 300, 3, start=HOUR), history=hist, profiles={V: 1, W: 0})
    case("runtime_disabled", every(HOUR, 1_500, 300, 3, start=HOUR), history=hist, runtime={V: 0, W: 1})
    case("pending", every(HOUR, 1_500, 300, 3, start=HOUR), history=hist, pending={A: U64})
    case("no_profile", every(HOUR, 1_500, 300, 3, start=HOUR), history=hist, signers={V: 0x81},
         commission={V: 1_000}, profiles={V: 0}, staged={W: 5_000})
    case("commission_over_ceiling", every(HOUR, 1_500, 300, 3, start=HOUR), history=hist,
         commission={V: 10_101, W: 10_000})
    # Decay in the block of a due row: the row is copied before the decay, the next one after it.
    case("decay_after_row", every(6 * HOUR, 1_500, 500, 4, start=6 * HOUR), history=hist)
    case("decay_down", every(6 * HOUR, 1_500, 500, 3, start=6 * HOUR), history=hist,
         active={V: (9 * 10 ** 15, 6 * 10 ** 15), W: (0, U64)}, reserve=0)
    # Rows are kept up to n_keep, and the lookup is 200 rounds behind from anchor + 2000 on.
    case("retention", every(60_000, 1_000, 500, 9), n_keep=2)
    case("lagged_epoch", every(60_000, 2_800, 100, 8), period=100, n_keep=9, jail_period=100)
    case("retired_signers", every(60_000, 2_000, 400, 6), period=400, n_keep=9,
         retired={0x71: (1_999, V), 0x72: (2_000, V), 0x73: (2_801, W)}, jailed=[0x72, 0x73, 0x81])
    case("retired_same_epoch", every(60_000, 1_500, 1, 2), history=hist, retired={0x71: (1_000, V), 0x72: (999, V)})
    case("mainnet", every(HOUR, 1_500, 300, 3, start=HOUR), history=hist, chain=3)
    return out


def set_header(h, keys):
    """BTreeSet<[u8; 20]> in one leaf: (root, height, len)."""
    return struct.pack("<QQQ", jb.set_leaf(h.m, h.alloc, keys) if keys else 0, 0, len(keys))


def stake_ring(h, rows):
    return h.ring([addr(v) + bytes(4) + struct.pack("<QQ", *s) for v, s in sorted(rows.items())], 0x28)


def limit16(limit):
    return bytes(16) if limit is None else struct.pack("<QQ", 1, limit)


class Harness(dl.Harness):
    def __init__(self, image, patches):
        super().__init__(image, patches)
        m = self.m
        m.cache.update({va: local_row(image, va) for va in LOCAL_ROWS})
        m.real = frozenset(set(m.real) | set(sw.REAL) | set(REAL) | {BODY[0]} | set(CHILDREN))
        for va in list(m.calls):
            if va in m.real:
                del m.calls[va]
        self.order = []
        protected = self.alloc(32)
        m.memory.put_bytes(protected, bytes(32))
        # Protected owners of the chain, empty here. On Mainnet 0x4224b30 reads the list at 0x64fdb90.
        m.memory.statics.update({0x64FDB90: 0, 0x64FDB98: 0, 0x64FDBA0: 0, 0x64FDBA8: 0})
        m.slots[0x46F3FC0] = lambda mach: mach.regs.__setitem__(RAX, protected)

    def hook(self, m, row):
        super().hook(m, row)
        if row.va in CHILDREN:
            # The word on the stack is the return address: direct calls of the dispatcher only.
            if BODY[0] <= m.memory.read(m.regs[RSP], 8) < BODY[1]:
                name = CHILDREN[row.va]
                if name in ("stage", "distribute"):
                    name += ":%d" % m.memory.read(m.regs[RSI] + 0x20, 1)
                elif name == "decay":
                    name += ":%d" % m.memory.read(m.regs[RDI] + 0x20, 1)
                self.order.append(name)


def build(h, c):
    mem = h.m.memory
    st = h.alloc(0x400)
    mem.put_bytes(st, bytes(0x400))
    dl.build_state(h, c, st)
    mem.put_bytes(st, limit16(c["limit"]))
    rows = [struct.pack("<Q", r) + limit16(lim) + stake_ring(h, s) + bytes(0x18) for r, lim, s in c["history"]]
    mem.put_bytes(st + 0x48, h.ring(rows, 0x50))
    mem.put_bytes(st + 0x70, struct.pack("<QQ", c["period"], c["n_keep"]))
    rows = [struct.pack("<Q", r) + set_header(h, [addr(k) for k in keys]) for r, keys in c["jail_history"]]
    mem.put_bytes(st + 0x150, h.ring(rows, 0x20))
    mem.put_bytes(st + 0x170, struct.pack("<QQ", c["jail_anchor"], c["jail_period"]))
    mem.put_bytes(st + 0x180, set_header(h, [addr(k) for k in c["jailed"]]) + struct.pack("<Q", c["jail_keep"]))
    empty = struct.pack("<QQQ", 0, 1, 0)
    mem.put_bytes(st + 0xD0, h.ring([
        addr(v) + bytes(4) + empty + empty + struct.pack("<Q", c["commission"].get(v, 0)) + bytes(4) + addr(s)
        + bytes([c["profiles"][v]]) + bytes(7) for v, s in sorted(c["signers"].items())], 0x70))
    mem.put_bytes(st + 0x1E8, h.ring([addr(s) + bytes(4) + struct.pack("<Q", stamp) + addr(o) + bytes(4)
                                      for s, (stamp, o) in sorted(c["retired"].items())], 0x38))
    for offset, key in ((0x2A8, "decay"), (0x2B8, "stage"), (0x2C8, "distribute")):
        mem.put_bytes(st + offset, struct.pack("<QQ", *c[key]))
    return st


def read_set(mem, header):
    root, height, n = struct.unpack("<QQQ", mem.bytes_at(header, 24))
    if n == 0:
        return []                # the height of an empty set is not written
    assert height == 0 and n <= 11
    keys = [mem.bytes_at(root + 8 + 20 * i, 20) for i in range(n)]
    assert keys == sorted(keys) and all(k == addr(k[0]) for k in keys)
    return [k[0] for k in keys]


def join(rows, sep="+"):
    return sep.join(rows) or "-"


def fmt_stakes(rows):
    return join(["%02x:%d:%d" % r for r in rows], ",")


def read_state(h, st):
    mem = h.m.memory
    out = dl.post_state(h, st).rsplit(";notes=", 1)[0]
    history = []
    for r in h.read_ring(st + 0x48, 0x50):
        rnd, tag, lim = struct.unpack_from("<QQQ", r)
        stakes = [(q[0],) + struct.unpack_from("<QQ", q, 0x18) for q in dl.rr_inner(h, r, 0x18, 0x28)]
        history.append("%d>%s>%s" % (rnd, lim if tag & 0xFFFFFFFF else "none", fmt_stakes(stakes)))
    jails = []
    for r in h.read_ring(st + 0x150, 0x20):
        copy = h.alloc(24)
        mem.put_bytes(copy, r[8:])
        jails.append("%d>%s" % (struct.unpack_from("<Q", r)[0], join(["%02x" % k for k in read_set(mem, copy)], ",")))
    retired = ["%02x:%d:%02x" % (r[0], struct.unpack_from("<Q", r, 0x18)[0], r[0x20]) for r in h.read_ring(st + 0x1E8, 0x38)]
    staged = ["%02x:%d" % (r[0], struct.unpack_from("<Q", r, 0x18)[0]) for r in h.read_ring(st + 0x208, 0x20)]
    tag, reserve = struct.unpack("<QQ", mem.bytes_at(st + 0x88, 16))
    last = [mem.read(st + o, 8) for o in (0x2C0, 0x2D0, 0x2B0)]
    return ";".join([out, "history=" + join(history), "jailed=" + join(["%02x" % k for k in read_set(mem, st + 0x180)]),
                     "jail_history=" + join(jails), "retired=" + join(retired), "staged=" + join(staged),
                     "reserve=" + (str(reserve) if tag & 0xFFFFFFFF == 1 else "none"),
                     "last=%d:%d:%d" % tuple(last)])


def read_staged(h, out):
    word = h.m.memory.read(out, 8)
    if word in (MIN + 1, MIN + 2):
        return "%#x" % word
    assert word < MIN
    rows = []
    for r in h.read_ring(out, 0x28):
        tag, value = struct.unpack_from("<QQ", r, 0x18)
        rows.append("%02x:%s" % (r[0], value if tag & 1 else "none"))
    return "rows:" + join(rows)


def read_delegated(h, out):
    word = h.m.memory.read(out, 8)
    if word in (MIN + 1, MIN + 2):
        return "%#x" % word
    shape, rows = dl.read_local(h.m.memory, out)
    return shape + ":" + join(["%02x:%d:%d" % r for r in rows])


def fmt_init(c):
    return ";".join(["chain=%d" % c["chain"], "limit=%s" % ("none" if c["limit"] is None else c["limit"]),
                     "anchor=%d" % c["anchor"], "period=%d" % c["period"], "n_keep=%d" % c["n_keep"],
                     "jail_anchor=%d" % c["jail_anchor"], "jail_period=%d" % c["jail_period"], "jail_keep=%d" % c["jail_keep"],
                     "stage=%d" % c["stage"][0], "distribute=%d" % c["distribute"][0], "decay=%d" % c["decay"][0],
                     "signers=" + join(["%02x:%02x" % r for r in sorted(c["signers"].items())]),
                     "commission=" + join(["%02x:%d" % r for r in sorted(c["commission"].items())]),
                     "profiles=" + join(["%02x:%d" % r for r in sorted(c["profiles"].items())]),
                     "runtime=" + join(["%02x:%d" % r for r in sorted(c["runtime"].items())]),
                     "pending=" + join(["%02x:%d" % r for r in sorted(c["pending"].items())])])


def run_case(image, name, c, patches=None):
    h = Harness(image, patches)
    mem = h.m.memory
    st = build(h, c)
    lines = ["\t".join([name, "init", fmt_init(c), "-", "-", "-", read_state(h, st)])]
    for i, (rnd, time, supply) in enumerate(c["blocks"]):
        mem.write(st + 0x80, 8, rnd)          # begin_block, 0x54838f5
        record = h.alloc(0x80)
        mem.put_bytes(record, bytes(0x80))
        mem.write(record + 0x30, 8, rnd)
        mem.put_bytes(record + 0x60, jb.time_bytes(time))
        out = h.alloc(0x40)
        mem.put_bytes(out, b"\xcc" * 0x40)
        h.order, h.notes, h.errors, h.tags, h.drops, h.entries = [], [], [], [], [], []
        h.m.run(BODY[0], {RDI: out, RSI: st, RDX: 0x7700 | c["chain"], RCX: record,
                          R8: int(supply is not None), R9: supply or 0})
        inp = "round=%d;time=%s;supply=%s" % (rnd, rd.tfmt(time), "none" if supply is None else supply)
        calls = ",".join(h.order) + ";tags=" + join(h.tags) + ";notes=" + join(h.notes)
        lines.append("\t".join([name, str(i), inp, calls, read_staged(h, out), read_delegated(h, out + 0x20),
                                read_state(h, st)]))
    return lines


def derive(image, patches=None):
    lines = [HEADER]
    for name, c in cases():
        try:
            lines += run_case(image, name, c, patches)
        except (Halt, AssertionError) as error:
            if not patches:
                raise
            lines.append("\t".join([name, "halt", str(error).replace("\t", " ")]))
    return "\n".join(lines) + "\n"


def check_static(image):
    if image.exact_fde(BODY[0]) != BODY:
        raise SystemExit("FAIL: FDE of %#x" % BODY[0])
    for start in list(REAL) + list(CHILDREN):
        image.exact_fde(start)
    for name, va, old, _ in CONTROLS:
        if image.blob[image.offset(va)] != old:
            raise SystemExit("FAIL: control %s byte at %#x is not %#x" % (name, va, old))
    rows = decode_range(image, *BODY)
    order = [CHILDREN[r.target] for r in rows if r.op == "call" and r.target in CHILDREN]
    if order != list(CHILDREN.values()):
        raise SystemExit("FAIL: direct calls of the dispatcher: %s" % order)
    return {r.va for r in rows}


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--write", action="store_true")
    args = ap.parse_args()
    image = load_image()
    body = check_static(image)
    text = derive(image)
    if args.write:
        VECTORS.write_text(text)
    elif VECTORS.read_text() != text:
        raise SystemExit("FAIL: vectors.tsv differs from the derived table")
    rows = [line.split("\t") for line in text.splitlines()[1:]]
    blocks = [r for r in rows if r[1] != "init"]
    print("target %s" % SHA256)
    print("sequences %d, blocks %d: %s" % (len(rows) - len(blocks), len(blocks), ", ".join(
        "%s %d" % (n, sum(n + ":1" in r[3] for r in blocks)) for n in ("stage", "distribute", "decay"))
        + ", history row %d" % sum("history row" in r[3] for r in blocks)))
    print("%#x..%#x instructions executed %d of %d" % (*BODY, len(body & rd.SEEN), len(body)))
    entered = sum(any(s <= va < image.exact_fde(s)[1] for va in rd.SEEN) for s in REAL)
    print("callees of this packet entered %d of %d" % (entered, len(REAL)))
    for name, va, old, new in CONTROLS:
        changed = sum(a != b for a, b in zip(text.splitlines(), derive(image, {va: new}).splitlines()))
        print("control %-27s %#x %#04x -> %#04x: %d rows changed" % (name, va, old, new, changed))
        if not changed:
            raise SystemExit("FAIL: control %s left the table unchanged" % name)
    print("vectors.tsv %s" % ("written" if args.write else "matches"))


if __name__ == "__main__":
    main()
