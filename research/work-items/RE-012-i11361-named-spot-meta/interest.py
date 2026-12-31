"""Static #115 selection of aqav2InterestHistory on the named spot fixtures."""
from unittest.mock import patch
import hashlib

from verify import HERE, P, SHA, addresses, check_manifest, need, o

x = o.live.x
UNLOCK = 0x2A3764B


class History(o.live.Live):
    unlock = UNLOCK

    # Same uncontended unlock as RE-012-i11361-interest-reply/projection.py.
    def step(self, row):
        if row.va == self.unlock:
            at = self.regs[x.RDI]
            need(at == self.lock and self.q(at) == 16 and self.regs[x.RAX] == (1 << 64) - 16, "unlock")
            self.words(at, 0)
            self.regs[x.RAX] = 16
            self.unsupported_flags.update(("cf", "of", "zf", "sf", "pf"))
            return row.next
        return super().step(row)

    def step_vector(self, row, op):
        if op == "cvtsi2sd" and not self.encoding_rex(row) & 8:
            v = self.get(row.b, 4)
            v -= (v & 0x80000000) << 1
            self.set_low(row.a[1], x.to_bits(float(v)))
            return
        return super().step_vector(row, op)


def named(case):
    raw = (P / "orders.rmp").read_bytes()
    need(hashlib.sha256(raw).hexdigest() ==
         "db10d82fe39d0f03866a2fa0e1ea9ed60cc51c90b5a7fad99e3656f3a08df63c", "order fixture")
    state = o.mp.load(raw)
    meta = state["exchange"]["locus"]["scl"]["meta"]
    tracker = meta["outr"]
    if case == "disabled":
        meta["ta2"][0][1].put("ie", False)
    if case == "utd":
        tracker.put("utd", [1])
    if case in ("tto", "outcome"):
        tracker.put("tto", [[1, 1]])
    if case == "outcome":
        alternate = (P.parent / "RE-009-node115-abci-named-checkpoint/alternate.rmp").read_bytes()
        need(hashlib.sha256(alternate).hexdigest() ==
             "bcd36f5396f3152371dd426483f4c7f8dea31b35340e91dc8b904d34e93df309", "outcome fixture")
        sides = o.mp.load(alternate)["exchange"]["locus"]["scl"]["meta"]["outr"]["ots"]
        sides[0][0] = 1
        sides[0][1]["s"][0].put("t", 1)
        tracker.put("ots", sides)
    if case == "bad-token":
        meta["ta2"][0][0] = 9
    return o.mp.dump(state)


def replay(image, case, token, flip=False):
    raw = named(case)
    loaded = o.live.Loaded(image, raw)
    # Invert only the untimed class branch in the interpreter control.
    pos = image.offset(0x2A373AB)
    need(bytes(image.blob[pos:pos + 2]) == b"\x0f\x84", "class branch")
    w = History(image, loaded, {0x2A373AC: 0x85} if flip else None)
    data = loaded.state
    expanded = data[:0x7C0] + bytes([0xA5]) * addresses(image) + data[0x7C0:]
    w.S = w.new(len(expanded), expanded)
    with patch.object(o.live, "WRITER", 0x5481900):
        need(w.file() == raw, "checkpoint round trip")
    ctx, server = w.zero(0x100), w.zero(0xC00)
    w.words(ctx, server, ctx + 0x40, token)
    w.words(server + 0x120, 1, 1_000_000_000)
    w.words(server + 0xB00, w.S)
    w.lock = server + 0x6A8
    w.cache[UNLOCK] = x.Insn(UNLOCK, 5, "xadd")
    result, out = w.zero(0x180), w.zero(0x180)
    w.seen.clear()
    w.call(0x2A37270, (result + 8, ctx))
    need(UNLOCK in w.seen and w.q(w.lock) == 0, "lock release")
    flags = [int(pc in w.seen) for pc in (0x3C07600, 0x24C9760, 0x2343D20, 0x29EC3C0)]
    expected = {"absent": [1, 1, 0, 0], "bad-token": [0, 0, 0, 1]}
    exposed = (case in ("named", "disabled")) != flip
    need(flags == expected.get(case, [1, 1, 1, 0] if exposed else [1, 0, 0, 1]), "selection path")
    w.words(result, 55)
    w.call(0x2F00C30, (out, result))
    need(0x2EFBAD0 in w.seen and w.memory.read(out + 0x88, 2) == 200, "reply arm/status")
    body = w.b(w.q(out + 0x70), w.q(out + 0x78)).decode()
    print(case, "flipped" if flip else "observed", "token", token, "class/lookup/project/error", *flags, "input", hashlib.sha256(raw).hexdigest())
    return f"{case}\t{body}\n"


if __name__ == "__main__":
    check_manifest()
    image = x.load_image(expected=SHA)
    cases = ("named", "disabled", "absent", "utd", "tto", "outcome", "bad-token")
    data = "".join(replay(image, c, {"absent": 0, "bad-token": 9}.get(c, 1)) for c in cases)
    need((HERE / "interest.tsv").read_bytes() == data.encode(), "interest replies")
    bodies = dict(line.split("\t") for line in data.splitlines())
    for case, other in (("utd", "named"), ("named", "utd")):
        need(replay(image, case, 1, True) == f"{case}\t{bodies[other]}\n", "class control")
