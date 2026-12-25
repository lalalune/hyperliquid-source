"""0x446c200 with the distributor 0x4479590 and its credits interpreted, not recorded (see README.md)."""
import copy
import random
import struct
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent / "RE-007-node115-i3916-adl-whole-call"))
import adl_cases  # noqa: E402
from adl import CH, DISTRIBUTE, PAYEE, Adl, signed, x  # noqa: E402

USER, A, B, C, D = adl_cases.USER, adl_cases.A, adl_cases.B, adl_cases.C, adl_cases.D
NEW, OTHER = bytes([7] * 20), bytes([9] * 20)
CREDIT = 0x4477930
NEGATION = 0x1681DE0
TRACKER = 0x180
COUNTER_ALERT = 0x4479A06


def bits(value):
    return struct.unpack("<Q", struct.pack("<d", value))[0]


class Joined(Adl):
    def __init__(self, image, patches=None):
        super().__init__(image, patches)
        del self.slots[DISTRIBUTE]
        self.slots[NEGATION] = self.panic

    def build(self, c):
        super().build(c)
        m, d = self.memory, c["distributor"]
        m.put_bytes(PAYEE, bytes(TRACKER))
        rows = self.take(32 * max(1, len(d["routes"])))
        for i, (user, rate) in enumerate(d["routes"]):
            m.put_bytes(rows + 32 * i, user + bytes(4) + struct.pack("<d", rate))
        self.words(PAYEE + 0x48, max(1, len(d["routes"])), rows, 0, len(d["routes"]))
        m.put_bytes(PAYEE + 0x98, d["remainder"])
        self.words(PAYEE + 0x178, d["fee_value"])
        self.words(CH + 0x4E0, bits(d["price"]))
        schema = self.take(0xB0)
        m.put_bytes(schema, bytes(0xB0))
        m.put_bytes(schema + 0x70, d["deployer"])
        if d["recipient"]:
            m.put_bytes(schema + 0x99, b"\1" + d["recipient"])
        self.words(CH + 0x4A0, schema)
        self.payments = []

    def alert(self, m):
        # Whether the counter at +0x178 saturated shows in its value.
        if self.last != COUNTER_ALERT:
            super().alert(m)

    def step(self, row):
        # Look at the arguments on the way in; the functions themselves run.
        if row.va == DISTRIBUTE:
            self.distribute(self)
        elif row.va == CREDIT:
            self.payments.append((self.memory.bytes_at(self.regs[x.RSI], 20), signed(self.regs[x.RDX])))
        return super().step(row)

    def probe(self, c):
        result = super().probe(c)
        if "panic" not in result:
            result.update(payments=self.payments, fee_value=signed(self.word(PAYEE + 0x178)))
        return result


def distributor(**changes):
    d = dict(routes=[(NEW, 0.25), (OTHER, 0.5)], remainder=C, price=1.0, fee_value=5, deployer=NEW, recipient=None)
    d.update(changes)
    return d


def named():
    out = {}

    def case(name, base, **changes):
        out[name] = dict(adl_cases.named()[base], distributor=distributor(**changes))

    cross, isolated = "trade price above the mark leaves a surplus", "isolated surplus"
    several = "several surpluses"
    case("cross surplus", cross)
    case("isolated surplus", isolated)
    case("no surplus", "triggered")
    case("no routes", cross, routes=[])
    case("the closed account is the remainder", cross, remainder=USER)
    case("the closed account is a route", cross, routes=[(USER, 1.0)])
    case("an account closed later is a route", several, routes=[(USER, 1.0)])
    # The least that shows a payment being taken again: two accounts settled in address order, A and
    # then USER, one contract each, and one route for everything.
    twice = adl_cases.base(
        accounts={A: adl_cases.account(-1010, {0: adl_cases.pos(1)}), USER: adl_cases.account(-1010, {0: adl_cases.pos(1)}),
                  D: adl_cases.account(10 ** 6, {0: adl_cases.pos(-2)})}, orders={}, touched=[], prices=[1100, 50, 7])
    for name, route in (("least case, the route is closed second", USER), ("least case, the route is not closed", NEW)):
        out[name] = dict(adl_cases.finish(copy.deepcopy(twice)), distributor=distributor(routes=[(route, 1.0)], fee_value=0))
    case("an account closed earlier is the remainder", several, routes=[], remainder=A)
    case("a counterparty is the remainder", cross, remainder=A)
    case("the same account twice", cross, routes=[(A, 0.3), (B, 0.1)], remainder=B)
    case("rates above one", cross, routes=[(A, 0.75), (B, 0.75)])
    case("a rate below zero", cross, routes=[(A, -0.5)])
    case("a rate that is not a number", cross, routes=[(A, float("nan")), (B, float("inf"))])
    case("price not a number", cross, price=float("nan"))
    case("price above the counter's limit", cross, price=1e300)
    case("price far below zero", cross, price=-1e10)
    case("price that reaches the negation panic", cross, price=-1e300)
    case("counter at the maximum", cross, fee_value=(1 << 63) - 1)
    case("half a unit", isolated, routes=[(A, 0.0005), (B, 0.001)], price=0.0005)
    case("dex 3", "dex 3, isolated")
    case("dex 3, recipient", "dex 3, isolated", recipient=OTHER)
    case("dex 3, the closed account is the deployer", "dex 3, isolated", deployer=USER)
    return out


def drawn(seed):
    c = adl_cases.drawn(seed)
    r = random.Random(2 * 10 ** 6 + seed)
    pool = list(c["accounts"]) * 2 + [NEW, OTHER]
    routes = {r.choice(pool): r.choice([0.0, 0.1, 1 / 3, 0.5, 1.0, r.random()]) for _ in range(r.randint(0, 4))}
    c["distributor"] = distributor(
        routes=sorted(routes.items()), remainder=r.choice(pool), price=r.choice([0.0, 1.0, 1e-3, 123.456, -2.5]),
        fee_value=r.choice([0, -7, 10 ** 12]), deployer=r.choice(pool), recipient=r.choice([None, r.choice(pool)]))
    return c


def every(names):
    """The named cases and the drawn ones that vectors.txt keeps."""
    cases = named()
    cases.update({name: drawn(int(name.split()[1])) for name in names if name.startswith("drawn ")})
    return cases


def case_line(c):
    d = c["distributor"]
    words = [adl_cases.case_line(c), len(d["routes"])]
    for user, rate in d["routes"]:
        words += [user[0], bits(rate)]
    words += [d["remainder"][0], bits(d["price"]), d["fee_value"], d["deployer"][0], d["recipient"][0] if d["recipient"] else -1]
    return " ".join(map(str, words))


def result_line(r):
    if "panic" in r:
        return "panic " + r["panic"]
    line = adl_cases.result_line(r)
    words = ["payments", len(r["payments"])] + [w for user, amount in r["payments"] for w in (user[0], amount)]
    return " ".join(map(str, [line] + words + ["fee-value", r["fee_value"]]))
