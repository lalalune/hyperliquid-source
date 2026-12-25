"""Interpret the signal caller, both stores and the selected view."""
import importlib.util
from pathlib import Path
import struct
import sys


def load(name, folder):
    path = Path(__file__).resolve().parents[2] / folder / "verify.py"
    spec = importlib.util.spec_from_file_location(name, path)
    mod = importlib.util.module_from_spec(spec)
    sys.modules[name] = mod
    spec.loader.exec_module(mod)
    return mod


r = load("removal", "RE-004-node115-spot-quantity-first-store-replay")
v = load("views", "RE-004-node115-spot-twap-view-units")
s = load("signal", "RE-004-node115-spot-quantity-removal-replay")
x = r.x
im = x.load_image()
s.static_checks(im)
v.static_checks(im)
_, statics = r.static_checks(im)
m = r.machine(im, statics)
m.real |= {s.DROP}
view = v.machine_for(im)
mem = m.memory
buf = r.H + 0x900
t = load("timing", "RE-004-node115-spot-quantity-time-replay")
t.static_checks(im)
scheduler = t.machine(im)
account = r.account(7)
t.account_of = lambda _: account
t.value_of = lambda case, _: case["value"]


def schedule(value, key, context):
    case = dict(store="ring", head=0, cap=1, keys=[key] if value else [],
                value=value, context=context, lookup=key, sel=0 if value else None)
    return t.interpret(scheduler, case, 0)


def record(key, clock, one, two):
    values = {1: one, 2: two}
    first, second = bool(one), bool(two)
    outputs = {}
    for side, value in values.items():
        if not value:
            continue
        c = v.edge_cases()[0]
        c.kind = side - 1
        fix = v.Fixture(c)
        v.install(view, fix)
        v.lay_out(view, c)
        view.memory.put_bytes(v.STATE, value)
        fn = v.TRIGGER if side == 1 else v.RUNNING
        assert view.run(fn, {x.RDI:v.OUT, x.RSI:v.STATE, x.RDX:v.META}) == v.OUT
        output = view.memory.bytes_at(v.OUT, 128)
        assert v.decode_out(output, fix, c.kind)["name"] == "@7"
        outputs[side] = output[:120]
    case = dict(target=7, key=key, sides={})
    for side, hit in enumerate((first, second), 1):
        case["sides"][side] = dict(outer=dict(kind="ring", cap=1, head=0),
                                   ids=[7], store=r.make_fixed_store("ring", [key] if hit else []))
    blocks, _ = r.prepare(m, case)
    for side, hit in enumerate((first, second), 1):
        if hit:
            mem.put_bytes(r.REGIONS[side]["rings"][0]+8, values[side])
    mem.put_bytes(s.SIGNAL_PAYLOAD, struct.pack("<QQQ", 2**63+2, 0, 0))
    mem.put_bytes(s.SIGNAL_CONTEXT+96, clock)
    mem.put_bytes(s.SIGNAL_OUT, struct.pack("<QQQ", 1, buf, 0))
    calls = []

    def convert(side):
        def hook(mm):
            out, state, meta = [mm.regs[k] for k in (x.RDI, x.RSI, x.RDX)]
            assert meta == s.SIGNAL_CONTEXT+144
            assert mem.bytes_at(state, len(values[side])) == values[side]
            mem.put_bytes(out, outputs[side])
            mm.regs[x.RAX] = out
            calls.append(side)
        return hook

    m.calls.update({v.TRIGGER: convert(1), v.RUNNING: convert(2)})
    m.run(s.SIGNAL, {x.RDI:r.OWNER, x.RSI:r.ACCT, x.RDX:key, x.RCX:s.SIGNAL_PAYLOAD,
                     x.R8:s.SIGNAL_CONTEXT, x.R9:s.SIGNAL_OUT})
    states, _ = r.finish(mem, blocks)
    assert not states[0][1]
    retained = states[1][1][0][2] if states[1][1] else []
    assert retained == ([(key, values[2])] if first and second else [])
    length = mem.read(s.SIGNAL_OUT+16, 8)
    assert length == len(calls) <= 1
    route = calls[0] if calls else 0
    row = mem.bytes_at(buf, 712)
    active = bytearray([165]*192)
    if route:
        for lo, hi in [(0, 24 if route == 1 or row[8] else 16),
                       (48 if route == 1 else 56, 57), (64,127), (128,136), (152,192)]:
            active[lo:hi] = row[lo:hi]
    return route, len(states[0][1]), len(states[1][1]), active.hex()


def cases():
    day = t.date_word(2024, 60)
    clocks = [((day, 1, 5), (day, 31, 5)), ((day, 1, 5), (day, 61, 6)),
              ((day, 1, 0), (day, 0, 0)), (t.CLOCK_MAX, t.CLOCK_MAX),
              ((t.date_word(-1, 365), 86390, 1), (t.date_word(0, 1), 90, 0))]
    for i, (stored, context) in enumerate(clocks):
        key = [0, 1, 2**63, v.MAX, 42][i]
        for lots, done, count, seconds in [
                (1000, 999, 2, 60), (1000, 999, 3, 60), (1000, 1000, 0, 60),
                (v.MAX, v.MAX-1, v.MAX, float("inf")), (2**53+1, 700, 1, 59.999),
                (999, 700, v.MAX, 2**61), (1, 0, 0, 0), (0, 0, 0, 0)]:
            values = []
            for kind in [0, 1]:
                c = v.edge_cases()[0]
                c.kind, c.lots, c.secs = kind, lots, v.f2b(seconds)
                c.extra_a, c.extra_b = done, v.MAX if kind else i % 2
                v.lay_out(view, c)
                values.append(view.memory.bytes_at(v.STATE, (88,104)[kind]))
            one, two = values
            two = two[:64] + struct.pack("<QIII", count, *stored) + two[84:]
            for trigger in [one, None]:
                yield key, context, trigger, two
        yield key, context, one, None


def emit(key, context, one, two):
    clock = struct.pack("<III", *context)
    action, after, queue = schedule(two, key, context)
    route, a, b, active = 0, 1, 1, "a5"*192
    if action == "signal":
        route, a, b, active = record(key, clock, one, after)
    def field(data):
        return data.hex() if data else "-"
    print(key, account.hex(), clock.hex(), field(one), field(two), route, a, b,
          field(after if b else None), field(queue), active)


if __name__ == "__main__":
    for args in cases():
        emit(*args)
