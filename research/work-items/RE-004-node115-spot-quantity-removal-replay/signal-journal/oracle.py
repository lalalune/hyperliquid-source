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
clock = bytes(range(12))
account = r.account(7)
assert account != v.USER
for i in range(6):
    values, outputs = {}, {}
    for kind in (0, 1):
        c = v.edge_cases()[0]
        c.kind = kind
        c.lots = [0, 1, 2**53+1, v.MAX, 500, 123][i]
        c.extra_a = 700 + i
        c.extra_b = i % 2 if not kind else v.MAX
        c.secs = v.f2b([0, 59.9995, 120, 2**61, float("inf"), 90][i])
        c.price = 0 if i % 2 else v.MAX
        (status, output), fix = v.interpret(view, c)
        assert status == "ok" and v.decode_out(output, fix, kind)["name"] == "@7"
        values[kind+1] = view.memory.bytes_at(v.STATE, (88, 104)[kind])
        outputs[kind+1] = output[:120]
        c.npairs = 7
        assert v.interpret(view, c)[0] == ("panic", "pair:7:7")
    for first, second in [(True, True), (False, True), (True, False), (False, False)]:
        key = [0, 1, 2**63, v.MAX, 42, 100][i]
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
        print(key, account.hex(), clock.hex(), values[1].hex() if first else "-",
              values[2].hex() if second else "-", route, len(states[0][1]), len(states[1][1]), active.hex())
