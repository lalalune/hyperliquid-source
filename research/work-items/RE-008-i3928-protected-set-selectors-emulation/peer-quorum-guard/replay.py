"""Interpret the dated voter call to jail_validator using synthetic selector B."""
import sys
import importlib.util
import struct
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "RE-008-i3928-lifecycle-body-emulation"))
import emulate as life

image = life.load_image()
print(life.SHA256)
for start in (0x3c3c260, 0x3c35a10, 0x3c377b0):
    print("FDE", *map(hex, image.exact_fde(start)))
assert image.relative()[0x64e7f00] == 0x3c377b0


spec = importlib.util.spec_from_file_location(
    "tracker", Path(__file__).resolve().parents[2] / "RE-008-i3928-vote-tracker-emulation/emulate.py")
tracker = importlib.util.module_from_spec(spec)
spec.loader.exec_module(tracker)
h = tracker.Harness(image)
target = life.addr(0x91)
weights = {life.addr(0x55): 2, life.addr(0x56): 1}
steps = [(v, target, life.NOW, weights) for v in weights]
st, tr = tracker.body_state(h, {"steps": steps, "pending": {}})
for i, step in enumerate(steps):
    calls = tracker.run_body_step(h, st, *step, False)
    pending = h.read_tracker(tr)
    print("vote", i, tracker.fmt_pending(pending), calls)
    if i == 0:
        assert not calls and pending == {target: {step[0]: life.NOW}}
    else:
        assert calls == [(target, life.NOW)] and not pending
signer, median = calls[0]


def run(case, protected, jailed, retired, mutant=False):
    h = life.Harness(image, {0x3c35de6: 0x85} if mutant else None)
    h.m.real |= {0x3cd6600, 0x4552ba0, 0x3f19d50}
    c = life.base(now=median, jailed=jailed, retired=retired,
                  until=[(0x91, life.T0)])
    st, _, args, _ = life.build(h, c, "change")
    # Supply an initialized chain-3 selector B cell, independently of selector A.
    root = life.jb.set_leaf(h.m, h.alloc, [life.addr(k) for k in protected])
    cell = struct.pack("<QQQQ", root, 0, len(protected), 0)
    original = h.m.memory.bytes_at

    def read(address, size):
        offset = address - 0x64fdb90
        if 0 <= offset and offset + size <= len(cell):
            return cell[offset:offset + size]
        return original(address, size)

    h.m.memory.bytes_at = read
    sig = h.alloc(32)
    h.m.memory.put_bytes(sig, signer)
    h.m.run(0x3c35a10, {life.RDI: st, life.RSI: 3,
                        life.RDX: sig, life.RCX: args["rcx"]})
    post = dict(field.split("=", 1) for field in life.post(h, st).split(";"))
    print(case, "mutant" if mutant else "target", post["jailed"], post["until"])
    return post["jailed"], post["until"]


for case, protected, jailed, retired, expected in [
    ("clear", [49, 65], [], [], True),
    ("peer", [49, 65], [161], [], False),
    ("retired", [49, 65], [], [(151, 4, 65)], False),
    ("self", [49, 65], [], [(151, 4, 49)], True),
    ("ordinary", [65, 81], [161], [], True),
]:
    result = run(case, protected, jailed, retired)
    assert ("91" in result[0]) == expected
    assert result[1] == "91@" + life.tfmt(life.NOW if expected else life.T0)
    if case == "peer":
        assert run(case, protected, jailed, retired, True) != result
