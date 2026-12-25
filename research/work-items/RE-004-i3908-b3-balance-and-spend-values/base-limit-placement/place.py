"""Locate the base limit's account lookup, lazy default and conversion."""
from pathlib import Path
import sys

sys.path.insert(0, "research/work-items/RE-004-i3908-b9-price-band-and-average/side-band-placement")
from compare import callee, compare, dyn, im, location, witness

user = callee(witness(0x22e511b, "call"))
totals = callee(witness(0x22e516e, "call"))
convert = callee(witness(0x449bd8f, "call"), True)
default = witness(0x22e5143, "lea")
state = witness(0x22e5333, "lea")
table = witness(0x22e533a, "lea")
once_loc = witness(0x22e5341, "lea")
once = callee(witness(0x22e5355, "call"), True)
assert state == default + 80
assert im.get(state, 4) == (3).to_bytes(4, "little")
for addr, size in [(default, 88), (table, 40), (once_loc, 24)]:
    print("record", hex(addr), im.get(addr, size).hex())
for addr in (default, table+24, table+32):
    callee(addr, True)
kind, source, _ = dyn[once_loc]
assert kind == 8
path = im.get(source, 76)
assert path.endswith(b"/sync/once.rs")
print("Once location", hex(source), path.decode())


def resolve(kind, label, sec, data, add):
    if "DEFAULT_SPOT_USER" in sec:
        assert kind == 2 and add in (76, -4)
        return default
    assert add == -4
    if kind == 4:
        if "Users$LT$V$GT$3get" in sec:
            return user
        assert "token_totals" in sec
        return totals
    if kind == 9:
        if "wei_to_sz" in label:
            return convert
        assert "Once4call" in label
        return once
    assert sec.startswith(".data.rel.ro.")
    dest, = [x for x in (table, once_loc, location) if data == im.get(x, 24)]
    return dest


compare(Path(__file__).resolve().parent.parent, "b3", 0x3c0f570, 0x3c0f662, resolve, path)
