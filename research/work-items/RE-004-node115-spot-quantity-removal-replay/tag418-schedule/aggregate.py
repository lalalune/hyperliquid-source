"""Compose the #115 event interpreter with the scheduled signal replay."""
import contextlib
import io
from pathlib import Path
import random
import struct
import sys

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scheduled-signal"))
import oracle as q

e = q.load("event", "RE-004-node115-spot-quantity-event-replay")
print(e.static_checks(q.im)["diagnostic_locations"], file=sys.stderr)
assert e.AFTER == q.t.FN
m = e.machine(q.im)
rng = random.Random(3908)
limit = q.v.MAX
batches = [
    [(7, limit, limit), (8, 1, 1)], [(7, limit, limit), (7, 1, 1), (7, 1, 1)],
    [], [(7, 0, 1)], [(7, 2, 1)], [(7, 2, 2), (8, 1, 1)],
    [(7, 2, 2)], [(7, 3, 3)], [(7, 2, 1), (7, 1, 2)],
    [(7, limit, limit), (7, 1, 1)], [(7, limit, limit-1)],
    [(7, 1, limit), (7, 1, 1)], [(7, 1, 1), (7, limit, 0)],
]


def replay(key, context, one, two, rows):
    tail = e.tail_inputs(rng, 0)
    tail.update(account=q.account, clock=struct.pack("<III", *context), len=0, cap=1)
    # Feed the same 104 bytes to both lookups. Use the first interpreter's
    # post-state, including its untouched fields, at the continuation.
    e.value_bytes = lambda i, a, f: two
    case = dict(store="ring", layout=(1, 0), keys=[key] if two else [],
                w48=[0], w56=[0], lookup=key, tag=418, word=0, rows=rows)
    route, _, _, _, diagnostics, calls = e.interpret(m, case, rng, tail)
    assert (route, calls) == (("accumulate", "next") if two else ("missing", "-"))
    if two:
        post = m.memory.bytes_at(e.RING + 8, 104)
        buf = io.StringIO()
        with contextlib.redirect_stdout(buf):
            q.emit(key, context, one, post)
        fields = buf.getvalue().split()
        fields[4] = two.hex()
    else:
        fields = [key, q.account.hex(), tail["clock"].hex(), one.hex(), "-", 0,
                  1, 1, "-", "-", "a5"*192]
    print(*fields, ",".join(map(hex, diagnostics)) or "-", *(struct.pack("<QQQ", *row).hex() for row in rows))


for i, (key, context, one, two) in enumerate(q.cases()):
    if i % 17 == 16:
        replay(key, context, one, None, batches[5])
    if i % 17 != 0:
        continue
    for goal, start, fixed, count in [(1000, 997, 0, 0), (limit, limit-3, limit-2, 0),
                                      (1000, 997, 12, 3)]:
        raw = bytearray(two)
        struct.pack_into("<Q", raw, 8, goal)
        struct.pack_into("<QQQ", raw, 48, start, fixed, count)
        for rows in batches:
            for trigger in [one, None]:
                replay(key, context, trigger, bytes(raw), rows)
