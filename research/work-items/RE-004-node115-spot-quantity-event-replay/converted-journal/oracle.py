"""Join two static #115 interpreters at the 120-byte converter return."""
import hashlib
import importlib.util
from pathlib import Path
import random
import sys


def load(name, path):
    spec = importlib.util.spec_from_file_location(name, path / "verify.py")
    module = importlib.util.module_from_spec(spec)
    sys.modules[name] = module
    spec.loader.exec_module(module)
    return module


parent = Path(__file__).resolve().parents[1]
e = load("event", parent)
v = load("view", parent.parent / "RE-004-node115-spot-twap-view-units")
image = e.x.load_image()
assert hashlib.sha256(image.blob).hexdigest() == e.TARGET == v.TARGET
e.static_checks(image)
v.static_checks(image)
view = v.machine_for(image)
event = e.machine(image)
rng = random.Random(3908)
for i, case in enumerate(v.edge_cases()):
    if (case.kind, case.pair, case.base, case.quote, case.base_sz,
            case.quote_wei, case.lk_tag) != (1, 7, 3, 4, 2, 8, 2):
        continue
    (result, output), _ = v.interpret(view, case)
    assert result == "ok"
    value = view.memory.bytes_at(v.STATE, 104)
    ev = e.make_case(rng, "ring")
    ev.update(keys=[i], lookup=i, layout=(1, 0), w48=[case.extra_a],
              w56=[case.extra_b], tag=200 if i % 2 else 201, word=1 << 63)
    tail = e.tail_inputs(rng, i)
    tail.update(output=output[:120], cap=i % 2, len=0)
    route = e.interpret(event, ev, rng, tail)
    assert route[0] == "convert"
    record = event.memory.bytes_at(e.VECBUF if tail["cap"] else e.GROWN, 712)
    # Preserve sentinel bytes at both String descriptors and every inactive byte.
    active = bytearray([165] * 712)
    for start, end in [(0, 24 if case.price else 16), (56, 57), (64, 127), (152, 192)]:
        active[start:end] = record[start:end]
    print(i, value.hex(), tail["clock"].hex(), tail["account"].hex(), active.hex(), route[5])
