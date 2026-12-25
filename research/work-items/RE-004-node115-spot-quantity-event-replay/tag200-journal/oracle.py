"""Read exits from the #115 event interpreter with controlled Display results."""
import hashlib
from pathlib import Path
import random
import sys

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import verify as e

image = e.x.load_image()
assert hashlib.sha256(image.blob).hexdigest() == e.TARGET
e.static_checks(image)
machine = e.machine(image)
rng = random.Random(2003908)
for high in (0, 1 << 63, (1 << 64) - 64):
    for index in range(64):
        for ok in (True, False):
            case = e.make_case(rng, "ring")
            case.update(keys=[7], lookup=7, layout=(1, 0), w48=[0], w56=[0],
                        tag=200, word=high + index)
            tail = e.tail_inputs(rng, index, fmt_ok=ok)
            exit_kind = e.interpret(machine, case, rng, tail)[0]
            print(high + index, int(ok), 7, exit_kind)
case["lookup"] = 9
case["word"] = 1 << 63
print(case["word"], 0, 9, e.interpret(machine, case, rng, tail)[0])
