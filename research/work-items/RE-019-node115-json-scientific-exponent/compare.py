"""Compare the bounded number-tail model with the standard library JSON reader."""
import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[3] / "tools"))
import re19_json_number_tail_115 as tail

def _strict_object_pairs_268_0134(pairs):
    obj = {}
    for key, value in pairs:
        if key in obj:
            raise ValueError("duplicate JSON key: %r" % (key,))
        obj[key] = value
    return obj

env = {"table": [float(f"1e{i}") for i in range(309)], "scale": 1e308}
for resolved in (False, True):
    tag, bits, cursor, trace = tail.tail_model(b"1.25e-2]", 1, 1, 1, env, resolve_exponent=resolved)
    print("resolved=", resolved, "tag=", tag, f"payload=0x{bits:x}", "cursor=", cursor, "input=1.25e-2]")
count = 0
for coefficient in [0, 1, 2, 3, 15, 31, 99, 101, 1024]:
    for sign in ("", "-"):
        for fraction in ("", ".25", ".50"):
            for e in range(-12, 13):
                for marker in ("e", "E"):
                    raw = f"{sign}{coefficient}{fraction}{marker}{e:+d}"
                    data = (raw + ",").encode("ascii")
                    tag, bits, cursor, _ = tail.tail_model(
                        data, len(sign) + len(str(coefficient)), coefficient, not sign, env,
                        resolve_exponent=True
                    )
                    assert (tag, bits, cursor) == (0, tail.fbits(json.loads(raw, object_pairs_hook=_strict_object_pairs_268_0134)), len(data)-1), raw
                    count += 1
print(f"{count} ordinary exponent cases matched Python JSON by binary64 bits and delimiter cursor")
