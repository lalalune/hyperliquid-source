"""Report all additional loop variants without reopening the held rows."""
import sys
from pathlib import Path

from extract import EXTERNAL, sha, u, require
from forecast import redacted

v = redacted(0)
for name in ("shared", "iter", "ref", "index"):
    for size in ("large", "small"):
        path = Path(sys.argv[1])/f"{name}-{size}.o"
        raw = path.read_bytes()
        obj = u.Object(raw)
        print(path.name, sha(raw))
        for sym, _, sec, _, _ in obj.syms:
            key = obj.text(sym)
            if key not in ("misc", "staking"):
                continue
            body = obj.section(sec)
            native = v.code(EXTERNAL[key])
            mask = [(k, 4) for k in obj.relocations(sec)]
            require(not u.same_code(body, mask, native), "unexpected complete match")
            first = next((k for k,(x,y) in enumerate(zip(body,native)) if x != y and
                          all(not p <= k < p+w for p,w in mask)), None)
            print(" ", key, len(body), "/", len(native), "first nonfield difference", first)
