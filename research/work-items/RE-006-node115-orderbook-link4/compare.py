#!/usr/bin/env python3
"Compare post-ThinLTO harness functions with #115: compare.py <deps dir> <symbol regex>:<start hex>:<end hex> ..."
import re
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
import census as C  # noqa: E402

D, T, _ = C.load_target()
fns = []
for p in sorted(Path(sys.argv[1]).glob("hl_re006_ob_bin-*.rcgu.o")):
    for syms, body, rels in C.object_functions(p.read_bytes()):
        fns += [(s, body, rels) for s in syms]
for arg in sys.argv[2:]:
    pat, s, e = arg.split(":")
    s, e = int(s, 16), int(e, 16)
    tgt = C.tbytes(D, T, s, e)
    for sym, body, rels in fns:
        if re.search(pat, sym):
            r = C.qualify(body, tgt, rels)
            tag = "no" if r is None else ("CAND %d" % len(r["non_relocation_difference_offsets"])
                                          if r["non_relocation_difference_offsets"] else "QUAL")
            print(hex(s), sym[-60:], len(body), e - s, tag, r and r.get("raw_equal_bytes"))
