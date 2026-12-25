#!/usr/bin/env python3
"""Rebuild the harness once and report, for each of the three element spellings, whether its fold equals 0x3d3a240."""
import sys
from pathlib import Path

PACKET = Path(__file__).resolve().parent
sys.path.insert(0, str(PACKET))
import verify


def main():
    target, built = verify.Target(), verify.build()
    for form, text in (("v_to_vec", "h.to_vec()"), ("v_from", "Vec::from(h)"), ("v_into", "h.into()")):
        for name in sorted(n for n in built if form in n and "IntoIter" in n and "fold" in n):
            body, rels = built[name]
            ok = verify.equal(target, 0x3d3a240, body, rels)
            print("form %s: fold %d bytes, %s 0x3d3a240" % (text, len(body), "matches" if ok else "differs from"))


if __name__ == "__main__":
    main()
