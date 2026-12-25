"""control.py BUILD: the Aqav2TokenInfo byte-string visit_seq in BUILD, its size, and which starts of starts.txt it matches."""
from pathlib import Path
import sys

from target import HERE, Target, base

ROLE = "<<Aqav2TokenInfo as Deserialize>::__Visitor as Visitor>::visit_seq::<SeqDeserializer<Copied<Iter<u8>>, Error>>"


def main():
    target = Target()
    starts = [int(x, 16) for x in (HERE / "starts.txt").read_text().split()]
    for m in base.extract(Path(sys.argv[1])):
        if m["role"] == ROLE:
            size = len(m["body"]) // 2
            hits = [f"{s:#x}" for s in starts if target.fdes[s] - s == size and base.match(m, target.code(s), s, target.image)]
            print(m["role"], size, "target", target.fdes[starts[0]] - starts[0], "matches", " ".join(hits) or "none")


if __name__ == "__main__":
    main()
