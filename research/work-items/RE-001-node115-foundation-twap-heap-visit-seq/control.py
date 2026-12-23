"""control.py BUILD: every BinaryHeap byte-string reader in BUILD, its size, and whether it matches a start of starts.txt."""
from pathlib import Path
import sys

from target import HERE, Target, base


def main():
    target = Target()
    starts = [int(x, 16) for x in (HERE / "starts.txt").read_text().split()]
    for m in base.extract(Path(sys.argv[1])):
        if m["role"].startswith("<<BinaryHeap<_> as Deserialize>::SeqVisitor<") and "::visit_seq::<SeqDeserializer<Copied<Iter<u8>>" in m["role"]:
            size = len(m["body"]) // 2
            hits = [f"{s:#x}" for s in starts if target.fdes[s] - s == size and base.match(m, target.code(s), s, target.image)]
            print(m["role"], size, "matches", " ".join(hits) or "none")


if __name__ == "__main__":
    main()
