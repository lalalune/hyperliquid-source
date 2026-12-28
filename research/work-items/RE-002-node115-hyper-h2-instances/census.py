#!/usr/bin/env python3
"""Compare rebuilt hyper, h2, tokio and helper instances with node #115 FDEs.

census.py --generate BUILD_DIR...   write bodies.bin and census.json
census.py                           verify the committed packet

The comparison is match.py of RE-002-i3929-p01-hyper-fork-client: complete FDE equal outside
relocation fields, every field decoded from the target, compiler-private data compared at the
decoded address. This adapter adds one thing that matcher lacks. A switch jump table holds
R_X86_64_PC32 entries (label - table); each target entry must decode to the same label offset
inside the matched FDE. A table entry that decodes to anything else still refuses the window.
"""
import argparse
import importlib.util
import json
import struct
from pathlib import Path

HERE = Path(__file__).resolve().parent
CONF = json.loads((HERE / "packet.json").read_text(encoding="utf-8"))
WINDOW_PREFIX = CONF["window_prefix"]
_spec = importlib.util.spec_from_file_location("p01_match", HERE.parent / CONF["matcher"])
match = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(match)


class Follow(match.Follow):
    """match.Follow plus switch jump tables."""

    def field(self, o, body, start, rel, stops):
        self.start = start
        self.code = next((i for i in o.funcs if o.rels(i) and rel in o.rels(i) and o.body(i) == body), None)
        return super().field(o, body, start, rel, stops)

    def content(self, o, sec, start, size, dest, depth):
        rows = [r for r in o.rels(sec) if start <= r[0] < start + size]
        if rows and self.code is not None and all(r[1] == 2 and o.syms[r[3]][1] == self.code for r in rows):
            return self.jump_table(o, rows, start, size, dest)
        return super().content(o, sec, start, size, dest, depth)

    def jump_table(self, o, rows, start, size, dest):
        if size % 4 or [r[0] - start for r in rows] != list(range(0, size, 4)):
            return "data-differs"
        have = self.t.read(dest, size)
        if have is None:
            return "data-differs"
        for off, _, add, sym in rows:
            at = off - start
            if struct.unpack_from("<i", have, at)[0] != self.start + o.syms[sym][2] + add - (dest + at):
                return "data-differs"
        return "jump-table-equal"


match.Follow = Follow


def build_delta(records, bodies_sha, census_sha):
    return match.build_delta(CONF, HERE.relative_to(match.ROOT).as_posix(), records, bodies_sha, census_sha)


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--generate", type=Path, nargs="+")
    args = ap.parse_args()
    if args.generate:
        match.generate(args.generate, HERE)
    else:
        match.report(match.verify(HERE))


if __name__ == "__main__":
    main()
