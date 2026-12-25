"""Blindly predict both stores from compiler symbols, disjoint functions and local linked order."""
from pathlib import Path
import json
import struct
import sys

sys.dont_write_bytecode = True
ROOT = Path("research/work-items")
HERE = Path(__file__).resolve().parent
BASE = ROOT / "RE-009-i3910-writer-reference"
LINES = ROOT / "RE-009-i3910-archive-lines"
sys.path.insert(0, str(ROOT / "RE-009-i3910-index-reference"))
from replay import SHA, SAME, check_link, digest, refs, require, score, verify
from blind import Blind, only, stripped

STARTS = ("0x57c49f0", "0x57c5120")
HELPERS = ("0x57d00b0", "0x58287c0")


def previous():
    data = (BASE / "records.json").read_bytes()
    require(digest(data) == "869d68058c7688222e6e4cd0e11b8b406f817157be54b6441825553353d3d1e6", "wrong baseline")
    rows = [r for r in json.loads(data) if r["start"] in STARTS]
    require(tuple(r["start"] for r in rows) == STARTS, "prior coverage")
    return rows


def translations(pairs):
    """Constrain the two linked calls to a common address translation, never a sort by target operands."""
    require(len(pairs) == 2 and pairs[0][0] != pairs[1][0], "collapsed trackers")
    return only(set.intersection(*({a-local for a in candidates} for local, candidates in pairs)))


class Writer(Blind):
    def __init__(self, target, rows, info):
        super().__init__(target, rows)
        self.local = {}
        for r, link in zip(rows, info, strict=True):
            for f, rel in zip(r["fields"], link["fields"], strict=True):
                if f["compiled"].get("size") == 1438:
                    symbol = f["compiled"]["function"]
                    expected = "5entryy" if r["start"] == int(STARTS[0], 16) else "7archive5Place"
                    require(expected in symbol and "14or_insert_with" in symbol and
                            refs.plain(rel["object_symbol"]) == symbol, "tracker type")
                    self.local[r["start"]] = (rel["function"][0], self.code(f["compiled"]))
        self.translation = translations(list(self.local.values()))
        self.lines = self.typed_lines()

    def typed_lines(self):
        """Use only unplaced function bytes and field offsets to find the two LineWriter bodies."""
        rows = json.loads((LINES/"records.json").read_text())
        raw = (LINES/"bodies.bin").read_bytes()
        result = {}
        for row in rows["records"]:
            n = row["comparison"]["bytes"]
            if n not in (819, 712) or n in result:
                continue
            off = row["source_offset"]
            body = raw[off:off+n]
            require(len(body) == n and digest(body) == row["source_body_sha256"], "line compiler input")
            offsets = [r["offset"] for r in row["relocations"]]
            require(all(r["width"] == 4 for r in row["relocations"]) and
                    all(body[x:x+4] == bytes(4) for x in offsets), "line field")
            result[n] = only(self.code(dict(size=n, fields=offsets, sha256=digest(body))))
        return result

    def resolve(self, start, f):
        c = f["compiled"]
        if "function" not in c:
            return super().resolve(start, f)
        size = c["size"]
        possible = self.code(c)
        require(not f["delta"] and f["kind"] in (4, 9), "unexpected function operand")
        if size == 1438:
            rule, addr = "linked-order", self.local[start][0]+self.translation
        elif size == 477:
            key = "11JournalHashuRy" in c["function"]
            require(key != ("5Place" in c["function"]), "journal type")
            line = self.lines[819 if key else 712]
            addr = only(a for a in possible if self.edge(a, 317) == line)
            rule = "line"
        elif size in (48, 406):
            off1, off2 = (0x127, 0x6d) if size == 48 else (0xae, 0x3e)
            addr = only((self.edge(0x57c4710, off1), self.edge(0x57c4870, off2)))
            rule = "key"
        elif size == 206:
            addr = only((self.edge(0x5828a30, 0x311), self.edge(0x57c6530, 0x74c),
                         self.edge(0x57d0b70, 0x47)))
            rule = "io"
        elif size == 405:
            addr = only(self.edge(0x4d6d890, off) for off in (0x1b6, 0x1fb, 0x2dc))
            rule = "integer"
        elif size == 373:
            addr = only((self.edge(0x5828a30, 0x46b), self.edge(0x5a64aa0, 0x499a)))
            rule = "submit"
        else:
            return super().resolve(start, f)
        require(addr in possible and f["kind"] == 4, "typed function or branch")
        return rule, addr, len(possible)


def place(target, rows, links, body):
    """Input from the compiler. The target's two whole FDEs are overwritten before searching."""
    view = Writer(target, rows, links)
    placed, choices = bytearray(), []
    for r, link in zip(rows, links, strict=True):
        a, n = r["start"], r["size"]
        function = bytearray(body[link["offset"]:link["offset"]+n])
        require(digest(function) == r["sha256"], "compiler bytes")
        values = []
        for f in r["fields"]:
            offset = f["offset"]
            require(function[offset:offset+4] == bytes(4), "nonzero RELA")
            rule, address, count = view.resolve(a, f)
            struct.pack_into("<i", function, offset, address-a-offset-4)
            values.append([hex(offset), rule, count, hex(address)])
        choices.append(dict(start=hex(a), offset=len(placed), size=n, values=values, sha256=digest(function)))
        placed.extend(function)
    return dict(translation=hex(view.translation), rows=choices), bytes(placed)
