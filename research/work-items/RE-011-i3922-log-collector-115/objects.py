"""Resolve the separately emitted collector and its typed helpers by compiler symbols."""
from pathlib import Path
import sys

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.path.insert(0, str(ROOT / "tools"))
import unwind_compare_115 as uw


class Unit:
    def __init__(self, paths):
        self.functions = {}
        self.data = {}
        for file in sorted(paths):
            obj = uw.Object(file.read_bytes())
            for names, sec, offset, size in obj.functions():
                for name in names:
                    self.functions.setdefault(name, []).append((obj, sec, offset, size))
            for index, (n, _, sec, offset, size) in enumerate(obj.syms):
                if sec and obj.text(n):
                    self.data.setdefault(obj.text(n), []).append((obj, index))

    def entry(self):
        name, = [name for name in self.functions if "9collector7collect17h" in name]
        return self.one(name)

    def one(self, name):
        item, = self.functions[name]
        return item

    def static(self, obj, idx):
        if not obj.syms[idx][2]:
            (obj, idx), = self.data[obj.symbol(idx)]
        _, _, sec, offset, _ = obj.syms[idx]
        uw.require(sec != 0 and offset >= 0, "static symbol")
        return obj, sec, offset


def parts(item):
    obj, sec, offset, size = item
    body, fields = obj.body(sec, offset, size)
    links = {pos - offset: (kind, obj.symbol(index), add)
             for pos, (kind, index, add) in obj.relocations(sec).items() if offset <= pos < offset + size}
    uw.require(tuple((i, 4) for i in sorted(links)) == fields, "non-PC32 field")
    uw.require(all(body[p:p+4] == bytes(4) for p in links), "unplaced bytes")
    return body, links


def frame(item):
    obj, sec, offset, _ = item
    return obj.frame(sec, offset)
