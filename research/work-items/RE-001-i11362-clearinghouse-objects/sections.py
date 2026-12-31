# SPDX-License-Identifier: MIT
"""Collect complete post-ThinLTO functions reachable by local PLT32 references."""

from collections import Counter, defaultdict, deque
import json
from pathlib import Path
import re
import struct
import subprocess
import sys

from build import ROOT, check, sha

sys.path.insert(0, str(ROOT / "tools"))
from unwind_compare_115 import Object  # noqa: E402

ROOT_SYMBOL = "<alloc::vec::Vec<exchange_clone::oracle_hip3::Clearinghouse> as core::clone::Clone>::clone"
RESUME = "_Unwind_Resume"


def names(symbols):
    symbols = sorted(set(symbols))
    text = "".join(re.sub(r"\.llvm\.\d+$", "", name) + "\n" for name in symbols)
    lines = subprocess.check_output(["c++filt", "-s", "rust"], input=text.encode()).decode().splitlines()
    return {key: re.sub(r"\[[0-9a-f]{8,16}\]", "", line)
            for key, line in zip(symbols, lines, strict=True)}


def encode(data):
    return (json.dumps(data, sort_keys=True, separators=(",", ":"), default=bytes.hex) + "\n").encode()


def trim(path):
    for root in ("library/", "hashbrown-0.15.2/", "indexmap-2.7.1/"):
        at = path.rfind(root)
        if at >= 0:
            return path[at:]
    raise ValueError("unrecognized location root")


class Units:
    def __init__(self, paths):
        self.locations = defaultdict(list)
        self.functions = defaultdict(list)
        for path in sorted(paths):
            unit = Object(path.read_bytes())
            for i, (name, kind, sec, _, n) in enumerate(unit.syms):
                if sec and name and kind == 1 and n:
                    self.locations[unit.text(name)].append((unit, i))
            for labels, section, start, size in unit.functions():
                for label in labels:
                    self.functions[label].append((unit, section, start, size))

        demangled = names(self.functions)
        parent, = [s for s in demangled if demangled[s] == ROOT_SYMBOL]
        self.selected = []
        edges = set()
        stack = deque([parent])
        while stack:
            symbol = stack.popleft()
            if symbol in self.selected:
                continue
            self.selected.append(symbol)
            (unit, section, _, _), = self.functions[symbol]
            for _, (kind, i, _) in sorted(unit.relocations(section).items()):
                if kind != 2:
                    label = unit.symbol(i)
                    edges.add(label)
                    if kind == 4 and label != RESUME:
                        stack.append(label)
        self.labels = names(set(self.selected) | edges)
        # Private copies can have distinct .llvm suffixes but the same
        # short demangled label. Preserve each definition separately by
        # its deterministic, first-seen position in the call traversal.
        counts = Counter(self.labels[s] for s in self.selected)
        for index, sym in enumerate(self.selected):
            if counts[self.labels[sym]] > 1:
                self.labels[sym] += f" @section-{index}"
        check(len({self.labels[s] for s in self.selected}) == len(self.selected), "ambiguous function names")

    def locate(self, obj, i, delta):
        name, _, sec, start, _ = obj.syms[i]
        if not sec:
            (obj, idx), = self.locations[obj.text(name)]
            _, _, sec, start, _ = obj.syms[idx]
        check(0 <= start + delta < len(obj.section(sec)), "data extent")
        return obj, sec, start + delta

    def data(self, obj, i, addend):
        owner, number, offset = self.locate(obj, i, addend + 4)
        raw, refs = owner.section(number), owner.relocations(number)
        if not refs:
            check(offset == 0 and (raw.startswith(b"assertion failed: ")
                                  or raw == b"Hash table capacity overflow"), "diagnostic text")
            return {"literal": raw.hex()}
        check(set(refs) == {0}, "data pointer")
        kind, sym, extra = refs[0]
        check(kind == 1, "absolute data pointer")
        unit, sec, start = self.locate(owner, sym, extra)
        value = unit.section(sec)[start:]
        if len(raw) == 24:
            check(offset == 0, "location address")
            size, line, col = struct.unpack_from("<QII", raw, 8)
            check(len(value) >= size, "short filename")
            return {"location": [trim(value[:size].decode()), line, col]}
        check(offset in (0, 16) and raw == bytes(32) and value == b"\xff" * 16, "empty table")
        return {"table": offset}

    def extract(self):
        code, records = bytearray(), []
        for symbol in self.selected:
            (obj, sec, start, size), = self.functions[symbol]
            check(start == 0 and len(obj.section(sec)) == size, "partial section")
            raw, spans = obj.body(sec, start, size)
            fields = []
            for off, (kind, i, add) in sorted(obj.relocations(sec).items()):
                check(kind in (2, 4, 9) and raw[off:off + 4] == bytes(4), "RELA field")
                data = self.data(obj, i, add) if kind == 2 else {"symbol": self.labels[obj.symbol(i)]}
                check(add == data.get("table", 0) - 4, "addend")
                fields.append(dict(offset=off, width=4, type=kind, addend=add, **data))
            check(spans == tuple((f["offset"], 4) for f in fields), "relocation set")
            frame = obj.frame(sec, start)
            check(frame and frame["range"] == size, "object frame")
            records.append(dict(symbol=self.labels[symbol], offset=len(code), length=size, sha256=sha(raw),
                                fields=fields, frame=frame))
            code.extend(raw)
        return bytes(code), records
