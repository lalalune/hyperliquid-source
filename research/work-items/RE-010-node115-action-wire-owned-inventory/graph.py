"""Whole-image reference graph of node #115 for the action-wire inventory. Needs numpy."""
import bisect
import sys
from pathlib import Path

import numpy as np

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent / "RE-008-node115-consensus-owner-corrections"))
from image import Image  # noqa: E402

VTABLE_SPAN = 0x200


class Graph(Image):
    """Image plus callers: direct branches, GOT operands, address-taken code and vtables."""

    def __init__(self, raw):
        super().__init__(raw)
        starts = np.array(self.starts, dtype=np.int64)
        ends = np.array([self.fde[s] for s in self.starts], dtype=np.int64)
        base, off, size = self.sec[".text"]
        code = np.frombuffer(raw, dtype=np.uint8, count=size, offset=off)
        word = code.astype(np.uint32)
        rel32 = (word[:-3] | word[1:-2] << 8 | word[2:-1] << 16 | word[3:] << 24).astype(np.int32).astype(np.int64)
        count = len(rel32)
        site = base + np.arange(count, dtype=np.int64)
        target = site + 4 + rel32
        before = []
        for k in (1, 2, 3):
            column = np.zeros(count, np.uint8)
            column[k:] = code[:count - k]
            before.append(column)
        one, two, three = before
        is_code = np.isin(target, starts)
        branch = is_code & ((one == 0xe8) | (one == 0xe9) | ((two == 0x0f) & ((one & 0xf0) == 0x80)))
        rip = (one & 0xc7) == 5
        lea = rip & (two == 0x8d) & ((three & 0xf8) == 0x48)
        relro, _, relro_size = self.sec[".data.rel.ro"]
        got, _, got_size = self.sec[".got"]
        in_relro = (target >= relro) & (target < relro + relro_size)
        in_got = (target >= got) & (target < got + got_size) & (target & 7 == 0)
        self.callers_of, self.calls, self.data_users = {}, {}, {}
        ro, _, ro_size = self.sec[".rodata"]
        self.ro_users = {}
        in_ro = lea & (target >= ro) & (target < ro + ro_size)
        where = np.searchsorted(starts, site[in_ro], side="right") - 1
        good = (where >= 0) & (site[in_ro] < ends[np.maximum(where, 0)])
        for src, dst in set(zip(starts[where[good]].tolist(), target[in_ro][good].tolist())):
            self.ro_users.setdefault(src, set()).add(dst)
        for mask, table in ((branch | (lea & is_code), None), (rip & ~lea & in_got, "got"), (lea & in_relro, "data")):
            where = np.searchsorted(starts, site[mask], side="right") - 1
            good = (where >= 0) & (site[mask] < ends[np.maximum(where, 0)])
            for src, dst in set(zip(starts[where[good]].tolist(), target[mask][good].tolist())):
                if table == "data":
                    self.data_users.setdefault(dst, set()).add(src)
                    continue
                if table == "got":
                    dst = self.rel.get(dst)
                    if dst not in self.fde:
                        continue
                self.callers_of.setdefault(dst, set()).add(src)
                self.calls.setdefault(src, set()).add(dst)
        self.tables = sorted(self.data_users)
        for slot, dst in self.rel.items():
            if dst in self.fde and relro <= slot < relro + relro_size:
                i = bisect.bisect_right(self.tables, slot) - 1
                if i >= 0 and slot - self.tables[i] < VTABLE_SPAN:
                    self.callers_of.setdefault(dst, set()).update(self.data_users[self.tables[i]])
