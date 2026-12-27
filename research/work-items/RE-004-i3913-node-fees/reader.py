#!/usr/bin/env python3
"""RE-004 #3913. Feed spot and trial rows to the #115 userFees reader."""
import importlib.util
import struct
from pathlib import Path

HERE = Path(__file__).resolve().parent
spec = importlib.util.spec_from_file_location("reader115", HERE.parent / "RE-012-i11361-user-fees-state/verify.py")
v = importlib.util.module_from_spec(spec)
spec.loader.exec_module(v)


class Exchange(v.Exchange):
    def build(self):
        ex, user = super().build()
        spot = self.block(bytes(0x70))
        self.mem.put_bytes(spot + 0x58, v.R.addr(v.A))
        self.day_map(spot + 0x20, {v.DAY: (103, 1020)}, "deque")
        self.put(v.SPOT_USERS, struct.pack("<3Q", 1, spot, 1))
        self.day_map(ex + v.SPOT_TOTAL, {v.DAY: (2020, 35)}, "deque")
        self.put(v.SPOT_DOUBLE, bytes([self.case["double"]]))
        entry = self.mem.read(ex + v.USERS + 8, 8)
        self.mem.put_bytes(entry + 0x30, struct.pack("<8dI", *self.case["state"][1], *v.BASE_RATES,
                                                       v.U.naive_date(v.DAY + 14)))
        self.mem.write(entry + 0xc0, 4, v.U.naive_date(v.DAY - 93))
        cell = self.block(struct.pack("<7Q", 0, 0, 0, 0, 0, 0, 123456))
        self.mem.put_bytes(entry + 0xa0, struct.pack("<4Q", 1, cell, 0, 1))
        self.vec(0xb0, 0xb8, [bytes(0x49) + bytes([8]) + bytes(0xb6)])
        return ex, user


v.Exchange = Exchange
img = v.X.load_image()
v.static_checks(img)
for double in (False, True):
    case = dict(v.CASES[0][1], double=double, state=(v.A, (0.0004, 0.0001, 0.0006, 0.0002), 0.0, 1.0),
                vlm=(v.A, {v.DAY: (19, 7)}), total={v.DAY: 26})
    status, body, _, _ = v.run_case(img, case)
    v.R.need(status == 200, "reader failed")
    print(body.decode())
