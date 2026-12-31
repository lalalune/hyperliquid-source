# SPDX-License-Identifier: MIT
"""Follow #115's budget read, conversion and reply writer on named states."""
import argparse
import hashlib
import runpy
from pathlib import Path
import struct
import sys

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent / "RE-012-i11358-state-file-clocks"))
import clocks115 as c  # noqa: E402

o, x, mp = c.o, c.x, c.mp
TARGET = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
USERS = {"A": o.A, "B": o.B, "C": o.C, "D": o.D, "F": o.F, "G": o.G,
         "reserve": bytes([0xf0]) * 20, "missing": bytes([0x77]) * 20}


def need(ok, message):
    if not ok:
        raise ValueError(message)


def digest(data):
    return hashlib.sha256(data).hexdigest()


def initial():
    doc = mp.load((c.HERE / "clocks.rmp").read_bytes())
    locus = doc["exchange"]["locus"]
    perps = dict(locus["cls"][0]["user_states"]["user_to_state"])
    spot = dict(locus["scl"]["user_states"])
    b = o.hexed(o.B)
    perps[b].put("S", o.M(s=10_012, r=3))
    perps[b].put("r", 87)
    spot[b].put("S", o.M(s=1, r=25))
    dict(locus["ust"])[b].put("r", 116)
    spot[o.hexed(o.C)].put("S", o.M(s=25_000_050, r=98))
    spot[o.hexed(o.D)].put("S", o.M(s=(1 << 53) + 199, r=2))
    spot[o.hexed(o.G)].put("S", o.M(s=(1 << 64) - 1, r=3))
    perps[o.hexed(o.A)].put("S", o.M(s=(1 << 63) + 1, r=7))
    perps[o.hexed(o.F)].put("S", o.M(s=9_100_000_123, r=819))
    second = mp.load(mp.dump(locus["cls"][0]))
    second_b = dict(second["user_states"]["user_to_state"])[b]
    second_b.put("r", 99)
    second_b.put("S", o.M(s=10_501, r=137))
    locus["cls"].append(second)
    return mp.dump(doc)


class Query(c.World):
    def step(self, row):
        # The guard release and elapsed-time logging do not calculate
        # payload words. Restore the saved output pointer as at 0x2a3c0db.
        if row.va == 0x2A3C0B8:
            self.budget = self.b(self.regs[x.RSP] + 0x50, 44)
            self.regs[13] = self.q(self.regs[x.RSP] + 0x30)
            return 0x2A3C45D
        return super().step(row)

    def limit(self, user):
        # In the timed reader's layout spot is still at +0x3f0. The
        # house vector is at +0x1330 and the usage map is at +0x14d8.
        large = self.zero(0x5600)
        self.memory.copy(large, self.S, 0x7C0)
        self.memory.copy(large + 0x1330, self.S + 0x7C0, 0x3900)
        service = self.zero(0xB20)
        self.words(service + 0xB00, large)
        frame = bytearray(0x120)
        frame[0xB0:0xC4] = user
        out = self.zero(32)
        struct.pack_into("<Q", frame, 0x30, out)
        saved, self.budget = list(self.regs), None
        self.stops = frozenset([0x2A3C484])
        try:
            self.run(0x2A3C03C, {14: service}, stack=struct.unpack("<35Q", frame[8:]))
        except c.Stop as stop:
            need(stop.args[0] in self.stops and self.budget, "missing payload")
        else:
            raise ValueError("missed result stores")
        finally:
            self.stops = frozenset()
            self.regs[:] = saved
        payload = self.b(out, 32)
        total, used, cap, excess = struct.unpack("<4Q", self.budget[:32])
        need(payload == struct.pack("<d3Q", float(total) / 100.0, used, cap, excess), "conversion")
        return total, struct.unpack("<d3Q", payload)


def replay():
    writer = HERE.parent / "RE-015-i3921-info-reply-bytes-115" / "verify.py"
    case = runpy.run_path(str(writer))["run_case"]
    image = x.load_image(expected=TARGET)
    raw = initial()
    w = Query(image, c.live.Loaded(image, raw))
    w.step_limit = 200_000_000
    need(w.file() == raw, "initial writer")
    rows = []
    for tick in (0, 100, 120):
        if tick:
            ms = o.T0 + tick
            w.begin(ms * 1_000_000)
            w.words(w.S, 0)
            reply = w.admit(o.B, ms, '{"type":"noop"}', sender=o.E)
            need(reply[0] == 14, "noop")
            w.words(w.S, 0)
        for name, user in USERS.items():
            total, args = w.limit(user)
            index, status, _, header, body = case(image, "userRateLimit", args)
            need((index, status, header) == (22, 200, "application/json"), "writer")
            rows.append("\t".join(map(str, (tick, name, total, *args[1:], body.decode()))))
    need({0x2A3C067, 0x2B91990, 0x2A8A600, 0x2A8B0A0, 0x2B91A56, 0x2B91D0E,
          0x2A3C0A7, 0x2A3C480, 0x54848E0} <= w.seen, "budget read")
    return ("\n".join(rows) + "\n").encode()


if __name__ == "__main__":
    argparse.ArgumentParser(description=__doc__).parse_args()
    actual = replay()
    need(actual == (HERE / "budgets.tsv").read_bytes(), "budget observations")
    print("Linux x86-64 node #115", TARGET)
    print("input", digest(initial()))
    print(len(actual.splitlines()), "userRateLimit replies", digest(actual))
