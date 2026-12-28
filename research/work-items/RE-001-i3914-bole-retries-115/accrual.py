"""RE-001 #3914. Link the rebuilt #115 retry and interest bodies in fixture memory."""
from collections import Counter
from hashlib import sha256
from itertools import product
import json
import struct
import sys

from accounting import Accounting, HERE, INPUT, MAP, MAX, POOL, SCALE, SHA, cpu, require, sequence
from compare import read

ACCRUE = 0x36A0200
DAY = (2024 << 13) | (1 << 4) | 6  # Jan 1 2024, Monday
START = (DAY, 100, 0)
YEAR = DAY + 365 * 16, 21700, 0  # 365 days and six hours later
CURVE = SCALE // 20, SCALE, SCALE // 5, SCALE // 2


def interest(image):
    packet = HERE.parent / "RE-010-node115-exchange-accrue"
    bindings = json.loads((packet / "bindings.json").read_text())
    require(bindings["target_sha256"] == SHA, "interest digest")
    record, = bindings["records"]
    body = bytearray.fromhex((packet / "rebuilt.hex").read_text())
    require(sha256(body).hexdigest() == record["source_body_sha256"], "interest object")
    require(len(body) == 1709 and image.exact_fde(ACCRUE) == (ACCRUE, ACCRUE + len(body)), "extent")
    require(len(record["bindings"]) == 17, "interest fields")
    for reloc, binding in zip(record["relocations"], record["bindings"], strict=True):
        offset = binding["offset"]
        slot = int(binding["address"], 16)
        kind = 2 if slot == 0x6487460 else 9
        require(reloc == dict(offset=offset, width=4, addend=-4, kind=kind), "interest field")
        if kind == 9:
            require(image.relative()[slot] == int(binding["slot_value"], 16), "interest GOT")
        require(body[offset:offset + 4] == bytes(4), "unlinked operand")
        struct.pack_into("<i", body, offset, slot - (ACCRUE + offset + 4))
    require(body == read(image, ACCRUE, len(body)), "linked interest")
    return body


class Timed(Accounting):
    accrued = None

    def link(self, image):
        super().link(image)
        self.accrued = interest(image)

    def read_code(self, va, count):
        if self.accrued and ACCRUE <= va < ACCRUE + len(self.accrued):
            return self.accrued[va - ACCRUE:va - ACCRUE + count]
        return super().read_code(va, count)

    def step(self, row):
        if row.va == ACCRUE:
            r, m = self.regs, self.memory
            self.entries.append((m.bytes_at(r[cpu.RDI], 176), m.bytes_at(r[cpu.RSI], 12), r[cpu.RDX]))
        return super().step(row)

    def timed(self, op, amount, cash, bound, rate, now):
        self.entries = []

        def prepare(m):
            m.put_bytes(INPUT + 56, struct.pack("<3I", *now))
            m.put_bytes(POOL + 8 + 0xA0, struct.pack("<3I", *START))
            m.put_bytes(POOL + 8 + 0x80, struct.pack("<4Q", *CURVE))
            m.write(MAP + 32, 8, rate)

        result = self.trial(op, amount, 100, 200, cash, SCALE, bound, 3000, 1000, SCALE // 2,
                            prepare=prepare)
        return result, self.entries


def cases():
    for op, amount, now in product(range(4), (None, 0, 1, 99, 100, 101), (
            START, (DAY, 99, 999999999), (DAY, 100, 1), (DAY, 100, 1000000),
            (DAY + 182 * 16, 100, 0), (YEAR[0], 21699, 999999999), YEAR,
            (YEAR[0], 21700, 1000000))):
        for rate in (0, SCALE // 4, SCALE, SCALE + 1, MAX):
            yield op, amount, 1000, 100, rate, now
    for cash, op in product((MAX - 95, MAX, 100), (1, 2)):
        yield op, None, cash, 100, SCALE // 4, YEAR


def replay(image):
    target, built = Timed(image), Timed(image, True)
    counts, tags = Counter(), Counter()
    lines = ["op amount cash bound rate now tag calls moved,carried,shares,total,cash,fees,pending "
             "borrow_index supply_index clock"]
    for i, args in enumerate(cases()):
        result, entries = target.timed(*args)
        require(built.timed(*args) == (result, entries), f"linked mismatch {i} {args}")
        tag, _, projection, _, _, _, calls, state = result
        tags[tag] += 1
        counts["entries"] += len(entries)
        counts["helpers"] += len(calls)
        counts["multiple"] += len(entries) > 1
        for record, clock, rate in entries:
            require(clock == struct.pack("<3I", *args[-1]) and rate == args[-2], "clock or rate")
            require(record[160:172] == struct.pack("<3I", *START), "stale attempt")
        fields = ["-", "-", "-"]
        if state:
            data = state[0]
            clock = struct.unpack_from("<3I", data, 160)
            fields = [struct.unpack_from("<Q", data, j)[0] for j in (88, 120)] + [sequence(clock)]
            counts["published clock"] += clock != START
            counts["retained old"] += args[-1] != START and clock == START
        lines.append(" ".join(map(str, (*args[:-1], sequence(args[-1]), tag, len(entries),
                                        sequence(projection), *fields))))
    print("cases", len(lines) - 1, "tags", sorted(tags.items()), dict(counts))
    require(tags == {1: 722, 2: 160, 3: 84} and counts["entries"] == 767, "coverage")
    # Keep the same slot and compare only returned data, ignoring entry traces.
    for name, at, old, new in (("fee source", 0x1043, 0x20, 0x28),
                               ("exclusive year", 0x43C, 0x87, 0x83)):
        altered = Timed(image, True)
        body = altered.probe.blob if name == "fee source" else altered.accrued
        require(body[at] == old, "control byte")
        body[at] = new
        changed = 0
        for args in cases():
            if args[-1] == YEAR:
                a, _ = target.timed(*args)
                b, _ = altered.timed(*args)
                changed += (a[:2], a[-1]) != (b[:2], b[-1])
        require(changed > 0, "undetected clock control")
        print(name, "returned results changed at year limit", changed)
    return "\n".join(lines) + "\n"


if __name__ == "__main__":
    print("node #115", SHA)
    text = replay(cpu.load_image(expected=SHA))
    path = HERE / "accrual.txt"
    if sys.argv[1:] == ["--write"]:
        path.write_text(text)
    require(path.read_text() == text, "timed retry vectors")
