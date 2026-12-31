"""Trace #115 response ownership across replay, archive and the slow channel."""
from collections import Counter
from hashlib import sha256
import json
from pathlib import Path
from struct import pack
import sys

HERE = Path(__file__).resolve().parent
BASE = HERE.parent / "RE-012-node115-gossip-replay-worker"
sys.path.insert(0, str(BASE))
from replay import Worker, WORKER, x, words, require

WRITER = 0x4FCB590
ARCHIVE_DROP = 0x5A50880
RESPONSE_DROP = 0x5B4DAE0
OUTCOME_DROP = 0x5B232A0
FREE = 0x635DE30
OUTER = x.HEAP_BASE + 0x10000
INNER = OUTER + 0x1000


class Writer(x.Machine):
    """Follow the three response moves inside the writer, with the report cell ready."""

    def project(self, header, height, freeze, time):
        stack = x.STACK_TOP - 0x1000
        lock = x.HEAP_BASE
        record = lock + 0x2000
        out = lock + 0x1000
        self.memory.reset()
        self.memory.statics[0x64F01D8] = 0
        self.regs[x.RSP] = stack
        self.regs[x.R14] = lock
        self.memory.write(lock + 0xb00, 8, record)
        self.memory.write(record + 0x18, 8, 11)
        self.memory.write(record + 0x28, 8, height)
        self.memory.put_bytes(record + 0x60, time)
        self.memory.put_bytes(record + 0x1c58, words(int(freeze is not None), freeze or 0))
        self.memory.write(record + 0x39d8, 8, 83)
        self.memory.write(stack + 0xa8, 8, out)
        self.memory.put_bytes(stack + 0xc8, header)
        # Skip receipt cleanup, lock release and profiling. The previous writer
        # analysis identifies the stack slots through each of these intervals.
        for start, stop in ((0x20a, 0x226), (0x2dd, 0x3da), (0x5f0, 0x62a)):
            pc = WRITER + start
            while pc != WRITER + stop:
                require(WRITER + start <= pc < WRITER + stop, "writer branch")
                row = x.decode(self.read_code, pc)
                pc = self.step(row)
        data = self.memory.bytes_at(out, 80)
        require(data[:24] == header, "writer response header")
        require(data[24:33] == words(height) + bytes([freeze == height]), "worker height and pause")
        require(data[40:77] == words(11, height, 83) + time + bytes([freeze == height]), "writer status")
        return data


class Trace(Worker):
    def __init__(self, image, patches=None):
        super().__init__(image, patches)
        self.writer = Writer(image, patches)
        self.real = self.real | {ARCHIVE_DROP, RESPONSE_DROP}
        self.calls[OUTCOME_DROP] = self.outcome
        self.slots[FREE] = self.release
        self.slots[0x5A8D060] = self.last_attachment
        # Decrement the synthetic attachment's reference count as in the worker.
        pc = ARCHIVE_DROP + 0x55
        inner = x.decode(self.read_code, pc + 1)
        require(self.read_code(pc, 1) == b"\xf0" and inner.op == "dec", "attachment release")
        self.cache[pc] = x.Insn(pc, inner.size + 1, "atomic", inner)

    def apply(self, m):
        out, desc = m.regs[x.RDI], m.regs[x.RDX]
        require(self.block(self.r(desc + 24, 8)) == self.row["block"], "apply descriptor")
        self.mark("A")
        self.height += 1
        cap, length = self.shape
        freeze = self.height if self.pause else (self.height + 1 if length else None)
        time = pack("<III", self.date, 600, 123)
        data = self.writer.project(words(cap, OUTER, length), self.height, freeze, time)
        self.status = data[40:]
        self.put_data(out, data)
        # Two nested outcomes per live response row, at distinct addresses.
        for i in range(length):
            self.put_data(OUTER + 56*i, bytes(32) + words(3, INNER + 0x100*i, 2))
        self.events = []

    def timing(self, m):
        require(self.data(m.regs[x.RSI], 40) == self.status and m.regs[x.RDX] == 1, "timing handoff")
        super().timing(m)

    def archive(self, m):
        super().archive(m)
        if self.row["archive"] == 0:
            cap, length = self.shape
            require(self.data(m.regs[x.RDX] + 96, 24) == words(cap, OUTER, length), "archive owner")

    def step(self, row):
        if row.va == ARCHIVE_DROP:
            require(self.row["trace"].endswith("RT"), "archive released before timing")
            self.mark("D")
        elif row.va == RESPONSE_DROP:
            cap, length = self.shape
            require(self.data(self.regs[x.RDI], 24) == words(cap, OUTER, length), "vector identity")
            caller = self.r(self.regs[x.RSP], 8)
            full = self.row["archive"] == 0
            require(caller == (ARCHIVE_DROP + 0x9f if full else WORKER + 0x17f8), "release owner")
            self.events.append("archive" if full else "local")
        elif row.va == WORKER + 0x1819:
            # Before even deciding whether the slow channel should receive the block.
            cap, length = self.shape
            owner = "archive" if self.row["archive"] == 0 else "local"
            expected = [owner]
            for i in range(length):
                expected.extend([["drop", i, 0], ["drop", i, 1], ["inner", i, 192]])
            if cap:
                expected.append(["outer", cap * 56])
            require(self.events == expected, "release sequence")
            self.row["release"] = self.events
            self.mark("F")
        return super().step(row)

    def last_attachment(self, m):
        owner = self.r(m.regs[x.RDI], 8)
        require(self.r(owner, 8) == 0, "attachment count")

    def outcome(self, m):
        i, offset = divmod(m.regs[x.RDI] - INNER, 0x100)
        require(offset in (0, 64), "outcome stride")
        self.events.append(["drop", i, offset // 64])

    def release(self, m):
        ptr, size, flags = (m.regs[i] for i in (x.RDI, x.RSI, x.RDX))
        if ptr == OUTER:
            require(flags == 0, "outer flags")
            self.events.append(["outer", size])
        elif INNER <= ptr < INNER + 0x400:
            require(flags == 0 and (ptr - INNER) % 0x100 == 0, "inner address")
            self.events.append(["inner", (ptr - INNER) // 0x100, size])


def measure(image, patches=None):
    worker = Trace(image, patches)
    cases = []
    for cap, length in ((0, 0), (3, 0), (1, 1), (3, 2)):
        worker.shape = cap, length
        for full in (False, True):
            for height in (10, 11):
                for closed in (False, True):
                    for pause in (False, True):
                        row, = worker.case(19, [[0, 19, 19, [1, 0, 1]]], height - 1,
                                           full, closed, 0, pause)
                        tag = 0 if full else 1 if height == 11 else 2
                        require(row["archive"] == tag, "tag")
                        require("release" in row and row["trace"].endswith(
                            "RTDF" + ("" if closed else "S") + "K" + ("W" if pause else "")),
                            "handoff order")
                        cases.append([cap, length, tag, height, closed, pause, row["trace"], row["release"]])
    fdes = {}
    for start in (WRITER, WORKER, ARCHIVE_DROP, RESPONSE_DROP):
        _, end = image.exact_fde(start)
        fdes[hex(start)] = dict(size=end-start, sha256=sha256(worker.read_code(start, end-start)).hexdigest())
    return dict(target=x.SHA256, fdes=fdes, cases=cases)


if __name__ == "__main__":
    result = measure(x.load_image())
    cases = result.pop("cases")
    for name, text in (("records.json", json.dumps(result, indent=2, sort_keys=True) + "\n"),
                       ("cases.jsonl", "".join(json.dumps(c, separators=(",", ":"), sort_keys=True) + "\n" for c in cases))):
        if sys.argv[1:] == ["--write"]:
            (HERE / name).write_text(text)
        require((HERE / name).read_text() == text, name)
    print("RE-012 #3927 node #115", result["target"])
    print("Cases", len(cases), "release sites", dict(Counter(row[-1][0] for row in cases)))
    print("Outcome releases", sum(2 * row[1] for row in cases))
