#!/usr/bin/env python3
"""Run node #115's consensus event loop 0x2af77f0 with a virtual clock around stand-ins for the
event handler and the sleeps: which timers it makes, which event each of them gives the handler,
and which of the handler's messages it sends on."""
import argparse
import importlib.util
import struct
from pathlib import Path

HERE = Path(__file__).resolve().parent


def load(name, packet):
    spec = importlib.util.spec_from_file_location(name, HERE.parent / packet / "verify.py")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


va = load("validators_115", "RE-008-node115-consensus-validator-history-trace")
ev, x, ms = va.ev, va.x, va.ms
require, NICHE, KEYS, STATE = va.require, va.NICHE, va.KEYS, va.STATE

LOOP, SELECT, INTERVAL, FILTER, HANDLER = 0x2AF77F0, 0x2CDCA20, 0x2CF08B0, 0x2317B10, 0x2E098E0
IS_PROPOSER, PROPOSE, OBSERVE, STATUS = 0x2E1B5A0, 0x2E13EA0, 0x2E19800, 0x2E11B00
FUTURE, TASK, SLEEPS, CHANNEL, SLOTS = (ms.OBJ + 0x30000 + 0x4000 * i for i in range(5))
MESSAGE = 0x178
CHANNEL_ARMS = {0x2CDCBB0: 0, 0x2CDCD0B: 1, 0x2CDCC35: 2, 0x2CDCC7E: 3, 0x2CDCBE9: 4}
ARM_PENDING, ARM_NEXT = 0x2CDCCE8, 0x2CDCB63
PRIMARY, LEADER = 3_900_000_000, 1_100_000_000      # as in the state (+0xa88, +0xaa8)
SECOND = 10 ** 9


class Machine(ev.Machine):
    def step(self, row):
        loop = self.loop
        if row.va == 0x2CDCA42:                      # tokio's budget check in thread-local storage
            self.regs[15] = 0
            return 0x2CDCACC
        if row.va == 0x2AF860F:                      # `lock xadd` on the channel's tail, not modelled
            at = self.regs[14] + 0x88
            self.regs[13] = self.memory.read(at, 8)
            self.memory.write(at, 8, self.regs[13] + 1)
            return 0x2AF861E
        if row.va in CHANNEL_ARMS:                   # the receivers are empty unless a test fills one
            arm = CHANNEL_ARMS[row.va]
            if loop.ready == arm:
                return loop.receive(self, arm)
            self.regs[15] = 1
            return ARM_NEXT
        return super().step(row)


class Loop:
    """The future on a virtual clock. `cost` is the time that the handler takes, in nanoseconds."""

    def __init__(self, img, patches=None, leader=False, cost=0, outbound=None):
        base = va.Validators(img, patches)
        self.m = m = base.m
        m.__class__, m.loop, self.base = Machine, self, base
        base.start()
        rel = img.relative()
        self.leader, self.cost, self.outbound = leader, cost, outbound or (lambda event: [])
        self.now, self.log, self.ready, self.turn = 100 * SECOND, [], None, 0
        self.deadline = {}
        hooks = {IS_PROPOSER: self.on_leader, PROPOSE: self.on_propose, OBSERVE: self.on_observe, HANDLER: self.on_handler,
                 FILTER: self.on_filter, STATUS: self.on_status, 0x5CE2080: self.on_start, 0x2D4F790: self.on_sleep,
                 0x2DECDF0: lambda cpu: None, 0x2CCF750: self.on_block, 0x282AD70: lambda cpu: None, 0x5C842E0: self.on_instant,
                 rel[0x64E0990]: self.on_utc, rel[0x64E0840]: self.on_reset, rel[0x64E11D8]: self.on_seed, rel[0x64E0858]: self.on_timer,
                 rel[0x64E0F78]: self.on_zero, rel[0x64E0AA0]: self.on_zero, rel[0x64E0008]: self.on_ticker, rel[0x64E7508]: lambda cpu: None}
        m.calls.update(hooks)
        m.slots.update(hooks)
        m.real = {SELECT, INTERVAL}
        mem = m.memory
        mem.put_bytes(FUTURE, bytes(0x1AD0))
        mem.write(FUTURE + 0x9C8, 8, NICHE)          # no event log
        for at, period, slot in ((0xA88, PRIMARY, SLEEPS), (0xAA8, LEADER, SLEEPS + 0x100)):
            mem.put_bytes(FUTURE + at, struct.pack("<QQQQ", period // SECOND, period % SECOND, slot, 0))
        mem.put_bytes(CHANNEL, bytes(0x200))
        mem.put_bytes(FUTURE + 0xC78, struct.pack("<2Q", CHANNEL, CHANNEL + 0x1D0))
        mem.write(TASK, 8, TASK + 8)

    # Time.
    def on_instant(self, cpu):
        cpu.regs[x.RAX], cpu.regs[x.RDX], cpu.keep_rdx = self.now // SECOND, self.now % SECOND, True

    def on_utc(self, cpu):
        cpu.memory.put_bytes(cpu.regs[x.RDI], struct.pack("<III", 1, self.now // SECOND, self.now % SECOND))

    def on_reset(self, cpu):
        r = cpu.regs
        name = {SLEEPS: "primary", SLEEPS + 0x100: "leader"}[r[x.RDI]]
        self.deadline[name] = r[x.RSI] * SECOND + (r[x.RDX] & 0xFFFFFFFF)
        self.note("arm", name, self.deadline[name] - self.now)

    def on_timer(self, cpu):
        name = {SLEEPS: "primary", SLEEPS + 0x100: "leader"}[cpu.regs[x.RDI]]
        cpu.regs[x.RAX] = int(self.now < self.deadline[name])

    def on_sleep(self, cpu):
        """0x2d4f790(future, context): polls `sleep(seconds)`. The harness marks a started one."""
        at, mem = cpu.regs[x.RDI], cpu.memory
        if mem.read(at + 0x90, 1) == 0:
            mem.write(at + 0x90, 1, 1)
            self.deadline[at] = self.now + round(x.to_float(mem.read(at, 8)) * SECOND)
        cpu.regs[x.RAX] = int(self.now < self.deadline[at])

    def on_ticker(self, cpu):
        """0x154ce40(ticker, clock): has the period passed? Recorded once, never due here."""
        period = x.to_float(cpu.memory.read(cpu.regs[x.RDI], 8))
        if not any(row[1] == "ticker" for row in self.log):
            self.note("ticker", f"{period:g} s")
        cpu.regs[x.RAX] = 0

    # The rest.
    def note(self, kind, what, more=""):
        self.log.append((self.now - 100 * SECOND, kind, what, more))

    def on_start(self, cpu):
        """The arm that is polled first: tokio draws it at random, here all in turn."""
        self.turn += 4
        cpu.regs[x.RAX] = self.turn % 9

    def on_zero(self, cpu):
        cpu.memory.put_bytes(cpu.regs[x.RDI], bytes(16)) if ms.x.STACK_TOP - cpu.regs[x.RDI] < 0x4000 else None
        cpu.regs[x.RAX] = 0

    def on_seed(self, cpu):
        cpu.regs[x.RAX] = 0x5EED

    def on_leader(self, cpu):
        require(cpu.regs[x.RDI] == FUTURE + 0xCA0, "state of the loop")
        self.note("call", "is_proposer")
        cpu.regs[x.RAX] = int(self.leader)

    def on_propose(self, cpu):
        require(cpu.regs[x.RDI] == FUTURE + 0xCA0, "state of the loop")
        self.note("call", "try_propose")

    def on_observe(self, cpu):
        cpu.memory.put_bytes(cpu.regs[x.RDI], bytes(0x40))

    def on_status(self, cpu):
        self.note("call", "status")
        cpu.memory.write(cpu.regs[x.RDI], 1, 0x2E)

    def on_handler(self, cpu):
        r, mem = cpu.regs, cpu.memory
        require(r[x.RSI] == FUTURE + 0xCA0, "state of the loop")
        words = struct.unpack("<2Q", mem.bytes_at(r[x.RCX], 16))
        event = words[0] - NICHE if words[0] >= NICHE else 1
        self.note("event", event)
        self.now += self.cost
        rows = self.outbound(event)
        at = 8
        if rows:
            at = self.base.take(MESSAGE * len(rows))
            mem.put_bytes(at, b"".join(struct.pack("<2Q", NICHE + 7, n).ljust(MESSAGE, b"\0") for n in rows))
        mem.put_bytes(r[x.RDI], struct.pack("<3Q", len(rows), at, len(rows)))

    def on_filter(self, cpu):
        require(cpu.regs[x.RSI] == FUTURE + 0xCA0, "state of the loop")
        count = cpu.memory.read(cpu.regs[x.RDI] + 16, 8)
        if count:
            self.note("filter", count)

    def on_block(self, cpu):
        """0x2ccf750(list, index): the block of 32 cells with this index."""
        self.note("send", cpu.memory.read(ms.x.STACK_TOP - 0x100 - 8 - 0x30 - 0x958 + 0xB8, 8))
        cpu.regs[x.RAX] = SLOTS
        cpu.memory.write(SLOTS + 0x2F10, 8, 0)

    def receive(self, cpu, arm):
        """What the arm returns with a message, see the arm's last lines (0x2cddab6..0x2cddc63)."""
        r, mem = cpu.regs, cpu.memory
        self.ready = None
        out = mem.read(r[x.RSP] + 0x30, 8)
        payload = 0x1234
        tag = {0: NICHE + 1, 1: payload, 2: NICHE + 3, 3: NICHE + 4, 4: NICHE + 5}[arm]
        mem.put_bytes(out, struct.pack("<3Q", tag, payload if arm == 0 else 1, payload).ljust(0xB0, b"\0"))
        return 0x2CDDA60

    def poll(self):
        """Poll once: the loop goes on until nothing is ready."""
        require(self.m.run(LOOP, {x.RDI: FUTURE, x.RSI: TASK}) & 0xFF == 1, "the loop never ends")

    def until(self, end):
        """Sleep and poll like a runtime that wakes the task when the next timer ends."""
        self.poll()
        while (now := min((t for t in self.deadline.values() if t > self.now), default=1 << 62)) <= 100 * SECOND + end:
            self.now = now
            self.poll()
        return self.log


def show(log):
    """One line per entry; ticks that come one after another at one distance make one line."""
    out, last = [], None
    for at, kind, what, more in log:
        cells = [f"{at / 10 ** 6:g}", kind, str(what), f"{more / 10 ** 6:g} ms" if kind == "arm" else str(more)]
        if (kind, what) == ("event", 4):
            if last and at - last[0] == last[1] * SECOND // 1000:
                out[-1][3] = f"to {cells[0]}, every {last[1]:g} ms"
                last = (at, last[1])
                continue
            step = (at - last[0]) * 1000 / SECOND if last else 0
            if last and not out[-1][3] and out[-1][1:3] == ["event", "4"]:
                out[-1][3] = f"to {cells[0]}, every {step:g} ms"
                last = (at, step)
                continue
            last = (at, 0)
        else:
            last = None
        out.append(cells)
    return out


def idle(img, patches):
    """This node leads round 1; the handler sets no timer again."""
    return Loop(img, patches, leader=True).until(20_100_000_000)


def busy(img, patches):
    """The handler takes 30 ms per event."""
    return Loop(img, patches, cost=30_000_000).until(1_000_000_000)


def messages(img, patches):
    """Each receiver has one message while the first tick is due; the handler answers with two."""
    loop = Loop(img, patches, outbound=lambda event: [event * 16 + 1, event * 16 + 2])
    loop.poll()
    for arm in range(5):
        loop.now += 20_000_000
        loop.ready = arm
        loop.poll()
    return loop.log


def outbound_rounds(img, patches):
    """Which word of a message the filter 0x2317b10 takes for the round at which this node must have
    stake: every word of the message holds its own offset."""
    base = va.Validators(img, patches)
    m, asked = base.m, []

    def on_member(cpu):
        require(cpu.regs[x.RDI] == STATE, "state")
        asked.append(cpu.regs[x.RSI])
        cpu.regs[x.RAX] = int(keep)

    base.start()
    dropped = []
    m.calls[0x2E11140] = on_member
    m.calls[0x230BC90] = lambda cpu: dropped.append(cpu.memory.read(cpu.regs[x.RDI] + 0x170, 8))
    m.real = {FILTER}
    m.memory.write(STATE + 0x380, 8, 0x5380)
    none = NICHE + 1
    kinds = [("block on a QC", {0x18: none, 0xA8: none}), ("block on a TC", {0xA8: none}), ("block on a TC, extra QC", {}),
             ("block on a QC, extra QC", {0x18: none})] + [(f"tag {n}", {0: NICHE + n}) for n in range(8)]
    rows = []
    for keep in (True, False):
        for name, words in kinds:
            body = [words.get(8 * i, 0x1000 + 8 * i) for i in range(MESSAGE // 8 - 1)]
            at = base.take(3 * MESSAGE)
            m.memory.put_bytes(at, b"".join(struct.pack(f"<{MESSAGE // 8}Q", *body, n) for n in range(3)))
            m.memory.put_bytes(ev.RESULT, struct.pack("<3Q", 3, at, 3))
            asked.clear()
            dropped.clear()
            m.run(FILTER, {x.RDI: ev.RESULT, x.RSI: STATE})
            left = m.memory.read(ev.RESULT + 16, 8)
            require(left + len(dropped) == 3, "filter")
            where = ",".join(f"message+{at - 0x1000:#x}" if at < 0x5000 else "state+0x380" for at in sorted(set(asked))) or "-"
            rows.append((name, where, "yes" if keep else "no", left))
    return rows


RUNS = {"idle": idle, "busy": busy, "messages": messages}

# (label, address, old bytes, new bytes, record that must change)
CONTROLS = (
    ("vote tick 0.125 s", 0x2AF7ADD, "48b9999999999999b93f", "48b9000000000000c03f", "schedule.tsv"),
    ("ten-second tick 2 s", 0x2AF7A71, "48b90000000000002440", "48b90000000000000040", "schedule.tsv"),
    ("the short tick gives event 5", 0x2AF7E0B, "498d442404", "498d442405", "schedule.tsv"),
    ("finished arms stay masked for the next event", 0x2AF8912, "6641c787c81a00000000", "0f1f00" * 3 + "90", "schedule.tsv"),
    ("no proposal attempt at the start", 0x2AF7A37, "e864c43100", "90" * 5, "schedule.tsv"),
    ("messages of a node without stake stay", 0x2317B64, "0f848f000000", "90" * 6, "filter.tsv"),
    ("a vote is judged by its block round", 0x2317B50, "4883c048", "4883c038", "filter.tsv"),
)

# How a message of this node comes back to it: (address, bytes, what it does).
WIRES = (
    (0x5A7F4F8, "498b6f60", "broadcast 0x5a7f3a0: the local sender is the router's word +0x60"),
    (0x5A7F543, "e868c1d9ff", "broadcast: push {tag, boxed message, own address} on it"),
    (0x5A7C6C3, "e8e8efd9ff", "send_to_destination 0x5a7c4d0: the same push when the destination is this node"),
    (0x2AF30A3, "488db3700e0000", "server start: the router is copied from +0xe70, so the local sender is +0xed0"),
    (0x2AF1F79, "0f1183d00e0000", "store +0xed0 from the stack slot +0x230"),
    (0x2AF1CC7, "660f7f842430020000", "slot +0x230 from +0x330"),
    (0x2AF1812, "0f29842430030000", "slot +0x330: the sender that 0x2cee870 returned"),
    (0x2AF17DE, "e88dd01f00", "0x2cee870 makes the channel `in msg`"),
    (0x2AF1832, "f30f7f83900d0000", "its receiver goes to +0xd90"),
    (0x2AF27F1, "f30f6f83900d0000", "and from there"),
    (0x2AF28DD, "ff15cd4b9f03", "to the in_msg forwarder 0x5a79040, which returns the receiver of `forwarded in msg` in slot +0x210"),
    (0x2AF2E61, "0f118424c8110000", "slot +0x210 is word +0xbd8 of the loop's input (which starts at slot +0x5f0)"),
    (0x2AF786D, "0f118378180000", "the loop moves +0xbd8 to +0x1878"),
    (0x2AF891C, "498d8f78180000", "and gives +0x1878 to the first arm of the selector, event 0"),
)


def bytes_at(img, at, size):
    return img.blob[img.offset(at):][:size]


def records(img, patches=None):
    schedule = ["run\tms\tkind\twhat\tdetail"]
    for name, run in RUNS.items():
        schedule += ["\t".join((name, *row)) for row in show(run(img, patches))]
    rounds = ["message\tround at\thas stake\tleft of 3"]
    rounds += ["\t".join(map(str, row)) for row in outbound_rounds(img, patches)]
    return {"schedule.tsv": "\n".join(schedule) + "\n", "filter.tsv": "\n".join(rounds) + "\n"}


def controls(img, good):
    rows = ["control\taddress\told\tnew\tfirst difference"]
    for label, at, old, new, record in CONTROLS:
        require(bytes_at(img, at, len(old) // 2).hex() == old and len(old) == len(new), f"bytes at {at:#x}")
        try:
            found = records(img, {at + i: b for i, b in enumerate(bytes.fromhex(new))})[record]
            pairs = zip(found.splitlines(), good[record].splitlines())
            difference = next((f"{a} for {b}" for a, b in pairs if a != b), None)
        except (va.ev.Mismatch, x.Halt, x.Panicked) as error:
            difference = f"{type(error).__name__}: {error}"
        require(difference, f"control not detected: {label}")
        rows.append("\t".join((label, f"{at:#x}", old, new, difference.replace("\t", " "))))
    return "\n".join(rows) + "\n"


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--write", action="store_true", help="rewrite the retained records")
    args = parser.parse_args()
    img = x.load_image()
    for at, want, meaning in WIRES:
        require(bytes_at(img, at, len(want) // 2).hex() == want, f"{at:#x}: {meaning}")
    good = records(img)
    good["wires.tsv"] = "va\tbytes\tmeaning\n" + "".join(f"{at:#x}\t{raw}\t{meaning}\n" for at, raw, meaning in WIRES)
    good["functions.tsv"] = "va\tfde_bytes\tsha256\n" + "".join(ev.function_row(img, at) for at in sorted((LOOP, SELECT, INTERVAL, FILTER)))
    good["controls.tsv"] = controls(img, good)
    for name, text in good.items():
        if args.write:
            (HERE / name).write_text(text)
        require((HERE / name).read_text() == text, f"{name} differs")
    print(f"runs {len(RUNS)}; message kinds {(good['filter.tsv'].count(chr(10)) - 1) // 2}; controls {len(CONTROLS)} detected\nOK")


if __name__ == "__main__":
    main()
