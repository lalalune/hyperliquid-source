#!/usr/bin/env python3
"""Run node #115's consensus event handler 0x2e098e0 on whole events, on one persistent state."""
import argparse
import hashlib
import importlib.util
import random
import struct
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.path.insert(0, str(ROOT / "tools"))
import x86_115 as x  # noqa: E402


def load(name, packet):
    spec = importlib.util.spec_from_file_location(name, HERE.parent / packet / "verify.py")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


tracker = load("tracker_115", "RE-008-node115-vote-signature-tracker")
ms = load("multistep_115", "RE-008-node115-consensus-multistep-trace")
require, Mismatch, STATE, NICHE, NONE_TAG = ms.require, ms.Mismatch, ms.STATE, ms.NICHE, ms.NONE_TAG

HANDLER = 0x2E098E0
CHECK_TC_ROWS = 0x564B510
QC_RECORD = (0x2E1FE30, 0x2E20050)
CHECK_SIGNATURE, INTERVAL = 0x57E8BD0, 0x64E0008
PAIR = (0x73, 0)
KEYS = [ms.SELF] + [bytes([0x60 + i] * 20) for i in range(1, 6)]   # 0 is this node, 5 has no stake
STAKES, SET = {0: 25, 1: 25, 2: 25, 3: 25}, ms.STAKE_SET
EVENT, CLOCK, RESULT = ms.OBJ + 0x20000, ms.OBJ + 0x21000, ms.OBJ + 0x22000
PENDING_ROW, PENDING_LEN, PENDING_EDGES = 0x198, 0x1192, 0x1198


def signature(voter, n=0):
    return bytes([voter, n]) + bytes([0x55] * 63) + bytes(7)


class Executed:
    """Every call target without a stub is target code; it is recorded."""

    def __init__(self, stubs):
        self.stubs, self.found = stubs, set()

    def __contains__(self, va):
        if va in self.stubs:
            return False
        self.found.add(va)
        return True


class Machine(ms.LocalMachine):
    """Adds the 32-bit memory form of `cvtsi2sd`."""

    def step(self, row):
        if row.op == "cvtsi2sd" and row.b[0] == "m" and not self.encoding_rex(row) & 8:
            self.last_va = row.va
            value = self.get(row.b, 4)
            self.set_low(row.a[1], x.to_bits(float(value - (value >> 31 << 32))))
            return row.next
        return super().step(row)


class Events(ms.Trace):
    def __init__(self, img, patches=None):
        super().__init__(img, patches)
        m, rel = self.m, img.relative()
        m.__class__ = Machine
        m.step_limit = 20_000_000
        marks = dict(m.memory.statics)
        m.memory.statics = {**rel, **{s: marks[s] for s in (ms.MEMCPY_SLOT, ms.MEMMOVE_SLOT, ms.MEMCMP_SLOT)}}
        for va in (ms.DYING_NEXT, ms.DROP_TC, ms.DROP_TIMEOUTS, ms.DROP_SET, ms.DROP_JUSTIFICATION, ms.CLONE_TC,
                   ms.SIGN_TIMEOUT):
            m.calls.pop(va)
        m.calls[ms.DROP_ERROR] = self.on_error
        m.slots[ms.FREE] = self.on_free
        m.slots[rel[0x64E64B8]] = self.on_check
        m.slots[rel[INTERVAL]] = self.on_interval
        m.calls[CHECK_TC_ROWS] = self.on_tc_rows
        m.slots[0x4ECA000] = lambda cpu: None
        m.slots.pop(rel[ms.GROW_SLOT])
        self.first_brk = self.brk
        m.real = Executed({va for va in (*m.calls, *m.slots)})

    def on_free(self, cpu):
        ptr, size = cpu.regs[x.RDI], cpu.regs[x.RSI]
        require(self.sizes.pop(ptr, None) == size, f"free of {ptr:#x} with size {size:#x}")

    def on_error(self, cpu):
        tag = cpu.memory.read(cpu.regs[x.RDI], 1)
        if tag != 0x2E:
            self.events.append(("error", f"{tag:#x}"))

    def on_interval(self, cpu):
        require(cpu.regs[x.RDI] in (STATE + 0x390, STATE + 0x3A8), "interval")
        cpu.regs[x.RAX] = 0

    def on_log(self, cpu):
        """Log lines are dropped; the one for two QCs of a round (0x2e1fe30) names both blocks."""
        if QC_RECORD[0] <= cpu.last_va < QC_RECORD[1]:
            super().on_log(cpu)

    def on_check(self, cpu):
        r, mem = cpu.regs, cpu.memory
        kind = mem.read(r[x.RDI], 8)
        i, sig = KEYS.index(mem.bytes_at(r[x.RSI], 20)), mem.bytes_at(r[x.RDX], 65)
        ok = i in STAKES and sig == signature(i)[:65]
        if i in STAKES:  # the target tests membership before it recovers the signer
            self.events.append(("check", kind, i, int(ok)))
        r[x.RAX] = int(ok)

    def on_tc_rows(self, cpu):
        """0x564b510(out, {pair, tc, ..}): the parallel signature pass over the TC's rows, here in
        row order up to the first failure (tag 9, RE-008-tc-parallel-abort-115)."""
        r, mem = cpu.regs, cpu.memory
        tc = mem.read(r[x.RSI] + 8, 8)
        cap, ptr, head, n = struct.unpack("<4Q", mem.bytes_at(tc + 0x68, 0x20))
        require(head == 0 and n <= cap < 64, "TC row ring")
        ok = True
        for i in range(n):
            row = mem.bytes_at(ptr + 0x68 * i, 0x68)
            i = KEYS.index(row[:20])
            good = row[0x20:0x61] == signature(i)[:65]
            self.events.append(("check", 2, i, int(good)))
            ok &= good
            if not ok:
                break
        mem.write(r[x.RDI], 1, 0x2E if ok else 0x09)

    def on_hash(self, cpu):
        r, mem = cpu.regs, cpu.memory
        tag, at = mem.read(r[x.RSI], 8), mem.read(r[x.RSI] + 8, 8)
        require(tag in (0, 1, 2), "hash input tag")
        if tag:
            digest = bytes([0xB0 | tag]) * 32
        else:
            key = self.fingerprint(at)
            if key not in self.fingerprints:  # this node's own proposal
                self.fingerprints[key] = name = f"p{ms.block_round(mem, at)}"
                self.label(name)
                self.events.append(("own", name, *struct.unpack("<III", mem.bytes_at(at + 0x110, 12))))
            digest = ms.h(self.fingerprints[key])
        mem.put_bytes(r[x.RDI], digest)

    def on_sign_vote(self, cpu):
        r, mem = cpu.regs, cpu.memory
        require(r[x.RSI] == STATE + 0xAF8, "signing key")
        digest = mem.bytes_at(r[x.RDX], 32)
        self.events.append(("signed", self.labels.get(digest, "message")))
        mem.put_bytes(r[x.RDI], signature(0))

    def on_proposer(self, cpu):
        r, mem = cpu.regs, cpu.memory
        require(r[x.RSI] == STATE + 0x788, "proposer schedule pointer")
        mem.write(r[x.RDI], 1, 0x2E)
        mem.put_bytes(r[x.RDI] + 1, KEYS[r[x.RDX] % 4])

    def on_member(self, cpu):
        cpu.regs[x.RAX] = int(cpu.memory.bytes_at(cpu.regs[x.RSI], 20) in [KEYS[i] for i in STAKES])

    def on_stake(self, cpu):
        r, mem = cpu.regs, cpu.memory
        require(r[x.RSI] == STATE + 0x788, "stake schedule pointer")
        mem.write(r[x.RDI], 1, 0x2E)
        mem.write(r[x.RDI] + 8, 8, SET)

    # state
    def start(self):
        self.fingerprints, self.labels, self.sizes = {}, {}, {}
        self.brk = self.first_brk
        self.construct(ms.LIMIT)
        mem = self.m.memory
        for at in (0x28, 0x988, 0x6D0, 0x6F0, 0x2C0, 0x2E0):
            mem.put_bytes(STATE + at, struct.pack("<4Q", 0, 8, 0, 0))
        mem.put_bytes(STATE + 0x3C0, struct.pack("<3Q", 0, 8, 0))
        mem.write(STATE + 0x710, 8, 100_000)
        mem.write(STATE + 0x48, 8, x.to_bits(0.6))
        mem.write(STATE + 0x810, 8, x.to_bits(0.6))
        mem.put_bytes(STATE + 0x720, self.qc("0/0/0/-/"))
        rows = sorted((KEYS[i], s) for i, s in STAKES.items())
        ring, leaf = self.take(0x20 * len(rows)), self.take(0xE8)
        mem.put_bytes(ring, b"".join(k + bytes(4) + struct.pack("<Q", s) for k, s in rows))
        mem.put_bytes(leaf, bytes(0xE8))
        mem.put_bytes(leaf + 8, b"".join(k for k, _ in rows))
        mem.write(leaf + 0xE6, 2, len(rows))
        mem.put_bytes(SET, struct.pack("<7Q", len(rows), ring, 0, len(rows), leaf, 0, len(rows)))

    def label(self, name):
        if name == "-":
            return bytes(32)
        self.labels[ms.h(name)] = name
        return ms.h(name)

    def qc(self, text):
        """`round/parent/set/block/signers[!forged signer]` to a 0x68-byte QC with a ring signature map."""
        round_, parent, set_round, name, signers = text.split("/")
        signers, _, forged = signers.partition("!")
        rows = sorted((KEYS[int(i)], signature(9 if i == forged else int(i))) for i in signers)
        ring = 8
        if rows:
            ring = self.take(0x60 * len(rows))
            self.m.memory.put_bytes(ring, b"".join(k + bytes(4) + s for k, s in rows))
        return struct.pack("<9Q", len(rows), ring, 0, len(rows), *PAIR, int(round_), int(parent), int(set_round)) \
            + self.label(name)

    def tc(self, round_, high, rows):
        """0x90 bytes: the high QC, rows by address of (high QC round, signature), the round.
        `rows` is `signer=high QC round,..`, a forged row has `!` in front."""
        cells = []
        for row in rows.split(","):
            i, r = (int(v) for v in row.strip("!").split("="))
            cells.append((KEYS[i], r, signature(9 if row[0] == "!" else i)))
        ring = self.take(0x68 * len(cells))
        self.m.memory.put_bytes(ring, b"".join(k + bytes(4) + struct.pack("<Q", r) + s for k, r, s in sorted(cells)))
        return self.qc(high) + struct.pack("<5Q", len(cells), ring, 0, len(cells), int(round_))

    def send(self, clock, words):
        """Call the handler: out in rdi, state, the clock and the event."""
        mem = self.m.memory
        mem.put_bytes(CLOCK, struct.pack("<III", *ms.t(*(int(v) for v in clock.split(":")))))
        mem.put_bytes(EVENT, struct.pack(f"<{len(words)}Q", *words).ljust(0x100, b"\0"))
        self.events = []
        self.m.run(HANDLER, {x.RDI: RESULT, x.RSI: STATE, x.RDX: CLOCK, x.RCX: EVENT})

    def message(self, clock, body):
        box = self.take(0x190)
        self.m.memory.put_bytes(box, body.ljust(0x178, b"\0") + KEYS[1] + bytes(4))
        self.send(clock, (NICHE, NICHE, box))

    # Events. `by` is a signer index; `1!` names signer 1 with a signature that is not theirs.
    @staticmethod
    def signer(by):
        i = int(by.strip("!"))
        return KEYS[i], signature(9 if by.endswith("!") else i)

    def vote(self, clock, by, item, pair="0"):
        key, sig = self.signer(by)
        round_, parent, set_round, name = item.split("/")
        self.message(clock, struct.pack("<Q", NICHE + 3) + self.label(name)
                     + struct.pack("<5Q", PAIR[0], PAIR[1] + int(pair), int(round_), int(parent), int(set_round))
                     + key + bytes(4) + sig)

    def timeout(self, clock, by, round_, high):
        key, sig = self.signer(by)
        self.message(clock, struct.pack("<Q", NICHE + 4) + self.qc(high) + struct.pack("<3Q", *PAIR, int(round_))
                     + key + bytes(4) + sig)

    def tc_message(self, clock, round_, high, rows):
        self.message(clock, struct.pack("<Q", NICHE + 1) + self.tc(round_, high, rows))

    def timer(self, clock, name):
        self.send(clock, (NICHE + {"primary": 2, "leader": 3, "vote": 4}[name],))

    def block(self, clock, name, by, time, *just):
        """`just` is (QC) or (TC round, high QC, rows, extra QC or `-`)."""
        mem = self.m.memory
        key, sig = self.signer(by)
        at = self.take(0x178)
        none = struct.pack("<Q", NONE_TAG)
        parent = none + self.qc(just[0]) if len(just) == 1 else self.tc(*just[:3])
        extra = none if len(just) == 1 or just[3] == "-" else self.qc(just[3])
        body = (struct.pack("<3Q", 0, 1, 0) + parent.ljust(0x90, b"\0") + extra.ljust(0x68, b"\0")
                + struct.pack("<III", *ms.t(*(int(v) for v in time.split(":")))) + key + sig)
        mem.put_bytes(at, body.ljust(0x178, b"\0"))
        self.label(name)
        self.fingerprints[self.fingerprint(at)] = name
        self.message(clock, body)

    # Decoding.
    def fingerprint(self, block):
        """Also tells apart blocks that differ in proposer or certificate signers only."""
        mem = self.m.memory
        link = self.read_qc(block + 0x20) if mem.read(block + 0x18, 8) == NONE_TAG else self.read_tc(block + 0x18)
        return super().fingerprint(block) + mem.bytes_at(block + 0x11C, 20) + link.encode()

    ring, tree, rows = (vars(tracker.Trace)[n] for n in ("ring", "tree", "rows"))

    def read_qc(self, at):
        mem = self.m.memory
        signers = "".join(str(KEYS.index(mem.bytes_at(k, 20)))
                          for k, _ in self.rows(at, 0x60, (0x320, 20, 8, 72, 0x3FE, 0x400, 0x18)))
        pair = struct.unpack("<2Q", mem.bytes_at(at + 0x20, 16))
        require(pair in (PAIR, (0, 0)), "QC pair")
        words = struct.unpack("<3Q", mem.bytes_at(at + 0x30, 24))
        digest = mem.bytes_at(at + 0x48, 32)
        return "/".join(map(str, words)) + f"/{self.labels[digest] if any(digest) else '-'}/{signers}"

    def read_tc(self, at):
        mem = self.m.memory
        rows = [(KEYS.index(mem.bytes_at(p, 20)), mem.read(p + 0x18, 8), mem.bytes_at(p + 0x20, 65))
                for p in self.ring(at + 0x68, 0x68)]
        require(all(s == signature(i)[:65] for i, _, s in rows), "TC row signature")
        return f"{mem.read(at + 0x88, 8)} {self.read_qc(at)} " + ",".join(f"{i}={r}" for i, r, _ in rows)

    def read_message(self, at):
        mem = self.m.memory
        tag = mem.read(at, 8) - NICHE
        if tag < 0:  # a signed block; its first word is the capacity of the hash vector
            require(mem.read(at + 0x10, 8) == 0 and mem.bytes_at(at + 0x11C, 20) == KEYS[0], "own block")
            require(mem.bytes_at(at + 0x130, 65) == signature(0)[:65], "own block signature")
            time = "%d:%d" % struct.unpack("<II", mem.bytes_at(at + 0x114, 8))
            if mem.read(at + 0x18, 8) == NONE_TAG:
                return f"block {time} {self.read_qc(at + 0x20)}"
            extra = "-" if mem.read(at + 0xA8, 8) == NONE_TAG else self.read_qc(at + 0xA8)
            return f"block {time} {self.read_tc(at + 0x18)} {extra}"
        if tag == 0:
            return "committed " + self.fingerprints[self.fingerprint(mem.read(at + 8, 8) + 0x10)]
        if tag == 1:
            require(mem.bytes_at(at + 8 + 0x48, 20) == KEYS[0], "voter")
            words = struct.unpack("<3Q", mem.bytes_at(at + 8 + 0x30, 24))
            return "vote " + "/".join(map(str, words)) + f"/{self.labels[mem.bytes_at(at + 8, 32)]}" \
                f" to {KEYS.index(mem.bytes_at(at + 0xB0, 20))}"
        if tag == 2:
            return f"timeout {mem.read(at + 0x80, 8)} {self.read_qc(at + 8)}"
        require(tag == 3, f"message tag {tag}")
        return "tc " + self.read_tc(at + 8)

    def tracker_view(self):
        """Per round: decided or open, and `parent/set/block[signers|voters with one vote]` per item."""
        mem, out = self.m.memory, []
        who = lambda at: "".join(str(KEYS.index(mem.bytes_at(k, 20)))
                                 for k, _ in self.rows(at, 0x60, (0x320, 20, 8, 72, 0x3FE, 0x400, 0x18)))
        for k, v in self.rows(STATE + 0x28, 0x60, (8, 8, 0x60, 0x58, 0x42A, 0x430, 8)):
            items = []
            for ik, iv in self.rows(v + 0x38, 0x70, (0x2C8, 0x30, 0, 0x40, 0x4DA, 0x4E0, 0x30)):
                p, s = struct.unpack("<2Q", mem.bytes_at(ik + 32, 16))
                items.append(f"{p}/{s}/{self.labels[mem.bytes_at(ik, 32)]}[{who(iv)}|{who(iv + 0x20)}]")
            out.append(f"{mem.read(k, 8)}{'=' if mem.read(v, 8) == 0 else '?'}{' '.join(sorted(items))}")
        return ";".join(out) or "-"

    def view(self):
        mem = self.m.memory
        rd = lambda off: mem.read(STATE + off, 8)
        join = lambda cells: ",".join(cells) or "-"
        cap, ptr, n = struct.unpack("<3Q", mem.bytes_at(RESULT, 24))
        messages = [self.read_message(ptr + 0x178 * i) for i in range(n)]
        require(rd(0x3D0) == 0, "outbound queue emptied")
        # Timeout rows (0xe0 bytes, the address is the key): the message fields in order.
        timeouts = []
        for k, v in self.rows(STATE + 0x818, 0xF8, (0, 20, 0, 0, 0, 0, 0x18)):
            timeouts.append(f"{KEYS.index(mem.bytes_at(k, 20))}={mem.read(v + 0x30, 8)}")
        pending = []
        if rd(0x2C0) == NICHE:
            root, height, length = rd(0x2C8), rd(0x2D0), rd(0x2D8)
            keys = [mem.bytes_at(node + 32 * i, 32)
                    for node, i in (self.tree(root, height, PENDING_LEN, PENDING_EDGES, []) if root else [])]
        else:
            keys = [mem.bytes_at(p, 32) for p in self.ring(STATE + 0x2C0, PENDING_ROW)]
        pending = sorted(self.labels[k] for k in keys)
        signers = [f"{KEYS.index(mem.bytes_at(k, 20))}={mem.read(v, 8)}"
                   for k, v in self.rows(STATE + 0x988, 0x20, (0x60, 20, 8, 8, 0x13E, 0x140, 0x18))]
        times = [f"{mem.read(p, 8)}={mem.read(p + 12, 4)}:{mem.read(p + 16, 4)}" for p in self.ring(STATE + 0x6F0, 0x18)]
        certified = [f"{k}={self.labels[v] if any(v) else '-'}" for k, v in self.fifo_view()[2]]
        minimum = struct.unpack("<II", mem.bytes_at(STATE + 0xB94, 8))
        return [
            "; ".join(messages) or "-", str(rd(0xAE0)), str(rd(0xAE8)), str(rd(0xAF0)), str(rd(0x380)),
            self.read_qc(STATE + 0x720), "-" if rd(0x838) == NONE_TAG else self.read_tc(STATE + 0x838),
            join(timeouts), str(rd(0x8C8)), "%d%d" % tuple(mem.bytes_at(STATE + 0x8D0, 2)), "%d:%d" % minimum,
            join(pending), join(certified), join(signers), join(times),
            f"{rd(8) if rd(0) == 1 else '-'} {self.tracker_view()}",
        ]

    def play(self, clock, text):
        name, *args = text.split(" ")
        getattr(self, name)(clock, *args)
        pick = lambda kind: [e[1:] for e in self.events if e[0] == kind]
        cells = [",".join(v[0] for v in pick("error")) or "-",
                 "".join(f"{i}" if ok else f"{i}!" for _, i, ok in pick("check")) or "-",
                 ",".join(f"{r}:{n}" for r, n in pick("request")) or "-",
                 ",".join(f"{r}:{new}:{old}" for r, new, old in pick("conflict")) or "-",
                 ",".join(v[0] for v in pick("timer")) or "-"]
        return cells + self.view()


HEADER = ("trace", "clock", "event", "error", "checked", "requests", "conflicts", "timers", "messages", "round", "voted", "proposed",
          "committed", "highest_qc", "last_tc", "timeouts", "timer_count", "flags", "min_vote_time", "pending",
          "certified", "signer_rounds", "qc_times", "votes")

GENESIS = "0/0/0/-/"
PENDING = HEADER.index("pending") - 3


class World:
    """Writes events against the target's current state. `items` holds what a vote or QC for a
    block carries: (round, certificate round, validator-set round)."""

    def __init__(self, target, trace):
        self.t, self.trace, self.items, self.lines = target, trace, {}, []
        self.times = {"-": 0}  # block times in nanoseconds
        self.secs, self.nanos, self.count = 100, 0, 0
        target.start()

    def word(self, off):
        return self.t.m.memory.read(STATE + off, 8)

    def now(self):
        return self.secs * 10 ** 9 + self.nanos

    def tick(self, millis):
        self.nanos += millis * 1_000_000
        self.secs, self.nanos = self.secs + self.nanos // 10 ** 9, self.nanos % 10 ** 9

    def item(self, name):
        return "%d/%d/%d/%s" % (*self.items[name], name)

    def qc(self, name, signers="123"):
        return GENESIS if name == "-" else f"{self.item(name)}/{signers}"

    def do(self, text):
        clock = f"{self.secs}:{self.nanos}"
        cells = self.t.play(clock, text)
        self.stored = ["-", *cells[PENDING].split(",")]
        self.lines.append("\t".join((self.trace, clock, text, *cells)))
        for message in cells[5].split("; "):
            if message.startswith("block "):  # this node's proposal, to be delivered like any other
                time, *just = message.split(" ")[1:]
                name = next(e[1] for e in self.t.events if e[0] == "signed")
                self.know(name, just)
                secs, nanos = map(int, time.split(":"))
                self.times[name] = secs * 10 ** 9 + nanos
                self.own = f"block {name} 0 {time} {' '.join(just)}"
        return cells

    def know(self, name, just):
        link = just[0] if len(just) == 1 else just[1] if just[3] == "-" else just[3]
        round_, parent, set_round = (int(v) for v in link.split("/")[:3])
        self.items[name] = (int(just[0].split("/")[0]) + 1, round_, parent if parent + 1 == round_ else set_round)

    def block(self, name, *just, by=None, age=100, extra=0):
        self.know(name, just)
        nanos = self.now() - age * 1_000_000 + extra
        self.times[name] = nanos
        by = self.items[name][0] % 4 if by is None else by
        return self.do(f"block {name} {by} {nanos // 10 ** 9}:{nanos % 10 ** 9} {' '.join(just)}")

    def vote(self, by, name, *pair):
        return self.do(" ".join((f"vote {by} {self.item(name)}", *pair)))


def happy(w):
    """Rounds 1 to 9: the QC reaches this node in the next block, or as votes before its own rounds
    4 and 8."""
    last = "-"
    for r in range(1, 10):
        w.tick(300)
        name = f"b{r}"
        if r % 4 == 0:
            for by in (0, 1, 2, 3):
                w.vote(by, last)
            w.tick(100)
            w.do("timer leader")
            w.do(w.own)
            name = w.own.split(" ")[1]
        else:
            w.block(name, w.qc(last))
        last = name
        w.tick(60)
        w.do("timer vote")


def timeouts(w):
    """Local, amplified and certified timeouts; TC blocks with and without the extra QC."""
    w.block("b1", GENESIS)
    w.tick(10)
    w.block("b2", w.qc("b1"))
    w.do("timer vote")
    w.tick(50)
    w.do("timer vote")
    w.tick(2000)
    w.do("timer primary")
    w.do("timer primary")
    w.do(f"timeout 1 2 {w.qc('b1')}")
    w.do(f"timeout 1 2 {GENESIS}")
    w.do(f"timeout 2 1 {GENESIS}")
    w.do(f"timeout 2 3 {w.qc('b1')}")
    w.do(f"timeout 3! 2 {w.qc('b1')}")
    w.do(f"timeout 5 2 {w.qc('b1')}")
    w.do(f"timeout 3 2 {w.qc('b2')}")
    w.do(f"timeout 3 2 {w.qc('b1', '12')}")
    w.do(f"timeout 0 2 {GENESIS}")
    w.do(f"timeout 3 2 {w.qc('b1')}")          # the TC for round 2
    w.do("timer primary")                      # sends the TC again
    w.do(f"timeout 1 3 {w.qc('b1')}")
    w.do(f"timeout 2 3 {w.qc('b1')}")          # amplified
    w.do(f"tc_message 1 {GENESIS} 1=0,2=0,3=0")
    w.do(f"tc_message 3 {w.qc('b1')} 1=1,2=1")
    w.do(f"tc_message 3 {w.qc('b1')} 1=0,2=0,3=0")
    w.do(f"tc_message 3 {w.qc('b1')} 1=1,!2=1,3=1")
    w.do(f"tc_message 3 {w.qc('b1')} 1=1,2=1,5=1")
    w.do(f"tc_message 3 {w.qc('b1', '12')} 1=1,2=1,3=1")
    w.do(f"tc_message 3 {w.qc('b1')} 1=1,2=0,3=1")   # this node leads round 4
    w.tick(100)
    w.do("timer leader")
    w.do("timer leader")
    w.do(w.own)
    w.tick(2000)
    w.do(f"timeout 1 4 {w.qc('b2')}")          # a newer QC than this node had
    w.do(f"timeout 2 4 {w.qc('b2')}")
    w.do(f"timeout 3 4 {w.qc('b1')}")
    w.block("b5", *w.t.read_tc(STATE + 0x838).split(" "), "-")
    w.tick(60)
    w.do(f"tc_message 7 {w.qc('b5')} 0=5,1=2,3=1")   # skips two rounds
    w.tick(100)
    w.do("timer leader")
    w.do(w.own)
    own = w.own.split(" ")[1]
    w.tick(2000)
    w.do(f"tc_message 8 {w.qc('b5')} 1=5,2=5,3=5")
    w.block("b9", "8", w.qc("b5"), "1=5,2=5,3=5", w.qc("b5"))
    w.items[own] = w.items[own]
    w.block("c9", "9", w.qc("b5"), "1=5,2=5,3=5", w.qc(own))
    w.tick(60)
    w.block("b11", w.qc("c9"))
    w.tick(60)
    w.block("b12", w.qc("b11"), by=0)
    w.do(f"timeout 1 13 {w.qc('b12')}")        # its QC makes its round current
    w.items["y14"] = (14, 12, 11)
    w.do(f"timeout 2 16 {w.qc('y14', '12')}")
    w.do(f"timeout 3! 16 {w.qc('y14')}")       # the QC counts, the sender's signature is not read


def faults(w):
    """Refused and conflicting messages."""
    w.block("b1", GENESIS, by="1!")
    w.block("b1", GENESIS, by=2)
    w.block("b1", GENESIS, by=5)
    w.block("b1", GENESIS, age=3501)
    w.block("b1", GENESIS, age=3501)
    w.tick(100)
    w.do("timer vote")
    w.block("c1", GENESIS)
    w.block("b2", w.qc("b1", "12"))
    w.block("b2", w.qc("b1", "123!3"))
    w.block("b2", w.qc("b1", "125"))
    w.vote("1!", "b1")
    w.vote(5, "b1")
    w.vote(1, "b1", "1")
    w.vote(1, "c1")
    w.vote(1, "b1")
    w.vote(2, "c1")
    w.vote(3, "c1")
    w.vote(0, "c1")                            # certifies the refused c1
    w.vote(3, "b1")
    w.tick(19)
    w.vote(3, "b1")
    w.tick(1)
    w.vote(3, "b1")
    w.block("c1", GENESIS)
    w.block("b2", w.qc("c1"), age=90)
    w.tick(60)
    w.do("timer vote")
    w.block("d2", w.qc("b1"), age=90)          # certifies the other block of round 1
    w.items["x3"] = (3, 2, 1)
    w.block("b4", w.qc("x3"), by=0)            # its parent never arrived
    w.tick(60)
    w.do("timer vote")
    w.block("b3", w.qc("b2"))
    w.tick(60)
    w.block("b5", w.qc("b4"), age=200)         # not later than its parent
    w.tick(60)
    w.block("b6", w.qc("b5"))
    w.block("b7", w.qc("b6"))
    w.block("b2", w.qc("c1"))


def ancestors(w):
    """This node becomes leader on a QC whose chain it does not hold: every way into a round ends
    with a proposal attempt, here seen as a request (reason 5) for the missing ancestor."""
    w.block("b1", GENESIS)
    w.items.update({"x2": (2, 1, 0), "x6": (6, 5, 4)})
    w.tick(100)
    w.block("b3", w.qc("x2"))
    for by in (0, 1, 2):
        w.vote(by, "b3")
    w.tick(100)
    w.do(f"tc_message 7 {w.qc('x6')} 1=6,2=6,3=6")
    w.do(f"tc_message 10 {w.qc('x6')} 1=6,2=6,3=6")
    for by in (1, 2, 3):
        w.do(f"timeout {by} 11 {w.qc('x6')}")
    w.do("timer leader")


def random_events(seed):
    def run(w):
        rng = random.Random(seed)
        w.items["-"] = (0, 0, 0)
        queue, made, w.stored = [], 0, ["-"]
        quorum = lambda: rng.choice(("123", "012", "013", "023", "0123", "0123", "12"))
        for _ in range(70):
            w.tick(rng.choice((0, 1, 5, 20, 50, 60, 100, 400)))
            round_, high = w.word(0xAE0), w.word(0x750)
            # Mostly blocks this node stored, sometimes any block ever sent.
            names = w.items if rng.random() < 0.04 else [n for n in w.items if n in w.stored]
            at = lambda r: [n for n in names if w.items[n][0] == r]
            known = [n for n in names if w.items[n][0] >= round_ - 3 and n != "-"]
            roll = rng.random()
            if queue and roll < 0.5:
                w.do(queue.pop(0))
            elif roll < 0.42:
                # A block for this round or the next one, on the best certificate for it.
                made += 1
                last_tc = w.word(0x838) != NONE_TAG
                parents = at(round_) if at(round_) and rng.random() < 0.7 else at(round_ - 1)
                if last_tc and rng.random() < 0.6:
                    just = (*w.t.read_tc(STATE + 0x838).split(" "), "-")
                    if "=" not in just[2]:
                        continue
                elif parents:
                    just = (w.qc(rng.choice(parents), quorum()),)
                else:
                    continue
                link = just[0] if len(just) == 1 else just[1]
                # Usually the clock, or 1 ms after the parent; else the parent's time or 3.6 s ahead.
                age = min(0, (w.now() - w.times[link.split("/")[3]]) // 1_000_000 - 1)
                age = rng.choice((age,) * 14 + (age + 2, -3600))
                w.block(f"r{seed}b{made}", *just, by=rng.randrange(6) if rng.random() < 0.04 else None,
                        age=age, extra=made)  # equal blocks would share one hash
            elif roll < 0.67 and known:
                name = rng.choice(known[-3:])
                w.vote(f"{rng.randrange(4)}{'!' if rng.random() < 0.03 else ''}", name)
            elif roll < 0.85:
                below = [n for n in names if high - 1 <= w.items[n][0] < round_] or ["-"]
                w.do(f"timeout {rng.randrange(4)} {round_ + rng.choice((-1, 0, 0, 0, 0, 0, 0, 1))}"
                     f" {w.qc(rng.choice(below), quorum())}")
            elif roll < 0.89:
                name = rng.choice(at(high) or ["-"])
                r = w.items[name][0]
                w.do(f"tc_message {round_ + rng.choice((-1, 0, 0, 1))} {w.qc(name, quorum())} "
                     f"0={r},{rng.choice((1, 2))}={max(r, 1) - 1},3={r}")
            else:
                w.do("timer " + rng.choice(("primary", "leader", "leader", "vote", "vote")))
                if any(e[0] == "signed" and e[1] in w.items for e in w.t.events):
                    queue.append(w.own)
    return run


TRACES = {"happy": happy, "timeouts": timeouts, "faults": faults, "ancestors": ancestors,
          **{f"random{n}": random_events(n) for n in range(1, 13)}}


def play_all(target, names=None):
    lines = ["\t".join(HEADER)]
    for name in names or TRACES:
        world = World(target, name)
        TRACES[name](world)
        lines += world.lines
    return lines


def function_row(img, va):
    start, end = img.exact_fde(va)
    size = end - start
    body = img.blob[img.offset(start):img.offset(start) + size]
    return f"{va:#x}\t{size}\t{hashlib.sha256(body).hexdigest()}\n"


# One changed target byte each: (label, address, original bytes, new bytes, trace that must change).
NOP5 = "90" * 5
CONTROLS = (
    ("block below the committed round, always", 0x2E0B4D9, "72", "eb", "faults"),
    ("second block of a round, even certified", 0x2E0ED62, "76", "eb", "faults"),
    ("TC for the current round dropped", 0x2E0B77A, "0f83", "0f87", "timeouts"),
    ("timeout round test inverted", 0x2E0B318, "0f85", "0f84", "timeouts"),
    ("newer QC of another round's timeout ignored", 0x2E0C03B, "0f86", "0f83", "random1"),
    ("its timeout not handled when now current", 0x2E0F144, "75", "eb", "timeouts"),
    ("its QC not processed", 0x2E0F134, "e81796ffff", NOP5, "random1"),
    ("no proposal attempt after a TC", 0x2E0EC2F, "e86c520000", NOP5, "ancestors"),
    ("no proposal attempt after a vote QC", 0x2E10258, "e8433c0000", NOP5, "ancestors"),
    ("no commit after a block", 0x2E0B612, "e8a9a10000", NOP5, "happy"),
    ("leader timer flag not set", 0x2E09AE2, "01", "00", "happy"),
    ("no vote after the commit", 0x2E16BA1, "e85a0effff", NOP5, "happy"),
    ("no proposal attempt after the commit", 0x2E16BA9, "e8f2d2ffff", NOP5, "faults"),
    ("no local timeout at the first expiry", 0x2E09A35, "e8a6ba0000", NOP5, "timeouts"),
    ("no repeat at the second expiry", 0x2E09A3E, "76", "eb", "timeouts"),
    ("TC high QC not processed", 0x2E0EBE7, "e8649bffff", NOP5, "timeouts"),
    ("vote timer without vote", 0x2E099F0, "e80be0ffff", NOP5, "timeouts"),
)


def controls(img, lines):
    out = ["control\taddress\told\tnew\ttrace\tfirst difference\n"]
    for label, va, old, new, name in CONTROLS:
        old, new = bytes.fromhex(old), bytes.fromhex(new)
        require(img.blob[img.offset(va):img.offset(va) + len(old)] == old, f"{label}: bytes")
        want = [line for line in lines if line.startswith(name + "\t")]
        world = World(Events(img, {va + i: b for i, b in enumerate(new)}), name)
        try:
            TRACES[name](world)
            stop = "end"
        except (x.Halt, x.Panicked, x.EvidenceError, ms.Mismatch, tracker.Mismatch, KeyError, StopIteration, AttributeError) as err:
            stop = type(err).__name__
        at = next((i for i, (a, b) in enumerate(zip(world.lines, want)) if a != b), None)
        if at is None:
            require(stop != "end", f"control {label} not detected")
            found = f"stops ({stop}) after event {len(world.lines)}"
        else:
            pairs = zip(HEADER, world.lines[at].split("\t"), want[at].split("\t"))
            column, got, expected = next(p for p in pairs if p[1] != p[2])
            found = f"event {at + 1} {column}: {got} for {expected}"
        out.append("\t".join((label, f"{va:#x}", old.hex(), new.hex(), name, found)) + "\n")
    return "".join(out)


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--write", action="store_true", help="rewrite the retained records")
    parser.add_argument("--show", metavar="TRACE", help="print one trace")
    args = parser.parse_args()
    img = x.load_image()
    target = Events(img)
    if args.show:
        for line in play_all(target, [args.show])[1:]:
            cells = line.split("\t")
            print(*cells[1:3], "\n   ", " | ".join(cells[3:]))
        return
    lines = play_all(target)
    executed = sorted(target.m.real.found | {HANDLER})
    records = {
        "trace.tsv": "\n".join(lines) + "\n",
        "functions.tsv": "va\tfde_bytes\tsha256\n" + "".join(function_row(img, va) for va in executed),
        "controls.tsv": controls(img, lines),
    }
    for name, text in records.items():
        if args.write:
            (HERE / name).write_text(text)
        require((HERE / name).read_text() == text, f"{name} differs")
    print(f"events {len(lines) - 1}; functions executed {len(executed)}; controls {len(CONTROLS)} detected\nOK")


if __name__ == "__main__":
    main()
