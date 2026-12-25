#!/usr/bin/env python3
"""Run node #115's consensus event handler 0x2e098e0 on transactions, blocks that carry them, block
requests and the replies to them, on one persistent state."""
import argparse
import importlib.util
import random
import struct
from pathlib import Path

HERE = Path(__file__).resolve().parent


def load(name, packet):
    spec = importlib.util.spec_from_file_location(name, HERE.parent / packet / "verify.py")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


ev = load("events_115", "RE-008-node115-consensus-event-trace")
x, ms, tracker = ev.x, ev.ms, ev.tracker
require, STATE, NICHE, NONE_TAG, KEYS, GENESIS = ev.require, ev.STATE, ev.NICHE, ev.NONE_TAG, ev.KEYS, ev.GENESIS

ITEM, TX_ROW, HASH_LIMIT = 0x1B0, 0x28, 5_000_000
SEND_LOCATION_REPLY = 0x6451C18   # third argument of the send at 0x2e0dbfa
REQUEST_LOG = ms.OBJ + 0x23000
LOG_SITE_LONG_REPLY, PRINT_SITE_GAP = 0x2E0C63E, 0x2E0C4A3
VECTOR_LOOP, SCALAR_LOOP = 0x23801B0, 0x23801A8
# key at, key size, value at, value size, length at, edges at, value offset in a ring row
FIRST = (0x78, (0, 32, 0x168, 0x58, 0x532, 0x538, 0x20))
SECOND = (0x68, (0, 32, 0x168, 0x48, 0x482, 0x488, 0x20))
BOOK = (0x60, (0x2C0, 32, 0, 0x40, 0x42A, 0x430, 0x20))
NONCES = (0x40, (0, 32, 0x160, 0x20, 0x2CA, 0x2D0, 0x20))
SENDERS = {**ms.BROADCASTERS, "r": bytes([0x72] * 20)}   # only p and r may broadcast
ms.BROADCASTERS.update(SENDERS)
COLUMNS = ("sent", "first_map", "second_map", "committed_txs", "nonces", "requests")
HEADER = tuple("alerts" if c == "requests" else c for c in ev.HEADER) + COLUMNS


def tx_meaning(label):
    """`p5`: broadcaster p, nonce 5, one action of weight 1. A suffix letter gives another
    transaction of the same broadcaster and nonce: `w` weighs 3, `x` does not decode, `L` has one
    byte more than the limit (its hash is a label), any other letter changes the bytes only."""
    who, rest = label[0], label[1:]
    nonce, suffix = (rest, "") if rest.isdigit() else (rest[:-1], rest[-1])
    size = HASH_LIMIT + 1 if suffix == "L" else 100 + int(nonce)
    decoded = None if suffix == "x" else (int(nonce), who, [(ms.VEC_ACTION, 3) if suffix == "w" else (0x86, 0)])
    return size, decoded


class Machine(ev.Machine):
    """0x2380120 lists pointers to a row's transactions, four or more of them in a vector loop whose
    instructions the interpreter lacks. It takes the function's own scalar loop instead."""

    def step(self, row):
        return SCALAR_LOOP if row.va == VECTOR_LOOP else super().step(row)


class Sync(ev.Events):
    def __init__(self, img, patches=None):
        super().__init__(img, patches)
        m, rel = self.m, img.relative()
        m.__class__ = Machine
        m.calls.pop(ms.REQUEST)
        m.slots.pop(rel[ev.INTERVAL])
        # The warning printed when the reply starts above the requested round (0x2e0c4a3), and the
        # process label it prints.
        m.slots[rel[0x64E0AE8]] = self.on_print
        m.slots[rel[0x64E11D0]] = lambda cpu: None
        m.real = ev.Executed({va for va in (*m.calls, *m.slots)})

    # Stand-ins.
    def on_log(self, cpu):
        if cpu.last_va == LOG_SITE_LONG_REPLY:
            self.events.append(("alert", "large"))
        else:
            super().on_log(cpu)

    def on_print(self, cpu):
        require(cpu.last_va == PRINT_SITE_GAP, "print site")
        self.events.append(("alert", "partial"))

    def on_liner(self, cpu):
        require(cpu.regs[x.RSI] in (STATE + 0x1D0, REQUEST_LOG + 0x18), "event log")
        cpu.memory.write(cpu.regs[x.RDI] + 8, 8, NICHE)

    def on_send(self, cpu):
        r, mem = cpu.regs, cpu.memory
        msg, tag = r[x.RSI], mem.read(r[x.RSI], 1)
        site = {ms.SEND_VTABLE: 0, ms.SEND_LOCATION_ADD_TX: 1, SEND_LOCATION_REPLY: 1}
        require(r[x.RDI] == STATE + 0x340 and site[r[x.RDX]] == tag, "send arguments")
        name = self.labels[mem.bytes_at(msg + 1, 32)]
        at = mem.read(msg + 0x28, 8)
        body = self.arcs[at] if tag else self.fingerprints[self.fingerprint(at)]
        self.events.append(("sent", name if body == name else f"{name}({body})"))

    # State.
    def start(self):
        super().start()
        self.arcs, self.decoded, self.tx_keys, self.txs_of = {}, {}, {}, {}
        self.labels[bytes(32)] = "-"   # a chain that ends at genesis below the committed round
        for at in (0x390, 0x3A8):
            self.m.memory.put_bytes(STATE + at, struct.pack("<d", 60.0) + bytes(16))
        # The request book's own event log behind an Arc (store +0x2b0), lock free, no writer.
        self.m.memory.put_bytes(REQUEST_LOG, bytes(0x100))
        self.m.memory.write(REQUEST_LOG + 0x60, 8, NICHE)
        self.m.memory.write(STATE + 0x368, 8, REQUEST_LOG)
        self.allow("pr")

    def tx_key(self, label):
        if label not in self.tx_keys:
            size, _ = tx_meaning(label)
            key = ms.h(label) if size > HASH_LIMIT else ms.keccak256(ms.tx_bytes(label, size))
            self.tx_keys[label], self.labels[key] = key, label
        return self.tx_keys[label]

    def arc_of(self, label):
        size, decoded = tx_meaning(label)
        data = ms.tx_bytes(label, min(size, 200))
        self.decoded[data] = (label, decoded)
        buf, arc = self.take(len(data)), self.take(0x28)
        self.m.memory.put_bytes(buf, data)
        self.m.memory.put_bytes(arc, struct.pack("<5Q", 1, 1, len(data), buf, size))
        self.arcs[arc] = label
        self.tx_key(label)
        return arc

    def tx_vec(self, names):
        if not names:
            return struct.pack("<3Q", 0, 1, 0)
        at = self.take(32 * len(names))
        self.m.memory.put_bytes(at, b"".join(self.tx_key(n) for n in names))
        return struct.pack("<3Q", len(names), at, len(names))

    # Events.
    def tx(self, clock, label):
        self.message(clock, struct.pack("<2Q", NICHE, self.arc_of(label)))

    def own_tx(self, clock, label):
        self.send(clock, (NICHE, NICHE + 1, self.arc_of(label)))

    def body(self, name, by, time, *just):
        """A block: `name+tx+tx`, signer, time and its certificate as in the event trace."""
        name, *txs = name.split("+")
        mem = self.m.memory
        key, sig = self.signer(by)
        at = self.take(0x178)
        none = struct.pack("<Q", NONE_TAG)
        parent = none + self.qc(just[0]) if len(just) == 1 else self.tc(*just[:3])
        extra = none if len(just) == 1 or just[3] == "-" else self.qc(just[3])
        body = (self.tx_vec(txs) + parent.ljust(0x90, b"\0") + extra.ljust(0x68, b"\0")
                + struct.pack("<III", *ms.t(*(int(v) for v in time.split(":")))) + key + sig).ljust(0x178, b"\0")
        mem.put_bytes(at, body)
        self.label(name)
        self.fingerprints[self.fingerprint(at)] = name
        self.txs_of[name] = txs
        return body, name

    def block(self, clock, *text):
        self.message(clock, self.body(*text)[0])

    def failed(self, clock, name):
        self.send(clock, (NICHE, NICHE + 3, *struct.unpack("<4Q", self.label(name))))

    def reply(self, clock, *text):
        """`until after | block | block ..`; each block is followed by `with tx tx ..`, the
        transactions the peer supplies for it (`p1:p2` is p2 in a row that says p1), and `as name` when the row has another hash."""
        head, *items = " ".join(text).split(" | ")
        until, after = head.split(" ")
        rows = []
        for item in items:
            item, _, other = item.partition(" as ")
            item, _, given = item.partition(" with ")
            body, name = self.body(*item.split(" "))
            given = given.split()
            vec = struct.pack("<3Q", 0, 8, 0)
            if given:
                at = self.take(TX_ROW * len(given))
                self.m.memory.put_bytes(at, b"".join(
                    self.tx_key(n.split(":")[0]) + struct.pack("<Q", self.arc_of(n.split(":")[-1])) for n in given))
                vec = struct.pack("<3Q", len(given), at, len(given))
            rows.append(body + vec + bytes(0) + self.label(other or name))
        require(all(len(r) == ITEM for r in rows), "item size")
        at = 16
        if rows:
            at = self.take(ITEM * len(rows))
            self.m.memory.put_bytes(at, b"".join(rows))
        self.send(clock, (NICHE, len(rows), at, len(rows), *struct.unpack("<4Q", self.label(until)), int(after)))

    # Decoding.
    def read_message(self, at):
        mem = self.m.memory
        tag = mem.read(at, 8) - NICHE
        if tag == 7:
            return f"request {self.labels[mem.bytes_at(at + 8, 32)]} after {mem.read(at + 0x28, 8)}"
        if tag >= 0:
            return super().read_message(at)
        count = mem.read(at + 0x10, 8)
        txs = [self.labels[mem.bytes_at(mem.read(at + 8, 8) + 32 * i, 32)] for i in range(count)]
        mem.write(at + 0x10, 8, 0)
        text = super().read_message(at)
        mem.write(at + 0x10, 8, count)
        return "+".join(("block", *txs)) + text[len("block"):]

    def view(self):
        mem = self.m.memory
        cells = super().view()
        u = lambda fmt, at: struct.unpack(fmt, mem.bytes_at(at, struct.calcsize(fmt)))
        who = {v: k for k, v in SENDERS.items()}
        stamp = lambda at: "%d:%d" % u("<iII", at)[1:] if u("<i", at)[0] else "-"
        table = lambda at, form: self.rows(STATE + at, *form)
        name = lambda at: self.labels[mem.bytes_at(at, 32)]
        for k, v in table(0x280, FIRST):
            require(self.arcs[mem.read(v + 0x48, 8)] == name(k), "first-map batch")
        first = [f"{name(k)}@{stamp(v)}*{mem.read(v + 0x50, 8)}" for k, v in table(0x280, FIRST)]
        second = [f"{name(k)}*{mem.read(v + 0x40, 8)}" for k, v in table(0x2A0, SECOND)]
        committed = [name(p) for p in self.ring(STATE + 0xB8, 32)]
        nonces = [f"{who[mem.bytes_at(k, 20)]}/{mem.read(k + 0x18, 8)}={name(v)}" for k, v in table(0x128, NONCES)]
        book = []
        for k, v in table(0x2E0, BOOK):
            root, height, count = u("<3Q", v + 8)
            require(height == 0 and count <= 11, "reasons in one leaf")
            reasons = "".join(map(str, mem.bytes_at(root + 0xC, count))) if count else "-"
            require(mem.read(v + 0x38, 1) in (0, 1), "pending flag")
            book.append(f"{name(k)}/{mem.read(v, 8)}/{reasons}/{stamp(v + 0x20)}/{stamp(v + 0x2C)}"
                        f"/{'pending' if mem.read(v + 0x38, 1) else 'done'}")
        join = lambda cells: ",".join(cells) or "-"
        sent = [e[1] for e in self.events if e[0] == "sent"]
        return cells + [join(sent), join(first), join(second), join(committed), join(nonces), join(sorted(book))]

    def play(self, clock, text):
        cells = super().play(clock, text)
        cells[2] = ",".join(e[1] for e in self.events if e[0] == "alert") or "-"
        return cells


class Net(ev.World):
    """`text[name]` is the full block; a block can be made without being delivered."""

    def __init__(self, target, trace):
        self.text, self.carried = {}, {"-": ()}
        super().__init__(target, trace)

    def do(self, text):
        cells = self.t.play(f"{self.secs}:{self.nanos}", text)
        self.stored = ["-", *cells[ev.PENDING].split(",")]
        self.lines.append("\t".join((self.trace, f"{self.secs}:{self.nanos}", text, *cells)))
        for message in cells[5].split("; "):
            if message.startswith(("block ", "block+")):
                head, time, *just = message.split(" ")
                name = next(e[1] for e in self.t.events if e[0] == "signed")
                txs = head.split("+")[1:]
                self.know(name, just)
                secs, nanos = map(int, time.split(":"))
                self.times[name], self.carried[name] = secs * 10 ** 9 + nanos, txs
                self.text[name] = f"{'+'.join((name, *txs))} 0 {time} {' '.join(just)}"
                self.own = f"block {self.text[name]}"
        return cells

    def make(self, name, *just, txs=(), by=None, age=100, extra=0):
        self.know(name, just)
        nanos = self.now() - age * 1_000_000 + extra
        self.times[name], self.carried[name] = nanos, tuple(txs)
        by = self.items[name][0] % 4 if by is None else by
        self.text[name] = f"{'+'.join((name, *txs))} {by} {nanos // 10 ** 9}:{nanos % 10 ** 9} {' '.join(just)}"
        return name

    def block(self, name, *just, **more):
        return self.do(f"block {self.text[self.make(name, *just, **more)]}")

    def item_text(self, name, given=None):
        given = self.carried[name] if given is None else given
        return self.text[name] + (" with " + " ".join(given) if given else "")

    def reply(self, until, after, *items):
        return self.do(" | ".join((f"reply {until} {after}", *(i if " " in i else self.item_text(i) for i in items))))


def transactions(w):
    """Admission from a peer and from this node, blocks that carry them, commits, a proposal."""
    for tx in ("p1", "p1", "q1", "p2x", "r1w"):
        w.tick(1)
        w.do(f"tx {tx}")
    w.do("own_tx p2")
    w.do("own_tx p1")
    w.block("b1", GENESIS, txs=("p1", "r1w"))
    w.tick(60)
    w.block("b2", w.qc("b1"), txs=("p2",))
    w.tick(60)
    w.block("b3", w.qc("b2"), txs=("p3",), age=60)   # p3 has not arrived: no vote
    w.tick(60)
    w.do("timer vote")
    w.do("tx p3")                                    # arrives: the vote follows
    w.do("tx p1")                                    # committed by now
    w.do("tx p1a")                                   # another transaction with a committed nonce
    w.do("tx r2")
    w.do("tx p4")
    for by in (0, 1, 2):
        w.vote(by, "b3")                             # this node leads round 4 and proposes at once
    w.do(w.own)
    own = w.own.split(" ")[1].split("+")[0]
    w.tick(60)
    w.block("b5", w.qc(own))
    w.tick(60)
    w.block("b6", w.qc("b5"))
    w.tick(60)
    w.block("b7", w.qc("b6"))
    for by in (0, 1, 2):
        w.vote(by, "b7")                             # leads round 8 with nothing to propose
    w.do("tx r9")


def sync(w):
    """Missing blocks: requests, their repetition, failures and replies."""
    w.do("tx p1")
    w.block("b1", GENESIS, txs=("p1",))
    w.tick(60)
    w.make("b2", w.qc("b1"), txs=("p2", "r7w"))
    w.make("b3", w.qc("b2"), txs=("p3",))
    w.block("b4", w.qc("b3"), by=0)                  # b2 and b3 never came
    w.tick(60)
    w.do("timer vote")                               # asked already
    w.do("failed b3")
    w.do("failed b9")                                # not in the book
    w.tick(900)
    w.do("timer vote")                               # within a second of the failure
    w.tick(100)
    w.do("timer vote")
    w.reply("b3", 0)                                 # an empty reply counts as a failure
    w.tick(1000)
    w.do("timer vote")
    w.reply("b3", 0, w.item_text("b3", ("p3x", "q3", "p3")), w.item_text("b2", ("p2",)))   # r7w is missing
    w.tick(1000)
    w.do("timer vote")
    w.reply("b2", 1, w.item_text("b2", ("r7w", "p2", "p1", "p8:p9")))    # b2 is stored; its transactions count
    w.tick(60)
    w.do("tx r7w")
    w.do("tx p3")                                    # already in the second map: now in both
    w.block("b5", w.qc("b4"))
    w.tick(60)
    w.reply("b4", 1, "b1", "b4")                     # nothing new
    w.block("b6", w.qc("b5"))
    w.reply("b6", 0, *(["b1"] * 200))                # below the committed round
    w.reply("b6", 5, "b1", "b6", w.item_text("b4", ("p19",)), w.item_text("b5", ("p20", "r21L")))


def faults(w):
    """Replies with blocks that would be refused on their own, and rows under a foreign hash."""
    w.block("b1", GENESIS)
    w.tick(60)
    w.make("b2", w.qc("b1"))
    w.make("b3", w.qc("b2"))
    w.make("b4", w.qc("b3"))
    w.block("b5", w.qc("b4"))
    w.make("f2", w.qc("b1"), by="2!", extra=3)
    w.make("g2", w.qc("b1"), by=3)
    w.make("h2", w.qc("b1", "12"))
    w.make("i2", w.qc("b1"), age=-3600)
    w.make("j2", "1", GENESIS, "1=0,2=0", "-", age=40, extra=4)
    w.make("k2", "1", GENESIS, "1=0,2=0,5=0", "-", age=40, extra=5)
    w.reply("b4", 0, "f2", "g2", "h2", "j2", "k2", "i2")
    w.tick(1001)
    w.do("timer vote")
    w.make("c3", w.qc("b2"), extra=1)
    w.reply("b4", 0, "b2", "c3", "b3", "b4")         # two blocks of round 3; b4 certifies the second
    w.tick(60)
    w.do("timer vote")
    w.make("d6", w.qc("b5"))
    w.make("e7", w.qc("d6"))
    w.make("e8", w.qc("e7"))
    w.block("e9", w.qc("e8"))
    w.reply("e8", 3, w.item_text("d6") + " as e7", "e8")       # d6 under the hash of e7
    w.tick(1001)
    w.do("timer vote")
    w.reply("e8", 3, "e8", "e7", "d6")               # newest first
    w.tick(60)
    w.make("z1", GENESIS, extra=2)
    w.reply("e8", 0, "b1", "z1", "b2", "d6")         # below the committed round, and stored
    w.block("b10", w.qc("e9"))
    w.reply("e8", 0, *(["b1"] * 200))                # 200 rows


def fork(w):
    """Certified blocks on a branch that leaves out the committed one."""
    w.block("b1", GENESIS)
    w.tick(60)
    w.block("b2", w.qc("b1"))
    w.tick(60)
    w.block("b3", w.qc("b2"))                        # commits b1
    w.tick(60)
    w.block("f5", "4", GENESIS, "1=0,2=0,3=0", "-")
    w.tick(60)
    w.block("f6", w.qc("f5"))
    w.tick(60)
    w.block("f7", w.qc("f6"))                        # two in a row above f5, which is above b1
    w.tick(60)
    w.block("f8", w.qc("f7"))                        # this node leads round 8


def expiry(w):
    """More than 64 open requests, and the end-of-event sweep of the book."""
    def lead(k):                                     # this node leads the round after each of these
        w.items[f"x{4 * k}"] = (4 * k + 2, 4 * k + 1, 4 * k)
        w.do(f"tc_message {4 * k + 3} {w.qc(f'x{4 * k}')} 1={4 * k + 2},2={4 * k + 2},3={4 * k + 2}")

    for k in range(1, 67):
        w.tick(300)
        lead(k)
    w.do("failed x40")
    at = lambda secs, millis: w.tick((secs * 10 ** 9 - w.now()) // 10 ** 6 + millis)
    for secs, millis in ((130, 300), (130, 301), (130, 302)):
        at(secs, millis)
        k += 1
        lead(k)
    at(160, 300)
    w.do("failed x40")                               # 60 s after the first sweep
    at(160, 301)
    w.do("timer vote")                               # timers do not sweep
    w.do("failed x40")
    w.reply("x272", 0)
    at(220, 301)
    w.do("failed x276")
    w.tick(1)
    w.do("failed x276")


def random_events(seed):
    def run(w):
        rng = random.Random(seed)
        w.items["-"], w.parent = (0, 0, 0), {"-": "-"}
        own, count, txs, made = [], 0, [], ["-"]
        quorum = lambda: rng.choice(("123", "012", "013", "023", "0123", "0123"))

        def fresh():
            label = rng.choice("pppprrq") + str(rng.randrange(1, 60)) + rng.choice(("",) * 8 + ("w", "x", "a"))
            txs.append(label)
            return label

        def carried():
            pick = [fresh() if not txs or rng.random() < 0.3 else rng.choice(txs[-8:]) for _ in range(rng.choice((0, 0, 1, 1, 2, 3)))]
            return tuple(dict.fromkeys(pick))

        for _ in range(80):
            w.tick(rng.choice((0, 1, 20, 50, 60, 60, 100, 400, 1000)))
            round_, high = w.word(0xAE0), w.word(0x750)
            at = lambda r: [n for n in made if w.items[n][0] == r]
            roll = rng.random()
            asked = [cell.split("/") for cell in w.lines[-1].split("\t")[-1].split(",") if cell.endswith("pending")] if w.lines else []
            if own and roll < 0.5:
                w.do(own.pop(0))
            elif asked and roll < 0.3:
                until, after = rng.choice(asked)[:2]
                kind = rng.random()
                if kind < 0.15:
                    w.do(f"failed {until}")
                    continue
                chain, name = [], until
                while name in w.text and w.items[name][0] > int(after) and len(chain) < 6:
                    chain.append(name)
                    name = w.parent[name]
                if kind < 0.35 and chain:
                    chain.pop(rng.randrange(len(chain)))
                if kind > 0.5:
                    chain.reverse()
                if kind > 0.9:
                    chain.insert(rng.randrange(len(chain) + 1), rng.choice([n for n in made if n in w.text] or ["-"]))
                chain = [n for n in chain if n != "-"]
                given = lambda n: [t for t in w.carried[n] if rng.random() < 0.8] + ([fresh()] if rng.random() < 0.1 else [])
                w.reply(until, after, *(w.item_text(n, given(n)) for n in chain))
            elif roll < 0.55:
                count += 1
                parents = at(round_) if at(round_) and rng.random() < 0.7 else at(round_ - 1)
                if w.word(0x838) != NONE_TAG and rng.random() < 0.5:
                    just = (*w.t.read_tc(STATE + 0x838).split(" "), "-")
                    if "=" not in just[2]:
                        continue
                elif parents:
                    just = (w.qc(rng.choice(parents), quorum()),)
                else:
                    continue
                link = just[0] if len(just) == 1 else just[1]
                age = min(0, (w.now() - w.times.get(link.split("/")[3], 0)) // 1_000_000 - 1)
                name = f"s{seed}b{count}"
                w.make(name, *just, txs=carried(), age=age, extra=count)
                w.parent[name] = link.split("/")[3]
                made.append(name)
                if rng.random() < 0.7:
                    w.do(f"block {w.text[name]}")
            elif roll < 0.7:
                label = rng.choice(txs[-8:]) if txs and rng.random() < 0.6 else fresh()
                w.do(rng.choice(("tx ", "tx ", "own_tx ")) + label)
            elif roll < 0.8 and len(made) > 1:
                w.vote(f"{rng.randrange(4)}", rng.choice(made[1:][-3:]))
            elif roll < 0.86:
                below = [n for n in made if high - 1 <= w.items[n][0] < round_] or ["-"]
                w.do(f"timeout {rng.randrange(4)} {round_} {w.qc(rng.choice(below), quorum())}")
            elif roll < 0.9:
                name = rng.choice(at(high) or ["-"])
                r = w.items[name][0]
                w.do(f"tc_message {round_} {w.qc(name, quorum())} 0={r},{rng.choice((1, 2))}={max(r, 1) - 1},3={r}")
            else:
                w.do("timer " + rng.choice(("primary", "leader", "leader", "vote", "vote")))
            for e in w.t.events:
                if e[0] == "signed" and e[1] in w.text and e[1] not in made:
                    made.append(e[1])
                    w.parent[e[1]] = w.own.split(" ")[4 if len(w.own.split(" ")) == 5 else 5].split("/")[3]
                    own.append(w.own)
    return run


TRACES = {"transactions": transactions, "sync": sync, "faults": faults, "fork": fork, "expiry": expiry,
          **{f"random{n}": random_events(n) for n in range(1, 13)}}


def play_all(target, names=None):
    lines = ["\t".join(HEADER)]
    for name in names or TRACES:
        world = Net(target, name)
        TRACES[name](world)
        lines += world.lines
    return lines


# One changed target byte sequence each: (label, address, size, new, trace that must change).
NOP5 = "90" * 5
CONTROLS = (
    ("peer transaction ignored", 0x2E0A49D, 5, NOP5, "transactions"),
    ("own transaction ignored", 0x2E0A72F, 5, NOP5, "transactions"),
    ("failed request stays pending", 0x2E0A925, 4, "c6403801", "sync"),
    ("empty reply stays pending", 0x2E0B157, 4, "c6463801", "sync"),
    ("QC of a supplied block not recorded", 0x2E0C83D, 5, NOP5, "sync"),
    ("lowest round test inverted", 0x2E0C2E6, 2, "0f87", "sync"),
    ("200 rows are not many", 0x2E0C4DA, 7, "4881f9c8000000", "faults"),
    ("transactions of every stored block kept", 0x2E0CAC8, 6, "90" * 6, "sync"),
    ("no commit after a reply", 0x2E0DDAF, 5, NOP5, "sync"),
    ("sweep gate inverted", 0x2E0F98E, 2, "0f85", "expiry"),
    ("commit asks with reason 2 for a batch", 0x2E16FE5, 6, "41b802000000", "sync"),
    ("branch need not meet the committed round", 0x2E19040, 2, "90e9", "fork"),
)


def controls(img, lines):
    """The event-trace packet's control runner on this packet's machine and traces."""
    rows = [(label, va, img.blob[img.offset(va):][:size].hex(), new, trace)
            for label, va, size, new, trace in CONTROLS]
    ev.CONTROLS, ev.TRACES, ev.HEADER, ev.Events, ev.World = rows, TRACES, HEADER, Sync, Net
    return "".join(row if len(row) < 240 else row[:240] + "..\n" for row in ev.controls(img, lines).splitlines(True))


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--write", action="store_true", help="rewrite the retained records")
    parser.add_argument("--show", metavar="TRACE", help="print one trace")
    args = parser.parse_args()
    img = x.load_image()
    target = Sync(img)
    if args.show:
        old = [""] * len(HEADER)
        for line in play_all(target, [args.show])[1:]:   # the reaction, then what changed
            cells = line.split("\t")
            rows = enumerate(zip(HEADER, cells, old))
            print(*cells[1:3], "\n   ", " ".join(f"{k}={v}" for i, (k, v, o) in rows if i > 2 and
                                                (v != "-" if i < 9 or k == "sent" else v != o)))
            old = cells
        return
    lines = play_all(target)
    executed = sorted(target.m.real.found | {ev.HANDLER})
    records = {
        "trace.tsv": "\n".join(lines) + "\n",
        "functions.tsv": "va\tfde_bytes\tsha256\n" + "".join(ev.function_row(img, va) for va in executed),
        "controls.tsv": controls(img, lines),
    }
    for name, text in records.items():
        if args.write:
            (HERE / name).write_text(text)
        require((HERE / name).read_text() == text, f"{name} differs")
    print(f"events {len(lines) - 1}; functions executed {len(executed)}; controls {len(CONTROLS)} detected\nOK")


if __name__ == "__main__":
    main()
