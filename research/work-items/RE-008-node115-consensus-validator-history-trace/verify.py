#!/usr/bin/env python3
"""Run node #115's consensus event handler 0x2e098e0 on execution-state events between the other
events: the target's own stake and jail histories decide which validators count at each round."""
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


sy = load("sync_115", "RE-008-node115-consensus-sync-event-trace")
ev, x, ms = sy.ev, sy.x, sy.ms
require, STATE, NICHE, KEYS, GENESIS = sy.require, sy.STATE, sy.NICHE, sy.KEYS, sy.GENESIS

STAKE_ROWS, STAKE_BASE, JAIL_ROWS, JAIL_BASE = 0x788, 0x7A8, 0x7B0, 0x7D0
SET1, SET2, POLICY_WORD, POLICY_OFF = 0x300, 0x318, 0x330, 0x338
EXECUTION, LAST_ROUND = 0x7E8, 0x58
CHECK_SIGNATURE, RECOVER, STAKE_SET, JAILED_SET = 0x57E8BD0, 0x1536A90, 0x595E5C0, 0x595C3A0
MEMBER, HEARTBEAT_INIT, TC_ROWS = 0x4D3E310, 0x5A71AA0, ev.CHECK_TC_ROWS
HEARTBEAT_DUE, STORE_RECORD, LOG_SITE_BEHIND = 0x2E0AE03, 0x2E0E320, 0x2E0AB56
COLUMNS = ("last_tried", "execution_round", "stored_round", "stake_rows", "jail_rows", "broadcasters")
HEADER = (*sy.HEADER, *COLUMNS)


def with_deploy(plain):
    """Transactions with the suffix `d` have one action of the kind 0xdc (its word +0x38 is 0)."""
    def meaning(label):
        size, decoded = plain(label)
        return size, (*decoded[:2], [(0xDC, 0)]) if label.endswith("d") else decoded
    return meaning


sy.tx_meaning = with_deploy(sy.tx_meaning)


class Machine(sy.Machine):
    """Stops at the point where the status report of a due heartbeat begins (0x2e0ae03, after the
    handler has noted its round) and goes on where the handler stores the record."""

    def step(self, row):
        if row.va == HEARTBEAT_DUE:
            self.trace.events.append(("heartbeat",))
            return STORE_RECORD
        return super().step(row)


class Validators(sy.Sync):
    def __init__(self, img, patches=None):
        super().__init__(img, patches)
        m, rel = self.m, img.relative()
        m.__class__, m.trace = Machine, self
        for va in (CHECK_SIGNATURE, STAKE_SET, JAILED_SET, MEMBER):
            m.slots.pop(va)
        m.slots[rel[0x64E0AD8]] = self.on_recover
        m.slots[rel[0x64E87C0]] = self.on_joined
        m.real = ev.Executed({va for va in (*m.calls, *m.slots)})

    # Stand-ins.
    def on_recover(self, cpu):
        """0x1536a90(out, signature, digest): the signer whom the stand-in signature names. The
        caller 0x57e8bd0 keeps the claimed address in rbx."""
        r, mem = cpu.regs, cpu.memory
        sig, claimed = mem.bytes_at(r[x.RSI], 65), KEYS.index(mem.bytes_at(r[x.RBX], 20))
        signer = next((i for i in range(6) if ev.signature(i)[:65] == sig), None)
        digest = mem.bytes_at(r[x.RDX], 32)
        kind = next((t for t in (1, 2) if digest == bytes([0xB0 | t]) * 32), 0)
        self.events.append(("check", kind, claimed, int(signer == claimed)))
        mem.write(r[x.RDI], 1, 0)
        mem.put_bytes(r[x.RDI] + 1, bytes(20) if signer is None else KEYS[signer])

    def on_joined(self, cpu):
        """0x5a71aa0(state+0x538, set) starts the heartbeat rows of validators."""
        r = cpu.regs
        require(r[x.RDI] == STATE + 0x538, "heartbeat tracker")
        who = "".join(str(KEYS.index(k)) for k in self.address_set(r[x.RSI]))
        if who:   # the commit calls it with an empty set too
            self.events.append(("alert", f"joined:{who}"))

    def on_log(self, cpu):
        if cpu.last_va == LOG_SITE_BEHIND:
            self.events.append(("alert", "behind"))
        elif STAKE_SET <= cpu.last_va < STAKE_SET + 0x24A or JAILED_SET <= cpu.last_va < JAILED_SET + 0x250:
            pass   # the warning on a round past both horizons; the lookup goes on
        else:
            super().on_log(cpu)

    # State.
    def start(self):
        super().start()
        mem = self.m.memory
        for at in (STAKE_ROWS, JAIL_ROWS):
            mem.put_bytes(STATE + at, struct.pack("<5Q", 0, 8, 0, 0, 0))
        for at, stride, row in ((STAKE_ROWS, 0x40, self.stake_row("0:0123")), (JAIL_ROWS, 0x20, self.jail_row("0:"))):
            buf = self.take(stride * 4)
            mem.put_bytes(buf, row)
            mem.put_bytes(STATE + at, struct.pack("<4Q", 4, buf, 0, 1))
        mem.write(STATE + 0x8D8, 8, NICHE)
        mem.put_bytes(STATE + LAST_ROUND, bytes(0x20))
        mem.put_bytes(STATE + EXECUTION, bytes(16))
        mem.put_bytes(STATE + SET2, bytes(0x20) + b"\1")

    def key_tree(self, keys):
        """BTreeSet<[u8; 20]> of up to 11 keys: root, height, length."""
        keys = sorted(keys)
        if not keys:
            return bytes(24)
        leaf = self.take(0xE8)
        self.m.memory.put_bytes(leaf, bytes(8) + b"".join(keys).ljust(0xDE, b"\0") + struct.pack("<H", len(keys)))
        return struct.pack("<3Q", leaf, 0, len(keys))

    def jail_row(self, text):
        """`round:signers`, 0x20 bytes."""
        round_, who = text.split(":")
        return struct.pack("<Q", int(round_)) + self.key_tree(KEYS[int(i)] for i in who)

    def stake_row(self, text):
        """`round:signers[/validators]`, 0x40 bytes. A signer has stake 25, after `^` 100. The
        validators are the keys that the quorum counts, all signers if not given."""
        round_, who = text.split(":")
        who, _, active = who.partition("/")
        stakes, weight = {}, 25
        for c in who:
            if c == "^":
                weight = 100
            else:
                stakes[KEYS[int(c)]], weight = weight, 25
        ring = 8
        if stakes:
            ring = self.take(0x20 * len(stakes))
            self.m.memory.put_bytes(ring, b"".join(k + bytes(4) + struct.pack("<Q", s) for k, s in sorted(stakes.items())))
        keys = [KEYS[int(i)] for i in active] if active else list(stakes)
        return struct.pack("<5Q", int(round_), len(stakes), ring, 0, len(stakes)) + self.key_tree(keys)

    def execution(self, clock, round_, jails, stakes, first, second, word):
        """The 0xb0-byte record: jail rows, stake rows, the broadcaster policy, the round."""
        def vec(text, build):
            rows = [] if text == "-" else [build(row) for row in text.split(",")]
            at = 8
            if rows:
                at = self.take(len(rows[0]) * len(rows))
                self.m.memory.put_bytes(at, b"".join(rows))
            return struct.pack("<3Q", len(rows), at, len(rows))

        who = lambda names: self.key_tree(sy.SENDERS[n] for n in names.strip("-"))
        body = vec(jails, self.jail_row) + vec(stakes, self.stake_row) + bytes(0x20) + who(first) + who(second)
        body += struct.pack("<2Q", 0 if word == "-" else int(word), word == "-") + struct.pack("<Q", int(round_)) + bytes(0x18)
        require(len(body) == 0xB0, "record size")
        self.send(clock, struct.unpack("<22Q", body))

    # Decoding.
    def address_set(self, at):
        mem = self.m.memory
        root, height, count = struct.unpack("<3Q", mem.bytes_at(at, 24))
        if not root:
            return []
        require(height == 0 and count <= 11, "address set in one leaf")
        return [mem.bytes_at(root + 8 + 20 * i, 20) for i in range(count)]

    def view(self):
        mem = self.m.memory
        rd = lambda at: mem.read(STATE + at, 8)
        ids = lambda keys: "".join(str(KEYS.index(k)) for k in keys)
        name = {v: k for k, v in sy.SENDERS.items()}
        names = lambda at: "".join(name[k] for k in self.address_set(STATE + at)) or "-"
        stakes, jails = [], []
        for p in self.ring(STATE + STAKE_ROWS, 0x40):
            rows = [(mem.bytes_at(q, 20), mem.read(q + 0x18, 8)) for q in self.ring(p + 8, 0x20)]
            who = "".join({25: "", 100: "^"}[s] + str(KEYS.index(k)) for k, s in rows)
            active = ids(self.address_set(p + 0x28))
            stakes.append(f"{mem.read(p, 8)}:{who}" + ("" if active == who.replace("^", "") else f"/{active}"))
        for p in self.ring(STATE + JAIL_ROWS, 0x20):
            jails.append(f"{mem.read(p, 8)}:{ids(self.address_set(p + 8))}")
        policy = f"{names(SET1)} {names(SET2)} " + ("-" if mem.read(STATE + POLICY_OFF, 1) else str(rd(POLICY_WORD)))
        return super().view() + [
            str(rd(LAST_ROUND + 8)) if mem.read(STATE + LAST_ROUND, 1) else "-", str(rd(EXECUTION)),
            "-" if rd(0x8D8) == NICHE else str(rd(0x8D8 + 0x90)), ",".join(stakes) or "-", ",".join(jails) or "-", policy]

    def play(self, clock, text):
        cells = super().play(clock, text)
        if any(e[0] == "heartbeat" for e in self.events):
            cells[2] = ",".join(c for c in (cells[2].strip("-"), "heartbeat") if c)
        return cells


class Net(sy.Net):
    def members(self, set_round):
        """The signers in the row that a certificate of this set round is checked against."""
        rows = [row.partition("/")[0].replace("^", "").split(":")
                for row in self.lines[-1].split("\t")[HEADER.index("stake_rows")].split(",")]
        found = [who for r, who in rows if int(r) <= (0 if set_round < 2000 else set_round - 200)]
        return found[-1] if found else "0123"

    def update(self, rng):
        """A random record around the rounds that the committed rounds are about to look up."""
        look = max(self.word(0x380), 2300) - 200
        rounds = lambda: sorted({max(look + rng.randrange(-2, 7), 0) for _ in range(rng.choice((0, 1, 1, 2)))})
        crowd = lambda: rng.choice(("0123", "0123", "01234", "01234", "012345", "1234", "0123^4", "^0123", "01234/0123", "0123/01234"))
        jail = lambda: "".join(i for i in "012345" if rng.random() < 0.2)
        ran = rng.choice((look + rng.randrange(160, 240), look + rng.randrange(160, 240), rng.randrange(0, 1300)))
        policy = rng.choice(("pr - -", "pr - -", "p r -", "pq r 0", "r - 0", "- pr 7"))
        self.do(f"execution {ran} {','.join(f'{r}:{jail()}' for r in rounds()) or '-'} "
                f"{','.join(f'{r}:{crowd()}' for r in rounds()) or '-'} {policy}")


def heartbeats(w):
    """When a record makes this node report its status."""
    w.do("execution 5 - - pr - -")
    w.do("execution 9 - - pr - -")                   # the same ten rounds
    w.do("execution 10 - - pr - -")
    w.do(f"tc_message 2300 {GENESIS} 1=0,2=0,3=0")
    w.do("execution 2095 - 2101:1234 pr - -")
    w.block("b1", "2300", GENESIS, "1=0,2=0,3=0", "-")
    w.tick(60)
    w.block("b2", w.qc("b1"))                        # highest QC 2301
    w.do("execution 1300 - - pr - -")                # 1001 rounds behind it: only a log line
    w.do("execution 1301 - - pr - -")
    w.do("execution 1309 - - pr - -")
    w.do("execution 2302 - - pr - -")                # looks at round 2102, where this node has no stake
    w.do("execution 2302 - - pr - -")                # so the round was not noted
    w.do("execution 2297 - - pr - -")                # looks at round 2097


def changes(w):
    """Validators join, leave, are jailed and released while blocks commit."""
    quorum = {2101: "0124", 2106: "1234", 2108: "0124"}   # from this looked-up round on
    w.do("execution 2110 2102:3,2105:,2107:01 0:5,2101:01234,2103:0124,2104:01234,2106:1234,2108:^01234/0123 pr - -")
    w.do(f"tc_message 2300 {GENESIS} 1=0,2=0,3=0")
    last = "b1"
    w.block(last, "2300", GENESIS, "1=0,2=0,3=0", "-")
    for r in range(2, 14):
        w.tick(60)
        round_, _, set_round = w.items[last]
        if (round_ + 1) % 4 == 0:                    # this node leads: the certificate comes as votes
            for by in "01234":
                w.vote(by, last)
            w.tick(100)
            w.do("timer leader")
            w.do(w.own)
            last = w.own.split(" ")[1]
            continue
        signers = [who for since, who in quorum.items() if set_round - 200 >= since]
        w.block(f"b{r}", w.qc(last, signers[-1] if signers else "123"))
        last = f"b{r}"
        w.vote("3", last)
        w.vote("5", last)
    w.do("execution 2120 - 2104:5,2115:0123 pr - -")   # the first row of a round stays


def limits(w):
    """Thirty rows stay; a round without a row is an error."""
    rows = lambda a, b, who: ",".join(f"{r}:{who}" for r in range(a, b))
    w.do(f"execution 31 {rows(1, 30, '4')} {rows(1, 30, '0123')} pr - -")          # 30 rows each
    w.do(f"execution 45 {rows(30, 31, '4')} {rows(40, 41, '0123')} pr - -")                          # row 0 goes from both
    w.block("b1", GENESIS)
    w.vote("1", "b1")
    w.do("timer vote")
    w.do(f"execution 55 {rows(31, 34, '4')} - pr - -")
    w.do(f"tc_message 2300 {GENESIS} 1=0,2=0,3=0")
    w.do(f"execution 2200 {rows(2030, 2100, '3')} {rows(2030, 2100, '01234')} pr - -")   # 70 rows
    w.do(f"execution 2200 2020:,2102: 2020:0,2102:0123 pr - -")                    # older than all: goes again


def policies(w):
    """A new broadcaster policy sorts the waiting transactions again."""
    for tx in ("p1", "p2d", "q1", "r1", "r2d", "q2d"):
        w.do(f"tx {tx}")
    w.do("execution 5 - - pr - -")                   # the same policy
    w.do("execution 6 - - p r -")
    w.do("tx r3")
    w.do("tx r4d")
    w.block("b1", GENESIS, txs=("p1", "r2d"))
    w.do("execution 7 - - q p -")
    w.do("execution 8 - - q p 7")
    w.do("tx r5d")
    w.do("execution 9 - - q p 0")
    w.do("tx r5d")
    w.do("tx r1")
    w.tick(60)
    w.block("b2", w.qc("b1"))
    w.tick(60)
    w.do("execution 12 - - - - -")
    w.block("b3", w.qc("b2"))
    w.make("b4", w.qc("b3"))
    w.block("b5", w.qc("b4"))                        # asks for b4
    w.tick(100_000)
    w.do("execution 13 - - pr - -")                  # does not sweep the request book
    w.do("tx p9")                                    # does


def random_events(seed):
    def run(w):
        rng = random.Random(seed)
        w.do(f"tc_message 2300 {GENESIS} 1=0,2=0,3=0")
        tip, w.parent, txs, count = "-", {"-": "-"}, [], 0
        w.items["-"] = (0, 0, 0)

        def signers(name):
            """Mostly every member or all but one."""
            who = w.members(w.items[name][2])
            leave = rng.choice(who + "...." if len(who) > 4 or rng.random() < 0.1 else ".")
            return who.replace(leave, "")

        for _ in range(90):
            w.tick(rng.choice((0, 20, 60, 60, 60, 100, 400)))
            roll, round_ = rng.random(), w.word(0xAE0)
            if roll < 0.12:
                w.update(rng)
            elif roll < 0.2:
                txs.append(rng.choice("pprrq") + str(rng.randrange(1, 40)) + rng.choice(("", "", "d", "d", "w")))
                w.do(f"tx {txs[-1]}")
            elif roll < 0.35 and tip != "-":
                w.vote(rng.choice("012345"), rng.choice((tip, tip, w.parent[tip])) if w.parent[tip] != "-" else tip)
            elif roll < 0.4:
                r = w.items[tip][0]
                w.do(f"tc_message {round_} {w.qc(tip, signers(tip))} " + ",".join(f"{i}={r}" for i in signers(tip)))
            elif roll < 0.45:
                w.do("timer " + rng.choice(("primary", "leader", "vote")))
            else:
                base = w.parent[tip] if rng.random() < 0.06 else tip
                if round_ % 4 == 3 and base == tip != "-" and w.items[tip][0] == round_:   # this node leads next
                    for by in w.members(w.items[tip][2]):
                        w.vote(by, tip)
                    w.tick(100)
                    w.own = None
                    w.do("timer leader")
                    if w.own:
                        name = w.own.split(" ")[1].split("+")[0]
                        w.do(w.own)
                        w.parent[name], tip = tip, name
                        continue
                if w.word(0x838) != sy.NONE_TAG and w.items[tip][0] < round_:
                    just = (*w.t.read_tc(STATE + 0x838).split(" "), "-")
                    base = just[1].split("/")[3]
                elif base == "-":
                    continue
                else:
                    just = (w.qc(base, signers(base)),)
                count += 1
                known = [c.split("@")[0] for c in w.lines[-1].split("\t")[HEADER.index("first_map")].split(",")]
                pool = txs[-6:] if rng.random() < 0.04 else [tx for tx in known if tx != "-"]
                carried = tuple(dict.fromkeys(rng.choice(pool) for _ in range(rng.choice((0, 1, 2))))) if pool else ()
                name = f"s{seed}b{count}"
                w.block(name, *just, txs=carried, age=min(0, (w.now() - w.times[base]) // 1_000_000 - 1), extra=count)
                w.parent[name] = base
                if name in w.stored:
                    tip = name
    return run


TRACES = {"heartbeats": heartbeats, "changes": changes, "limits": limits, "policies": policies,
          **{f"random{n}": random_events(n) for n in range(21, 31)}}


def play_all(target, names=None):
    lines = ["\t".join(HEADER)]
    for name in names or TRACES:
        world = Net(target, name)
        world.own = None
        TRACES[name](world)
        lines += world.lines
    return lines


# One changed target byte sequence each: (label, address, size, new, trace that must change).
NOP5, NOP6 = "90" * 5, "90" * 6
CONTROLS = (
    ("31 jail rows stay", 0x5ACFFED, 5, "48837b1820", "limits"),
    ("31 stake rows stay", 0x5AD053E, 5, "48837b1820", "limits"),
    ("lower execution round taken", 0x2E09CDE, 2, "9090", "heartbeats"),
    ("batches not sorted after a new policy", 0x2E09D07, 5, NOP5, "policies"),
    ("heartbeat within ten rounds", 0x2E09D3C, 6, NOP6, "heartbeats"),
    ("heartbeat without stake", 0x2E0A76F, 6, NOP6, "heartbeats"),
    ("heartbeat far behind", 0x2E0AA96, 6, "90e913030000", "heartbeats"),
    ("jail lookup without the lag", 0x595C565, 7, "498d9600000000", "changes"),
    ("stake lookup without the lag", 0x595E77C, 7, "498d9600000000", "changes"),
    ("validators not compared at a commit", 0x2E16671, 6, "90e969020000", "changes"),
    ("staked validators all join", 0x2E17E0B, 6, NOP6, "changes"),
    ("round of a joined validator unchanged", 0x2E1810A, 3, "909090", "changes"),
)


def controls(img, lines):
    rows = [(label, va, img.blob[img.offset(va):][:size].hex(), new, trace)
            for label, va, size, new, trace in CONTROLS]
    ev.CONTROLS, ev.TRACES, ev.HEADER, ev.Events, ev.World = rows, TRACES, HEADER, Validators, Net
    return "".join(row if len(row) < 240 else row[:240] + "..\n" for row in ev.controls(img, lines).splitlines(True))


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--write", action="store_true", help="rewrite the retained records")
    parser.add_argument("--show", metavar="TRACE", help="print one trace")
    args = parser.parse_args()
    img = x.load_image()
    target = Validators(img)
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
            (HERE / name).write_text(text, encoding="utf-8")
        require((HERE / name).read_text(encoding="utf-8") == text, f"{name} differs")
    print(f"events {len(lines) - 1}; functions executed {len(executed)}; controls {len(CONTROLS)} detected\nOK")


if __name__ == "__main__":
    main()
