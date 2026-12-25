#!/usr/bin/env python3
"""Four instances of node #115's consensus event handler 0x2e098e0, each on its own state, that get
only each other's messages: do they agree on one chain through crashes, splits and lost messages?"""
import argparse
import heapq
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


va = load("validators_115", "RE-008-node115-consensus-validator-history-trace")
sy, ev, x = va.sy, va.ev, va.x
require, STATE, NICHE, KEYS, HEADER = va.require, va.STATE, va.NICHE, va.KEYS, va.HEADER
CELL = {name: i - 3 for i, name in enumerate(HEADER)}
MILLI = 1_000_000
VOTER, BLOCK_SIGNER, BLOCK_SIGNATURE = 8 + 0x48, 0x11C, 0x130


class Node(va.Validators):
    """The handler as validator `me`. The earlier packets always play validator 0."""

    def __init__(self, img, me, patches=None):
        super().__init__(img, patches)
        self.me, self.share = me, 0.6

    def start(self):
        super().start()
        for at in (0x48, 0x810):
            self.m.memory.write(STATE + at, 8, x.to_bits(self.share))
        self.m.memory.put_bytes(STATE + 0xBC0, KEYS[self.me])

    def on_sign_vote(self, cpu):
        super().on_sign_vote(cpu)
        cpu.memory.put_bytes(cpu.regs[x.RDI], ev.signature(self.me))

    def read_message(self, at):
        """The earlier reader expects validator 0 as the sender: check the real one, show it 0."""
        mem, tag = self.m.memory, self.m.memory.read(at, 8) - NICHE
        if tag > 1 or tag == 0:
            return super().read_message(at)
        fields = [(VOTER, KEYS)] if tag == 1 else [(BLOCK_SIGNER, KEYS), (BLOCK_SIGNATURE, [ev.signature(i)[:65] for i in range(4)])]
        for off, values in fields:
            require(mem.bytes_at(at + off, len(values[0])) == values[self.me], "sender")
            mem.put_bytes(at + off, values[0])
        text = super().read_message(at)
        for off, values in fields:
            mem.put_bytes(at + off, values[self.me])
        return text


class Cluster:
    """A network of four nodes with one clock. Everything a node receives was sent by a node before,
    except transactions, timer events, block replies (the handler does not serve them) and the
    execution layer's answer to a commit, which this class makes."""

    def __init__(self, nodes, name, seed):
        self.nodes, self.name, self.rng = nodes, name, random.Random(seed)
        self.queue, self.count, self.lines = [], 0, []
        self.now = 100 * 10 ** 9
        self.text, self.txs, self.parent, self.round = {}, {}, {}, {}
        self.has = [set() for _ in nodes]
        self.commits = [[] for _ in nodes]
        self.armed = [{} for _ in nodes]
        self.halted = 0                               # commits of a node while nothing should commit
        self.down = lambda a, b: False                # is the link from a to b cut now?
        self.change = lambda sender, to, text: text   # what a faulty sender does to a message
        self.latency = lambda: self.rng.randrange(5, 40) * MILLI
        self.execute = lambda node, name: f"execution {self.round[name]} - - pr - -"
        for node in nodes:
            node.start()
        for i in range(len(nodes)):
            self.arm(i, "primary")
        self.arm(1, "leader")                         # who leads round 1

    def at(self, millis):
        return 100 * 10 ** 9 + millis * MILLI

    def post(self, delay, to, text, check=None):
        self.count += 1
        heapq.heappush(self.queue, (self.now + delay, self.count, to, text, check))

    def arm(self, i, timer, when=None):
        """The periods are the ones in the state (+0xa88, +0xaa8)."""
        if when is None:
            at = STATE + {"primary": 0xA88, "leader": 0xAA8}[timer]
            when = self.now + self.nodes[i].m.memory.read(at, 8) * 10 ** 9 + self.nodes[i].m.memory.read(at + 8, 4)
        self.armed[i][timer] = when
        self.post(when - self.now, i, f"timer {timer}", (timer, when))

    def send(self, sender, to, text):
        text = self.change(sender, to, text)
        if text and not self.down(sender, to):
            self.post(0 if sender == to else self.latency(), to, text)

    def everyone(self, sender, text):
        for to in range(len(self.nodes)):
            self.send(sender, to, text)

    def learn(self, text):
        """`name+tx+tx by time just`"""
        head, _, _, *just = text.split(" ")
        name, *txs = head.split("+")
        link = just[0] if len(just) == 1 else just[1] if just[3] == "-" else just[3]
        self.text[name], self.txs[name], self.parent[name] = text, txs, link.split("/")[3]
        self.round[name] = int(just[0].split("/")[0]) + 1
        return name

    def serve(self, asker, until, after):
        """A peer that holds the block answers with the chain above `after`."""
        delay = self.latency() + self.latency()
        peers = [p for p in range(len(self.nodes)) if p != asker and until in self.has[p]
                 and not self.down(asker, p) and not self.down(p, asker)]
        if not peers:
            return self.post(delay, asker, f"failed {until}")
        peer, chain, name = self.rng.choice(peers), [], until
        while name in self.has[peer] - {"-"} and self.round[name] > int(after):
            chain.append(self.text[name] + (" with " + " ".join(self.txs[name]) if self.txs[name] else ""))
            name = self.parent[name]
        self.post(delay, asker, " | ".join((f"reply {until} {after}", *reversed(chain))))

    def deliver(self, i, text):
        node = self.nodes[i]
        clock = f"{self.now // 10 ** 9}:{self.now % 10 ** 9}"
        cells = node.play(clock, text)
        self.lines.append("\t".join((f"{self.name}@{i}", clock, text, *cells)))
        self.has[i].update(cells[CELL["pending"]].split(","))
        for timer in cells[CELL["timers"]].split(","):
            if timer != "-":
                self.arm(i, timer)
        secs, nanos = map(int, cells[CELL["min_vote_time"]].split(":"))
        if (when := secs * 10 ** 9 + nanos) > self.now and self.armed[i].get("vote") != when:
            self.arm(i, "vote", when)
        for message in cells[CELL["messages"]].split("; "):
            kind, _, rest = message.partition(" ")
            if kind.startswith("block"):
                name = next(e[1] for e in node.events if e[0] == "signed" and e[1] != "message")
                time, just = rest.split(" ", 1)
                text = f"{name}{kind[len('block'):]} {i} {time} {just}"
                self.learn(text)
                self.everyone(i, f"block {text}")
            elif kind == "vote":
                item, _, to = rest.split(" ")
                self.send(i, int(to), f"vote {i} {item}")
            elif kind == "timeout":
                self.everyone(i, f"timeout {i} {rest}")
            elif kind == "tc":
                self.everyone(i, f"tc_message {rest}")
            elif kind == "request":
                until, _, after = rest.split(" ")
                self.serve(i, until, after)
            elif kind == "committed":
                self.commits[i].append(rest)
                self.post(2 * MILLI, i, self.execute(i, rest))
            else:
                require(message == "-", f"message {message}")

    def transactions(self, first, last, every):
        """Clients give each node every transaction, at slightly different times."""
        for k, t in enumerate(range(first, last, every)):
            label = self.rng.choice("pr") + str(k + 1)
            for i in range(len(self.nodes)):
                self.post(self.at(t) - self.now + self.latency(), i, f"tx {label}")

    def run(self, until):
        """Play the queue up to `until` milliseconds."""
        while self.queue and self.queue[0][0] <= self.at(until):
            self.now, _, to, text, check = heapq.heappop(self.queue)
            if check and self.armed[to].get(check[0]) != check[1]:
                continue                              # the timer was set again
            self.deliver(to, text)
        self.now = self.at(until)

    def agreed(self):
        """No two nodes commit different blocks at the same place; the common chain."""
        longest = max(self.commits, key=len)
        for mine in self.commits:
            require(mine == longest[:len(mine)], f"{self.name}: nodes disagree: {self.commits}")
        require(all(self.parent[b] == a for a, b in zip(longest, longest[1:])), "committed chain")
        return longest


def steady(c):
    """Under load, then idle: empty blocks come when the leader timer ends."""
    c.transactions(0, 500, 90)
    c.run(3000)


def crash(c):
    """Validator 2 is unreachable for a while; its rounds end in timeouts. Then it catches up."""
    c.transactions(0, 13_000, 500)
    c.run(500)
    c.down = lambda a, b: a != b and 2 in (a, b)
    c.run(9_500)
    c.down = lambda a, b: False
    c.run(13_000)


def split(c):
    """Two and two cannot commit; after the split they go on."""
    c.transactions(0, 24_000, 2000)
    c.run(500)
    before = [len(m) for m in c.commits]
    c.down = lambda a, b: (a < 2) != (b < 2)
    c.run(24_000)
    c.halted = max(len(m) - n for m, n in zip(c.commits, before))
    c.down = lambda a, b: False
    c.run(29_000)


def two_blocks(c):
    """Validator 3 sends validators 1 and 2 another block than the rest in each of its rounds."""
    def change(sender, to, text):
        if sender != 3 or not text.startswith("block ") or to not in (1, 2):
            return text
        _, head, by, time, just = text.split(" ", 4)
        name, *txs = head.split("+")
        secs, nanos = time.split(":")
        other = f"{'+'.join((name + 'x', *txs))} {by} {secs}:{int(nanos) + 1} {just}"
        c.learn(other)
        return f"block {other}"

    c.change = change
    c.transactions(0, 13_000, 350)
    c.run(14_000)


def validators(c):
    """At rounds past 2,200, where the histories are read 200 rounds back: validator 3 loses its
    stake, gets it again, is jailed and let out."""
    for i in range(4):
        c.post(0, i, f"tc_message 2300 {va.GENESIS} 1=0,2=0,3=0")
    rows = "- 2106:012,2112:0123" if c.name == "stakes" else "2106:3,2112: -"
    c.execute = lambda node, name: f"execution {c.round[name]} {rows if c.round[name] == 2301 else '- -'} pr - -"
    c.transactions(0, 1200, 90)
    c.run(10_000 if c.name == "stakes" else 1100)


def lossy(seed):
    def run(c):
        """Each message is lost with some probability; delays reach a second."""
        lose = c.rng.choice((0.05, 0.1, 0.2))
        c.down = lambda a, b: a != b and c.rng.random() < lose
        c.latency = lambda: int(c.rng.choice((10, 30, 60, 200, 1000)) * c.rng.random() * MILLI) + MILLI
        c.transactions(0, 9_000, 300)
        c.run(10_000)
    return run


WORLDS = {"steady": steady, "crash": crash, "split": split, "two_blocks": two_blocks, "stakes": validators, "jail": validators,
          **{f"lossy{n}": lossy(n) for n in range(1, 4)}}


def play_all(nodes, names=None, strict=True):
    lines, commits = ["\t".join(HEADER)], ["network\tvalidator\tcommitted"]
    for name in names or WORLDS:
        c = Cluster(nodes, name, name)
        WORLDS[name](c)
        agreed = c.agreed()
        # One certificate may still arrive just before the split and commit a block after it.
        require(not strict or len(agreed) > 2 and c.halted <= 1, f"{name}: progress")
        lines += c.lines
        commits += [f"{name}\t{i}\t{','.join(mine) or '-'}" for i, mine in enumerate(c.commits)]
    return lines, commits


# Changed target bytes that the committed chains must reveal: (label, network, patches, share of the
# validators that a certificate needs, a field of the state that the harness sets to 0.6 otherwise).
CONTROLS = (
    ("a third of the stake is enough", "split", {0x4D3E2EE: "ba06000000"}, 0.4),
    ("the same, and a commit across a skipped round", "split", {0x4D3E2EE: "ba06000000", 0x2E15D4A: "90" * 6}, 0.4),
    ("no timeout is sent when the timer ends", "crash", {0x2E09A35: "90" * 5}, 0.6),
    ("a newer QC in a timeout for another round is ignored", "lossy2", {0x2E0C03B: "0f83"}, 0.6),
)


def controls(img, commits):
    rows = ["control\tnetwork\taddresses\tfirst difference"]
    for label, name, patches, share in CONTROLS:
        nodes = [Node(img, i, {at + k: b for at, new in patches.items() for k, b in enumerate(bytes.fromhex(new))}) for i in range(4)]
        for node in nodes:
            node.share = share
        expected = [row for row in commits if row.startswith(name + "\t")]
        try:
            found = play_all(nodes, [name], strict=False)[1][1:]
            difference = next((f"{got} for {want.split(chr(9))[2]}" for got, want in zip(found, expected) if got != want), None)
        except (va.ev.Mismatch, x.Halt, x.Panicked) as error:
            difference = f"{type(error).__name__}: {error}"
        require(difference, f"control not detected: {label}")
        difference = difference.replace("\t", " ")
        rows.append("\t".join((label, name, ",".join(f"{at:#x}" for at in patches), difference[:200])))
    return "\n".join(rows) + "\n"


def known_functions():
    """Functions whose bytes the earlier packets on this handler pin."""
    names = ("RE-008-node115-consensus-event-trace", "RE-008-node115-consensus-sync-event-trace",
             "RE-008-node115-consensus-validator-history-trace")
    return {int(row.split("\t")[0], 16) for name in names
            for row in (HERE.parent / name / "functions.tsv").read_text().splitlines()[1:]}


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--write", action="store_true", help="rewrite the retained records")
    parser.add_argument("--show", metavar="NETWORK", help="print one network's events")
    parser.add_argument("--seeds", nargs=2, type=int, metavar=("FROM", "TO"), help="more lossy networks; writes their trace to stdout")
    args = parser.parse_args()
    img = x.load_image()
    nodes = [Node(img, i) for i in range(4)]
    if args.seeds:
        WORLDS.update({f"lossy{n}": lossy(n) for n in range(*args.seeds)})
        print("\n".join(play_all(nodes, [f"lossy{n}" for n in range(*args.seeds)], strict=False)[0]))
        return
    if args.show:
        c = Cluster(nodes, args.show, args.show)
        WORLDS[args.show](c)
        for line in c.lines:
            cells = line.split("\t")
            print(cells[0][-1], *cells[1:3], "|", " ".join(
                f"{k}={v}" for k, v in zip(HEADER, cells) if v != "-" and k in ("error", "alerts", "timers", "messages", "round", "committed")))
        for i, mine in enumerate(c.commits):
            print(i, *mine)
        c.agreed()
        return
    lines, commits = play_all(nodes)
    executed = set().union(*(node.m.real.found for node in nodes)) | {ev.HANDLER}
    more = sorted(executed - known_functions())
    records = {"trace.tsv": "\n".join(lines) + "\n", "commits.tsv": "\n".join(commits) + "\n",
               "functions.tsv": "va\tfde_bytes\tsha256\n" + "".join(ev.function_row(img, at) for at in more),
               "controls.tsv": controls(img, commits)}
    for name, text in records.items():
        if args.write:
            (HERE / name).write_text(text)
        require((HERE / name).read_text() == text, f"{name} differs")
    print(f"networks {len(WORLDS)}; events {len(lines) - 1}; functions executed {len(executed)}, {len(more)} of them new; controls {len(CONTROLS)} detected\nOK")


if __name__ == "__main__":
    main()
