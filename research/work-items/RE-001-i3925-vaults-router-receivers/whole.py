"""RE-010 #3925. Replay the three distribution paths against the Rust lifecycle corpus."""
import collections
import hashlib
import json
from pathlib import Path
import sys
from unittest.mock import patch

HERE = Path(__file__).resolve().parent
LIFECYCLE = HERE.parent / "RE-010-i3925-vaults-lifecycle-whole-calls"
sys.path.insert(0, str(LIFECYCLE))
import verify as life
from lifecycle import require, x

# Outer arm, callee, conditional after the callee's call to Vault::distribute.
ROUTES = (
    (0x283cf80, 0x2bddac0, 0x2bdddb6),
    (0x5330160, 0x54a6000, 0x54a62ef),
    (0x53300a0, 0x54a53c0, 0x54a56af),
)


class World(life.l.World):
    """Use the base layout for setup. Only distribution takes the alternate route."""

    def __init__(self, image, patches, arm, callee):
        super().__init__(image, patches)
        self.arm = arm
        self.callee = callee
        self.reads = 0
        self.slots[0x64e1248] = self.clock_read
        self.recorder = bytes(0xb70)
        self.events = []
        self.inputs = []

    def step(self, row):
        if row.va == 0x54a5d6e:
            # Before abs and conversion to whole USDC, observe the signed delta
            # and the single user key copied at 0x54a5cdc..0x54a5ce9.
            value = self.regs[x.R12]
            user = self.b(self.regs[x.RSP] + 0x30, 20)
            vault = self.b(self.regs[x.R15], 20)
            self.inputs.append((value - ((value >> 63) << 64), user, vault))
        return super().step(row)

    def check_rows(self, old, vault):
        vec = self.S + 0x1008
        cap, ptr, count = (self.q(vec + i) for i in (0, 8, 16))
        require(count == old + len(self.inputs) == self.reads, "recorder count")
        require(count <= cap and (not cap or self.live[ptr] == cap * 0xf8), "recorder allocation")
        for i, (value, user, address) in enumerate(self.inputs, old):
            row = ptr + i * 0xf8
            require(self.q(row) == self.q(row + 16) == 1, "single user")
            require(self.b(self.q(row + 8), 20) == user, "recorded recipient")
            require(self.q(row + 24) == 2**63 + 6, "vaultDistribution")
            require(self.b(row + 40, 20) == address == vault, "recorded vault")
            require(self.b(row + 0xe8, 12) == self.b(self.S + 0x60, 12), "block time")
            self.events.append(f"{value}\t{user.hex()}\t{vault.hex()}\t{self.b(row+24, 0x24).hex()}")
        self.inputs.clear()

    def clock_read(self, c):
        require(c.regs[x.RDI] == 0, "expected CLOCK_REALTIME")
        self.words(c.regs[x.RSI], 60, 5)
        c.regs[x.RAX] = 0
        self.reads += 1

    def distribute(self, user, vault, usd):
        # The large Exchange copy shifts its suffix starting at the houses.
        # Reuse the live maps and balances, retaining the recorder between calls.
        base = self.S
        enlarged = self.arm == 0x53300a0
        if enlarged:
            prior = self.b(base, 0x9000)
            self.S = self.new(0x9b70, prior[:0x7c0] + self.recorder + prior[0x7c0:])
        old = self.reads
        before = self.b(self.S, 0x9b70 if enlarged else 0x9000)
        self.seen.clear()
        with patch.object(life.l, "DISTRIBUTE", self.arm):
            reply = super().distribute(user, vault, usd)
        require(self.arm in self.seen, "wrong arm")
        limited = usd >= 0xccccccccccccccc
        require((self.callee in self.seen) == (not limited), "wrong callee")
        require((reply == 0x154) == limited, "wrong quantity limit")
        after = self.b(self.S, len(before))
        if enlarged:
            self.check_rows(old, vault)
            self.recorder = after[0x7c0:0x1330]
            require(after[:0x1008] == before[:0x1008] and after[0x1020:] == before[0x1020:],
                    "change outside record vector")
        else:
            require(after == before and not self.reads, "unexpected inline Exchange change")
        self.S = base
        return reply


def replay(image, arm, callee, branch, cases, record):
    def world(image, patches):
        return World(image, patches, arm, callee)

    lines, pcs = [], set()
    seen = dict(replies=collections.Counter(), words={})
    clocks = 0
    events = []
    with patch.object(life.l, "World", world):
        for case in cases:
            w, rows = life.run(image, case, seen=seen)
            lines.extend(rows)
            pcs.update(w.cache)
            clocks += w.reads
            events.extend(w.events)

        # Skip settlement after a successful distribution, keeping the OK tag.
        # Stop at the first distribution so later requests cannot hide the change.
        case = cases[0]
        end = next(i for i, op in enumerate(case[5]) if op.startswith("distribute")) + 1
        short = (*case[:5], case[5][:end])
        _, original = life.run(image, short)
        require(original[original.index("> " + short[5][-1]) + 1] == "reply\t1a2",
                "control must exercise a successful payout")
        require(life.inverted(image, branch) == {branch: 0x74}, "expected jne after OK check")
        changed, altered = life.run(image, short, {branch: 0x74})
        require(branch in changed.seen and original != altered, "missed settlement mutation")
        require([s for s in original if s.startswith("reply")] == [s for s in altered if s.startswith("reply")],
                "control changed replies")

    if arm == 0x53300a0:
        output = ("\n".join(events) + "\n").encode()
        path = HERE / "distribution.tsv"
        if sys.argv[1:] == ["--save"]:
            path.write_bytes(output)
        require(output == path.read_bytes() and len(events) == clocks > 0, "ledger event drift")
        print("events", len(events), hashlib.sha256(output).hexdigest())
    raw = ("\n".join(lines) + "\n").encode()
    require(raw == life.VECTORS.read_bytes(), "different Rust input vectors")
    digest = hashlib.sha256(raw).hexdigest()
    require(digest == record["vectors"], "unbound vector corpus")
    replies = {k: v for k, v in seen["replies"].items() if k.startswith("distribute ")}
    require(replies == {k: v for k, v in record["replies"].items() if k.startswith("distribute ")},
            "different distribution replies")
    start, stop = image.exact_fde(callee)
    hits = sum(start <= pc < stop for pc in pcs)
    print(f"{arm:#x} -> {callee:#x} FDE={stop-start} PCs={hits} clock_reads={clocks} "
          f"mutation={branch:#x} rejected, replies unchanged")
    print(digest, len(lines), "lines", dict(sorted(replies.items())))


if __name__ == "__main__":
    image = x.load_image()
    record = json.loads((LIFECYCLE / "records.json").read_text())
    require(hashlib.sha256(image.blob).hexdigest() == record["sha256"] == life.TARGET, "node #115")
    require(life.l.r.imports(image)[0x64e1248] == "clock_gettime", "clock slot")
    print(life.TARGET)
    cases = list(life.scenarios.all_scenarios())
    for route in ROUTES:
        replay(image, *route, cases, record)
