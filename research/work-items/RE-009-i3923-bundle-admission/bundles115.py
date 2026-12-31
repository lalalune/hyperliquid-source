"""What #115 does with the signed action bundles of a block before it admits an action.

`blocks.tsv`: each row is one block on the state that the row before left. The begin step's
clock is set as in RE-012-i11358-state-file-cancels, `tx_index` is cleared, then the target's in-place collect
0x5961480 maps the bundles in order with 0x58679a0, and #115 writes its state file. The
rows of the bundle checks (signers and their errors) are given; everything from the gate
on is the target's.

`gate.tsv`: the gate 0x3c3cfc0 alone. `order.tsv`: the order that 0x548c8e0 gives the
actions of one bundle.

The target is interpreted by `tools/x86_115.py`. It never runs as a process.
"""
import hashlib
import json
import struct
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
CANCELS = HERE.parent / "RE-012-i11358-state-file-cancels"
sys.path[:0] = [str(CANCELS), str(HERE.parents[2] / "tools")]
import live  # noqa: E402
import mp  # noqa: E402
import orders115 as o  # noqa: E402

x = live.x
COLLECT, GATE, SPLIT = 0x5961480, 0x3C3CFC0, 0x548C8E0
ACTION, ROW = 0x168, 0x90
OK, REFUSED, UNKNOWN_USER = 0x1A2, 0xC6, 0x5B
DAY = 86_400_000
NAMES = o.NAMES | {"X": b"\x77" * 20}


class Bundles(live.Live):
    """Records the reply of each action: at the return of the admission 0x54848e0, or where
    0x5867480 stores the tag of a refused bundle."""

    def __init__(self, *args):
        super().__init__(*args)
        self.replies, self.kinds = {}, {}
        # The text of an error (0x46de430) reads the host. An empty string stands for it.
        self.stand_in(0x46DE430, lambda c: self.words(c.regs[x.RDI], 0, 1, 0))

    def step(self, row):
        if row.va in (0x5867747, 0x5867682):
            sp = self.regs[x.RSP]
            action = self.q(sp + 0x260)
            if row.va == 0x5867747:
                self.replies[action] = o.result(self, self.b(sp + 0x1E0, 0x80), self.kinds[action])
            else:
                self.replies[action] = "refused %#x" % self.u(sp + 0xB0, 2)
        return super().step(row)

    def owned(self, data):
        """Memory that the target frees."""
        at = self.new(len(data), data)
        self.live[at] = len(data)
        return at

    def action(self, at, nonce, body):
        self.memory.copy(at + 0x10, body, 0x138)
        self.words(at + 0x148, nonce)

    def bundle(self, sender, nonce, actions, kinds=()):
        """The bundle and its row for 0x58679a0: the bundle, then the vector of its checked actions."""
        records = self.zero(ACTION * max(len(actions), 1))
        for n, (_, _, at, body) in enumerate(actions):
            self.action(records + ACTION * n, at, body)
        self.kinds.update({records + ACTION * n: kind for n, kind in enumerate(kinds)})
        bundle = self.zero(0x40)
        self.words(bundle, len(actions), records, len(actions), nonce)
        self.memory.put_bytes(bundle + 0x20, sender)
        rows = self.owned(bytes(ROW * len(actions))) if actions else 16
        for n, (account, key, _, _) in enumerate(actions):
            row = rows + ROW * n
            self.words(row, records + ACTION * n, 0, n)
            known = account != NAMES["X"]
            self.memory.put_bytes(row + 0x20, struct.pack("<H", OK if known else UNKNOWN_USER))
            for at, who in ((3, account), (0x17, account), (0x2B, key)):
                self.memory.put_bytes(row + 0x20 + at, who if known else bytes(20))
        return records, (bundle, len(actions), rows, len(actions))

    def run_block(self, bundles):
        made = [self.bundle(*bundle) for bundle in bundles]
        rows = self.owned(b"".join(struct.pack("<4Q", *row) for _, row in made))
        state, tree = self.new(8, struct.pack("<Q", self.S)), self.zero(24)
        turn, out = self.zero(48), self.zero(24)
        self.words(turn, rows, rows, len(made), rows + 0x20 * len(made), state, tree)
        self.call(COLLECT, (out, turn))
        assert self.q(out + 16) == len(made)
        replies = []
        for n, (records, (_, count, *_)) in enumerate(made):
            assert self.q(self.q(out + 8) + 24 * n + 16) == count, "one reply for each action"
            replies.append([self.replies[records + ACTION * k] for k in range(count)])
        return replies


def parse(block):
    """`E/5: A/6 noop; D+P/7 cancel 0:1 | G/8:` has two bundles. The number after `/` is the
    nonce, from the time of the block on; `P` signs for `D`."""
    for bundle in block.split(" | "):
        head, _, rest = bundle.partition(":")
        sender, _, nonce = head.partition("/")
        actions = []
        for text in filter(None, (part.strip() for part in rest.split(";"))):
            who, kind, *args = text.split()
            who, _, at = who.partition("/")
            account, _, key = who.partition("+")
            actions.append((account, key or account, int(at), kind, args))
        yield sender, int(nonce), actions


OLD = 5 * DAY
BLOCKS = f"""
E/0: A/0 noop; B/1 cancel 0:101
G/0: A/2 noop; B/2 cancel 0:102
E/-200: A/0 noop
P/{-OLD}: A/0 noop
P/{DAY + 1}: A/0 noop
E/0: D/0 name late; G/1 noop
G/0: D/0 noop | E/0: D/0 noop | G/1: D/1 noop
E/5: E/5 noop; E/6 noop; X/7 noop
G/5: X/7 noop; A/{-OLD} noop
E/7: | G/8:
F/0: F/1 noop
E/0: A/0 noop | E/0: A/1 noop | E/1: A/2 noop
D/0: D/1 noop | P/0: D+P/1 noop
E/0: C/0 name third; A/1 cancel 0:108; B/2 cancel 0:102; A/3 noop
G/0: B/2 cancel 0:103 | P/0: B/2 cancel 0:103; B/3 cancel 0:103
""".strip().splitlines()


def one_block(w, ms, block):
    bundles = list(parse(block))
    made = []
    for sender, nonce, actions in bundles:
        rows = [(NAMES[a], NAMES[k], ms + at, w.body(o.action(kind, args))) for a, k, at, kind, args in actions]
        made.append((NAMES[sender], ms + nonce, rows, [action[3] for action in actions]))
    return " | ".join("; ".join(row) or "-" for row in w.run_block(made))


def blocks(image, raw, patches=None, lines=BLOCKS):
    w = Bundles(image, live.Loaded(image, raw), patches)
    out = []
    for n, block in enumerate(lines):
        ms = o.T0 + 1000 + 200 * n
        o.clock(w, ms)
        w.words(w.S, 0)
        got = one_block(w, ms, block)
        # The count of the actions so far, `ctx.tx_index`. The end step clears it (0x548b039).
        ran = sum(len(bundle[2]) for bundle in parse(block))
        assert (w.q(w.S), w.q(w.S + 8)) == (1, ran) if ran else w.q(w.S) == 0
        w.words(w.S, 0)
        out.append("\t".join([str(ms), block, got, hashlib.sha256(w.file()).hexdigest()]))
    return "".join(line + "\n" for line in out)


# The senders of the gate. Of the four validators in the allowed list, F and J are signers.
# J is in the jail, and Q is the signer of a validator that is not in the list.
J = b"\x4a" * 20
SENDERS = {"E": o.E, "F": o.F, "J": J, "Q": o.Q, "G": o.G}
VOTES = {
    "hash": (0xDC, None), "digest": (0xDD, None), "unjailSelf": (0xC2, 0), "jailSelf": (0xC2, 1), "voteJail": (0xC2, 2),
    "noop": (0x86, None), "cancel": (0x89, None), "global": (0, None),
}


def gate_state(raw):
    t = mp.load(raw)
    staking = t["exchange"]["c_staking"]
    staking.put("allow_all_validators", False)
    profiles = staking["validator_to_profile"]
    profile = mp.Map(profiles[0][1])
    profile.put("signer", o.hexed(J))
    profiles.append([o.hexed(b"\x4b" * 20), profile])
    staking.put("allowed_validators", [o.hexed(bytes([v]) * 20) for v in (0x0E, 0x4B)])
    staking["jailed_signers"].put("current", [o.hexed(J)])
    return mp.dump(t)


def gate(image, raw, patches=None):
    loaded, out = live.Loaded(image, gate_state(raw)), []
    kinds = ["", "noop", "cancel", "global", "hash", "digest", "jailSelf", "unjailSelf", "voteJail", "hash hash", "hash digest",
             "digest voteJail", "voteJail noop", "noop hash"]
    w = Bundles(image, loaded, patches)
    for sender, who in SENDERS.items():
        for flag in (0, 1):
            for near in (0, 1):
                got = []
                for actions in kinds:
                    names = actions.split()
                    records = w.zero(ACTION * max(len(names), 1))
                    for n, name in enumerate(names):
                        kind, sub = VOTES[name]
                        w.words(records + ACTION * n + 0x10, kind, sub or 0)
                        w.words(records + ACTION * n + 0x38, 500 + near)
                    bundle, byte = w.zero(0x40), w.new(1, bytes([flag]))
                    w.words(bundle, len(names), records, len(names), 0)
                    w.memory.put_bytes(bundle + 0x20, who)
                    w.call(GATE, (w.S + 0xD88, 2, bundle, 500, byte))
                    if w.regs[x.RAX] & 0xFF:
                        got.append(actions or "(empty)")
                out.append("\t".join([sender, "flag %d" % flag, "height %+d" % near, "all" if len(got) == len(kinds) else ", ".join(got) or "none"]))
    return "".join(line + "\n" for line in out)


LIMIT = lambda tif: {"limit": {"tif": tif}}
modify = lambda tif: {"oid": 1, "order": o.order(0, True, "5", "4", t=LIMIT(tif))}
# `*` marks an action inside a `multiSig`.
KINDS = {
    "noop": {"type": "noop"},
    "cancel": {"type": "cancel", "cancels": [{"a": 0, "o": 1}]},
    "cloid": {"type": "cancelByCloid", "cancels": [{"asset": 0, "cloid": o.cloid(1)}]},
    "gtc": o.orders(o.order(0, True, "5", "4")),
    "alo": o.orders(o.order(0, True, "5", "4", t=LIMIT("Alo"))),
    "alo+alo": o.orders(*[o.order(0, True, "5", "4", t=LIMIT("Alo"))] * 2),
    "alo+gtc": o.orders(o.order(0, True, "5", "4", t=LIMIT("Alo")), o.order(0, True, "5", "4")),
    "none": o.orders(),
    "modify-gtc": {"type": "modify"} | modify("Gtc"),
    "modify-alo": {"type": "modify"} | modify("Alo"),
    "modifies-alo": {"type": "batchModify", "modifies": [modify("Alo")] * 2},
    "modifies-mix": {"type": "batchModify", "modifies": [modify("Alo"), modify("Ioc")]},
    "name": {"type": "setDisplayName", "displayName": "x"},
}
ORDERS = """
gtc cancel alo noop
noop noop cancel cancel
name cloid gtc modify-alo cancel alo noop name
alo+gtc alo+alo none modifies-mix modifies-alo modify-gtc
*noop noop *cancel cancel *alo alo *gtc
cancel *cloid alo *modifies-alo cancel name *noop
""".strip().splitlines()


def order(image, raw, patches=None):
    w = Bundles(image, live.Loaded(image, raw), patches)
    out = []
    for line in ORDERS:
        bodies = []
        for kind in line.split():
            body = w.body(json.dumps(KINDS[kind.lstrip("*")], sort_keys=True))
            if kind[0] == "*":
                inner, body = body, w.zero(0x200)
                w.words(body, 0xBA)
                w.words(body + 0x20, inner)
            bodies.append((o.A, o.A, 0, body))
        records, (_, count, rows, _) = w.bundle(o.E, 0, bodies)
        # 0x548c8e0 gets the address of the action field +0x10 through the row.
        ret, vec = w.zero(24), w.zero(24)
        w.words(vec, count, rows, count)
        w.call(SPLIT, (ret, vec))
        assert w.q(ret + 16) == count
        out.append(line + "\t" + " ".join(str(w.q(w.q(ret + 8) + ROW * n + 0x10)) for n in range(count)))
    return "".join(line + "\n" for line in out)


def tables(image, raw):
    return {"blocks.tsv": blocks(image, raw), "gate.tsv": gate(image, raw), "order.tsv": order(image, raw)}


if __name__ == "__main__":
    start = (CANCELS / "orders.rmp").read_bytes()
    for name, table in tables(x.load_image(), start).items():
        (HERE / name).write_text(table)
        print(name, table, sep="\n")
