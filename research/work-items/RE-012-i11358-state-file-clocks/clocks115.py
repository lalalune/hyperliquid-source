"""What #115 does with the three words of the post-only period and with field `s` of `ust`
after a start from a state file: `clocks.rmp`, `blocks.tsv` and `class.tsv`.

`clocks.rmp` is `orders.rmp` of RE-012-i11358-state-file-cancels with a begin period of one
second, accounts without `s`, one with `s` = `s`, and three HLP addresses.

`blocks.tsv`: each row is one block on the state that the row before left.
1. The caller of the begin step, 0x5483850, runs up to its call of the begin step 0x54b66b0,
   or to 0x5483e0e if no new period begins. So clock, height, round and
   `begin_block_logic_guard` are its work.
2. If the call was reached, 0x54ba946..0x54bac46 of the begin step runs on the same state.
   This is what sets the end of the post-only period.
3. The bundles run as in RE-009-i3923-bundle-admission, with the gate and the admission.
4. The writer 0x5480950 gives the file.
The other steps of the begin step do not run here. `whole_begin` runs the begin step from its
caller to 0x54bac46 on a copy, without the calls in SKIPPED, and must give the same three words.

`class.tsv`: single actions on changed states, for field `s`.

The target is interpreted by `tools/x86_115.py`. It never runs as a process.
"""
import hashlib
import json
import struct
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
PACKETS = HERE.parent
CANCELS = PACKETS / "RE-012-i11358-state-file-cancels"
sys.path[:0] = [str(CANCELS), str(PACKETS / "RE-009-i3923-bundle-admission"), str(HERE.parents[2] / "tools")]
import bundles115 as b  # noqa: E402
import live  # noqa: E402
import mp  # noqa: E402
import orders115 as o  # noqa: E402

x = live.x
# A list of 10,001 rows needs more than the usual 4 MB.
x.HEAP_SIZE = 0x2000000
CALLER, NO_PERIOD, BEGIN_CALL, BEGIN = 0x5483850, 0x5483E0E, 0x5483A78, 0x54B66B0
RENEW, RENEWED = 0x54BA946, 0x54BAC46
CHAIN, LAST, UNTIL, UNTIL_HEIGHT = 0xB9A, 0x4288, 0x4294, 0x4228
# H is in the list of 0x421a3c0, J and K in that of 0x421a520. S has `s` = `s`. T is a system address.
H, J, K = (bytes.fromhex(v) for v in ("2e3d94f0562703b25c83308a05046ddaf9a8dd14", "010461c14e146ac35fe42271bdc1134ee31c703a", "31ca8395cf837de08b24da3f660e77761dfb974b"))
S, T = b"\x53" * 20, b"\x20" + bytes(18) + b"\x01"
NAMES = {"H": H, "J": J, "K": K, "S": S, "T": T}
o.NAMES.update(NAMES)
b.NAMES.update(NAMES)
MAX_ROWS = 10_000

# Calls and reads of the begin step before RENEW that need threads of the host, and reads of what they
# would have given.
SKIPPED = frozenset((
    0x54B6C5E, 0x54B6C83, 0x54B71DB, 0x54B73C2, 0x54B73DC, 0x54B76C4, 0x54B77D9, 0x54B7E22, 0x54B7E3C, 0x54B85F2, 0x54B860C,
    0x54B87B9, 0x54B87C4, 0x54B87C7, 0x54B87FF, 0x54B880A, 0x54B8B42, 0x54B8B5C, 0x54B8D8A, 0x54B8E54, 0x54B8E74, 0x54BA941,
))
# A step that also needs threads: from its first instruction to the place where the target goes on if it is not due.
NOT_DUE = (0x54B9781, 0x54BA936)


class Stop(Exception):
    pass


class World(b.Bundles):
    stops, skipped = frozenset(), frozenset()

    def step(self, row):
        if row.va in self.stops:
            raise Stop(row.va)
        if self.skipped and row.va == NOT_DUE[0]:
            return NOT_DUE[1]
        if row.va in self.skipped:
            self.regs[x.RAX] = 0
            return row.next
        return super().step(row)

    def until(self, stops, entry, args, skipped=frozenset()):
        """Run to the first of `stops` and give its address."""
        self.stops, self.skipped = frozenset(stops), skipped
        regs = list(self.regs)
        try:
            self.call(entry, args)
        except Stop as stop:
            return stop.args[0]
        finally:
            self.regs[:] = regs
            self.stops = self.skipped = frozenset()
        raise AssertionError("no stop")

    def enter(self, ns, stops, skipped=frozenset()):
        seconds, nanos = divmod(ns, 10**9)
        days, seconds = divmod(seconds, 86_400)
        time = self.new(12, struct.pack("<iII", live.packed_day(days), seconds, nanos))
        state = self.new(8, struct.pack("<Q", self.S))
        return self.until(stops, CALLER, (self.zero(0x40), state, time, self.q(self.S + 0x30) + 1, 0), skipped)

    def begin(self, ns):
        """Steps 1 and 2. Whether a period of the guard began."""
        if self.enter(ns, (BEGIN_CALL, NO_PERIOD)) == NO_PERIOD:
            return False
        frame = self.zero(0x4000) + 0x3000
        self.words(frame + 0x18, self.S)
        self.words(frame + 0x118, self.S + 0x60)
        self.memory.put_bytes(frame + 0x428, self.b(self.S + CHAIN, 1))
        regs = list(self.regs)
        self.regs[x.RSP], self.regs[3] = frame, self.S
        pc = RENEW
        while pc != RENEWED:
            pc = super().step(self.fetch(pc))
        self.regs[:] = regs
        return True

    def fetch(self, pc):
        return x.decode(self.read_code, pc)

    def period(self):
        return self.b(self.S + LAST, 12), self.b(self.S + UNTIL, 12), self.q(self.S + UNTIL_HEIGHT)


def first(raw):
    t = mp.load(raw)
    e = t["exchange"]
    # One long period for the other periodic steps, so that they rest.
    for _, value in e:
        if isinstance(value, mp.Map) and "bucket_millis" in dict((k, 0) for k, _ in value if isinstance(k, str)):
            value.put("bucket_millis", 10**13)
    e["begin_block_logic_guard"].put("bucket_millis", 1000)
    # Nothing that another step of the begin step would do: no scheduled cancel and no removal of a key.
    for _, row in e["user_to_scheduled_cancel"]:
        row.drop("t")
    e["agent_tracker"].put("user_to_pending_agent_removals", [])
    ust = e["locus"]["ust"]
    for _, row in ust:
        if row.get("s") == "v":
            row[:] = [pair for pair in row if pair[0] != "s"]
    ust.extend([[o.hexed(v), o.M(**({"s": "s"} if v == S else {}))] for v in (H, J, K, S)])
    # Known accounts, for the check of the signer that hl-node also does.
    known = [[o.hexed(v), o.M(b=[[0, o.M(t=10**12)]])] for v in NAMES.values()]
    e["locus"]["scl"]["user_states"].extend(known)
    e["locus"]["scl"]["meta"]["token_infos"][1]["frozen_users"].append(o.hexed(H))
    return mp.dump(t)


# Seconds after T0, then the bundles as `parse` of bundles115.py reads them. `long` is a `cancel` of
# 10,001 rows of one market.
BLOCKS = """
0.2            | E/0: A/0 noop
0.25           | E/0: H/0 cancel 0:999; S/0 cancel 0:999; A/1 cancel 10000:999; B/2 cloid 0:999; J/0 noop
30.25          | E/0: A/0 noop
30.250000001   | E/1: A/1 noop
31             | E/0: A/0 cancel 0:108
31.5           | E/0: S/0 cancel 10000:999; S/1 noop
31.55          | E/0: K/0 cloid 0:999
40             | E/0: H/0 cancel 99:1; H/1 cancel 10000:1; H/2 cancel 10000:1 99:1; H/-432000000 cancel 0:1 | G/0: H/3 cancel 0:1
61.55          | E/0: A/0 noop
62.6           | E/0: J/0 cancel
92.6           | E/0: A/0 noop
93.7           | E/0: J/0 cancel 0:1 99:1
94.8           | E/0: C/0 cancel 0:100; T/0 cancel 0:999
95.9           | E/0: H/0 cancel 0:999; D/0 cancel 0:1; D/1 noop
125.900000001  | E/0: A/0 cancel 10000:118 0:109
190.000000007  | E/0: A/0 noop; J/1 cancel 0:1
""".strip().splitlines()


def action(kind, args, plain=o.action):
    if kind == "long":
        return json.dumps({"type": "cancel", "cancels": [{"a": int(args[0]), "o": 1}] * (MAX_ROWS + 1)}, separators=(",", ":"), sort_keys=True)
    return plain(kind, args)


b.o.action = action


def nanoseconds(text):
    seconds, _, part = text.strip().partition(".")
    return int(seconds) * 10**9 + int(part.ljust(9, "0"))


def shown(period):
    last, until, height = period
    words = lambda raw: "/".join(map(str, struct.unpack("<iII", raw)))
    return "%s %s %d" % (words(last), words(until), height)


def blocks(image, raw, patches=None, lines=BLOCKS, check=True, keep=None):
    w = World(image, live.Loaded(image, raw), patches)
    w.step_limit = 200_000_000
    assert w.file() == raw, "#115 writes the state as it read it"
    out = []
    for line in lines:
        at, _, block = line.partition("|")
        ns = o.T0 * 10**6 + nanoseconds(at)
        whole = whole_begin(w, ns) if check else None
        begun = w.begin(ns)
        if check and (begun, w.period()) != whole:
            raise AssertionError("the whole begin step gives %s, not %s" % (whole, w.period()))
        w.words(w.S, 0)
        got = b.one_block(w, ns // 10**6, block.strip())
        w.words(w.S, 0)
        file = w.file()
        if keep:
            (keep / ("%d.rmp" % len(out))).write_bytes(file)
        out.append("\t".join([str(ns), "begin" if begun else "-", block.strip(), got, shown(w.period()), hashlib.sha256(file).hexdigest()]))
    return "".join(line + "\n" for line in out)


def whole_begin(w, ns):
    """The begin step from its caller, on a copy: the words at RENEWED, or as the caller leaves them."""
    top, owned, heap = w.top, dict(w.live), bytes(w.memory.heap)
    begun = w.enter(ns, (RENEWED, NO_PERIOD), SKIPPED) == RENEWED
    period = w.period()
    w.top, w.live = top, owned
    w.memory.heap[:] = heap
    return begun, period


# The changes to the state, and then account, action and arguments. `outcome` puts the base token 1 of the pair
# into `utd`, `side` into `tto`, and `quote` its quote token 0 into both. `open` gives the first DEX the deployer
# record of the first DEX of alternate.rmp, without `ss`. `list` also has `ss`, where A and S are approved.
CLASSES = """
-       A cancel 0:999
-       A cancel 10000:999
-       A cancel 10000:999 0:999
-       A cancel
-       A cancel 99:1
-       A cancel 0:1 99:1
-       C cancel 0:1 10000:1
-       A cloid 0:999
-       A noop
-       A name abc
-       A big true
-       A agent
-       A convert
-       A scheduled
-       S cancel 0:999
-       S cancel 10000:999
-       S cancel
-       S cloid 0:999
-       T cancel 0:999
-       H cancel 0:999
-       J long 0
-       S long 0
-       A long 99
-       C long 10000
outcome A cancel 10000:999
outcome S cancel 10000:999
side    A cancel 10000:999
side    S cloid 10000:999
quote   A cancel 10000:999
quote   S cancel 10000:999
open    A cancel 0:999
list    A cancel 0:999
list    A cancel 0:999 10000:999
list    B cancel 0:999
list    C cancel 0:999
list    S cloid 0:999
list    H cancel 0:999
list    H cancel 10000:999
list    T cancel 0:999
""".strip().splitlines()
AGENT = {"type": "approveAgent", "hyperliquidChain": "Testnet", "signatureChainId": "0x66eee", "agentAddress": o.hexed(b"\x5a" * 20), "agentName": None}
SIGNERS = {"authorizedUsers": [o.hexed(o.B), o.hexed(o.C)], "threshold": 2}
CONVERT = {"type": "convertToMultiSigUser", "hyperliquidChain": "Testnet", "signatureChainId": "0x66eee", "signers": json.dumps(SIGNERS, sort_keys=True)}
SIGNED = {"agent": AGENT, "convert": CONVERT}


def changed(raw, change):
    t = mp.load(raw)
    outcomes = t["exchange"]["locus"]["scl"]["meta"]["outr"]
    token = {"outcome": 1, "side": 1, "quote": 0}.get(change)
    if change in ("outcome", "quote"):
        outcomes.put("utd", [token])
    if change in ("side", "quote"):
        outcomes.put("tto", [[token, 5]])
    if change in ("open", "list"):
        other = mp.load((PACKETS / "RE-009-node115-abci-named-checkpoint/alternate.rmp").read_bytes())
        record = other["exchange"]["locus"]["cls"][0]["moh"]
        approved = [[o.hexed(o.NAMES[name]), row] for name, row in (("B", None), ("S", o.M(r=True, b=True)), ("A", o.M(r=True, b=False)))]
        record["Hip3"].put("ss", o.M(mes=[]) if change == "list" else None)
        if change == "list":
            record["Hip3"]["ss"][:0] = [("as", approved)]
        t["exchange"]["locus"]["cls"][0].put("moh", record)
    return mp.dump(t)


def classes(image, raw, patches=None, lines=CLASSES):
    out, loaded = [], {}
    for line in lines:
        change, name, kind, *args = line.split()
        if change not in loaded:
            loaded[change] = live.Loaded(image, changed(raw, change))
        w = World(image, loaded[change], patches)
        w.step_limit = 200_000_000
        ms = o.T0 + 100
        w.enter(ms * 10**6, (BEGIN_CALL, NO_PERIOD))
        who = o.NAMES[name]
        if kind == "scheduled":
            w.call(0x2BF9910, (w.S, w.new(20, who), 2, 0, 15, 0))
            got = "done"
        else:
            text = json.dumps(SIGNED[kind] | {"nonce": ms}, sort_keys=True) if kind in SIGNED else action(kind, args)
            got = o.result(w, w.admit(who, ms, text, sender=o.E), kind)
        file = w.file()
        row = next(row for user, row in mp.load(file)["exchange"]["locus"]["ust"] if user == o.hexed(who))
        out.append("\t".join([change, name, kind, " ".join(args) or "-", got, row.get("s") or "-", shown(w.period()).split()[0], hashlib.sha256(file).hexdigest()]))
    return "".join(line + "\n" for line in out)


if __name__ == "__main__":
    image = x.load_image()
    raw = first((CANCELS / "orders.rmp").read_bytes())
    (HERE / "clocks.rmp").write_bytes(raw)
    keep = Path(sys.argv[1]) if len(sys.argv) > 1 else None
    for name, make in (("class.tsv", classes), ("blocks.tsv", lambda *args: blocks(*args, keep=keep))):
        table = make(image, raw)
        (HERE / name).write_text(table)
        print(name, table, sep="\n", flush=True)
