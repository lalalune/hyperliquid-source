#!/usr/bin/env python3
"""RE-009 #3923: a decided SetHardPolicy "v" from the vote handler to the state that the decided L1 votes change.

Static only: tools/x86_115.py interprets the pinned #115 bytes; the binary is never run. Standard library only.

Earlier packets ran the parts: handler -> setter call (RE-009-i3923-hard-policy-vote-115), setter -> collection with
the apply served by Python (RE-009-i3923-l1-vote-recheck-115), and the apply alone (RE-010-node115-l1-vote-apply).
Here one run goes from the entry of the handler 0x28cd7a0 / 0x538cd30 / 0x5397b50 with the vote word 113 to its
return, through the text parser, the setter, the dispatcher, the collection and the apply of every decided vote, on
one exchange state. Python serves the allocator, memcpy/memcmp, the market halt (recorded) and the drop of an apply
error (recorded). Every expected row comes from the interpreted run; the model below must predict it.

    python3 -B research/work-items/RE-009-i3923-hard-policy-recheck-apply-115/verify.py [--write] [--no-mutants]
"""

import argparse
import hashlib
import importlib.util
import pathlib
import struct
import sys

HERE = pathlib.Path(__file__).resolve().parent
ROOT = HERE.parents[2]
ITEMS = ROOT / "research/work-items"
sys.path.insert(0, str(ROOT / "tools"))

import x86_115 as x  # noqa: E402
from x86_115 import HEAP_BASE, RAX, RDI, RDX, RSI, Halt  # noqa: E402


def load(name, packet, digest):
    path = ITEMS / packet / "verify.py"
    data = path.read_bytes()
    if hashlib.sha256(data).hexdigest() != digest:
        raise SystemExit("%s changed: %s" % (path, hashlib.sha256(data).hexdigest()))
    spec = importlib.util.spec_from_file_location(name, path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


PINS = {
    "recheck": ("RE-009-i3923-l1-vote-recheck-115", "6371fb1d3152dc85e77cdc5765b11c6d05bdf0b89ac1add8cf7cc684157ce798"),
    "apply": ("RE-010-node115-l1-vote-apply", "aabc5eab9c462475a3f2acb61d8ed39cd8b1fdbf826624801f876a91aab1754b"),
    "text": ("RE-010-node115-reserve-vote-text", "7b054edf0da6a559cd9cb8c3f8a036839f0a66feeed086b4663513492f0e2f6c"),
}
R = load("l1_vote_recheck_115", *PINS["recheck"])
A = load("l1_vote_apply_115", *PINS["apply"])
X = load("reserve_vote_text_115", *PINS["text"])
REC = R.REC

ORACLE, MUTANTS = HERE / "oracle.tsv", HERE / "mutants.tsv"
OK = 0x1A2
WRAP, SIGNED, UNSIGNED = 0x421E4E0, 0x63F0160, 0x63F00D0
S = R.S
VOTE, OUT = HEAP_BASE + 0x100, HEAP_BASE + 0x200
# layout: handler, its arm for word 113 up to the setter call, apply, shift of the state, market halt, O arm, E arm
LAYOUTS = {
    "B": (0x538CD30, (0x538D228, 0x538D3A2), 0x50D3F40, 0, 0x54CA190, 0x55CFE90, 0x55C1110),
    "C": (0x5397B50, (0x5398048, 0x53981C2), 0x50D3530, 0xB70, 0x54C9C70, 0x55D1FF0, 0x55C1580),
    "A": (0x28CD7A0, (0x28CDC9C, 0x28CDE16), 0x2913750, 0, 0x2BEE760, 0x2C59960, 0x2C51AB0),
}
PARSER = None

# ---------------------------------------------------------------- scenarios

# DEX rows: name (None is the main DEX), coins. Row i has the stored PDI i, so asset ids are 10,000 i + index.
DEXES = ((None, ()), ("xyz", ("xyz:NEW", "xyz:TWO")))
ALL = ("a3", "a2", "a1", "a0")
SCENARIOS = []


def v(key, voters=ALL[:3], **kw):
    """One vote that is still open: the signer fraction 1 held it. Stakes 10, 20, 30 and 40 for a0 to a3."""
    return R.entry(key, list(voters), **kw)


def scenario(name, q, entries, i="1", vset=(0, 1, 2, 3), names=(), members=(), disabled=0, enabled=1, tform="rows"):
    entries = sorted(entries, key=lambda e: R.key_sort(e["key"]))
    SCENARIOS.append(dict(name=name, q=q, i=i, entries=entries, vset=list(vset), names=names, members=members,
                          disabled=disabled, enabled=enabled, tform=tform, errors=set(), sform="set", spare=False))


def every_kind():
    return [v(("D", b"xyz:NEW")), v(("Q", "a5", 1)), v(("C", b"ABC", "a7")), v(("P", b"xyz", 1), ALL[:2])]


for q in ("0", "0.25", "0.49", "0.5", "0.51", "0.7", "0.75", "1", "-1", "0.6999999999", "0.1"):
    for tform in ("rows", "tree1") if q in ("0.5", "0.51") else ("rows",):
        scenario("kinds_%s_%s" % (tform, q), q, every_kind(), tform=tform)
# Two decided votes on one thing: the keys give the order, so the later key wins.
both_q = [v(("Q", "a5", 0)), v(("Q", "a5", 1))]
scenario("user_off_then_on", "0", both_q)
scenario("user_off_then_on_present", "0", both_q, members=("a5", "a6"))
scenario("only_off_decides", "0.5", [v(("Q", "a5", 0)), v(("Q", "a5", 1), ALL[:2])], members=("a5", "a6"))
scenario("name_twice", "0.5", [v(("C", b"ABC", "a8")), v(("C", b"ABC", "a6")), v(("C", b"ABC", "a7"))])
scenario("name_replaced", "0.5", [v(("C", b"ABC", "a6")), v(("C", b"ZZ", "a7"))], names=(("ABC", "a9"), ("B", "a5")))
scenario("dex_off_then_on", "0", [v(("P", b"xyz", 0)), v(("P", b"xyz", 1))])
scenario("dex_on_again", "0", [v(("P", b"xyz", 0))], disabled=2)
scenario("market_then_dex", "0", [v(("D", b"xyz:TWO")), v(("P", b"xyz", 1))])
# A refused change is dropped, and the votes after it still act.
scenario("refusals_between", "0", [v(("D", b"xyz:BAD")), v(("D", b"qq:NEW")), v(("Q", "a5", 1)), v(("C", b"OK", "a7")),
                                   v(("P", b"qq", 1)), v(("P", b"", 1)), v(("P", b"xyz", 1))])
scenario("all_refused", "0.25", [v(("D", b"xyz:BAD")), v(("P", b"qq", 0))])
# Not decided: too little stake, expired, decided earlier, or no member of the set.
scenario("closed_and_expired", "0", [v(("Q", "a5", 1), exp="earlier_nano"), v(("Q", "a6", 1), exp="equal"),
                                     v(("Q", "a7", 1), finished=1), v(("Q", "a8", 1), ("a0", "a1")), v(("Q", "a9", 1), ())])
scenario("signers_outside", "0.5", [v(("Q", "a5", 1)), v(("Q", "a6", 1), ("a3", "a2"))], vset=(0, 1, 2, 9))
scenario("no_signers_zero", "0", [v(("Q", "a5", 1))], vset=())
scenario("no_signers", "0.25", [v(("Q", "a5", 1))], vset=())
scenario("disabled_tracker", "0", every_kind(), enabled=0)
scenario("no_votes", "0.5", [])
# The policy itself is refused, so nothing is stored and no vote is looked at.
scenario("bad_q", "x", every_kind())
scenario("bad_i", "0", every_kind(), i="")
scenario("long_q", "0" * 101, every_kind())
scenario("long_i", "0", every_kind(), i="1" * 101)
scenario("second_number", "0.5", every_kind(), i="-3.5")

SAMPLE = ("kinds_rows_0.5", "kinds_tree1_0.51", "kinds_rows_1", "kinds_rows_-1", "refusals_between", "bad_q", "bad_i",
          "long_q", "long_i", "disabled_tracker", "name_twice", "user_off_then_on_present", "second_number")


# ---------------------------------------------------------------- harness

class Run(R.Run):
    def __init__(self, image, layout, patches=None):
        super().__init__(image, layout, patches)
        global PARSER
        self.handler, _, apply, self.shift, halt, o_arm, e_arm = LAYOUTS[layout]
        m = self.m
        del m.calls[apply]
        drop = R.ERROR_DROPS[layout]

        def stop(what):
            def hook(mm):
                raise Halt(what)
            return hook

        def halted(mm):
            if mm.regs[RDI] != S:
                raise Halt("market halt state")
            self.halts.append(mm.regs[RSI])

        def error_drop(mm):
            at = mm.regs[RDI]
            word = m.memory.read(at, 2)
            self.dropped.append(word)
            if word == 0x68 and m.memory.read(at + 8, 8):      # the error owns the name of the coin
                self.live.pop(m.memory.read(at + 0x10, 8))

        def signed(mm):
            value = mm.regs[RDI] | mm.regs[RSI] << 64
            mm.xmm_result = x.to_bits(float(value - (1 << 128) * (value >> 127)))

        def unsigned(mm):
            mm.xmm_result = x.to_bits(float(mm.regs[RDI] | mm.regs[RSI] << 64))

        def memset(mm):
            m.memory.put_bytes(mm.regs[RDI], bytes([mm.regs[RSI] & 0xFF]) * mm.regs[RDX])
            mm.regs[RAX] = mm.regs[RDI]

        def memcpy(mm):
            m.memory.copy(mm.regs[RDI], mm.regs[RSI], mm.regs[RDX])
            mm.regs[RAX] = mm.regs[RDI]

        def memcmp(mm):
            n = mm.regs[RDX]
            a, b = (m.memory.bytes_at(mm.regs[reg], n) if n else b"" for reg in (RDI, RSI))
            mm.regs[RAX] = 0 if a == b else (1 if a > b else (1 << 64) - 1)

        m.calls.update({halt: halted, o_arm: stop("O arm"), e_arm: stop("E arm"), drop: error_drop})
        relative = image.relative()
        for slot, target in {**A.SLOTS, **X.SLOTS}.items():
            if relative[slot] != target:
                raise SystemExit("slot %#x" % slot)
            m.memory.statics[slot] = target
        # The imports have no RELATIVE entry; the recheck harness gives those that it uses an address of its own.
        for slot, hook in ((A.MEMCPY, memcpy), (A.MEMMOVE, memcpy), (A.BCMP, memcmp), (A.MEMCMP, memcmp),
                           (A.MEMSET, memset)):
            at = m.memory.statics.get(slot) or 0x7700000000 + slot
            m.memory.statics[slot] = at
            m.slots[at] = hook
        m.slots.update({SIGNED: signed, UNSIGNED: unsigned})
        if PARSER is None:
            PARSER = X.closure(image, (WRAP,), {*m.slots, *m.calls, X.UNWIND, *X.DROPS})
        for at in X.DROPS:                                    # drops of a parse error, which owns nothing
            if at not in A.REAL:
                m.calls[at] = lambda mm: None
        m.real = frozenset(m.real | A.REAL | PARSER | {apply, self.handler, WRAP})
        plain = m.step

        def step(row):
            """Adds the 32-bit unsigned multiply of the text parser, as the reserve-vote packet does."""
            if row.op != "mul" or row.width != 4:
                return plain(row)
            product = m.get(row.a, 4) * (m.regs[RAX] & x.MASK[4])
            m.regs[RAX], m.regs[RDX] = product & x.MASK[4], product >> 32
            m.cf = m.of = product >> 32 != 0
            m.unsupported_flags.difference_update(("cf", "of"))
            m.unsupported_flags.update(("zf", "sf", "pf"))
            return row.next
        m.step = step

    def build(self, sc):
        super().build(sc)
        m, heap, shift = self.m, self.heap, self.shift
        w = m.memory.write
        rows = heap.take(A.ROW * len(DEXES), 0)
        for at, value in enumerate((len(DEXES), rows, len(DEXES))):
            w(S + shift + 0x7C0 + 8 * at, 8, value)
        for pdi, (name, coins) in enumerate(DEXES):
            row = rows + A.ROW * pdi
            table = heap.take(0x20 * len(coins) or 8, 0x31)
            for j, coin in enumerate(coins):
                A.string(heap, table + 0x20 * j, coin)
            for j, value in enumerate((len(coins), table, len(coins))):
                w(row + 8 * j, 8, value)
            w(row + 0x50, 8, pdi)
            if name is None:
                w(row + 0x378, 8, A.MIN)
                continue
            w(row + 0x378, 8, 0)
            schema = heap.take(0x100, 0x32)
            A.string(heap, schema, name)
            w(row + 0x4A0, 8, schema)
            w(row + 0x468, 1, sc["disabled"])
            self.disabled_at = row + 0x468
        items = []
        for name, value in sorted(sc["names"]):
            key = heap.take(0x20, 0)
            A.string(heap, key, name)
            items.append((m.memory.bytes_at(key, 0x18), R.member(value) + b"\x35" * 4))
        for at in range(4):
            w(S + 0x338 + 8 * at, 8, 8 if at == 1 else 0)
        if items:
            REC.put_map(heap, S + 0x338, "rows_wrapped", items, None, A.NAME_ROW)
        users = sorted(R.member(name) for name in sc["members"])
        root, height = REC.build_tree(heap, [(u, b"") for u in users], A.SET) if users else (0, 0)
        for at, value in enumerate((root, height, len(users))):
            w(S + shift + 0xB78 + 8 * at, 8, value)

    def policy(self, sc):
        """The handler on the vote {113, q, i, 'v'}; the reply word."""
        m = self.m
        self.live, self.mark = {}, self.heap.at
        self.halts, self.dropped, self.bad_free, self.old_free, self.texts = [], [], [], [], []
        vote = bytearray(X.words(113))
        for text in (sc["q"], sc["i"]):
            data = text.encode()
            at = 1
            if data:
                at = self.heap.take(len(data), 0)
                m.memory.put_bytes(at, data)
                self.live[at] = len(data)
                self.texts.append(at)
            vote += X.words(len(data), at, len(data))
        m.memory.put_bytes(VOTE, bytes(vote) + bytes([1]) + bytes(7))
        m.memory.put_bytes(OUT, bytes([0xEE]) * 0x70)
        m.run(self.handler, {RDI: OUT, RSI: VOTE, RDX: S})
        return m.memory.read(OUT, 2)

    def state(self):
        m = self.m
        r = m.memory.read
        names = {}
        for k, value in REC.read_map(m, S + 0x338, None, A.NAME_ROW, 0x18):
            at = r(k + 8, 8)
            names[m.memory.bytes_at(at, r(k + 0x10, 8)).decode()] = (R.names([m.memory.bytes_at(value, 20)]), at)
        members = [R.names([u]) for u in A.read_set(m, S + self.shift + 0xB78)]
        return names, members, r(self.disabled_at, 1)


# ---------------------------------------------------------------- model

def change(sc, decided, order=None):
    """What the decided votes do, in the order of the keys. Returns replies, halts, disabled, names, members."""
    replies, halts, disabled = [], [], sc["disabled"]
    names, members = dict(sc["names"]), set(sc["members"])
    coins = {coin: 10000 * pdi + j for pdi, (_, row) in enumerate(DEXES) for j, coin in enumerate(row)}
    keys = [sc["entries"][j]["key"] for j in decided]
    for key in keys[::-1] if order == "reversed" else keys:
        kind, word = key[0], OK
        if kind == "Q":
            (members.add if key[2] else members.discard)(key[1])
        elif kind == "C":
            names[key[1].decode()] = key[2]
        elif kind == "D":
            coin = key[1].decode()
            if coin.split(":")[0] not in ("xyz",):
                word = 0x156
            elif coin not in coins:
                word = 0x68
            else:
                halts.append(coins[coin])
        elif key[1] != b"xyz":
            word = 0x156
        else:
            disabled = 2 if key[2] else 0
            halts += [10000, 10001] if key[2] else []
        replies.append(word)
        if order == "stop" and word != OK:
            break
    return replies, halts, disabled, names, members


REPLIES = {"bad_q": 0xB0, "bad_i": 0xB0, "long_q": 0x158, "long_i": 0x158}


def run_scenario(run, sc):
    run.build(sc)
    before = [run.entry_state(val) for _k, val in run.rows]
    pair = [run.m.memory.read(S + run.lay["tracker"] + at, 8) for at in (0x30, 0x38)]
    reply = run.policy(sc)
    after = [run.entry_state(val) for _k, val in run.rows]
    names, members, disabled = run.state()
    now = [run.m.memory.read(S + run.lay["tracker"] + at, 8) for at in (0x30, 0x38)]
    problems = []
    if reply != REPLIES.get(sc["name"], OK):
        raise Halt("reply %#x" % reply)
    if reply != OK:
        decided = []
        if now != pair or [(a["sfrac"], a["second"]) for a in after] != [(b["sfrac"], b["second"]) for b in before]:
            problems.append("a refused policy was stored")
    else:
        q = min(max(float(sc["q"]), 0.0), 0.7)
        want = [R.f2b(q), R.f2b(float(sc["i"]))]
        if now != want or any([a["sfrac"], a["second"]] != want for a in after):
            problems.append("policy %s, expected %s" % (now, want))
        decided = R.model(sc, before, want[0])
    closed = [j for j, (b, a) in enumerate(zip(before, after)) if a["finished"] and not b["finished"]]
    if closed != decided:
        problems.append("decided %s, expected %s" % (closed, decided))
    expected = change(sc, decided)
    got = (run.dropped, run.halts, disabled, {k: n for k, (n, _) in names.items()}, set(members))
    if got != ([w for w in expected[0] if w != OK], *expected[1:]):
        problems.append("state %s, expected %s" % (got, expected))
    if run.bad_free:
        problems.append("bad free %s" % run.bad_free[:3])
    kept = {at for _, at in names.values()}
    # New nodes of the name map and of the user set stay; no text does, except the names in the map.
    leaked = [size for at, size in run.live.items() if at not in kept and (size < 0x30 or at in run.texts)]
    if leaked:
        problems.append("leaked %s" % leaked)
    if problems:
        raise Halt("; ".join(problems))
    votes = " ".join("%s@%s@%s@%d" % (R.key_text(e["key"]), ",".join(e["voters"]) or "-", e["exp"],
                                      b["finished"]) for e, b in zip(sc["entries"], before))
    dash = lambda items: ",".join(items) or "-"  # noqa: E731
    row = [sc["name"], sc["q"], sc["i"] or "-", R.names(sorted(R.MEMBERS[i] for i in sc["vset"])), str(sc["enabled"]),
           str(sc["disabled"]), dash("%s=%s" % p for p in sorted(sc["names"])), dash(sorted(sc["members"])), votes or "-",
           "%#x" % reply, "%016x" % now[0], dash(map(str, decided)), dash("%#x" % w for w in run.dropped),
           dash(map(str, run.halts)), str(disabled), dash("%s=%s" % (k, n) for k, (n, _) in sorted(names.items())),
           dash(sorted(members))]
    return "\t".join(row), (sc, decided, expected)


HEADER = "\t".join(("scenario", "q", "i", "signer_set", "enabled", "dex_disabled", "names", "restricted",
                    "votes(key@voters@expiry@finished)", "reply", "tracker_fraction_after", "decided", "dropped_replies",
                    "halts", "dex_disabled_after", "names_after", "restricted_after"))


def table(image, layout, patches=None, only=None):
    run = Run(image, layout, patches)
    lines, stats = [], []
    for sc in SCENARIOS:
        if only is not None and sc["name"] not in only:
            continue
        try:
            line, st = run_scenario(run, sc)
            lines.append(line)
            stats.append(st)
        except Halt as error:
            lines.append("%s\thalt:%s" % (sc["name"], error))
    return lines, stats, set(run.m.seen)


def mutants(image):
    """Flip every conditional jump of the arm of each handler and of each apply that the sample reaches."""
    rows = []
    for layout, (_, arm, apply, *_rest) in LAYOUTS.items():
        base, _, seen = table(image, layout, only=SAMPLE)
        for start, end in (arm, image.exact_fde(apply)):
            for row in x.decode_range(image, start, end):
                if row.op != "jcc":
                    continue
                if row.va not in seen:
                    rows.append((layout, row.va, "unreached"))
                    continue
                at = row.va + (1 if image.blob[image.offset(row.va)] == 0x0F else 0)
                flipped = image.blob[image.offset(at)] ^ 1
                killed = table(image, layout, {at: flipped}, SAMPLE)[0] != base
                rows.append((layout, row.va, "killed" if killed else "SURVIVED"))
    return rows


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--write", action="store_true")
    ap.add_argument("--no-mutants", action="store_true")
    args = ap.parse_args()
    image = x.load_image()
    print("target", x.SHA256)
    for handler, arm, apply, *_ in LAYOUTS.values():
        start, end = image.exact_fde(handler)
        if not start <= arm[0] < arm[1] < end:
            raise SystemExit("arm of %#x" % handler)
        image.exact_fde(apply)
    tables = {}
    for layout in LAYOUTS:
        tables[layout], stats, _ = table(image, layout)
        halts = [line for line in tables[layout] if "halt:" in line]
        print("layout %s: %d scenarios, %d halts, %d votes, %d decided, %d refused by the apply step" % (
            layout, len(tables[layout]), len(halts), sum(len(sc["entries"]) for sc, _, _ in stats),
            sum(len(d) for _, d, _ in stats), sum(sum(w != OK for w in e[0]) for _, _, e in stats)))
        if halts:
            raise SystemExit("\n".join(halts))
    if len({tuple(lines) for lines in tables.values()}) != 1:
        raise SystemExit("the layouts differ")
    print("the three layouts give identical rows")
    for wrong in ("reversed", "stop"):
        count = sum(change(sc, decided, wrong)[2:] != expected[2:] or
                    sorted(change(sc, decided, wrong)[1]) != sorted(expected[1]) for sc, decided, expected in stats)
        print("wrong order model %s: refuted by %d scenarios" % (wrong, count))
        if not count:
            raise SystemExit("no scenario refutes it")
    files = {ORACLE: "\n".join((HEADER, *tables["A"])) + "\n"}
    if not args.no_mutants:
        rows = mutants(image)
        kinds = [row[2] for row in rows]
        print("conditional jumps: %d, killed %d, unreached %d, survived %d" % (
            len(rows), kinds.count("killed"), kinds.count("unreached"), kinds.count("SURVIVED")))
        files[MUTANTS] = "layout\taddress\tresult\n" + "".join("%s\t%#x\t%s\n" % row for row in rows)
    for path, text in files.items():
        if args.write:
            path.write_text(text)
        elif not path.exists() or path.read_text() != text:
            raise SystemExit("%s differs from the derived table" % path.name)
    print("PASS")


if __name__ == "__main__":
    main()
