#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""reserveRequestWeight (arm 66, tag 0xc8) of node #115, whole: its wrappers down to the last balance.

  python3 -B verify.py          # compare with results.tsv, then the controls
  python3 -B verify.py --write  # rewrite results.tsv

tools/x86_115.py interprets the bytes of the target. Nothing of the target is executed. The machine and the layout of a
clearinghouse come from RE-007-node115-i3916-backstop-takeover: only the allocator, the C memory functions and the panic
entries are hooks. So the row lookup, the balance 0x446bdd0, the debit 0x447db40, the fee post 0x4479590 and its credits
0x4477930 all run on the same state.
"""
import argparse
import re
import struct
import sys
from collections import Counter
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent / "RE-007-node115-i3916-backstop-takeover"))
from takeover import CH, OUT, SEEDS, TREE, Takeover, signed, x  # noqa: E402

SHA = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
TAG, INDEX = 0xC8, 66
MAX, LIMIT, COST = 2**64 - 1, 0x0CCCCCCCCCCCCCCC, 500
MARK, CAP = 1000, 10  # the mark price of the market, and the largest leverage of a balance
LAST = LIMIT // COST  # the largest weight whose cost is below the limit
# Entry, end, offset of its fields from those of the central layout, and whether the arguments are in the order of the
# short handlers (payload, user, exchange). The first three check restrictions before the weight, as blocks do.
ENTRIES = [(0x2C0B5A0, 0x2C0BA3D, 0, False), (0x550F600, 0x550FD78, 0, False), (0x5540B70, 0x55412E8, 0xB70, False),
           (0x58C2300, 0x58C2399, 0, True), (0x58C23A0, 0x58C2439, 0xB70, True)]
# Exchange fields: the DEXes, the fee tracker, the user rows and the restricted users.
DEXES, TRACKER, UST, RESTRICTED = 0x7C0, 0x7D8, 0x968, 0xB78
# All that the charge reads of the 0x6000 bytes at the exchange: the DEXes, in the tracker the shares, who gets the rest and
# the fee value, and the user rows. The check of restrictions reads the leaders of vaults, the restricted users and the owners
# of sub-accounts too. Volumes, rates, trials, builder fees and spot balances are in other words.
SPAN = 0x6000
READ = [(0x7C8, 0x7D8), (0x820, 0x840), (0x870, 0x884), (0x950, 0x958), (0x970, 0x990), (0x9A0, 0x9B0)]
CHECKED = [(0xA18, 0xA28), (0xA30, 0xA38), (0xB78, 0xB88), (0x3CB0, 0x3CB8)]
WRITTEN = [(0x950, 0x958)]
# And of the 0x60 bytes of a user row: the reserve at +0x28 and the address, which are 8 bytes further from the entry.
ROW_READ = [(0x30, 0x38), (0x48, 0x5C)]
# Word offsets in a user row, from the address that the lookup returns.
CHARGED, RESERVED, ENTRY = 0x08, 0x28, 0x60
SLOTS = {0x64E5078: 0x446BDD0, 0x64E7170: 0x447DB40, 0x64E7918: 0x4479590, 0x64E4F20: 0x36C5A80}
HASHES = (0x4717440, 0x2B6E540, 0x4EF4560)
WEIGHT = 0x36C5A80
PREDICATE = 0x421A520
# H is an address of 0x421a520, whose orders hold nothing (0x446be5d). The others are 20 equal bytes.
USERS = {bytes([letter]) * 20: chr(letter) for letter in b"ABCDEFGIJKLMNOPQRSTUVWXYZ"}


def user(name):
    return next(address for address, letter in USERS.items() if letter == name)


def first_address(image):
    """The first address that 0x421a520 compares with: 16 bytes and then 4, in two constants."""
    start, end = image.exact_fde(PREDICATE)
    code = image.blob[image.offset(start):image.offset(end)]
    found = {}
    for hit in re.finditer(rb"\x66\x0f\x74([\x05\x0d])(....)", code, re.S):
        at = image.offset(start + hit.end() + struct.unpack("<i", hit[2])[0])
        found.setdefault(hit[1], image.blob[at:at + 16])
    return bytes(found[b"\x05"] + found[b"\x0d"][:4])


def bits(value):
    return struct.unpack("<Q", struct.pack("<d", value))[0]


def case(name, weight, to=None, *, payer="A", cash="A:10000000", hold="-", held="-", ust="A:1:0", shares="-", rest="Z",
         price=1.0, restricted="-"):
    return dict(name=name, payer=payer, weight=weight, to=to, cash=cash, hold=hold, held=held, ust=ust, shares=shares,
                rest=rest, price=price, restricted=restricted)


def pairs(text):
    return [] if text == "-" else [row.split(":") for row in text.split(",")]


def cases():
    both = "A:1:0,B:7:3"
    routes = "C:0.125,D:0.25,E:0.5"
    yield case("the signer pays for itself", 20)
    yield case("another user gets the weight", 20, "B", ust=both)
    yield case("named itself", 20, "A", ust=both)
    yield case("more is added to an earlier reserve", 5, ust="A:3:40")
    yield case("one", 1)
    # The two limits.
    yield case("the weight at the limit", LIMIT, "B")
    yield case("the weight below the limit", LIMIT - 1, "A")
    yield case("the largest weight", MAX)
    yield case("the cost passes 2^64", MAX // COST + 1)
    yield case("the cost is just below 2^64", MAX // COST)
    yield case("the last weight that costs less than the limit", LAST, cash=f"A:{2**63 - 1}")
    yield case("the first that costs more", LAST + 1, cash=f"A:{2**63 - 1}")
    # The row comes before the cost and the balance.
    yield case("no row", 20, "B")
    yield case("no row, and the cost passes the limit", LAST + 1, "B")
    yield case("no row, and no money", 20, "B", cash="A:0")
    yield case("a row, and no money", 20, "B", cash="A:0", ust=both)
    # The balance.
    yield case("exactly the cost", 91, cash="A:45500")
    yield case("one less than the cost", 91, cash="A:45499")
    yield case("the same with a hold", 91, cash="A:1045500", hold="A:1000000")
    yield case("and one less", 91, cash="A:1045499", hold="A:1000000")
    yield case("the hold is more than the balance", 1, cash="A:500", hold="A:1000000")
    yield case("a hold of the one who gets the weight", 91, "B", cash="A:45500,B:5", hold="B:1000000", ust=both)
    yield case("a negative balance", 1, cash="A:-1")
    yield case("no account", 1, cash="-")
    yield case("no account, but the other has one", 1, "B", cash="B:10000000", ust=both)
    yield case("HLP pays also from what its orders hold", 91, payer="H", cash="H:45500", hold="H:1000000", ust="H:1:0")
    yield case("HLP without enough", 91, payer="H", cash="H:45499", hold="H:1000000", ust="H:1:0")
    # Positions, as size, leverage and 1 for an isolated one. 100 lots are worth 100,000 here.
    long, short = "A:100:5:0", "A:-100:5:0"
    yield case("a position and exactly the cost", 91, cash="A:-34500", held=long)
    yield case("a position and one less", 91, cash="A:-34501", held=long)
    yield case("a short position and exactly the cost", 91, cash="A:165500", held=short)
    yield case("a short position and one less", 91, cash="A:165499", held=short)
    yield case("a leverage above the cap", 91, cash="A:-44500", held="A:100:20:0")
    yield case("a leverage above the cap, and one less", 91, cash="A:-44501", held="A:100:20:0")
    yield case("an isolated position does not count", 91, cash="A:45500", held="A:-100:5:1")
    yield case("an isolated position does not help", 91, cash="A:45499", held="A:100:5:1")
    yield case("a position and a hold", 91, cash="A:-33500", held=long, hold="A:1000")
    yield case("a position and a hold, and one less", 91, cash="A:-33501", held=long, hold="A:1000")
    yield case("a position that lost all", 0, cash="A:-200000", held=long)
    yield case("a position of the one who gets the weight", 91, "B", cash="A:45500,B:0", held="B:-100:5:0", ust=both)
    # Zero is accepted. The debit and the fee post run all the same, and make rows of accounts.
    yield case("nothing", 0)
    yield case("nothing, for another", 0, "B", ust=both)
    yield case("nothing, without an account", 0, cash="-")
    yield case("nothing, without an account, with shares", 0, cash="-", shares=routes)
    yield case("nothing, with a negative balance", 0, cash="A:-5")
    yield case("nothing, for a user without a row", 0, "B")
    # The reserve stops at the largest number, and the money is gone.
    yield case("the reserve becomes the largest number", 7, ust=f"A:1:{MAX - 7}")
    yield case("the reserve would pass it", 8, ust=f"A:1:{MAX - 7}")
    yield case("the reserve is full", 1, "B", ust=f"A:1:0,B:0:{MAX}")
    # Who gets the fee.
    yield case("the shares are cut to whole units", 7, shares=routes)
    yield case("a share of a third", 1, shares="C:0.3333333333333333", cash="A:1000,C:-5,Z:9")
    yield case("the payer has a share", 1000, shares="A:0.5,C:0.25")
    yield case("the payer gets the rest", 1000, shares="C:0.25", rest="A")
    yield case("the one who gets the weight has a share", 1000, "B", shares="B:0.5", ust=both)
    yield case("one account twice", 3, shares="C:0.4,C:0.4", rest="C")
    yield case("shares of more than all", 1000, shares="C:0.75,D:0.75")
    yield case("a price below one", 1001, price=0.4985)
    yield case("a price above one", 1001, shares=routes, price=1.0625)
    yield case("no price", 10, price=0.0)
    yield case("a large sum", 2 * 10**12, cash=f"A:{2 * 10**15}", shares=routes, price=0.99975)
    yield case("the fee value stops at its limit", LAST, cash=f"A:{2**62}", shares="C:0.5", price=1.0)
    # Restrictions (0x120) come first, and only those of the signer count.
    yield case("a restricted signer", 20, restricted="A")
    yield case("a restricted signer and a weight at the limit", LIMIT, restricted="A,C")
    yield case("the one who gets the weight is restricted", 20, "B", ust=both, restricted="B")
    # More rows than the group of 16 that the tables read at once.
    crowd = ",".join(f"{chr(65 + i)}:{i + 1}:{i * i}" for i in range(26))
    money = ",".join(f"{chr(65 + i)}:{10**6 + i}" for i in range(26))
    for to in "BPY":
        yield case(f"26 users, for {to}", 40 + ord(to), to, ust=crowd, cash=money, shares="Q:0.2,R:0.05", rest="S")


FIELDS = ("name", "payer", "weight", "to", "cash", "hold", "held", "ust", "shares", "rest", "price", "restricted")
HEADER = "# " + "\t".join(FIELDS + ("tag", "cash after", "fee value", "ust after"))


def spans(offsets):
    out = []
    for at in sorted(offsets):
        if out and out[-1][1] == at:
            out[-1] = (out[-1][0], at + 1)
        else:
            out.append((at, at + 1))
    return out


class Reserve(Takeover):
    """One exchange with the main DEX."""

    def __init__(self, image, patches=None):
        self.exchange = self.rows = None
        self.read, self.row_read = set(), set()
        super().__init__(image, patches)
        inner = self.memory.bytes_at

        def bytes_at(addr, count):
            if self.exchange and self.exchange <= addr < self.exchange + SPAN:
                self.read.update(range(addr - self.exchange, addr - self.exchange + count))
            if self.rows and self.rows <= addr < self.rows + self.rows_size:
                self.row_read.update(at % ENTRY for at in range(addr - self.rows, addr - self.rows + count))
            return inner(addr, count)

        self.memory.bytes_at, self.peek = bytes_at, inner

    def place(self, c):
        accounts = {user(u): dict(cash=int(v), positions={}, other=[11, 12, 13]) for u, v in pairs(c["cash"])}
        for who, size, leverage, isolated in pairs(c["held"]):
            accounts[user(who)]["positions"][0] = dict(iso=int(isolated), lev=int(leverage), raw=0, szi=int(size),
                                                       fund=[0, 0, 0], entry=0, table=50)
        orders = {user(u): dict(assets={}, aggregate=int(v)) for u, v in pairs(c["hold"])}
        self.build(dict(metas=[], dex=0, marks=[MARK], max_leverage=CAP, tables={}, accounts=accounts, orders=orders, absolute={},
                        active=[], touched=[], reserve=0, next_id=0, liquidators=[], routes={}, fallback=bytes(20),
                        user=user(c["payer"])))
        m = self.memory
        self.words(CH + 0x378, TREE, 0, 8, 0, 0)  # the main DEX
        self.words(CH + 0x4E0, bits(c["price"]))
        base = self.take(0x7000)
        m.put_bytes(base, bytes(0x7000))
        self.exchange = base + 0x1000
        self.words(self.exchange + DEXES, 1, CH, 1)
        tracker = self.exchange + TRACKER
        shares = pairs(c["shares"])
        rows = self.take(32 * max(1, len(shares)))
        for i, (who, rate) in enumerate(shares):
            m.put_bytes(rows + 32 * i, user(who) + bytes(4) + struct.pack("<d", float(rate)))
        self.words(tracker + 0x48, max(1, len(shares)), rows, 0, len(shares))
        m.put_bytes(tracker + 0x98, user(c["rest"]))
        ust = pairs(c["ust"])
        self.rows_size = ENTRY * len(ust)
        self.rows = self.take(max(ENTRY, self.rows_size))
        hashes = []
        for i, (who, charged, reserved) in enumerate(ust):
            at = self.rows + ENTRY * i
            # Every other byte is a mark: a write to it is seen below.
            m.put_bytes(at, b"\x5a" * 0x48 + user(who) + b"\x5a" * 4)
            self.words(at + 8 + CHARGED, int(charged))
            self.words(at + 8 + RESERVED, int(reserved))
            m.put_bytes(self.exchange, user(who))
            same = {self.run(f, {x.RDI: SEEDS[0], x.RSI: SEEDS[1], x.RDX: self.exchange}) for f in HASHES}
            assert len(same) == 1, "the hashes of the tables differ"
            hashes += same
        self.index_map(self.exchange + UST, ust, hashes, self.rows)
        self.tree_set(self.exchange + RESTRICTED, [user(u) for u, in pairs(c["restricted"])])
        self.before = m.bytes_at(self.rows, ENTRY * len(ust))

    def observe(self, c, entry):
        """The tag (0 if accepted), the balances, the fee value and the rows after a whole run."""
        start, _, shift, short = entry
        self.place(c)
        m = self.memory
        payer, payload = self.take(32), self.take(32)
        m.put_bytes(payer, user(c["payer"]))
        m.write(payload, 8, c["weight"])
        m.put_bytes(payload + 8, bytes([c["to"] is not None]) + (user(c["to"]) if c["to"] else b"\xee" * 20))
        exchange = self.exchange - shift
        args = (payload, payer, exchange) if short else (exchange, payer, payload)
        self.seen, self.read, self.row_read = set(), set(), set()
        before = self.peek(self.exchange, SPAN)
        self.run(start, dict(zip((x.RDI, x.RSI, x.RDX, x.RCX), (OUT, *args))))
        self.reads, self.row_reads = set(self.read), set(self.row_read)
        self.written = {at for at, pair in enumerate(zip(before, self.peek(self.exchange, SPAN))) if pair[0] != pair[1]}
        kind = m.read(OUT, 1)
        assert kind in (14, 15), "the kind of the result"
        tag = m.read(OUT + 16, 2) if kind == 15 else 0
        after = self.after()
        cash = ",".join(sorted(f"{USERS[u]}:{row['cash']}" for u, row in after["accounts"].items()))
        assert all(row["other"] == [11, 12, 13] for u, row in after["accounts"].items() if f"{USERS[u]}:" in c["cash"])
        ust, kept = [], bytearray(m.bytes_at(self.rows, len(self.before)))
        for i, (who, charged, _) in enumerate(pairs(c["ust"])):
            at = ENTRY * i + 8 + RESERVED
            ust.append(f"{who}:{charged}:{struct.unpack_from('<Q', kept, at)[0]}")
            kept[at:at + 8] = self.before[at:at + 8]
        assert kept == self.before, "another word of a row changed"
        sizes = {(USERS[u], str(p["szi"])) for u, row in after["accounts"].items() for p in row["positions"].values()}
        assert sizes == {(who, size) for who, size, *_ in pairs(c["held"])}, "a position changed"
        # The accounts that were debited or credited are marked, also with 0.
        self.touched = {USERS[u] for u in after["touched"]}
        return f"{tag:#x}", cash or "-", str(signed(self.word(self.exchange + TRACKER + 0x178))), ",".join(ust)


def text(c, seen):
    fields = [str(c[f]) if c[f] is not None else "-" for f in FIELDS]
    return "\t".join(fields + list(seen))


def static(image):
    raw = lambda va, n: bytes(image.blob[image.offset(va):image.offset(va) + n])  # noqa: E731
    word = lambda va: struct.unpack("<i", raw(va, 4))[0]  # noqa: E731
    call = lambda va: va + 5 + word(va + 1) if raw(va, 1) == b"\xe8" else None  # noqa: E731
    arm = 0x609F00 + word(0x609F00 + 4 * INDEX)
    assert arm == 0x2BDA949 and call(0x2BDA959) == 0x2C0B5A0, "the arm of the router"
    assert raw(0x79DD60 + INDEX, 1) == b"\2", "any key signs for its own account"
    for slot, value in SLOTS.items():
        assert image.relative()[slot] == value, hex(slot)
    for start, end, _, _ in ENTRIES:
        assert image.exact_fde(start) == (start, end), hex(start)
    calls = {0x2C0B8DD: 0x2C69B70, 0x550FC03: 0x55F5CC0, 0x5541173: 0x55F5AF0, 0x58C232A: 0x55F5CC0, 0x58C23CA: 0x55F5AF0,
             0x55F9BA8: 0x58C2300, 0x55FAC78: 0x58C23A0}  # the last two in the routers of the short handlers
    assert all(call(at) == to for at, to in calls.items()), "the calls of the charge and of its handlers"
    print(f"static: router 0x609f00[{INDEX}] -> {arm:#x} -> 0x2c0b5a0, class byte 2 at {0x79DD60 + INDEX:#x}, "
          f"{len(SLOTS)} slots, {len(ENTRIES)} entries")


def weigh(machine):
    """0x36c5a80 on this tag. The admission charges it to row +0x08 (RE-012-i11361-action-usage-charge)."""
    machine.memory.reset()
    record = x.HEAP_BASE + 0x100
    machine.memory.put_bytes(record, b"\x7f" * 0x100)
    machine.memory.write(record, 8, TAG)
    return machine.run(WEIGHT, {x.RDI: record})


# Address, the byte there, another one, and what is no longer true.
CONTROLS = [
    (0x2C0B8C6, 0x83, 0x87, "the weight at the limit is refused"),
    (0x2C69BC4, 0x44, 0x45, "the named user gets the weight, else the signer"),
    (0x2C69C04, 0xF4, 0xF5, "a unit costs 500"),
    (0x2C69C2C, 0xCC, 0x00, "the limit of the cost"),
    (0x2C69C5C, 0x73, 0x77, "a balance of just the cost is enough"),
    (0x2C69C72, 0x35, 0x34, "the tag without enough money"),
    (0x2C69C79, 0x36, 0x37, "the tag without a row"),
    (0x2C69CB7, 0x28, 0x08, "the sum starts from the reserve"),
    (0x2C69CC5, 0x43, 0x42, "the sum does not wrap"),
    (0x2C69CCA, 0x28, 0x20, "the sum goes into the reserve"),
    (0x446BE89, 0x48, 0x40, "orders hold money"),
    (0x446BE66, 0x85, 0x84, "but not for HLP"),
    (0x3BEBA26, 0x48, 0x40, "the balance starts from the cash"),
    (0x447DD60, 0x29, 0x01, "the signer pays"),
    (0x4479836, 0x29, 0x01, "a share is taken off the rest"),
    (0x4479986, 0x01, 0x29, "the fee value grows"),
    (0x4477B3D, 0x01, 0x29, "the recipients are paid"),
    (0x36C5A93, 0x01, 0x02, "the action weighs one"),
]


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--write", action="store_true")
    write = parser.parse_args().write
    image = x.load_image(x.BINARY, SHA)
    print("RE-010 #3924 reserveRequestWeight in node #115", SHA)
    static(image)
    USERS[first_address(image)] = "H"
    machine = Reserve(image)
    assert weigh(machine) == 1, "the weight"
    print("0x36c5a80 weighs the action as 1")
    inputs, rows, seen = list(cases()), [], []
    reads, writes, row_reads = {entry[0]: set() for entry in ENTRIES}, set(), set()
    assert len({c["name"] for c in inputs}) == len(inputs)
    for c in inputs:
        # The short handlers check no restriction.
        entries = ENTRIES if c["restricted"] == "-" else ENTRIES[:3]
        results = {}
        for entry in entries:
            results[machine.observe(c, entry)] = entry
            reads[entry[0]] |= machine.reads
            writes |= machine.written
            row_reads |= machine.row_reads
        assert len(results) == 1, (c, results)
        (result,) = results
        paid = result[0] == "0x0"
        named = {c["payer"], c["rest"], *(who for who, _ in pairs(c["shares"]))}
        assert machine.touched == (named if paid else set()), ("marks", c, machine.touched)
        seen.append(result)
        rows.append(text(c, result))
    print(len(inputs), "cases in", len(ENTRIES), "copies:", dict(sorted(Counter(r[0] for r in seen).items())))
    for start, _, _, short in ENTRIES:
        assert spans(reads[start]) == sorted(READ + ([] if short else CHECKED)), ("reads", hex(start), spans(reads[start]))
    assert writes and all(any(low <= at < high for low, high in WRITTEN) for at in writes), ("writes", spans(writes))
    assert spans(row_reads) == ROW_READ, ("row reads", spans(row_reads))
    show = lambda rows: " ".join(f"+{low:#x}..{high:#x}" for low, high in rows)  # noqa: E731
    print("the charge reads of the exchange", show(READ))
    print("the check of restrictions reads", show(CHECKED), "too, and only", show(WRITTEN), "is written")
    print("of the entry of a user row", show(ROW_READ), "is read: the reserve and the address")
    table = "\n".join([f"# H is {user('H').hex()}, and the others are 20 times their letter. The mark price is {MARK}, and the cap "
                       f"of the leverage {CAP}", HEADER, *rows]) + "\n"
    path = HERE / "results.tsv"
    if write:
        path.write_text(table)
    assert path.read_text() == table, "results.tsv differs"
    for at, old, new, what in CONTROLS:
        assert image.blob[image.offset(at)] == old, f"the byte at {at:#x}"
        changed = Reserve(image, {at: new})
        if at == WEIGHT + 0x13:
            assert weigh(changed) != 1, f"{at:#x} is not seen"
            print(f"{at:#x} {old:#04x} -> {new:#04x}: the weight changes ({what})")
            continue
        count = 0
        for c, before in zip(inputs, seen):
            try:
                count += changed.observe(c, ENTRIES[0]) != before
            except (AssertionError, x.Halt, x.Panicked, KeyError):
                count += 1
        assert count, f"{at:#x} is not seen"
        print(f"{at:#x} {old:#04x} -> {new:#04x}: {count} cases change ({what})")


if __name__ == "__main__":
    main()
