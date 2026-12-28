#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""RE-015 #3921: what node #115 reads from its state for the `userState` of a webData3 reply.

The pinned ELF is read as data and interpreted with tools/x86_115.py; it is never executed.

- Reader: the whole function 0x2b807f0, called from the webData3 closure 0x2a391b0 (0x2a3931c,
  0x2a397d8) and from the webData2 reader 0x2b7d0a0 (0x2b7d192), runs on modelled exchange state.
- Closure: 0x2a391b0 runs whole (read lock, clock, reader, one row per DEX from 0x2380f50) on
  states without vaults and without markets.
- Reply: the reply selector 0x2f00c30 turns each result into the status and the body.

    python3 -B verify.py            # recompute and compare with vectors.tsv and observations.txt
    python3 -B verify.py --write    # regenerate both
"""
import importlib.util
import pathlib
import struct
import sys

HERE = pathlib.Path(__file__).resolve().parent
ROOT = HERE.parents[2]
spec = importlib.util.spec_from_file_location(
    "refused_writers_115", ROOT / "research/work-items/RE-012-i11361-refused-writer-replies/verify.py")
W = importlib.util.module_from_spec(spec)
spec.loader.exec_module(W)
X, T, R, require = W.X, W.T, W.R, W.require

READER, CLOSURE, SELECTOR_TAG = 0x2B807F0, 0x2A391B0, 4
T.XADD = (0x2A393E4, 0x2A39A1F)                         # read-lock releases of the closure
USER_CELL, USER_ONCE, USER_BUILDER = 0x64FDA20, 0x64FDA38, 0x4230BA0
INHERITED_STUBS = (0x2F18A60, 0x2B91F90, 0x4716880)
MEMCMP_SLOT, FAKE_MEMCMP = 0x64DFB50, 0xFEED5000
LEDGER_DIVISOR, SPECIAL = 0x459498, 0x7C93A9
H = X.HEAP_BASE
EXCH, OUT = H + 0x40000, H + 0x46000
USAGE, AGENTS, SET, VAULTS, DEXS, USER_AT = (H + 0x47000 + 0x1000 * i for i in range(6))
USER, OTHER, AGENT = bytes(range(0x10, 0x24)), bytes(range(0x50, 0x64)), bytes(range(0xA0, 0xB4))
ZERO = bytes(20)
I64_MIN = 1 << 63


def memcmp(m):
    a, b = (m.memory.bytes_at(m.regs[r], m.regs[X.RDX]) for r in (X.RDI, X.RSI))
    m.regs[X.RAX] = ((a > b) - (a < b)) & 0xFFFFFFFF


def memcmp_slot(img):
    """0x64dfb50 is the GOT slot of libc memcmp."""
    dynsym, dynstr = img.named[".dynsym"], img.named[".dynstr"]
    for slot, _, _, sym in img.relocations():
        if slot == MEMCMP_SLOT:
            at = struct.unpack_from("<I", img.blob, dynsym["offset"] + 24 * sym)[0] + dynstr["offset"]
            return bytes(img.blob[at:img.blob.index(b"\0", at)])


def date(year, ordinal):
    """chrono 0.4 NaiveDate word: year, ordinal, year flags (the flags are not read here)."""
    return ((year << 13) | (ordinal << 4) | 0xA) & 0xFFFFFFFF


def millis(when):
    """Unix milliseconds of a {date word, seconds, nanoseconds} time, by the calendar rule."""
    word, secs, nanos = when
    year = (word - ((word & 0x80000000) << 1)) >> 13
    y = year - 1
    days = 365 * y + y // 4 - y // 100 + y // 400 + (word >> 4 & 0x1FF) - 719163
    return (days * 86400 + secs) * 1000 + nanos // 1_000_000


CLOCK = (date(2026, 100), 3661, 789_000_000)
BASE = dict(user=USER, agent=None, opt_out=None, ledger=None, cls=0, flags=(0, 0), vault=None,
            clock=CLOCK, row="user")


def case(**kw):
    return {**BASE, **kw}


def cases():
    out = [("no rows", case(row=None))]
    for v in (0, 1, -1, 5, 12345, -987654321, 2**53 + 1, 2**63 - 1, -2**63):
        out.append((f"ledger {v}", case(ledger=v)))
    out.append(("ledger of another user", case(ledger=777, row="other", cls=4)))
    for when in (None, (date(2026, 101), 0, 0), (date(2027, 365), 86399, 999_999_999),
                 (date(1970, 1), 0, 0), (date(1970, 1), 0, 1_000_000), (date(1969, 365), 86399, 0),
                 (date(0, 366), 1, 0), (date(-1, 1), 0, 0)):
        out.append((f"agent until {when and millis(when)}", case(agent=(USER, when))))
    out.append(("agent of another user", case(agent=(OTHER, None))))
    for keys in ([], [USER], [OTHER], [OTHER, USER], [USER, OTHER]):
        keys = sorted(keys)
        out.append((f"dusting set of {len(keys)}, user {USER in keys}", case(opt_out=keys)))
    for cls in range(5):
        for flags in ((0, 0), (1, 0), (0, 1), (1, 1)):
            out.append((f"class {cls} flags {flags}", case(ledger=100, cls=cls, flags=flags)))
    for form in ("ring", "wrapped ring", "tree"):
        for keys in ([], [USER], [OTHER], [USER, OTHER]):
            if keys or form != "wrapped ring":
                out.append((f"vault {form} of {len(keys)}, user {USER in keys}", case(vault=(form, keys))))
    for clock in ((date(1970, 1), 0, 0), (date(1969, 365), 86399, 999_999_999), (date(2024, 366), 86399, 999_999_999),
                  (date(-4, 12), 5, 0)):
        out.append((f"clock {millis(clock)}", case(clock=clock)))
    return out


class Run(W.Run):
    def __init__(self, img, patches=None):
        super().__init__(img, patches)
        off = img.offset(USER_CELL)
        cell = bytes(img.blob[off:off + 0x20])
        require(img.relative().get(USER_CELL) == USER_BUILDER and cell[0x18:0x1C] == b"\3\0\0\0", "user cell")
        for target in INHERITED_STUBS:                  # the DEX refusal packet stubs these; run them here
            require(target in self.m.calls or target in self.m.slots, f"stub {target:#x}")
            self.m.calls.pop(target, None)
            self.m.slots.pop(target, None)
            self.m.real = self.m.real | {target}
        self.m.memory.statics[MEMCMP_SLOT] = FAKE_MEMCMP
        self.m.slots[FAKE_MEMCMP] = memcmp

    def substitute(self, address):
        """The lazily built user at 0x64fda20 as if its Once had completed with `address`."""
        st = self.m.memory.statics
        st[USER_ONCE] = 0
        st[USER_CELL] = int.from_bytes(address[:16], "little")
        st[USER_CELL + 0x10] = int.from_bytes(address[16:], "little")

    def fill_cell(self, asked):
        """`substitute` for a run whose memory already has the page of the cell."""
        if asked in (ZERO, W.SPECIAL_USER):
            cell, at = self.m.memory.locate(USER_CELL, 0x20)
            cell[at:at + 0x1C] = OTHER + bytes(8)

    def state(self, c):
        mem = self.m.memory
        mem.put_bytes(EXCH, b"\0" * 0x4D00)
        mem.put_bytes(EXCH + 0x60, struct.pack("<3I", *c["clock"]))
        mem.put_bytes(EXCH + 0x7B8, bytes(c["flags"]))
        mem.put_bytes(USAGE, b"\0" * 0x60)
        if c["row"]:                                    # one dense row {hash, row +8, address +0x48}
            mem.write(USAGE + 8 + 0x10, 8, (c["ledger"] or 0) & X.MASK[8])
            mem.write(USAGE + 8 + 0x3C, 1, c["cls"])
            mem.put_bytes(USAGE + 0x48, OTHER if c["row"] == "other" else c.get("key", c["user"]))
            mem.write(EXCH + 0x14E0, 8, USAGE)
            mem.write(EXCH + 0x14E8, 8, 1)
        if c["agent"]:                                  # one dense row {value, hash +0x20, user +0x28}
            key, when = c["agent"]
            mem.put_bytes(AGENTS, struct.pack("<3I", *(when or (0, 0, 0))) + AGENT + b"\0" * 8 + key + b"\0" * 4)
            mem.write(EXCH + 0x4660 + 8, 8, AGENTS)
            mem.write(EXCH + 0x4660 + 0x10, 8, 1)
        if c["opt_out"] is not None:                    # one leaf: keys +8, count +0xe6
            mem.put_bytes(SET, (b"\0" * 8 + b"".join(c["opt_out"])).ljust(0xE6, b"\0")
                          + struct.pack("<H", len(c["opt_out"])))
            mem.write(EXCH + 0x648, 8, SET)
        if c["vault"]:
            form, keys = c["vault"]
            if form == "tree":                          # one leaf: keys +0x7f0, count +0x8ce
                mem.put_bytes(VAULTS, b"\0" * 0x8D0)
                mem.put_bytes(VAULTS + 0x7F0, b"".join(sorted(keys)))
                mem.write(VAULTS + 0x8CE, 2, len(keys))
                words = (I64_MIN, VAULTS if keys else 0, 0, len(keys))
            else:                                       # sorted ring of 0xd0-byte rows, key first
                cap = 3 if keys else 0
                head = 2 if form == "wrapped ring" else 0
                mem.put_bytes(VAULTS, b"\0" * 0xD0 * 3)
                for k, key in enumerate(sorted(keys)):
                    mem.put_bytes(VAULTS + 0xD0 * ((head + k) % 3), key)
                words = (cap, VAULTS if keys else 8, head, len(keys))
            mem.put_bytes(EXCH + 0x1588, struct.pack("<4Q", *words))
        mem.put_bytes(USER_AT, c["user"])


def body(run, value, dexs=b""):
    """Status and body of reply tag 4 (selector index 2, webData3) for a 0x50-byte user state."""
    return W.reply(run, SELECTOR_TAG, value + (dexs or struct.pack("<3Q", 0, 8, 0)))


def read(img, c, patches=None):
    run = Run(img, patches)
    if c["user"] in (ZERO, W.SPECIAL_USER):
        run.substitute(OTHER)
    run.state(c)
    run.m.memory.put_bytes(OUT, b"\0" * 0x50)
    run.m.run(READER, {X.RDI: OUT, X.RSI: EXCH, X.RDX: USER_AT})
    require(not run.heap.live, "the reader keeps no block")
    return body(run, run.m.memory.bytes_at(OUT, 0x50))


def closure(img, c, dexs, patches=None):
    run = Run(img, patches)
    run.state(c)
    mem = run.m.memory
    mem.put_bytes(T.STATE, b"\0" * 0xC00)
    mem.write(T.STATE + 0xB00, 8, EXCH)
    mem.write(T.STATE + 0x128, 4, T.NANOS_NONE)
    mem.put_bytes(DEXS, b"\0" * (0x510 * dexs))
    for i in range(dexs):
        mem.write(DEXS + 0x510 * i + 8, 8, 8)
        mem.write(DEXS + 0x510 * i + 0x50, 8, i)
    mem.write(EXCH + 0x1338, 8, DEXS)
    mem.write(EXCH + 0x1340, 8, dexs)
    mem.put_bytes(T.LABEL, struct.pack("<3Q", 0, 0x1111, 0x2222))
    mem.put_bytes(T.ARGS, struct.pack("<2Q", T.STATE, T.LABEL) + c["user"])
    mem.put_bytes(OUT, b"\0" * 0x68)
    run.m.run(CLOSURE, {X.RDI: OUT, X.RSI: T.ARGS})
    require(run.read(T.STATE + 0x6A8) == 0 and not run.recorded, "lock released, no lag sample")
    require(READER in run.m.seen, "reader reached")
    return body(run, mem.bytes_at(OUT, 0x50), mem.bytes_at(OUT + 0x50, 0x18))


def text(c):
    def h(b):
        return b.hex()

    def when(w):
        return "-" if w is None else str(millis(w))
    agent = "-" if c["agent"] is None else h(c["agent"][0]) + "/" + h(AGENT) + "/" + when(c["agent"][1])
    row = "-" if c["row"] is None else (
        h(OTHER if c["row"] == "other" else c.get("key", c["user"])) + f"/{c['ledger'] or 0}/{c['cls']}")
    keys = "-" if c["opt_out"] is None else ",".join(map(h, c["opt_out"]))
    vaults = "-" if c["vault"] is None else ",".join(map(h, sorted(c["vault"][1])))
    return [h(c["user"]), when(c["clock"]), agent, row, "%d%d" % c["flags"], keys, vaults]


def vectors(img, patches=None):
    out = []
    for name, c in cases() + special():
        out.append((name, *text(c), 0, *read(img, c, patches)))
    for name, c, dexs in (("closure, one DEX", case(ledger=250, cls=2, agent=(USER, None)), 1),
                          ("closure, three DEXes", case(row=None), 3)):
        out.append((name, *text(c), dexs, *closure(img, c, dexs, patches)))
    return out


def special():
    """The zero user and the user at 0x7c93a9 are looked up as the user of the lazy cell."""
    return [(f"replaced user {u.hex()[:8]}", case(user=u, key=OTHER, ledger=4200, cls=1, agent=(OTHER, None),
                                                opt_out=[OTHER], vault=("ring", [OTHER])))
            for u in (ZERO, W.SPECIAL_USER)]


CONTROLS = [
    ("ledger offset +0x10 -> +0x18", {0x2B80B05: 0x18}),
    ("vault result sete -> setne", {0x2B80C4F: 0x95}),
    ("class table 0x4020100 -> 0x4020101", {0x2B80D35: 0x01}),
    ("agent clamp cmovg -> cmovle", {0x2B80A93: 0x4E}),
]


def main():
    img = X.load_image()
    off = img.offset(SPECIAL)
    W.SPECIAL_USER = bytes(img.blob[off:off + 20])
    require(struct.unpack_from("<d", img.blob, img.offset(LEDGER_DIVISOR))[0] == 100.0, "ledger divisor")
    require(memcmp_slot(img) in (b"memcmp", b"bcmp"), f"slot {memcmp_slot(img)}")
    lines = [f"Linux x86-64 node #115 {X.SHA256}",
             f"special user at {SPECIAL:#x}: {W.SPECIAL_USER.hex()}; ledger divisor 100.0"]
    scan = W.Scan(img)
    calls = [(va, fde[0]) for va, op, fde in scan.refs(READER)]
    require([f for _, f in calls] == [0x2A391B0, 0x2A391B0, 0x2B7D0A0], f"callers {calls}")
    lines.append("callers of 0x2b807f0: " + ", ".join(f"{va:#x} in {f:#x}" for va, f in calls))
    vec = vectors(img)
    for label, patches in CONTROLS:
        try:
            changed, how = vectors(img, patches) != vec, "vectors differ"
        except (SystemExit, X.Halt, R.Fail, X.EvidenceError, X.Panicked) as err:
            changed, how = True, f"run failed: {str(err)[:60]}"
        require(changed, f"control {label}")
        lines.append(f"control {label}: rejected ({how})")
    lines.append(f"{len(vec)} vectors")
    head = "case\tuser\tclock_ms\tagent\trow\tflags\topt_out\tvaults\tdexs\tstatus\tbody"
    files = {"vectors.tsv": "\n".join([head] + ["\t".join(map(str, v)) for v in vec]) + "\n",
             "observations.txt": "\n".join(lines) + "\n"}
    for name, got in files.items():
        if "--write" in sys.argv[1:]:
            (HERE / name).write_text(got, encoding="utf-8")
        require((HERE / name).read_text(encoding="utf-8") == got, f"{name} differs")
    print("\n".join(lines))
    print("user state: ok")


if __name__ == "__main__":
    main()
