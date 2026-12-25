#!/usr/bin/env python3
"""RE-011 #3922. Offline interpreter for both receipt polls in Linux x86-64 #115."""

import argparse
import json
import struct
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = next(p for p in HERE.parents if (p / "tools/x86_115.py").is_file())
sys.path.insert(0, str(ROOT / "tools"))
import x86_115 as x
from x86_115 import R8, R9, RAX, RCX, RDI, RDX, RSI

SHA = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
TX = 0x2A26D40
BLOCK = 0x2A238E0
SELECTOR = 0x2A0BF50
FUTURES = {
    TX: 0x2A28300,
    BLOCK: 0x2A2487F,
    SELECTOR: 0x2A0C2CE,
    0x2316480: 0x23164EA,
    0x231D650: 0x231D71A,
    0x22DA790: 0x22DA87B,
    0x2784A20: 0x2784BCB,
    0x231C200: 0x231C57E,
    0x294CFC0: 0x294D432,
}
F = x.HEAP_BASE
OUT, SERVER, EXT, DB, VFT, CTX, TRANSACTIONS, ROWS = [
    F + i * 0x1000 for i in range(1, 9)
]
QUERY = bytes([0x34]) * 32
HEADER_HASH = bytes([0x85]) * 32
IP = b"\0\xc0\x00\x02\x01" + bytes(12)
HEIGHT = 73
HEADER_HEIGHT = 99
LATEST_HEIGHT = 101


def validate(test, msg):
    if not test:
        raise x.EvidenceError(msg)


def bytefill(n):
    return bytes([n]) * 32


def words(*v):
    return struct.pack("<" + "Q" * len(v), *v)


class Probe:
    def __init__(self, image, patches=None):
        self.m = m = x.Machine(image, patches)
        self.mem = m.memory
        static = self.mem.statics
        real = image.relative()
        for a, d in {
            0x64DF480: 0x6355830,
            0x64DF4A0: 0x635DE30,
            0x64E2248: 0x171F7E0,
            0x64E2230: 0x1705060,
        }.items():
            validate(real[a] == d, "wrong GOT binding")
            static[a] = d
        static[0x64DF508] = 0xF0000000
        m.slots = {
            0x6355830: self.allocate,
            0x635DE30: self.ignore,
            0x171F7E0: self.assemble,
            0x1705060: self.convert,
            0xF0000000: self.copy,
            0xF0000001: self.ignore,
        }
        # Stop at every call except these digest- and extent-checked FDEs.
        m.real = frozenset(FUTURES)
        m.calls = {
            0x2A06530: self.acquire,
            0x2A06710: self.latest,
            0x2698B20: self.height,
            0x2698760: self.position,
            0x2A191E0: self.fetch,
            0x29E6C90: self.drop_child,
            0x29E4C10: self.drop_store,
            0x23217F0: self.clone_logs,
            **dict.fromkeys(
                [
                    0x2327E80,
                    0x24812E0,
                    0x24AF750,
                    0x2310540,
                    0x29E3F40,
                    0x2823430,
                    0x2327AA0,
                    0x2327C00,
                    0x27870E0,
                    0x2829630,
                    0x2311260,
                ],
                self.ignore,
            ),
        }

    def ignore(self, m):
        m.regs[RAX] = x.POISON

    def allocate(self, m):
        m.regs[RAX] = self.bump
        self.bump += (m.regs[RDI] + 15) & ~15

    def copy(self, m):
        d, s, n = m.regs[RDI], m.regs[RSI], m.regs[RDX]
        if n:
            self.mem.copy(d, s, n)
        m.regs[RAX] = d

    def acquire(self, m):
        d = m.regs[RDI]
        validate((m.regs[RSI], m.regs[RDX]) == (SERVER, 0x12345), "extension")
        self.events.append("store")
        self.mem.put_bytes(d, words(0, 1, 0, DB, 0) * 3 + IP)
        m.regs[RAX] = d

    def latest(self, m):
        validate(m.regs[RDI] == 0x1234, "client")
        self.events.append("head")
        m.regs[RAX] = LATEST_HEIGHT

    def height(self, m):
        validate(self.mem.bytes_at(m.regs[RSI], 32) == QUERY, "block hash")
        self.events.append("height")
        m.regs[RAX] = 0 if self.missing else 1
        m.regs[RDX] = HEIGHT
        m.keep_rdx = True

    def position(self, m):
        validate(self.mem.bytes_at(m.regs[RDX], 32) == QUERY, "transaction hash")
        self.events.append("position")
        d = m.regs[RDI]
        self.mem.put_bytes(d, words(0 if self.missing else 1, HEIGHT, self.index))
        m.regs[RAX] = d

    def drop_child(self, m):
        self.events.append("release child")

    def drop_store(self, m):
        self.events.append("release store")

    def convert(self, m):
        d, s = m.regs[RDI], m.regs[RSI]
        self.events.append(
            [
                "convert",
                self.mem.read(s, 1),
                self.mem.read(s + 8, 8),
                self.mem.read(s + 16, 8),
            ]
        )
        self.mem.put_bytes(d, words(1, 0, 0, 0, 0, 0, 0))
        m.regs[RAX] = d

    def fetch(self, m):
        d, frame = m.regs[RDI], m.regs[RSI]
        validate(m.regs[RDX] == CTX, "invalid context")
        height = self.mem.read(frame + 0x28, 8)
        self.events.append(["read", height])
        if self.pending:
            self.pending = False
            self.mem.write(d, 8, 3)
            self.mem.write(frame + 0xB9, 1, 3)
        elif self.error:
            self.mem.put_bytes(d, words(2, 0, height, 0, 0))
        else:
            # Header height differs from the archive key, and a selected
            # legacy envelope's cached hash differs from the query.
            for i in range(self.ntx):
                tx = TRANSACTIONS + 0x150 * i
                self.mem.put_bytes(tx, bytes(0x150))
                self.mem.put_bytes(tx + 0xE8, bytefill(0x10 + i))
            for i in range(self.nrow):
                self.mem.put_bytes(ROWS + 40 * i, words(0, 8, 0, 21000 * (i + 1), 1))
            self.mem.put_bytes(d, bytes(0x3E0))
            self.mem.put_bytes(d, words(1, 37))
            self.mem.put_bytes(d + 0x20, words(1, 291))
            self.mem.put_bytes(d + 0x40, words(VFT, 1, 0, 0))
            self.mem.put_bytes(d + 0x220, words(HEADER_HEIGHT, 0, 0, 0x12345678))
            self.mem.write(d + 0x300, 8, 2)
            self.mem.put_bytes(d + 0x309, HEADER_HASH)
            self.mem.put_bytes(
                d + 0x330,
                words(
                    self.ntx,
                    TRANSACTIONS,
                    self.ntx,
                    0,
                    8,
                    0,
                    1 << 63,
                    8,
                    0,
                    self.nrow,
                    ROWS,
                    self.nrow,
                    0,
                    8,
                    0,
                    1 << 63,
                    8,
                    0,
                    0,
                ),
            )
        m.regs[RAX] = d

    def clone_logs(self, m):
        d, s = m.regs[RDI], m.regs[RSI]
        validate(self.mem.read(s + 0x10, 8) == 0, "only empty log vectors")
        self.mem.put_bytes(d, words(0, 8, 0))
        m.regs[RAX] = d

    def assemble(self, m):
        d, tx, meta, row, rows, n = [m.regs[r] for r in [RDI, RSI, RDX, RCX, R8, R9]]
        point = {}
        for k, offset in [
            ("base_fee", 8),
            ("excess_blob_gas", 24),
            ("index", 64),
            ("height", 104),
            ("timestamp", 112),
        ]:
            point[k] = self.mem.read(meta + offset, 8)
        for key, off in [("tx", 32), ("block", 72)]:
            buf = self.mem.bytes_at(meta + off, 32)
            validate(buf == bytefill(buf[0]), "incomplete hash")
            point[key] = hex(buf[0])
        validate(
            self.mem.bytes_at(tx + 0xE8, 32) == self.mem.bytes_at(meta + 32, 32),
            "wrong envelope",
        )
        validate(n < 6, "wrong row count")
        point["gas"] = self.mem.read(row + 24, 8)
        point["rows"] = [self.mem.read(rows + i * 40 + 24, 8) for i in range(n)]
        self.events.append(point)
        self.mem.put_bytes(d, bytes(576))
        # Emit distinguishable markers. The real receipt builder has its own packet.
        if point["index"] == self.fail_at:
            self.mem.put_bytes(d, words(2, 0, 1, 0, 0, 0, 0, 0, 0))
        else:
            self.mem.write(d + 0x20, 8, 0xABC + point["index"])
        m.regs[RAX] = d

    def run(
        self,
        entry=TX,
        *,
        index=1,
        missing=False,
        ntx=3,
        nrow=3,
        pending=False,
        error=False,
        selector="latest",
        fail_at=None,
    ):
        self.mem.reset(0x20000)
        self.fail_at = fail_at
        self.events = []
        self.bump = F + 0x10000
        self.pending = pending
        self.error = error
        self.ntx = ntx
        self.nrow = nrow
        self.index = index
        self.missing = missing
        self.mem.write(DB, 8, 1)
        self.mem.write(VFT + 32, 8, 0xF0000001)
        self.mem.write(SERVER + 0x3D8, 8, 0x1234)
        self.mem.write(EXT, 8, 0x12345)
        self.mem.put_bytes(F, bytes(512))
        if entry == TX:
            self.mem.put_bytes(F, words(SERVER, EXT) + QUERY)
        else:
            selfs = F + 40
            self.mem.put_bytes(selfs, words(SERVER, EXT))
            if selector == "hash":
                self.mem.put_bytes(F, b"\0\x02" + QUERY)
            elif selector == "none":
                self.mem.write(F, 1, 2)
            else:
                tag = [
                    "latest",
                    "finalized",
                    "safe",
                    "earliest",
                    "pending",
                    "number",
                ].index(selector)
                self.mem.put_bytes(F, words(1, tag, HEIGHT))
        polls = []
        for i in range(2):
            self.mem.put_bytes(OUT, bytes([0xAA]) * 576)
            reg = self.m.run(entry, {RDI: OUT, RSI: F, RDX: CTX})
            validate(reg == OUT, "wrong return pointer")
            tag = self.mem.read(OUT, 8)
            if entry == TX:
                kind = {
                    2: "none",
                    3: "error",
                    4: "pending",
                    0: "receipt",
                    1: "receipt",
                }[tag]
            elif tag == 4:
                kind = "pending"
            elif tag != 3:
                kind = "error"
            elif self.mem.read(OUT + 8, 8) == 1 << 63:
                kind = "none"
            else:
                kind = "list"
            polls.append([kind, self.mem.read(F + 504, 1)])
            if kind == "list":
                ptr, n = self.mem.read(OUT + 16, 8), self.mem.read(OUT + 24, 8)
                validate(n <= 3, "receipt count")
                polls[-1].append(
                    [self.mem.read(ptr + i * 576 + 32, 8) for i in range(n)]
                )
            elif kind == "receipt":
                polls[-1].append(self.mem.read(OUT + 32, 8))
            if kind != "pending":
                break
        return {"polls": polls, "events": list(self.events)}


CASES = [
    ("tx-first", TX, {"index": 0}),
    ("tx-second", TX, {}),
    ("tx-last", TX, {"index": 2}),
    ("tx-end", TX, {"index": 3}),
    ("tx-max", TX, {"index": 2**64 - 1}),
    ("tx-no-position", TX, {"missing": True}),
    ("tx-no-envelopes", TX, {"ntx": 0}),
    ("tx-no-rows", TX, {"nrow": 0}),
    ("tx-short-rows", TX, {"nrow": 1}),
    ("tx-short-envelopes", TX, {"ntx": 1}),
    ("tx-await", TX, {"pending": True}),
    ("tx-read-error", TX, {"index": 2**64 - 1, "error": True, "nrow": 0}),
    ("tx-assembly-error", TX, {"fail_at": 1}),
    *(
        (f"block-{s}", BLOCK, {"selector": s})
        for s in (
            "latest",
            "finalized",
            "safe",
            "earliest",
            "pending",
            "number",
            "hash",
            "none",
        )
    ),
    ("block-missing-height", BLOCK, {"selector": "hash", "missing": True}),
    ("block-short-envelopes", BLOCK, {"ntx": 2}),
    ("block-short-rows", BLOCK, {"nrow": 2}),
    ("block-empty", BLOCK, {"ntx": 0, "nrow": 0}),
    ("block-no-rows", BLOCK, {"nrow": 0}),
    ("block-no-envelopes", BLOCK, {"ntx": 0}),
    ("block-await", BLOCK, {"selector": "hash", "pending": True}),
    ("block-read-error", BLOCK, {"selector": "number", "error": True}),
    ("block-assembly-error", BLOCK, {"fail_at": 1}),
]


def expected(
    entry,
    *,
    index=1,
    missing=False,
    ntx=3,
    nrow=3,
    pending=False,
    error=False,
    selector="latest",
    fail_at=None,
):
    """Check ordered effects against a separate positional model."""
    events = ["store", "position" if entry == TX else "head"]
    polls = []

    def finish(kind, *values):
        return {
            "events": events + ["release store"],
            "polls": polls + [[kind, 1, *values]],
        }

    if entry == BLOCK and selector == "hash":
        events.append("height")
    if missing or selector == "pending":
        return finish("none")
    key = (
        HEIGHT
        if entry == TX or selector in ("number", "hash")
        else (0 if selector == "earliest" else LATEST_HEIGHT)
    )
    if pending:
        polls.append(["pending", 3])
        events.append(["read", key])
    events.extend([["read", key], "release child"])
    if error:
        events.append(["convert", 39, 0, key])
        return finish("error")
    count = min(ntx, nrow)
    if entry == TX and index >= count:
        return finish("none")
    rows = [21000 * (i + 1) for i in range(nrow)]
    outputs = []
    for i in [index] if entry == TX else range(count):
        events.append(
            {
                "index": i,
                "height": HEIGHT if entry == TX else HEADER_HEIGHT,
                "tx": hex(0x10 + i),
                "block": "0x85",
                "timestamp": 0x12345678,
                "gas": rows[i],
                "rows": rows,
                "base_fee": 37,
                "excess_blob_gas": 291,
            }
        )
        if i == fail_at:
            return finish("error")
        outputs.append(0xABC + i)
    if entry == TX:
        return finish("receipt", outputs[0])
    return finish("list", outputs)


def replay(image):
    for start, end in FUTURES.items():
        validate(image.exact_fde(start) == (start, end), f"FDE {start:#x}")
    rows = []
    for name, entry, kw in CASES:
        result = Probe(image).run(entry, **kw)
        validate(result == expected(entry, **kw), f"{name}: {result}")
        rows.append(dict(name=name, entry=hex(entry), overrides=kw, **result))
    return rows


def controls(image):
    """Mutate interpreter reads only. Require the specific changed observation."""
    for entry, va, old, new, kind, height in [
        (TX, 0x2A275FB, 0xB0, 0xA8, "none", None),  # select transaction by height
        (TX, 0x2A279DD, 0x42, 0x43, "none", None),  # reverse row bound
        (TX, 0x2A27A88, 0xA8, 0xB0, "receipt", 1),  # metadata height from index
        (
            BLOCK,
            0x2A2412A,
            0x80,
            0x98,
            "list",
            0x12345678,
        ),  # metadata height from timestamp
    ]:
        validate(x.Machine(image).read_code(va, 1)[0] == old, "mutation site")
        probe = Probe(image, {va: new})
        observed = probe.run(entry)
        validate(observed != expected(entry), "mutation had no effect")
        calls = [e for e in observed["events"] if isinstance(e, dict)]
        validate(observed["polls"][0][0] == kind, "mutant poll")
        validate(
            [c["height"] for c in calls]
            == ([] if height is None else [height] * (1 if entry == TX else 3)),
            "mutant heights",
        )
        print(
            f"Detected {va:#x} {old:#04x} -> {new:#04x}: {kind} heights={[c['height'] for c in calls]}"
        )


def main():
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument(
        "--write",
        action="store_true",
        help="regenerate vectors after all assertions pass",
    )
    args = ap.parse_args()
    image = x.load_image(expected=SHA)
    rows = replay(image)
    controls(image)
    data = "".join(
        json.dumps(row, sort_keys=True, separators=(",", ":")) + "\n" for row in rows
    )
    output = HERE / "vectors.jsonl"
    if args.write:
        output.write_text(data)
    validate(output.read_text() == data, "stale vectors")
    print(
        f"PASS Linux x86-64 #115 {SHA}, {len(rows)} interpreted polls, {len(FUTURES)} FDEs checked, 4 controls."
    )


if __name__ == "__main__":
    main()
