#!/usr/bin/env python3
"""RE-011 #3922: run the #115 error converter 0x1705060 on the store error a failed block read
gives eth_getTransactionReceipt (StoreErr byte 0x27 with the block-reader error at +0x08).

Static and offline: tools/x86_115.py decodes the pinned hl-node bytes; nothing is executed.
Target code runs for the converter 0x1705060, the message writer 0x174c930, core::fmt::write,
the reader-error Display 0x16940b0 and u64 Display. Hooks serve only jemalloc malloc/sdallocx/
realloc, memcpy/memmove and the panic entries.

    python3 -B convert.py            # print the vectors as JSON lines
    python3 -B convert.py --check    # compare with convert_vectors.jsonl, run the mutation controls
"""

import argparse
import json
import pathlib
import sys

HERE = pathlib.Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.path.insert(0, str(ROOT / "tools"))
import x86_115 as x  # noqa: E402

CONVERT = 0x1705060
GOT_SLOTS = {0x64DF480: (0x6355830, "malloc"), 0x64DF4A0: (0x635DE30, "sdallocx"),
             0x64DF588: (0x635A7A0, "realloc"), 0x64E2230: (0x1705060, None),
             0x64E2088: (0x16940B0, None)}
PANIC_SLOTS = {0x64DF498: "alloc-error", 0x64DF490: "alloc-error", 0x64DF4C0: "panic-in-cleanup",
               0x64DF770: "message", 0x64DF6A0: "unwrap-failed"}
IMPORTS = {0x64DF508: "memcpy", 0x64DF568: "memmove"}
H = x.HEAP_BASE
OUT, ERR, BUMP = H + 0x100, H + 0x1000, H + 0x10000
STORE_ERR_BLOCK_READ = 0x27  # byte 0 of the 0x60-byte store error (0x2a273aa: movb %bpl with bpl = 0x27)
# Reader error at store-error +0x08 (0x16940b0, jump table 0x47b390): tag 0 the height of a
# missing block (0x2b2c08b: +0x08 = 0, +0x10 = the height), tag 1 the archive daily limit.
CASES = [
    {"name": "missing-block-height-0", "tag": 0, "value": 0},
    {"name": "missing-block-height-1", "tag": 0, "value": 1},
    {"name": "missing-block-height-12345678", "tag": 0, "value": 12345678},
    {"name": "missing-block-height-u64-max", "tag": 0, "value": (1 << 64) - 1},
    {"name": "archive-daily-limit-500", "tag": 1, "value": 500},
]
# Each mutation must change at least one vector.
MUTATIONS = {
    "limit-arm-compares-tag-2": {0x17050E6: 0x02},            # cmpl $0x1, 0x8(%rbx) -> $0x2
    "height-arm-code-32005": {0x17050ED: 0xFB, 0x17050EE: 0x82},  # movl $-32603 -> $-32005
    "height-template-plus-1": {0x16940ED: 0x3C},              # lea 0x44112c -> 0x44112d
}
EXPECTED_BYTES = {
    0x17050E3: "83 7b 08 01",      # cmpl $0x1, 0x8(%rbx)
    0x17050EC: "bd a5 80 ff ff",   # movl $0xffff80a5 (-32603), %ebp
    0x16940EA: "48 8d 15 3b d0 da fe",  # leaq 0x44112c, %rdx  ("invalid block height: ")
}


class Run:
    def __init__(self, image, patches=None):
        m = self.m = x.Machine(image, patches or {})
        relative = image.relative()
        m.memory.statics.update(relative)
        hooks = {}
        roles = {"malloc": self.malloc, "sdallocx": self.free, "realloc": self.realloc}
        for slot, (target, role) in GOT_SLOTS.items():
            assert relative[slot] == target, hex(slot)
            if role:
                hooks[target] = roles[role]
        for slot, label in PANIC_SLOTS.items():
            hooks[relative[slot]] = self.panic(label)
        for index, slot in enumerate(IMPORTS):
            mark = 0xFEED0000 + 0x100 * index
            m.memory.statics[slot] = mark
            hooks[mark] = self.memcpy
        m.slots, m.calls = hooks, {}
        hooked = frozenset(hooks)

        class Native:
            def __contains__(self, va):
                return va not in hooked

        m.real = Native()
        m.step_limit = 200000

    def malloc(self, m):
        at = self.bump
        self.bump = (self.bump + max(m.regs[x.RDI], 1) + 15) & ~15
        m.regs[x.RAX] = at

    def free(self, m):
        pass

    def realloc(self, m):
        old, size = m.regs[x.RDI], m.regs[x.RSI]
        at = self.bump
        self.bump = (self.bump + max(size, 1) + 15) & ~15
        m.memory.put_bytes(at, m.memory.bytes_at(old, size))
        m.regs[x.RAX] = at

    def memcpy(self, m):
        dst, src, count = m.regs[x.RDI], m.regs[x.RSI], m.regs[x.RDX]
        if count:
            m.memory.put_bytes(dst, m.memory.bytes_at(src, count))
        m.regs[x.RAX] = dst

    def panic(self, label):
        def hook(m):
            raise x.Panicked(label)
        return hook

    def run(self, case):
        m = self.m
        m.memory.reset(x.HEAP_SIZE)
        m.unsupported_flags = {"cf", "of", "zf", "sf", "pf"}
        self.bump = BUMP
        mem = m.memory
        err = bytearray(0x60)
        err[0] = STORE_ERR_BLOCK_READ
        err[8:16] = case["tag"].to_bytes(8, "little")
        err[16:24] = case["value"].to_bytes(8, "little")
        mem.put_bytes(ERR, bytes(err))
        mem.put_bytes(OUT, bytes(0x40))
        m.run(CONVERT, {x.RDI: OUT, x.RSI: ERR})
        code = mem.read(OUT + 0x34, 4)
        ptr, length = mem.read(OUT + 0x20, 8), mem.read(OUT + 0x28, 8)
        return {"name": case["name"], "input": {"store_err": STORE_ERR_BLOCK_READ, "tag": case["tag"],
                                               "value": case["value"]},
                "code": code - (1 << 32) if code >> 31 else code, "kind": mem.read(OUT + 0x30, 4),
                "message": mem.bytes_at(ptr, length).decode(),
                "words": [mem.read(OUT, 8), mem.read(OUT + 8, 8)]}


def vectors(image, patches=None):
    run = Run(image, patches)
    return [run.run(case) for case in CASES]


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--check", action="store_true")
    args = parser.parse_args()
    image = x.load_image()
    for va, text in EXPECTED_BYTES.items():
        raw = bytes.fromhex(text)
        off = image.offset(va)
        assert bytes(image.blob[off:off + len(raw)]) == raw, hex(va)
    got = vectors(image)
    if not args.check:
        for row in got:
            print(json.dumps(row, separators=(",", ":"), sort_keys=True))
        return 0
    want = [json.loads(line) for line in (HERE / "convert_vectors.jsonl").read_text().splitlines()]
    assert got == want, "converter vectors differ"
    print("converter vectors: %d equal" % len(got))
    undetected = 0
    for name, patch in MUTATIONS.items():
        try:
            changed = vectors(image, patch) != got
        except Exception:  # a run the patch stops also differs
            changed = True
        print("mutation %-34s %s" % (name, "changes the vectors" if changed else "NOT DETECTED"))
        undetected += not changed
    return 1 if undetected else 0


if __name__ == "__main__":
    sys.exit(main())
