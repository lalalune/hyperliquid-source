#!/usr/bin/env python3
"""RE-011 #3922: interpret the node #115 eth_getLogs poll 0x2a2cb70 from its initial state.

Static and offline: tools/x86_115.py decodes the pinned hl-node bytes; nothing is executed.
Each vector builds the future state (Filter at +0x000, context pointers at +0x190/+0x198, state
byte +0x790 = 0) and polls once. The run ends when the poll
returns, when it waits for the expensive-call permit 0x2a04070 (unless the vector supplies the
permit poll's answer), or when it reaches the first call of the log scan (0x5c842e0).

Target code, not hooks, runs for: the poll, the block resolver 0x232df90, alloc::fmt::format_inner
with u64 Display, the error converter 0x1705060 and the delegated EthApiError conversion 0x5bdbf30
(with its Display), so the error code and message come from the binary.

Hooks serve only: jemalloc malloc/sdallocx, memcpy, the context lookup 0x2a06530 and head read
0x2a06710, the hash index 0x2698b20, the lock-scoped range charge 0x2502740 (records its count),
the drops 0x29ee290/0x29e8830/0x29e4c10, and the two stop points above.

    python3 -B emulate.py            # print the vectors as JSON lines
    python3 -B emulate.py --check    # compare with vectors.jsonl and run the mutation controls
"""

import argparse
import json
import pathlib
import struct
import sys

HERE = pathlib.Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.path.insert(0, str(ROOT / "tools"))
import x86_115 as x  # noqa: E402

POLL = 0x2A2CB70
STATE_SIZE = 0x7A0
GOT_SLOTS = {0x64DF480: (0x6355830, "malloc"), 0x64DF4A0: (0x635DE30, "sdallocx"),
             0x64DF588: (0x635A7A0, "realloc"), 0x64E2230: (0x1705060, None)}
PANIC_SLOTS = {0x64DF498: "alloc-error", 0x64DF490: "alloc-error", 0x64E1360: "resumed-after-panic",
               0x64E1368: "resumed-after-completion", 0x64DF4C0: "panic-in-cleanup", 0x64DF770: "message"}
IMPORTS = {0x64DF508: "memcpy", 0x64DF568: "memmove"}
LOOKUP, HEAD, FILTER_DROP, INNER_DROP, STORE_DROP = 0x2A06530, 0x2A06710, 0x29EE290, 0x29E8830, 0x29E4C10
HASH_INDEX, CHARGE, PERMIT, SCAN_CLOCK = 0x2698B20, 0x2502740, 0x2A04070, 0x5C842E0
FEATURE_CACHE = 0x6500098
EXPECTED_BYTES = {  # instruction bytes the vectors and mutations depend on
    0x2A2CFAB: "49 81 bc 24 10 04 00 00 e8 03 00 00",  # cmpq $1000, 0x410(%r12)  (first of five)
    0x2A2D820: "48 3d e8 03 00 00",                    # cmpq $1000, %rax          (block span)
    0x2A2D37C: "48 83 f8 04",                          # cmpq $4, %rax             (permit threshold)
    0x2A2D89A: "69 c8 cd cc 00 00",                    # imull $0xcccd, %eax, %ecx (span / 5)
    0x2A2D46E: "40 b5 09",                             # movb $9, %bpl             (reversed range)
}
MUTATIONS = {
    "set-limit-1000-to-999": {0x2A2CFB3: 0xE7},
    "span-limit-1000-to-999": {0x2A2D822: 0xE7},
    "permit-threshold-4-to-5": {0x2A2D37F: 0x05},
    "reversed-range-tag-9-to-8": {0x2A2D470: 0x08},
}

H = x.HEAP_BASE
OUT, STATE, CTX, CTXP, CTXPP, STORE, WAKER = H + 0x100, H + 0x1000, H + 0x3000, H + 0x3800, H + 0x3810, H + 0x4000, H + 0x3900
BUMP = H + 0x10000
HEAD_VALUE = 1_000_000
SET_BASE, SET_STRIDE = 0x28, 0x48  # Filter offsets of the five hash-set tables; items word at +0x18
NONE = 6  # niche tag for an absent BlockNumberOrTag; alloy tags 0..5 = latest, finalized, safe, earliest, pending, number
TAGS = {"latest": 0, "finalized": 1, "safe": 2, "earliest": 3, "pending": 4}


class Stop(Exception):
    pass


class Run:
    def __init__(self, image, patches=None):
        m = self.m = x.Machine(image, patches or {})
        relative = image.relative()
        # Every R_X86_64_RELATIVE slot holds its addend: .got entries and the writer vtables of fmt::write.
        m.memory.statics.update(relative)
        # .bss word behind GOT 0x64dfa60, read by the B256 hex writer 0x5bddcb0: nonzero marks it
        # initialized; bit 0x200 clear selects the scalar nibble loop at 0x5bddd02.
        assert relative[0x64DFA60] == FEATURE_CACHE
        m.memory.statics[FEATURE_CACHE] = 1 << 63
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
        calls = {LOOKUP: self.lookup, HEAD: self.head, FILTER_DROP: self.nothing,
                 INNER_DROP: self.nothing, STORE_DROP: self.nothing,
                 HASH_INDEX: self.hash_index, CHARGE: self.charge, PERMIT: self.permit, SCAN_CLOCK: self.scan}
        m.slots, m.calls = hooks, calls
        hooked = frozenset(hooks) | frozenset(calls)

        class Native:
            def __contains__(self, va):
                return va not in hooked

        m.real = Native()
        m.step_limit = 400000

    # -- hooks ----------------------------------------------------------------------------------
    def malloc(self, m):
        at = self.bump
        self.bump = (self.bump + max(m.regs[x.RDI], 1) + 15) & ~15
        m.regs[x.RAX] = at

    def free(self, m):
        pass

    def nothing(self, m):
        pass

    def realloc(self, m):
        # jemalloc realloc(ptr, size): a fresh block that copies `size` bytes (the old block is larger
        # or the tail is not read before it is written).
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

    def lookup(self, m):
        out = m.regs[x.RDI]  # any first word other than i64::MIN selects the success arm
        m.memory.put_bytes(out, bytes(0x90))
        m.memory.write(out, 8, 1)
        # +0x78..+0x89 travel through the inner future to state +0x570 and then +0x582 (charge key).
        m.memory.put_bytes(out + 0x78, self.ip)

    def head(self, m):
        m.regs[x.RAX] = HEAD_VALUE

    def hash_index(self, m):
        block = m.memory.bytes_at(m.regs[x.RSI], 32).hex()
        self.hash_queries.append(block)
        number = self.case.get("hashes", {}).get(block)
        m.keep_rdx = True
        m.regs[x.RAX], m.regs[x.RDX] = (0, 0) if number is None else (1, number)

    def charge(self, m):
        self.charged = m.memory.read(m.regs[x.RDX], 8)
        assert m.regs[x.RCX] == 0x6445070  # Location evm_rpc/src/evm_store.rs:155:37
        assert m.memory.bytes_at(m.regs[x.RSI], 17) == self.ip
        m.regs[x.RAX] = int(self.case.get("charge_rejects", False))

    def permit(self, m):
        # Output byte of the permit poll (RE-011-evm-permit-routing-115): 0x28 acquired,
        # 0x26 closed or timed out, 0x29 pending. Pending (the default) ends the run here.
        self.permit_polls += 1
        answer = self.case.get("permit")
        if answer is None:
            raise Stop("permit-pending")
        out = m.regs[x.RDI]
        m.memory.put_bytes(out, bytes(0x60))
        m.memory.write(out, 1, {"acquired": 0x28, "rejected": 0x26}[answer])

    def scan(self, m):
        raise Stop("scan")

    # -- one vector -----------------------------------------------------------------------------
    def run(self, case):
        m = self.m
        m.memory.reset(x.HEAP_SIZE)
        m.unsupported_flags = {"cf", "of", "zf", "sf", "pf"}
        self.bump, self.case, self.charged, self.hash_queries = BUMP, case, None, []
        self.ip = bytes(range(1, 18))
        self.permit_polls = 0
        mem = m.memory
        state = bytearray(STATE_SIZE)
        if "hash" in case:
            state[0] = 1
            state[1:33] = bytes.fromhex(case["hash"])
        else:
            for off, sel in ((8, case.get("from")), (0x18, case.get("to"))):
                if sel is None:
                    tag, num = NONE, 0
                elif isinstance(sel, str):
                    tag, num = TAGS[sel], 0
                else:
                    tag, num = 5, sel
                struct.pack_into("<QQ", state, off, tag, num)
        for i, n in enumerate(case.get("sets", [0] * 5)):
            struct.pack_into("<Q", state, SET_BASE + SET_STRIDE * i + 0x18, n)
        struct.pack_into("<QQ", state, 0x190, CTX, CTXPP)
        mem.put_bytes(STATE, bytes(state))
        mem.put_bytes(CTX, bytes(0x400))
        mem.write(CTX + 0x3E0, 8, STORE)
        mem.write(CTXPP, 8, CTXP)
        result = {"name": case["name"], "input": {k: v for k, v in case.items() if k != "name"}}
        try:
            m.run(POLL, {x.RDI: OUT, x.RSI: STATE, x.RDX: WAKER})
            assert mem.read(STATE + 0x790, 1) == 1  # Returned
            kind, code = mem.read(OUT + 0x30, 4), mem.read(OUT + 0x34, 4)
            ptr, length = mem.read(OUT + 0x20, 8), mem.read(OUT + 0x28, 8)
            result["outcome"] = "error"
            result["code"] = code - (1 << 32) if code >> 31 else code
            result["kind"] = kind
            result["message"] = mem.bytes_at(ptr, length).decode()
            result["data_tag"] = mem.read(OUT, 8)
        except Stop as stop:
            result["outcome"] = stop.args[0]
        result["charge"] = self.charged
        result["permit_polls"] = self.permit_polls
        if self.hash_queries:
            result["hash_queries"] = self.hash_queries
        return result


def vectors():
    """Synthetic filters: five hash-set sizes, block selectors, hash-index answers and charge results."""
    cases = []
    for i in range(5):
        for n in (1000, 1001):
            sets = [0] * 5
            sets[i] = n
            cases.append({"name": "set%d-%d" % (i, n), "sets": sets, "from": 10, "to": 10})
    cases.append({"name": "sets-all-1000", "sets": [1000] * 5, "from": 1, "to": 2})
    cases.append({"name": "set-u64-max", "sets": [0, 0, 0, 0, 2**64 - 1], "from": 1, "to": 2})
    cases.append({"name": "set-limit-before-pending", "sets": [1001, 0, 0, 0, 0], "from": "pending", "to": 6})
    for span in (0, 1, 4, 5, 9, 10, 14, 15, 999, 1000, 1001, 5000):
        cases.append({"name": "span-%d" % span, "from": 100, "to": 100 + span})
    cases.append({"name": "reversed-by-one", "from": 101, "to": 100})
    cases.append({"name": "span-10-charge-rejected", "from": 100, "to": 110, "charge_rejects": True})
    cases.append({"name": "span-1000-charge-rejected", "from": 0, "to": 1000, "charge_rejects": True})
    cases.append({"name": "span-5-permit-acquired", "from": 100, "to": 105, "permit": "acquired"})
    cases.append({"name": "span-5-permit-rejected", "from": 100, "to": 105, "permit": "rejected"})
    cases.append({"name": "span-1000-permit-rejected", "from": 0, "to": 1000, "permit": "rejected"})
    cases.append({"name": "defaults", "from": None, "to": None})
    for tag in ("latest", "finalized", "safe", "earliest", "pending"):
        cases.append({"name": "from-" + tag, "from": tag, "to": None})
        cases.append({"name": "to-" + tag, "from": 0, "to": tag})
    cases.append({"name": "earliest-to-latest", "from": "earliest", "to": "latest"})
    cases.append({"name": "beyond-head", "from": HEAD_VALUE + 5, "to": HEAD_VALUE + 6})
    cases.append({"name": "pending-after-number", "from": 9, "to": "pending"})
    h = "11" * 32
    cases.append({"name": "hash-known", "hash": h, "hashes": {h: 42}})
    cases.append({"name": "hash-unknown", "hash": h})
    cases.append({"name": "hash-over-limit", "hash": h, "hashes": {h: 42}, "sets": [0, 0, 1001, 0, 0]})
    return cases


def check_bytes(image):
    for va, text in EXPECTED_BYTES.items():
        want = bytes.fromhex(text)
        got = bytes(image.blob[image.offset(va):image.offset(va) + len(want)])
        assert got == want, (hex(va), got.hex())


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--check", action="store_true")
    args = ap.parse_args()
    image = x.load_image()
    check_bytes(image)
    rows = [Run(image).run(c) for c in vectors()]
    if not args.check:
        for r in rows:
            print(json.dumps(r, sort_keys=True))
        return 0
    expected = [json.loads(line) for line in (HERE / "vectors.jsonl").read_text().splitlines()]
    if rows != expected:
        for a, b in zip(rows, expected):
            if a != b:
                print("MISMATCH got", a, "expected", b)
        return 1
    print("vectors: %d rows equal to vectors.jsonl" % len(rows))
    unnoticed = 0
    for name, patch in MUTATIONS.items():
        changed = sum(a != b for a, b in zip(rows, (Run(image, patch).run(c) for c in vectors())))
        print("mutation %-28s changes %d of %d rows" % (name, changed, len(rows)))
        unnoticed += changed == 0
    return 1 if unnoticed else 0


if __name__ == "__main__":
    sys.exit(main())
