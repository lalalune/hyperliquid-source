#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""RE-012 #11358: the checks that #115's account class setter 0x2c767d0 makes before it changes a class.

The pinned ELF is read as data and never executed. tools/x86_115.py interprets 0x2c767d0 from its own
bytes, from the entry to either a reply word or the first instruction of the two transition paths
(0x2c76d9e and 0x2c771ac), where the interpreter stops. Interpreted: the vault collection at exchange
+0xa18 in its B-tree form (root +0xa20, height +0xa28, leaf keys +0x7f0, length +0x8ce, children +0x8d0),
the perpetual DEX records at +0x7c8 (count +0x7d0, stride 0x510), the token list at +0x6c8 in its
ring form (capacity +0x6c8, buffer +0x6d0, head +0x6d8, length +0x6e0, stride 0xb8) and the token rows
at +0xb0 (count +0xb8, stride 0x158). Hooks, each checking the arguments the target passes:
memcmp (slot 0x64dfb50), the ring vault search 0x24cd450, the token iterator 0x238aaf0 (other list
form), the outcome deployer check 0x420e470 and its drop 0x3d08df0, the class row lookup 0x2a8a770
and the bounds panic slot 0x64df830.

    python3 -B research/work-items/RE-012-i11358-account-class-setter-admission/verify.py [--write]

Prints observations.txt. --write also writes vectors.tsv, which src/hl-node reads in its tests.
"""
import hashlib
import itertools
import pathlib
import sys

HERE = pathlib.Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.path.insert(0, str(ROOT / "tools"))
import x86_115 as X  # noqa: E402
from x86_115 import HEAP_BASE, R8, R9, RAX, RCX, RDI, RDX, RSI  # noqa: E402

SHA = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
ENTRY = 0x2C767D0
TRANSITIONS = {0x2C76D9E: "transition", 0x2C771AC: "transition"}
MEMCMP_SLOT, PANIC_SLOT = 0x64DFB50, 0x64DF830
RING_SEARCH, ITER_NEXT, OUTCOME, OUTCOME_DROP, ROW = 0x24CD450, 0x238AAF0, 0x420E470, 0x3D08DF0, 0x2A8A770
FAKE_MEMCMP, FAKE_PANIC = 0xC0DE0010, 0xC0DE0020
NICHE = 1 << 63
OK = 0x1A2

OUT = HEAP_BASE + 0x200
USER = HEAP_BASE + 0x300
CALLER = HEAP_BASE + 0x340
CLASS_ROW = HEAP_BASE + 0x400
EX = HEAP_BASE + 0x10000
VAULT_NODES = HEAP_BASE + 0x20000      # two B-tree nodes of 0x930 bytes
PERP = HEAP_BASE + 0x30000             # records of 0x510
PERP_INNER = HEAP_BASE + 0x38000       # the record at +0x4a0, 0x100 each
TOKENS = HEAP_BASE + 0x40000           # rows of 0x158
RING = HEAP_BASE + 0x50000             # entries of 0xb8
USED = 0x60000

U = bytes(range(1, 21))                # the account
C = bytes(range(0x41, 0x55))           # the caller
OTHER = bytes(range(0x81, 0x95))
BEFORE = bytes([0] + list(range(2, 21)))   # sorts before U
AFTER = bytes([0xFF] * 20)                 # sorts after U


def require(cond, message):
    if not cond:
        raise SystemExit("FAIL: " + message)


class Stop(Exception):
    pass


class Setter(X.Machine):
    def step(self, row):
        if row.va in TRANSITIONS:
            raise Stop(row.va)
        return super().step(row)


def model(case):
    """The reconstruction: the reply word, or "transition" for the paths that may write the class."""
    if case["vault"]:
        return 0x15
    mode, cls, flag = case["mode"] & 0xFF, case["class"], case["flag"]
    if mode >= 2 and (case["perp_hit"] or case["token_hit"] or case["outcome"]):
        return 0x17F
    if flag & 0xFF:
        if mode == cls:
            return OK
        return 0x181 if mode in (0, 2) else "transition"
    if cls in (1, 3, 4) or mode != 3:
        return 0x181
    return "transition"


class Run:
    def __init__(self, image):
        self.m = Setter(image)
        m = self.m
        m.memory.statics[MEMCMP_SLOT] = FAKE_MEMCMP
        m.memory.statics[PANIC_SLOT] = FAKE_PANIC
        m.slots[FAKE_MEMCMP] = self.memcmp
        m.slots[FAKE_PANIC] = self.panic
        m.calls = {RING_SEARCH: self.ring_search, ITER_NEXT: self.iter_next, OUTCOME: self.outcome,
                   OUTCOME_DROP: self.outcome_drop, ROW: self.row}

    # hooks -----------------------------------------------------------
    def memcmp(self, m):
        require(m.regs[RDX] == 20, "memcmp length")
        a = m.memory.bytes_at(m.regs[RDI], 20)
        b = m.memory.bytes_at(m.regs[RSI], 20)
        m.regs[RAX] = 0 if a == b else (1 if a > b else (1 << 64) - 1)

    def panic(self, m):
        raise X.Panicked("bounds")

    def ring_search(self, m):
        require(m.regs[RDI] == EX + 0xA18, "ring search collection")
        require(m.memory.bytes_at(m.regs[RSI], 20) == U, "ring search key")
        self.trace.append("ring")
        m.regs[RAX] = 0 if self.case["vault"] else 1

    def iter_next(self, m):
        require(m.regs[RDI] == self.iter_state, "iterator state")
        self.trace.append("iter")
        if self.iter_items:
            m.regs[RAX] = self.iter_items.pop(0)
        else:
            m.regs[RAX] = 0

    def outcome(self, m):
        require(m.memory.bytes_at(m.regs[RSI], 20) == U, "outcome account")
        require(m.regs[RDX] == EX + 0xD8, "outcome state")
        self.trace.append("outcome")
        self.outcome_out = m.regs[RDI]
        m.memory.write(m.regs[RDI], 2, OK if self.case["outcome"] else 0x99)

    def outcome_drop(self, m):
        require(m.regs[RDI] == self.outcome_out, "drop of the outcome result")
        self.trace.append("drop")

    def row(self, m):
        require(m.regs[RDI] == EX, "row lookup exchange")
        require(m.memory.bytes_at(m.regs[RSI], 20) == U, "row lookup account")
        self.trace.append("row")
        m.regs[RAX] = CLASS_ROW

    # state -----------------------------------------------------------
    def zero(self, addr, count):
        self.m.memory.put_bytes(addr, bytes(count))

    def vault_tree(self, case):
        mem = self.m.memory
        mem.write(EX + 0xA18, 8, NICHE)
        shape = case["vault_shape"]
        if shape == "ring":
            mem.write(EX + 0xA18, 8, 4)
            return
        if shape == "empty":
            mem.write(EX + 0xA20, 8, 0)
            return
        leaf, inner = VAULT_NODES, VAULT_NODES + 0x1000
        self.zero(leaf, 0x930)
        self.zero(inner, 0x930)
        keys = [BEFORE, U, AFTER] if case["vault"] else [BEFORE, AFTER]
        if shape == "leaf":
            for i, key in enumerate(keys):
                mem.put_bytes(leaf + 0x7F0 + 0x14 * i, key)
            mem.write(leaf + 0x8CE, 2, len(keys))
            mem.write(EX + 0xA20, 8, leaf)
            mem.write(EX + 0xA28, 8, 0)
        else:  # two levels: one separator key, the account sits in the right child if present
            mem.put_bytes(inner + 0x7F0, BEFORE)
            mem.write(inner + 0x8CE, 2, 1)
            right = leaf
            child = [U, AFTER] if case["vault"] else [AFTER]
            for i, key in enumerate(child):
                mem.put_bytes(right + 0x7F0 + 0x14 * i, key)
            mem.write(right + 0x8CE, 2, len(child))
            left = VAULT_NODES + 0x2000
            self.zero(left, 0x930)
            mem.write(left + 0x8CE, 2, 0)
            mem.write(inner + 0x8D0, 8, left)
            mem.write(inner + 0x8D8, 8, right)
            mem.write(EX + 0xA20, 8, inner)
            mem.write(EX + 0xA28, 8, 1)

    def perps(self, case):
        mem = self.m.memory
        records = case["perps"]
        mem.write(EX + 0x7C8, 8, PERP)
        mem.write(EX + 0x7D0, 8, len(records))
        for i, (present, deployer, fee) in enumerate(records):
            rec, inner = PERP + 0x510 * i, PERP_INNER + 0x100 * i
            self.zero(rec, 0x510)
            self.zero(inner, 0x100)
            mem.write(rec + 0x378, 8, 0 if present else NICHE)
            mem.write(rec + 0x4A0, 8, inner)
            mem.put_bytes(inner + 0x70, deployer)
            if fee is not None:
                mem.write(inner + 0x99, 1, 1)
                mem.put_bytes(inner + 0x9A, fee)

    def tokens(self, case):
        mem = self.m.memory
        rows = case["token_rows"]
        mem.write(EX + 0xB0, 8, TOKENS)
        mem.write(EX + 0xB8, 8, len(rows))
        for i, deployer in enumerate(rows):
            row = TOKENS + 0x158 * i
            self.zero(row, 0x158)
            if deployer is not None:
                mem.write(row + 0x142, 1, 1)
                mem.put_bytes(row + 0x143, deployer)
        listed = case["listed"]
        if case["list_shape"] == "iter":
            mem.write(EX + 0x6C8, 8, NICHE)
            mem.write(EX + 0x6D0, 8, 1 if listed else 0)
            mem.write(EX + 0x6D8, 8, 0)
            mem.write(EX + 0x6E0, 8, 0)
            self.iter_items = []
            for i, index in enumerate(listed):
                mem.write(RING + 0xB8 * i, 8, index)
                self.iter_items.append(RING + 0xB8 * i)
            return
        cap, head = case["list_shape"]
        for slot in range(cap):
            mem.write(RING + 0xB8 * slot, 8, 0xEEEE)
        for i, index in enumerate(listed):
            mem.write(RING + 0xB8 * ((head + i) % cap), 8, index)
        mem.write(EX + 0x6C8, 8, cap)
        mem.write(EX + 0x6D0, 8, RING)
        mem.write(EX + 0x6D8, 8, head)
        mem.write(EX + 0x6E0, 8, len(listed))

    def run(self, case):
        self.case, self.trace, self.iter_items, self.outcome_out = case, [], [], None
        m = self.m
        m.memory.reset(USED)
        self.zero(EX, 0x4000)
        m.memory.put_bytes(USER, U)
        m.memory.put_bytes(CALLER, C)
        self.zero(CLASS_ROW, 0x60)
        m.memory.write(CLASS_ROW + 0x3C, 1, case["class"])
        self.vault_tree(case)
        self.perps(case)
        self.tokens(case)
        self.iter_state = X.STACK_TOP - 0x100 - 8 - 0x30 - 0x128 + 0x70
        args = {RDI: OUT, RSI: EX, RDX: USER, RCX: CALLER, R8: case["mode"], R9: case["flag"]}
        try:
            m.run(ENTRY, args)
        except Stop:
            result = "transition"
        except X.Panicked:
            result = "panic"
        else:
            require(m.regs[RAX] == OUT, "return value is the out pointer")
            result = m.memory.read(OUT, 2)
        require(m.memory.bytes_at(CLASS_ROW + 0x3C, 1) == bytes([case["class"]]), "class byte unchanged")
        return result


def hit(case):
    """What the deployer checks find, from the interpreted inputs."""
    perp = any(present and (deployer == U or (fee == U if fee is not None else deployer == U))
               for present, deployer, fee in case["perps"])
    token = any(index < len(case["token_rows"]) and case["token_rows"][index] == U for index in case["listed"])
    return perp, token


def cases():
    perp_sets = [
        [],
        [(True, OTHER, None)],
        [(True, U, None)],
        [(False, U, U)],                         # an absent record is skipped
        [(True, OTHER, U)],                      # the fee recipient
        [(True, U, OTHER)],                      # the deployer, with another fee recipient
        [(False, U, None), (True, OTHER, OTHER), (True, OTHER, U)],
    ]
    token_sets = [
        ([None, OTHER], [], (4, 0)),
        ([None, OTHER, U], [0, 1], (4, 3)),      # the list wraps, U is not listed
        ([None, OTHER, U], [1, 2], (4, 3)),      # wraps, U listed second
        ([U, None], [0], (2, 0)),
        ([None, U], [1], "iter"),
        ([None, OTHER], [0, 1], "iter"),
    ]
    vault_shapes = ["ring", "empty", "leaf", "tree"]
    out = []
    for vault_shape, vault in itertools.product(vault_shapes, (False, True)):
        if vault_shape == "empty" and vault:
            continue
        for mode, cls, flag in itertools.product(range(5), range(5), (0, 1)):
            out.append(dict(vault_shape=vault_shape, vault=vault, mode=mode, flag=flag, **{"class": cls},
                            perps=[], token_rows=[None], listed=[], list_shape=(1, 0), outcome=False))
    for perps, (rows, listed, shape), outcome in itertools.product(perp_sets, token_sets, (False, True)):
        for mode, flag in itertools.product(range(5), (0, 1)):
            out.append(dict(vault_shape="ring", vault=False, mode=mode, flag=flag, **{"class": 0},
                            perps=perps, token_rows=rows, listed=listed, list_shape=shape, outcome=outcome))
    # The high bytes of the mode and the flag are not read.
    for mode, flag in ((0x102, 1), (0xFF00, 0x100), (0x7FFFFF03, 0xFF00)):
        out.append(dict(vault_shape="ring", vault=False, mode=mode, flag=flag, **{"class": 0},
                        perps=[], token_rows=[None], listed=[], list_shape=(1, 0), outcome=False))
    return out


def main():
    image = X.load_image(X.BINARY, SHA)
    start, end = image.exact_fde(ENTRY)
    runner = Run(image)
    lines = [f"target {SHA}", f"fde {start:#x}..{end:#x} ({end - start} bytes)"]
    vectors = ["vault\tdeployer\toutcome\tclass\tmode\tflag\tresult"]
    counts = {}
    traces = set()
    all_cases = cases()
    for case in all_cases:
        got = runner.run(case)
        perp, token = hit(case)
        case["perp_hit"], case["token_hit"] = perp, token
        want = model(case)
        require(got == want, f"case {case}: target {got!r}, model {want!r}")
        key = got if isinstance(got, str) else f"{got:#x}"
        counts[key] = counts.get(key, 0) + 1
        traces.add(tuple(runner.trace))
        if case["mode"] <= 4 and case["flag"] <= 1:
            row = (int(case["vault"]), int(perp or token), int(case["outcome"]), case["class"], case["mode"],
                   case["flag"], key)
            vectors.append("\t".join(map(str, row)))
    vectors = [vectors[0]] + sorted(set(vectors[1:]))
    lines.append(f"cases {len(all_cases)}, all equal to the model")
    lines += [f"  result {k}: {counts[k]}" for k in sorted(counts)]
    lines.append(f"distinct hook traces {len(traces)}")
    lines.append(f"instructions reached {len(runner.m.seen)}")
    lines.append(f"vector rows {len(vectors) - 1}")
    # Negative controls: each one-byte change must change some result or stop the run.
    controls = [
        (0x2C76913, 0x03, "mode bound before the deployer checks (cmp bpl,2 -> 3)"),
        (0x2C76D30, 0x1B, "allowed class mask 0x1a -> 0x1b"),
        (0x2C76D3C, 0x04, "agent target class 3 -> 4"),
        (0x2C76D80, 0xFC, "user mode mask 0xfd -> 0xfc"),
        (0x2C76924, 0x16, "vault reply 0x15 -> 0x16"),
        (0x2C76CCC, 0xA3, "outcome success word 0x1a2 -> 0x1a3"),
    ]
    for va, byte, name in controls:
        orig = image.blob[image.offset(va)]
        require(orig != byte, f"control {name} changes nothing")
        runner.m.patches = {va: byte}
        runner.m.cache.clear()
        detected = False
        for case in all_cases:
            try:
                got = runner.run(case)
            except (X.Halt, SystemExit):
                detected = True
                break
            if got != model(case):
                detected = True
                break
        runner.m.patches = {}
        runner.m.cache.clear()
        require(detected, f"control not detected: {name}")
        lines.append(f"control detected: {name} (byte {orig:#04x} at {va:#x} -> {byte:#04x})")
    body = "\n".join(lines) + "\n"
    sys.stdout.write(body)
    text = "\n".join(vectors) + "\n"
    if "--write" in sys.argv:
        (HERE / "vectors.tsv").write_text(text, encoding="utf-8")
    else:
        require((HERE / "vectors.tsv").read_text(encoding="utf-8") == text, "vectors.tsv differs; run with --write")
    print("vectors sha256", hashlib.sha256(text.encode()).hexdigest())


if __name__ == "__main__":
    main()
