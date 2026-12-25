#!/usr/bin/env python3
"""Replay admitted votes through node #115's vote handler and its signature tracker.

Runs the target bytes of the vote arm of the consensus event handler 0x2e098e0, from the return of
the admission call (0x2e0dea7) to the arm's common exit (0x2e0f46b), on one interpreter memory per
trace: signer rounds, the tracker 0x2cc00c0 (record 0x28b1ab0, quorum 0x28aa050, prune 0x28ad910),
the QC assembly and the QC time FIFO 0x2cad590. The binary is only read.
"""
import argparse
import hashlib
import struct
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.path.insert(0, str(ROOT / "tools"))
import x86_115 as x  # noqa: E402

NICHE = 1 << 63
U64 = x.MASK[8]
START, STOP = 0x2E0DEA7, 0x2E0F46B
HANDLER = 0x2E098E0
TRACKER, RECORD, PRUNE, QUORUM = 0x2CC00C0, 0x28B1AB0, 0x28AD910, 0x28AA050
PROCESS_QC, PROPOSE, STAKE_SET, DROP_ERROR = 0x2E08750, 0x2E13EA0, 0x595E5C0, 0x2DFA490
DIRECT_STUBS = {PROCESS_QC: "on_process", PROPOSE: "on_propose", DROP_ERROR: "on_drop_error"}
MALLOC, REALLOC, FREE = 0x6355830, 0x635A7A0, 0x635DE30
STAKE_SLOT, MEMBER_SLOT = 0x64E64B0, 0x64E8760
MEMCMP_SLOT, MEMCPY_SLOT, MEMMOVE_SLOT = 0x64DFB50, 0x64DF508, 0x64DF568
ONCE_STATE, ONCE_CALL_SLOT = 0x64F01D8, 0x64DF9F0
VOTE_LIMIT = 0x897
STATE = x.HEAP_BASE + 0x10000
STATE_SIZE = 0x1000
STAKES = x.HEAP_BASE + 0x20000
ARENA, ARENA_END = x.HEAP_BASE + 0x40000, x.HEAP_BASE + x.HEAP_SIZE
CONTEXT = 0x788
QC_TIMES, SIGNER_ROUNDS, ROUND, VOTED, CLOCK = 0x6D0, 0x988, 0xAE0, 0xAE8, 0xB9C
QC_TIME_LIMIT = 0x186A0
MAP = 0x28          # tracker+0x10+0x18
FRACTION = 0x48     # tracker+0x10+0x38
PAIR = (0x1111, 0)
DATE = 0xFD55EA


# Target functions the traces execute, and the relative GOT slots they load (`--discover`).
REAL = frozenset(int(v, 16) for v in """
    1c5dbf0 1c67470 1c76d40 1c85030 1ca8270 1cba540 1cc03c0 1ccf830 1cd03e0 1cd2110 1cdcdb0 1ce3230 1cf3e00
    1cffab0 1d26350 22bdfa0 234ab40 2364cb0 236f6f0 2372de0 2378220 23805e0 2385d50 2387b20 238a120 23a13b0
    23ab290 23ad280 23b4840 24214d0 2421f40 24231d0 2442070 2447f90 2448aa0 2467470 2480960 24b0330 24b2fa0
    24bbd90 24bc6d0 24bd080 24bf320 24bf570 24c4810 24c65e0 24c6d60 24c89a0 24c98a0 24cce40 24de0d0 24e01f0
    24e0c90 24e1af0 24e1d30 24ed2b0 24fd330 2515a50 266bd90 266fa90 26c8910 26d7f60 26db5d0 26dedf0 26df5e0
    2738a80 2824930 28aa050 28ad910 28b1ab0 2cad590 2cc00c0 2db2c20 2db48c0 2db6ba0 2dbab40 2dc4720 2dd0650
    2ddbee0 4d3e1a0 4dffb70 4e406f0 4e44c00 4f374b0 4f3a830 4f3c260 4f3cba0 4f3cef0 4f62070 4f67a40 4f6f310
    4f895e0 4fa8d90 5138730 57f54e0 57fda30 57feac0 57ffc50 57ffd90 58002b0 5800340 5962150 59621c0 5962380
    59624d0 59627e0 5963650 5b4e590""".split())
SLOTS = tuple(int(v, 16) for v in """
    64df480 64df4a0 64df588 64e4df8 64e5000 64e5010 64e5220 64e5538 64e55d8 64e5820 64e5d30 64e5d70 64e5db8
    64e5eb0 64e5ec0 64e5f58 64e6a98 64e6ab8 64e8760 64ebdf0 64ebe60 64ebef0""".split())


class Mismatch(Exception):
    pass


def require(cond, what):
    if not cond:
        raise Mismatch(what)


def digest(label):
    return label.encode().ljust(32, b"\0")


def fnv(text):
    value = 0xCBF29CE484222325
    for byte in text.encode():
        value = (value ^ byte) * 0x100000001B3 & U64
    return f"{value:016x}"


def addr(i):
    return bytes([0xA0 + (i >> 8), i & 0xFF]) + bytes([0x77] * 18)


def signature(voter, n):
    """65 signature bytes and 7 more of the 72-byte value."""
    return struct.pack("<HB", voter, n) + bytes([0x55] * 62) + bytes(7)


class Trace:
    def __init__(self, img, slots, real, patches=None, discover=False):
        self.img, self.discover, self.events = img, discover, []
        self.found_calls, self.found_slots = set(), set()
        m = self.m = x.Machine(img, patches)
        m.step_limit = 80_000_000
        m.real = real
        rel = img.relative()
        for slot in slots:
            m.memory.statics[slot] = rel.get(slot, 0x7700000000 + slot)
        hooks = {MEMCMP_SLOT: self.on_memcmp, MEMCPY_SLOT: self.on_copy, MEMMOVE_SLOT: self.on_copy}
        for slot, hook in hooks.items():
            require(slot not in rel, f"{slot:#x} is an import")
            m.memory.statics[slot] = 0x7700000000 + slot
            m.slots[0x7700000000 + slot] = hook
        for slot, hook in ((STAKE_SLOT, self.on_stake_set), (ONCE_CALL_SLOT, self.on_once)):
            m.memory.statics[slot] = rel[slot]
            m.slots[rel[slot]] = hook
        for target, hook in ((MALLOC, self.on_malloc), (REALLOC, self.on_realloc), (FREE, self.on_free)):
            m.slots[target] = hook
        require(rel[STAKE_SLOT] == STAKE_SET, "stake set slot")
        for va, name in DIRECT_STUBS.items():
            m.calls[va] = getattr(self, name)
        self.brk, self.sizes, self.names = ARENA, {}, {}
        self.advances = True
        m.memory.reset()

    # stubs
    def take(self, size):
        self.brk = (self.brk + 15) & ~15
        ptr = self.brk
        self.brk += size
        require(self.brk <= ARENA_END, "arena exhausted")
        self.sizes[ptr] = size
        return ptr

    def on_malloc(self, cpu):
        cpu.regs[x.RAX] = self.take(cpu.regs[x.RDI])

    def on_realloc(self, cpu):
        old, size = cpu.regs[x.RDI], cpu.regs[x.RSI]
        new = self.take(size)
        cpu.memory.copy(new, old, min(size, self.sizes[old]))
        cpu.regs[x.RAX] = new

    def on_free(self, cpu):
        ptr, size = cpu.regs[x.RDI], cpu.regs[x.RSI]
        require(self.sizes.pop(ptr, None) == size, f"free of {ptr:#x} with size {size:#x}")

    def on_copy(self, cpu):
        r = cpu.regs
        cpu.memory.copy(r[x.RDI], r[x.RSI], r[x.RDX])
        r[x.RAX] = r[x.RDI]

    def on_memcmp(self, cpu):
        r, mem = cpu.regs, cpu.memory
        a, b = mem.bytes_at(r[x.RDI], r[x.RDX]), mem.bytes_at(r[x.RSI], r[x.RDX])
        r[x.RAX] = 0 if a == b else 1 if a > b else U64

    def on_stake_set(self, cpu):
        r, mem = cpu.regs, cpu.memory
        require(r[x.RSI] == STATE + CONTEXT, "stake set context")
        self.events.append(f"stakes:{r[x.RDX]}")
        if self.missing_stakes:
            mem.put_bytes(r[x.RDI], bytes(0x48))
            mem.write(r[x.RDI], 1, 0x28)
        else:
            mem.write(r[x.RDI], 1, 0x2E)
            mem.write(r[x.RDI] + 8, 8, STAKES)

    def on_once(self, cpu):
        self.events.append("lazy")

    def on_drop_error(self, cpu):
        self.events.append(f"drop_error:{cpu.memory.read(cpu.regs[x.RDI], 1)}")

    def on_process(self, cpu):
        r, mem = cpu.regs, cpu.memory
        require(r[x.RDI] == STATE, "QC state")
        qc = r[x.RSI]
        words = [mem.read(qc + 0x20 + 8 * i, 8) for i in range(5)]
        require(tuple(words[:2]) == PAIR, "QC pair")
        rows = self.sig_rows(qc)
        self.events.append("qc:%d:%d:%d:%s:%s" % (*words[2:], self.names[mem.bytes_at(qc + 0x48, 32)], self.show(rows)))
        r[x.RAX] = int(self.advances)

    def on_propose(self, cpu):
        require(cpu.regs[x.RDI] == STATE, "proposal state")
        self.events.append("propose")

    # views
    def ring(self, at, stride):
        mem = self.m.memory
        cap, ptr, head, length = (mem.read(at + 8 * i, 8) for i in range(4))
        require(length <= cap and (head < cap or cap == 0), "ring header")
        return [ptr + (head + i) % cap * stride for i in range(length)]

    def tree(self, root, height, len_at, edges, out):
        mem = self.m.memory
        n = mem.read(root + len_at, 2)
        require(n <= 11, "node length")
        for i in range(n + 1):
            if height:
                self.tree(mem.read(root + edges + 8 * i, 8), height - 1, len_at, edges, out)
            if i < n:
                out.append((root, i))
        return out

    def rows(self, at, stride, layout):
        """(key address, value address) in order; layout = key at, key size, value at, value size, len at, edges."""
        mem = self.m.memory
        if mem.read(at, 8) != NICHE:
            return [(p, p + layout[6]) for p in self.ring(at, stride)]
        root, height, length = (mem.read(at + 8 * i, 8) for i in (1, 2, 3))
        out = self.tree(root, height, layout[4], layout[5], []) if root else []
        require(len(out) == length, "tree length")
        return [(n + layout[0] + layout[1] * i, n + layout[2] + layout[3] * i) for n, i in out]

    def sig_rows(self, at):
        mem = self.m.memory
        out = []
        for k, v in self.rows(at, 0x60, (0x320, 20, 8, 72, 0x3FE, 0x400, 0x18)):
            out.append((mem.bytes_at(k, 20), mem.bytes_at(v, 72)))
        require(out == sorted(out), "signature row order")
        return out

    def show(self, rows):
        """Signers as index/signature number, consecutive ones with one number as a range."""
        cells = [(self.voters[k], self.sigs[v]) for k, v in rows]
        require(all(self.sigs[v][0] == self.voters[k] for k, v in rows), "signature of another signer")
        out = []
        for i, (_, n) in cells:
            if out and out[-1][1] == i - 1 and out[-1][2] == n:
                out[-1][1] = i
            else:
                out.append([i, i, n])
        return ",".join(f"{a}/{n}" if a == b else f"{a}-{b}/{n}" for a, b, n in out) or "-"

    def view(self):
        mem = self.m.memory
        minimum = mem.read(STATE + 8, 8) if mem.read(STATE, 8) == 1 else None
        rounds = []
        for k, v in self.rows(STATE + MAP, 0x60, (8, 8, 0x60, 0x58, 0x42A, 0x430, 8)):
            tag = mem.read(v, 8)
            require(tag in (0, 1), "decision tag")
            decided = self.item(v + 8) if tag == 0 else "-"
            votes = []
            for ik, iv in self.rows(v + 0x38, 0x70, (0x2C8, 0x30, 0, 0x40, 0x4DA, 0x4E0, 0x30)):
                votes.append(f"{self.item(ik)}[{self.show(self.sig_rows(iv))}|{self.show(self.sig_rows(iv + 0x20))}]")
            rounds.append(f"{mem.read(k, 8)}={decided}{{{' '.join(votes)}}}")
        form = "tree" if mem.read(STATE + MAP, 8) == NICHE else "ring"
        if len(rounds) > 8:
            text = "\n".join(rounds)
            rounds = [f"{len(rounds)} rounds {rounds[0].split('=')[0]}..{rounds[-1].split('=')[0]} fnv {fnv(text)}"]
        return ("-" if minimum is None else str(minimum)), form, ";".join(rounds) or "-"

    def item(self, at):
        mem = self.m.memory
        return "%s/%d/%d" % (self.names[mem.bytes_at(at, 32)], mem.read(at + 32, 8), mem.read(at + 40, 8))

    def signers(self):
        mem = self.m.memory
        rows = []
        for p in self.rows(STATE + SIGNER_ROUNDS, 0x20, (0x60, 20, 8, 8, 0x13E, 0x140, 0x18)):
            rows.append(f"{self.voters[mem.bytes_at(p[0], 20)]}:{mem.read(p[1], 8)}")
        return ",".join(rows) if len(rows) <= 8 else f"{len(rows)} rows {rows[0]}..{rows[-1]}"

    def times(self):
        mem = self.m.memory
        order = [mem.read(p, 8) for p in self.ring(STATE + QC_TIMES, 8)]
        return ",".join(map(str, order)) if len(order) <= 6 else f"{len(order)} rounds {order[0]}..{order[-1]}"

    # harness
    def configure(self, stakes, validators, fraction):
        mem = self.m.memory
        self.advances = True
        mem.put_bytes(STATE, bytes(STATE_SIZE))
        for at in (MAP, SIGNER_ROUNDS, QC_TIMES, QC_TIMES + 0x20):
            for i, word in enumerate((0, 8, 0, 0)):
                mem.write(STATE + at + 8 * i, 8, word)
        mem.write(STATE + QC_TIMES + 0x40, 8, QC_TIME_LIMIT)
        mem.write(STATE + FRACTION, 8, x.to_bits(fraction))
        mem.write(STATE + FRACTION + 8, 8, 0)  # the second fraction, read only by the prune's report
        mem.write(STATE + ROUND, 8, 1)
        for off, w, value in ((0, 4, DATE), (4, 4, 100), (8, 4, 0)):
            mem.write(STATE + CLOCK + off, w, value)
        self.voters = {addr(i): i for i in range(400)}
        self.sigs = {signature(i, n): (i, n) for i in range(400) for n in range(3)}
        self.missing_stakes = False
        self.load_stakes(stakes, validators)

    def load_stakes(self, stakes, validators):
        mem = self.m.memory
        rows = sorted((addr(i), struct.pack("<Q", s)) for i, s in stakes.items())
        if len(rows) > 64:
            words = (NICHE, *self.build_tree(rows, (0x60, 0x13E, 0x140)), len(rows))
        else:
            ptr = self.take(0x20 * len(rows))
            for i, (key, stake) in enumerate(rows):
                mem.put_bytes(ptr + 0x20 * i, key + bytes(4) + stake)
            words = (len(rows), ptr, 0, len(rows))
        for i, word in enumerate(words):
            mem.write(STAKES + 8 * i, 8, word)
        root, height = self.build_tree([(addr(i), b"") for i in sorted(validators)], (8, 0xE6, 0xE8))
        for i, word in enumerate((root, height, len(validators))):
            mem.write(STAKES + 0x20 + 8 * i, 8, word)

    def build_tree(self, rows, layout):
        """B-tree of (20-byte key, value) rows with values at +8, one or two levels.
        layout = keys at, length at, edges at."""
        mem = self.m.memory
        keys_at, len_at, edges_at = layout

        def node(part, size):
            ptr = self.take(size)
            mem.put_bytes(ptr, bytes(size))
            mem.put_bytes(ptr + 8, b"".join(v for _, v in part))
            mem.put_bytes(ptr + keys_at, b"".join(k for k, _ in part))
            mem.write(ptr + len_at, 2, len(part))
            return ptr
        if len(rows) <= 11:
            return node(rows, edges_at), 0
        seps, edges, at = [], [], 0
        while True:
            edges.append(node(rows[at:at + 11], edges_at))
            at += 11
            if at >= len(rows):
                break
            seps.append(rows[at])
            at += 1
        require(len(seps) <= 11, "two levels")
        root = node(seps, edges_at + 12 * 8)
        for i, e in enumerate(edges):
            mem.write(root + edges_at + 8 * i, 8, e)
            mem.write(e, 8, root)            # parent and index in the parent, for iteration
            mem.write(e + len_at - 2, 2, i)
        return root, 1

    def seed(self, voter, first, count, decided):
        """Rounds first..first+count, each with one item voted by `voter`; `decided` of them decided."""
        mem = self.m.memory
        ptr = self.take(0x60 * count)
        for i in range(count):
            item = self.item_bytes("s", first + i - 1, 0)
            sig = addr(voter) + bytes(4) + signature(voter, 0)
            votes = self.take(0x70)
            maps = b"".join(struct.pack("<4Q", 1, self.sig_block(sig), 0, 1) for _ in range(2))
            mem.put_bytes(votes, item + maps)
            entry = struct.pack("<QQ", first + i, 0 if i < decided else 1) + item + struct.pack("<4Q", 1, votes, 0, 1)
            mem.put_bytes(ptr + 0x60 * i, entry)
        for i, word in enumerate((count, ptr, 0, count)):
            mem.write(STATE + MAP + 8 * i, 8, word)

    def sig_block(self, sig):
        ptr = self.take(0x60)
        self.m.memory.put_bytes(ptr, sig)
        return ptr

    def item_bytes(self, label, parent, set_round):
        self.names[digest(label)] = label
        return digest(label) + struct.pack("<QQ", parent, set_round)

    def vote(self, round_, label, parent, set_round, voter, n=0, recent=False):
        m, mem = self.m, self.m.memory
        self.events = []
        m.regs = [x.POISON] * 16
        rsp = m.regs[x.RSP] = x.STACK_TOP - 0x1000
        m.regs[x.RBP] = int(recent)
        m.regs[x.R14] = STATE + CONTEXT
        m.regs[x.R13] = 0x5151
        item = self.item_bytes(label, parent, set_round)
        admitted = item[:32] + struct.pack("<QQQ", *PAIR, round_) + item[32:] + addr(voter) + bytes(4) + signature(voter, n)
        require(len(admitted) == 0xA8, "vote record")
        mem.write(rsp, 8, STATE)
        mem.write(rsp + 0x10, 8, STATE + QC_TIMES)
        mem.write(rsp + 0x420, 8, STATE + CLOCK)
        mem.write(rsp + 0x50, 8, 0)
        mem.put_bytes(rsp + 0x58, admitted)
        pc, limit = START, m.step_limit
        while pc != STOP:
            limit -= 1
            require(limit, "step limit")
            row = m.cache.get(pc)
            if row is None:
                row = m.cache[pc] = x.decode(m.read_code, pc)
            m.seen.add(pc)
            if self.discover and row.op == "call" and row.target not in m.real and row.target not in m.calls:
                m.real = m.real | {row.target}
            if self.discover and row.op in ("calli", "mov") :
                for operand in (row.a, row.b):
                    if operand and operand[0] == "m":
                        try:
                            slot = m.address(operand)
                        except Exception:
                            continue
                        if slot in self.img.relative() and slot not in mem.statics:
                            mem.statics[slot] = self.img.relative()[slot]
                            self.found_slots.add(slot)
                if row.op == "calli":
                    t = m.get(row.a, 8)
                    if t not in m.real and t not in m.slots:
                        m.real = m.real | {t}
            pc = m.step(row)
        require(m.regs[x.RSP] == rsp and m.regs[x.R13] == 0x5151, "frame")
        return ";".join(self.events) or "-"


EVEN4 = ({1: 25, 2: 25, 3: 25, 4: 25}, (1, 2, 3, 4), 0.6)


def quorum_trace():
    """Decision, late, duplicate, conflicting and equivocating votes."""
    yield "config", EVEN4
    yield "set", ("round", 5)
    for voter in (1, 2):
        yield "vote", (5, "b5", 4, 3, voter)
    yield "vote", (5, "b5", 4, 3, 2)          # duplicate
    yield "vote", (5, "b5", 4, 3, 2, 1)       # same signer, another signature: replaced
    yield "vote", (5, "x5", 4, 3, 2)          # equivocation before the decision
    yield "vote", (5, "x5", 4, 3, 3)
    yield "vote", (5, "b5", 4, 3, 3)          # quorum
    yield "vote", (5, "b5", 4, 3, 4)          # late
    yield "vote", (5, "b5", 4, 3, 1, 2)       # late replacement
    yield "vote", (5, "x5", 4, 3, 4)          # conflicts with the decision
    yield "vote", (5, "x5", 4, 3, 1)
    yield "vote", (5, "b5", 3, 3, 1)          # same hash, another parent round: another item
    yield "set", ("round", 6)
    yield "set", ("voted", 7)
    yield "vote", (6, "b6", 5, 3, 1)          # below the last voted round, not recent
    yield "vote", (6, "b6", 5, 3, 1, 0, True)  # recent: accepted
    yield "vote", (6, "b6", 5, 3, 9)          # no stake (admission would refuse it)
    yield "vote", (6, "b6", 5, 3, 9, 0, True)
    yield "set", ("missing", 1)
    yield "vote", (7, "b7", 6, 3, 1)
    yield "set", ("missing", 0)
    for voter in (4, 3, 1):
        yield "vote", (7, "b7", 6, 3, voter)
    yield "set", ("advances", 0)              # the QC does not advance: no proposal attempt
    for voter in (4, 3, 1):
        yield "vote", (8, "b8", 7, 3, voter)


def weight_trace():
    """Stake and head-count thresholds with stakers outside the validator keys."""
    yield "config", ({1: 100, 2: 100, 3: 100, 4: 60, 5: 1, 6: 2}, (1, 2, 3, 5, 7), 0.6)
    # total 363: 3 * selected > 726 needs 243.
    yield "vote", (3, "a", 2, 1, 1)
    yield "vote", (3, "a", 2, 1, 2)
    yield "vote", (3, "a", 2, 1, 4)           # stake 260 passes, 2 of 5 validators
    yield "vote", (3, "a", 2, 1, 7)           # validator key without stake: second set only (3 of 5)
    yield "vote", (3, "a", 2, 1, 6)           # stake only; the count 3 is not above 3
    yield "vote", (3, "a", 2, 1, 5)           # count 4: quorum
    yield "vote", (4, "b", 3, 1, 1)
    yield "vote", (4, "b", 3, 1, 2)
    yield "vote", (4, "b", 3, 1, 5)
    yield "vote", (4, "b", 3, 1, 7)           # count 4, stake 201
    yield "vote", (4, "b", 3, 1, 4)           # stake 261: decided by a voter outside the validators
    yield "config", ({1: 1, 2: 1, 3: 1}, (4,), 0.0)
    yield "vote", (3, "c", 2, 1, 1)
    yield "vote", (3, "c", 2, 1, 2)           # exactly two thirds
    yield "vote", (3, "c", 2, 1, 3)           # zero fraction: the empty second set is not counted


def prune_trace():
    """Retention: rounds more than 95 below a decided round are dropped and refused."""
    yield "config", EVEN4
    for round_ in (1, 2, 3, 94, 95, 96, 97):
        yield "vote", (round_, f"p{round_}", round_ - 1, 0, 1)
    for voter in (2, 3):
        yield "vote", (94, "p94", 93, 0, voter)   # no floor below round 95
    for voter in (2, 3):
        yield "vote", (95, "p95", 94, 0, voter)   # floor 0
    for voter in (2, 3):
        yield "vote", (97, "p97", 96, 0, voter)   # floor 2: round 1 goes
    yield "vote", (1, "p1", 0, 0, 2)              # below the floor
    yield "vote", (2, "p2", 1, 0, 2)              # at the floor
    for voter in (1, 2, 3):
        yield "vote", (300, "p300", 299, 0, voter)  # floor 205
    yield "vote", (204, "q", 203, 0, 1)
    for voter in (1, 2, 3):
        yield "vote", (205, "q", 204, 0, voter)   # a lower floor (110) does not replace 205
    yield "vote", (204, "q", 203, 0, 1)
    for voter in (1, 2, 3):
        yield "vote", ((1 << 64) - 1, "end", 0, 0, voter)


def long_trace():
    """150 decided rounds: the round map becomes a B-tree and is pruned on every decision."""
    yield "config", ({1: 1, 2: 1}, (1, 2), 0.5)
    for round_ in range(10, 160):
        for voter in (1, 2):
            yield "vote", (round_, f"r{round_}", round_ - 1, 4, voter)


def wide_trace():
    """120 validators: both signature maps are B-trees when the 81st vote decides."""
    yield "config", ({i: 1 for i in range(1, 121)}, range(1, 121), 0.6)
    for k in range(1, 121):
        yield "vote", (40, "w", 39, 7, k * 37 % 121)


def limit_trace():
    """More than 2,199 open votes of one signer: further items are refused."""
    yield "config", EVEN4
    yield "seed", (1, 1000, 2203, 5)
    yield "vote", (900, "n", 899, 0, 1)           # 2,198 open
    yield "vote", (901, "n", 900, 0, 1)           # 2,199: the last one admitted
    yield "vote", (902, "n", 901, 0, 1)           # 2,200: refused
    yield "vote", (900, "n", 899, 0, 1, 1)        # an item already voted on is not counted
    yield "vote", (900, "m", 899, 0, 1)           # a second item of a known round is
    yield "vote", (902, "n", 901, 0, 2)           # another signer is not limited
    yield "vote", (902, "n", 901, 0, 1)           # the item exists now


def restake_trace():
    """The stake set changes between votes (a boundary probe: one validator-set round has one set)."""
    yield "config", EVEN4
    for voter in (1, 2, 3):
        yield "vote", (5, "b5", 4, 3, voter)
    for voter in (1, 2):
        yield "vote", (6, "b6", 5, 3, voter)
    yield "stakes", ({1: 40, 2: 40, 3: 10, 4: 200}, (1, 2, 3, 4))
    yield "vote", (5, "b5", 4, 3, 4)          # quorum again under the new stakes: still one QC
    yield "stakes", ({1: 50, 2: 50, 3: 10, 4: 10}, (1, 2))
    yield "vote", (6, "b6", 5, 3, 3)          # the quorum was there before this vote: no QC
    yield "vote", (6, "b6", 5, 3, 4)


TRACES = (("Q", quorum_trace), ("C", restake_trace), ("W", weight_trace), ("P", prune_trace), ("L", long_trace), ("S", wide_trace),
          ("O", limit_trace))
COLUMNS = ("id", "step", "input", "effects", "floor", "form", "rounds", "signer_rounds", "qc_times")


def stake_text(stakes, validators):
    return "stakes=%s;validators=%s" % (",".join(f"{i}:{s}" for i, s in stakes.items()), ",".join(map(str, validators)))


def run_trace(img, name, make, patches=None, real=None, slots=None, discover=False):
    t = Trace(img, SLOTS if slots is None else slots, REAL if real is None else real, patches, discover)
    rows = []
    try:
        for i, (kind, arg) in enumerate(make(), 1):
            ident = f"{name}{i:02}"
            effects = "-"
            if kind == "config":
                t.configure(*arg)
                text = f"{stake_text(*arg[:2])};fraction={arg[2]!r}"
            elif kind == "stakes":
                t.load_stakes(*arg)
                text = stake_text(*arg)
            elif kind == "seed":
                t.seed(*arg)
                text = "/".join(map(str, arg))
            elif kind == "set":
                what, value = arg
                if what == "round":
                    t.m.memory.write(STATE + ROUND, 8, value)
                elif what == "voted":
                    t.m.memory.write(STATE + VOTED, 8, value)
                elif what == "missing":
                    t.missing_stakes = bool(value)
                else:
                    t.advances = bool(value)
                text = f"{what}={value}"
            else:
                effects = t.vote(*arg)
                full = (*arg, *(0, False)[len(arg) - 5:])
                text = "/".join(map(str, (*full[:-1], int(full[-1]))))
            rows.append((ident, kind, text, effects, *t.view(), t.signers() or "-", t.times() or "-"))
    except (x.Halt, x.Panicked, x.EvidenceError, Mismatch, KeyError) as err:
        rows.append((f"{name}{len(rows) + 1:02}", "halt", type(err).__name__ + ":" + str(err)[:60], *["-"] * 6))
    return rows, t


CONTROLS = (
    ("retention", 0x2E0EA03, "5f", "5e", "the floor is the voted round minus 94"),
    ("second_signer", 0x2E0EA56, "01", "00", "the voter never enters the second set"),
    ("signer_round", 0x2E0E9B6, "43", "42", "signer round takes the larger of vote and state round"),
    ("last_voted", 0x2E0E9CA, "92", "96", "a vote for the last voted round is dropped"),
    ("propose", 0x2E10252, "74", "eb", "an advancing QC makes no proposal attempt"),
    ("floor_strict", 0x2CC00FC, "73", "77", "a vote at the floor is refused"),
    ("prune", 0x2CC01AD, "74", "eb", "a decision prunes nothing"),
    ("floor_max", 0x2CC0204, "45", "44", "the floor may fall"),
    ("limit", 0x28B27D3, "97", "98", "one more open vote per signer"),
    ("decided_once", 0x28B2907, "01", "00", "a late vote produces the QC again"),
    ("decision", 0x28B297E, "00", "01", "the round stays open after its quorum"),
    ("second_map", 0x28B28E9, "20", "00", "the second signature goes to the first map"),
    ("quorum_sense", 0x28B2976, "84", "85", "a QC without a quorum"),
    ("conflict", 0x28B2029, "0f84d1fbffff", "660f1f440000", "a decided round accepts another item"),
)


# Frame offsets: the state is assembled at rsp+0xd20, its first 0x58 bytes from rsp+0x310, its +0x6d0 from rsp+0x2c0.
CONSTRUCTOR = (
    (0x2E1C5FB, "f20f1004c8", "load the count fraction from the table 0x458800"),
    (0x2E1C689, "660f11842458030000", "store it and 0.9 at tracker +0x48 and +0x50"),
    (0x2E1C6B2, "48c784241003000000000000", "no floor"),
    (0x2E1C8D3, "48c7842400030000a0860100", "QC time limit 100,000 (state +0x710)"),
)


def control_table(img, table):
    expected = {row[0]: row for row in table}
    out = []
    for name, va, old, new, what in CONTROLS:
        raw = bytes(img.blob[img.offset(va):img.offset(va) + len(old) // 2])
        require(raw.hex() == old, f"control {name}: original bytes {raw.hex()}")
        patches = {va + i: b for i, b in enumerate(bytes.fromhex(new))}
        hit = None
        for trace, make in TRACES:
            if trace in "LS":
                continue
            rows, _ = run_trace(img, trace, make, patches, discover=True)
            hit = next((r for r in rows if r != expected.get(r[0])), None)
            if hit:
                break
        require(hit, f"control {name} changes nothing")
        field = "halt" if hit[1] == "halt" else ",".join(
            c for c, a, b in zip(COLUMNS, expected[hit[0]], hit) if a != b)
        out.append((name, f"{va:#x}", old, new, what, hit[0], field))
    return out


def static_facts(img, seen):
    rel = img.relative()
    rows = [("target", "sha256", x.SHA256, "-", "-")]
    for name, va in (("tracker", TRACKER), ("record", RECORD), ("prune", PRUNE), ("quorum", QUORUM)):
        start, end = img.exact_fde(va)
        body = bytes(img.blob[img.offset(start):img.offset(end)])
        ran = sum(start <= pc < end for pc in seen)
        rows.append(("function", f"{start:#x}", f"{end - start}", hashlib.sha256(body).hexdigest(),
                     f"{name}; {ran} instructions executed"))
    start, end = img.exact_fde(HANDLER)
    rows.append(("function", f"{start:#x}", f"{end - start}", "-",
                 f"event handler; {sum(start <= pc < end for pc in seen)} instructions of the vote arm executed"))
    for va, raw, what in CONSTRUCTOR:
        found = bytes(img.blob[img.offset(va):img.offset(va) + len(raw) // 2]).hex()
        require(found == raw, f"constructor bytes at {va:#x}: {found}")
        rows.append(("constructor", f"{va:#x}", raw, what, "0x2e1b6b0"))
    table = struct.unpack("<4d", bytes(img.blob[img.offset(0x458800):img.offset(0x458800) + 32]))
    rows.append(("constant", "0x458800", " ".join(map(repr, table)), "f64 table", "count fraction by the constructor's index byte"))
    second = struct.unpack("<d", bytes(img.blob[img.offset(0x456178):img.offset(0x456178) + 8]))[0]
    rows.append(("constant", "0x456178", repr(second), "f64", "threshold of the prune's report"))
    for slot in SLOTS:
        rows.append(("slot", f"{slot:#x}", f"{rel[slot]:#x}", "R_X86_64_RELATIVE", "-"))
    for va in sorted(REAL):
        start, end = img.exact_fde(va)
        rows.append(("executed", f"{va:#x}", str(end - start), "-", "-"))
    return rows


FILES = {
    "trace.tsv": COLUMNS,
    "facts.tsv": ("kind", "a", "b", "c", "d"),
    "controls.tsv": ("name", "va", "original", "patched", "mutation", "first_changed_step", "changed_columns"),
}


def main():
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--write", action="store_true", help="regenerate the retained TSV files")
    ap.add_argument("--discover", action="store_true", help="print the executed functions and slots")
    args = ap.parse_args()
    img = x.load_image()
    if args.discover:
        real, slots = frozenset(), set()
        for name, make in TRACES:
            _, t = run_trace(img, name, make, real=real, slots=slots, discover=True)
            real, slots = t.m.real, slots | t.found_slots
        for label, values in (("REAL", real), ("SLOTS", slots)):
            print(label, " ".join(f"{v:x}" for v in sorted(values)))
        return 0
    table, seen = [], set()
    for name, make in TRACES:
        rows, t = run_trace(img, name, make)
        require(rows[-1][1] != "halt", f"{rows[-1]}")
        table += rows
        seen |= t.m.seen
    require(REAL <= seen, "every listed function runs")
    tables = {"trace.tsv": table, "facts.tsv": static_facts(img, seen), "controls.tsv": control_table(img, table)}
    status = 0
    for name, rows in tables.items():
        text = "\n".join("\t".join(r) for r in (FILES[name], *rows)) + "\n"
        path = HERE / name
        if args.write:
            path.write_text(text, encoding="utf-8")
        elif not path.exists() or path.read_text(encoding="utf-8") != text:
            print(f"MISMATCH {name}")
            status = 1
    print(f"steps {len(table)}; controls {len(CONTROLS)} detected; functions executed {len(REAL)}")
    print("FAILED" if status else "OK")
    return status


if __name__ == "__main__":
    sys.exit(main())
