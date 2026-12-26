#!/usr/bin/env python3
"""RE-001: emulate node #115's buffered draw and rand 0.8.5 reseed helper for the Rust policy model.

Target: Linux x86-64 node #115, SHA-256 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
The captured node is never executed. tools/x86_115.py interprets the authenticated ELF bytes of the draw window
0x150139d..0x1501409, the complete reseed helper FDE 0x5bb9850..0x5bb99ad and the complete seed initializer FDE
0x5bb99e0..0x5bb9a51. Provider slots (entropy, allocator, CPU-feature detection, block refill, panic) are hooks
that record their arguments; their own bodies are not claimed. The derived vectors are frozen in
src/node115-rng-buffer-selection/tests/target_emulation.tsv, which the crate's Rust test replays.

    python3 research/work-items/RE-001-node115-rng-reseed-emulation/verify.py           # re-derive and compare
    python3 research/work-items/RE-001-node115-rng-reseed-emulation/verify.py --write   # regenerate vectors/result
"""
import argparse
import hashlib
import json
import struct
import sys
from pathlib import Path

PACKET = Path(__file__).resolve().parent
ROOT = PACKET.parents[2]
sys.path.insert(0, str(ROOT / "tools"))

import x86_115 as x  # noqa: E402
from capstone import CS_ARCH_X86, CS_MODE_64, Cs, __version__ as CAPSTONE  # noqa: E402

VECTORS = ROOT / "src/node115-rng-buffer-selection/tests/target_emulation.tsv"
RESULT = PACKET / "verification.json"

CALLER, CALLER_END = 0x1501360, 0x15016F0          # generated-name context; only its draw window is emulated
WINDOW, STOP = 0x150139D, 0x1501409                 # cursor load .. first instruction after the cursor store
HELPER, HELPER_END = 0x5BB9850, 0x5BB99AD           # rand 0.8.5 ReseedingCore::reseed_and_generate (Location below)
INIT, INIT_END = 0x5BB99E0, 0x5BB9A51               # rand_chacha 0.3.1 seed initializer, AVX arm
FORK_COUNTER = 0x64FFF30                            # .bss global read by the window (NOBITS: hook-supplied)
ZERO_NONCE = 0x459348

SLOTS = {  # RIP-relative slot -> R_X86_64_RELATIVE target that must be recorded in .rela.dyn
    0x64E0980: 0x5BBA800,   # block refill, argument ESI=6
    0x64E0988: 0x5BB9850,   # reseed helper (emulated)
    0x64E22F8: 0x17718F0,   # entropy provider
    0x64DF480: 0x6355830,   # allocator
    0x64DF4A0: 0x635DE30,   # sized deallocator
    0x64DF490: 0x141E251,   # allocation-failure handler
    0x64DF848: 0x1681E40,   # Location-only panic
    0x64DFA60: 0x6500098,   # CPU-feature cache pointer
    0x64DFA68: 0x5CADD50,   # CPU-feature detection
}
LOCATIONS = {
    0x64BD710: ("rand-0.8.5/src/rngs/adapter/reseeding.rs", 259, 35),
    0x64BD758: ("rand_chacha-0.3.1/src/guts.rs", 243, 31),
}
VEX = {  # instructions outside the shared decoder; bytes and Capstone text are both checked
    0x5BB9A0D: ("c5fc1006", "vmovups", "ymm0, ymmword ptr [rsi]", "vload256", ("x", 0), ("m", x.RSI, None, 1, 0, False)),
    0x5BB9A11: ("c5fc1107", "vmovups", "ymmword ptr [rdi], ymm0", "vstore256", ("m", x.RDI, None, 1, 0, False), ("x", 0)),
    0x5BB9A27: ("c5f877", "vzeroupper", "", "vzeroupper", None, None),
}

OBJ = x.HEAP_BASE + 0x1000      # 16-aligned object; the draw window addresses it through R14
BOX = x.HEAP_BASE + 0x3000      # error box returned by the allocator hook
SPAN = 0x200                    # object bytes whose writes are traced
FIELDS = {"buffer": (0x10, 0x110), "cursor": (0x110, 0x118), "key": (0x120, 0x150),
          "base": (0x150, 0x158), "remaining": (0x158, 0x160), "epoch": (0x160, 0x168)}
STATUS_HIGH = 0x5A5A5A5A << 32  # provider status is returned with nonzero upper bits; the target tests EAX only
MASK64 = (1 << 64) - 1
I64_MIN, I64_MAX = -(1 << 63), (1 << 63) - 1


def key0(p):
    return bytes((i * 7 + p) & 0xFF for i in range(48))


def buffer0(p):
    return [(p * 0x9E3779B1 + i * 0x01000193) & 0xFFFFFFFF for i in range(64)]


def seed(p):
    return bytes((i * 13 + p + 1) & 0xFF for i in range(32))


def refill_key(p):
    return bytes((i * 3 + p + 0x40) & 0xFF for i in range(48))


def refill_words(p):
    return [((p ^ 0xA5A5A5A5) + i * 0x01010101) & 0xFFFFFFFF for i in range(64)]


class TraceMemory(x.Memory):
    def __init__(self, image):
        super().__init__(image)
        self.trace = []

    def _note(self, addr, count):
        if OBJ <= addr < OBJ + SPAN:
            self.trace.append((addr - OBJ, count))

    def write(self, addr, count, value):
        self._note(addr, count)
        super().write(addr, count, value)

    def put_bytes(self, addr, data):
        self._note(addr, len(data))
        super().put_bytes(addr, data)


class Rig(x.Machine):
    """Shared interpreter plus the three VEX moves of 0x5bb99e0 and a stop at the end of the draw window."""

    def __init__(self, image, patches=None):
        super().__init__(image, patches)
        self.memory = TraceMemory(image)
        self.ymm_high = [0] * 16
        for va, (raw, _, _, op, a, b) in VEX.items():
            row = x.Insn(va, len(bytes.fromhex(raw)), op, a, b, 32)
            row.data = bytes.fromhex(raw)
            self.cache[va] = row
        self.real = frozenset((HELPER, INIT))
        for slot, target in SLOTS.items():
            self.memory.statics[slot] = target
        self.slots = {0x5BBA800: self.refill, 0x17718F0: self.entropy, 0x6355830: self.alloc,
                      0x635DE30: self.free, 0x141E251: self.oom, 0x1681E40: self.panic, 0x5CADD50: self.detect}

    def step(self, row):
        if row.va == STOP:
            return self.pop()
        return super().step(row)

    def step_vector(self, row, op):
        if op == "vload256":
            data = self.memory.bytes_at(self.address(row.b), 32)
            self.xmm[row.a[1]] = int.from_bytes(data[:16], "little")
            self.ymm_high[row.a[1]] = int.from_bytes(data[16:], "little")
        elif op == "vstore256":
            reg = row.b[1]
            data = self.xmm[reg].to_bytes(16, "little") + self.ymm_high[reg].to_bytes(16, "little")
            self.memory.put_bytes(self.address(row.a), data)
        elif op == "vzeroupper":
            self.ymm_high = [0] * 16
        else:
            super().step_vector(row, op)

    # Provider hooks: each records its arguments; only the case table decides what they return.
    def entropy(self, m):
        dst, size = m.regs[x.RDI], m.regs[x.RSI]
        m.log.append("E%d%s" % (size, "z" if m.memory.bytes_at(dst, 32) == bytes(32) else "n"))
        if m.case["entropy"] == "ok":
            m.memory.put_bytes(dst, seed(m.case["pattern"]))
            m.regs[x.RAX] = STATUS_HIGH
        else:
            m.regs[x.RAX] = STATUS_HIGH | m.case["status"]

    def alloc(self, m):
        m.log.append("A%d" % m.regs[x.RDI])
        m.regs[x.RAX] = 0 if m.case["entropy"] == "allocfail" else BOX

    def free(self, m):
        ptr, size, flags = m.regs[x.RDI], m.regs[x.RSI], m.regs[x.RDX]
        m.log.append("F%d/%d/%s" % (size, flags, "box" if ptr == BOX else hex(ptr)))
        m.freed_status = m.memory.read(ptr, 4)

    def oom(self, m):
        m.log.append("O%d/%d" % (m.regs[x.RDI], m.regs[x.RSI]))
        raise x.Panicked("allocation failure")

    def panic(self, m):
        m.log.append("P%x" % m.regs[x.RDI])
        raise x.Panicked("panic")

    def detect(self, m):
        m.log.append("D")
        m.regs[x.RAX] = m.case["detected"]

    def refill(self, m):
        state, rounds, out = m.regs[x.RDI], m.regs[x.RSI] & 0xFFFFFFFF, m.regs[x.RDX]
        m.log.append("R+%x/%d/+%x" % (state - OBJ, rounds, out - OBJ))
        m.at_refill = (m.memory.read(OBJ + 0x158, 8), m.memory.read(OBJ + 0x160, 8), m.memory.bytes_at(OBJ + 0x120, 48))
        m.memory.put_bytes(state, refill_key(m.case["pattern"]))
        m.memory.put_bytes(out, b"".join(w.to_bytes(4, "little") for w in refill_words(m.case["pattern"])))


def signed(value):
    value &= MASK64
    return value - (1 << 64) if value >> 63 else value


def key_label(data, p):
    for name, known in (("initial", key0(p)), ("seed", seed(p) + bytes(16)), ("refill", refill_key(p))):
        if data == known:
            return name
    return data.hex()


def run_case(m, case):
    m.case, m.log, m.at_refill, m.freed_status = case, [], None, None
    p = case["pattern"]
    m.memory.statics[FORK_COUNTER] = case["global"]
    m.memory.statics[0x6500098] = case["cache"]
    obj = bytearray([0xC3]) * SPAN
    obj[0:16] = struct.pack("<QQ", 1, 1)
    obj[0x10:0x110] = b"".join(w.to_bytes(4, "little") for w in buffer0(p))
    obj[0x110:0x118] = struct.pack("<Q", case["cursor"])
    obj[0x120:0x150] = key0(p)
    obj[0x150:0x168] = struct.pack("<qqQ", case["base"], case["remaining"], case["observed"])
    m.memory.put_bytes(OBJ, bytes(obj))
    m.memory.trace.clear()
    before = bytes(obj)
    try:
        m.run(WINDOW, {x.R14: OBJ})
        ended = "return"
    except x.Panicked as stop:
        ended = str(stop)
    after = m.memory.bytes_at(OBJ, SPAN)
    changed = {i for i in range(SPAN) if before[i] != after[i]}
    allowed = set()
    for name, (lo, hi) in FIELDS.items():
        if name != "base":
            allowed.update(range(lo, hi))
    if not changed <= allowed:
        raise x.EvidenceError("write outside the modeled fields: %s" % sorted(changed - allowed)[:8])
    cursor, = struct.unpack_from("<Q", after, 0x110)
    base, remaining, epoch = struct.unpack_from("<qqQ", after, 0x150)
    words = [int.from_bytes(after[0x10 + 4 * i:0x14 + 4 * i], "little") for i in range(64)]
    buffer = "initial" if words == buffer0(p) else "refill" if words == refill_words(p) else None
    if buffer is None:
        raise x.EvidenceError("unclassified buffer contents")
    if ended == "allocation failure":
        kind = "alloc-abort"
    elif ended == "panic":
        kind = "overflow"
    elif "R+120/6/+10" in m.log:
        kind = "reseed" if any(entry.startswith("E") for entry in m.log) else "refill"
    else:
        kind = "word"
    word = m.regs[x.RCX] & 0xFFFFFFFF if ended == "return" else None
    if m.freed_status is not None and m.freed_status != case.get("status"):
        raise x.EvidenceError("error box does not hold the provider status")
    at = m.at_refill
    row = {
        "kind": kind, "word": "-" if word is None else "%08x" % word, "cursor": cursor,
        "remaining": remaining, "base": base, "epoch": epoch, "key": key_label(after[0x120:0x150], p),
        "buffer": buffer,
        "refill_remaining": "-" if at is None else signed(at[0]), "refill_epoch": "-" if at is None else at[1],
        "refill_key": "-" if at is None else key_label(at[2], p), "providers": ",".join(m.log) or "-",
    }
    trace = tuple(name for off, size in m.memory.trace for name, (lo, hi) in FIELDS.items() if lo <= off < hi)
    return row, trace


def cases():
    rows, g = [], 0x0123456789ABCDEF
    common = dict(base=65536, entropy="ok", status=None, cache=0x80000000, detected=0x80000000)

    def add(name, **values):
        case = dict(common)
        case.update(values)
        case["name"] = name
        case.setdefault("pattern", len(rows) & 0xFF)
        rows.append(case)

    for cursor in (0, 1, 31, 62, 63):
        add("word-c%d" % cursor, cursor=cursor, remaining=512, observed=g, **{"global": g})
    add("word-ignores-budget", cursor=63, remaining=-1, observed=g - 1, **{"global": g})
    add("word-ignores-fork", cursor=0, remaining=0, observed=g ^ (1 << 63), **{"global": g})
    relations = {"same": 0, "behind1": -1, "ahead1": 1, "diff2^63": 1 << 63, "diff2^63-1": (1 << 63) - 1}
    for cursor in (64, MASK64):
        for remaining in (I64_MIN, -1, 0, 1, 256, 257, I64_MAX):
            for label, delta in relations.items():
                add("select-c%s-r%d-%s" % ("max" if cursor == MASK64 else cursor, remaining, label), cursor=cursor,
                    remaining=remaining, observed=(g + delta) & MASK64, **{"global": g})
    add("select-c65-r1-same", cursor=65, remaining=1, observed=g, **{"global": g})
    add("select-c65-r0-same", cursor=65, remaining=0, observed=g, **{"global": g})
    add("select-wrap-global0", cursor=64, remaining=1, observed=MASK64, **{"global": 0})
    add("select-wrap-observed0", cursor=64, remaining=1, observed=0, **{"global": MASK64})
    bases = (I64_MIN, I64_MIN + 1, I64_MIN + 255, I64_MIN + 256, I64_MIN + 257, -1, 0, 1, 255, 256, 65536, I64_MAX)
    for base in bases:
        for entropy, status in (("ok", None), ("fail", 1), ("fail", 0x80000000)):
            add("reseed-b%d-%s%s" % (base, entropy, "" if status is None else "%x" % status), cursor=64,
                remaining=0 if base != 256 else -5, observed=g, base=base, entropy=entropy, status=status,
                **{"global": g + 7})
    for cache, detected, label in ((0, 0x80000000, "detect-sse"), (0, 0x80004000, "detect-avx"),
                                   (0x80004000, 0, "cached-avx"), (0x80000000 | 0x3BFF, 0, "cached-no-avx")):
        for base in (I64_MIN + 255, 65536):
            add("arm-%s-b%d" % (label, base), cursor=64, remaining=0, observed=g, base=base, cache=cache,
                detected=detected, **{"global": g + 1})
    add("alloc-abort-b65536", cursor=64, remaining=-1, observed=g, entropy="allocfail", status=9, **{"global": g + 2})
    add("alloc-abort-overflow-base", cursor=64, remaining=0, observed=g, base=I64_MIN, entropy="allocfail", status=9,
        **{"global": g + 2})
    return rows


COLUMNS = ("case", "cursor", "remaining", "base", "observed", "global", "pattern", "entropy", "cache", "detected",
           "kind", "word", "cursor_after", "remaining_after", "base_after", "epoch_after", "key_after", "buffer_after",
           "refill_remaining", "refill_epoch", "refill_key", "providers")


def derive(image, patches=None):
    lines, traces = [], {}
    machine = Rig(image, patches)
    for case in cases():
        row, trace = run_case(machine, case)
        entropy = case["entropy"] if case["status"] is None else "%s:%d" % (case["entropy"], case["status"])
        values = (case["name"], case["cursor"], case["remaining"], case["base"], case["observed"], case["global"],
                  case["pattern"], entropy, "%x" % case["cache"], "%x" % case["detected"], row["kind"], row["word"],
                  row["cursor"], row["remaining"], row["base"], row["epoch"], row["key"], row["buffer"],
                  row["refill_remaining"], row["refill_epoch"], row["refill_key"], row["providers"])
        lines.append("\t".join(str(v) for v in values))
        traces.setdefault((row["kind"], "seed" if case["entropy"] == "ok" else case["entropy"]), set()).add(trace)
    text = "#" + "\t".join(COLUMNS) + "\n" + "\n".join(lines) + "\n"
    return text, traces, machine.seen


def need(value, message):
    if not value:
        raise x.EvidenceError(message)


def static_facts(image):
    facts = {}
    md = Cs(CS_ARCH_X86, CS_MODE_64)
    for start, end in ((CALLER, CALLER_END), (HELPER, HELPER_END), (INIT, INIT_END)):
        need(image.exact_fde(start) == (start, end), "FDE extent %#x" % start)
        body = image.blob[image.offset(start):image.offset(start) + end - start]
        rows = list(md.disasm(body, start))
        need(sum(len(r.bytes) for r in rows) == len(body), "Capstone partition %#x" % start)
        facts["%#x" % start] = {"end": "%#x" % end, "bytes": len(body), "instructions": len(rows),
                                "sha256": hashlib.sha256(body).hexdigest()}
    for va, (raw, mnemonic, operands, *_rest) in VEX.items():
        data = image.blob[image.offset(va):image.offset(va) + len(raw) // 2]
        row = next(md.disasm(data, va))
        need(data.hex() == raw and row.mnemonic == mnemonic and row.op_str == operands, "VEX row %#x" % va)
    relative = image.relative()
    for slot, target in SLOTS.items():
        need(relative.get(slot) == target, "slot %#x" % slot)
    for record, (suffix, line, column) in LOCATIONS.items():
        size, got_line, got_column = struct.unpack_from("<QII", image.blob, image.offset(record) + 8)
        start = image.offset(relative[record])
        path = bytes(image.blob[start:start + size]).decode()
        need(path.endswith("/z_vendor/" + suffix) and (got_line, got_column) == (line, column), "Location %#x" % record)
    need(image.blob[image.offset(ZERO_NONCE):image.offset(ZERO_NONCE) + 8] == bytes(8), "zero nonce")
    bss = image.named[".bss"]
    need(bss["type"] == 8 and bss["address"] <= FORK_COUNTER < bss["address"] + bss["size"], "fork counter in .bss")
    return facts


CONTROLS = {  # target-byte mutations; each must change at least one derived row (equivalence controls must not)
    "remaining-store-skipped-on-seed": ({0x5BB996D: 0x0F, 0x5BB996E: 0x1F, 0x5BB996F: 0x40, 0x5BB9970: 0x00}, True),
    "failure-epoch-store-skipped": ({0x5BB98B2: 0x0F, 0x5BB98B3: 0x1F, 0x5BB98B4: 0x40, 0x5BB98B5: 0x00}, True),
    "seed-arm-loads-remaining": ({0x5BB996C: 0x38}, True),
    "fork-sign-test-inverted": ({0x15013CF: 0x79}, True),
    "budget-test-jl-not-jle": ({0x15013C6: 0x7C}, True),
    "fast-budget-minus-255": ({0x15013D4: 0x01}, True),
    "cursor-threshold-63": ({0x15013A7: 0x3F}, True),
    "avx-tail-word-one": ({0x5BB9A18: 0x01}, True),
    "cpu-arm-swapped": ({0x5BB9913: 0x74, 0x5BB994E: 0x75}, False),
}


EXPECTED_AFTER_EXACT = ['# base ccea7b919ecec0e87a34d9b3d8814a136cdcacaa + this change: src/node115-rng-buffer-selection/src/lib.rs sha256 14b91bf2801bfb705b3f7665d26a1f41247e33a3a73100604732a9a2e3a53765', '# python3 -B research/work-items/RE-001-node115-rng-reseed-emulation/verify.py', '{"cases": 127, "controls": 9, "executed": {"helper": 85, "initializer": 21, "window": 23}, "kinds": {"alloc-abort": 2, "overflow": 13, "refill": 26, "reseed": 79, "word": 7}}', '# cargo +1.95.0 test --offline --locked  --manifest-path src/node115-rng-buffer-selection/Cargo.toml', 'test result: ok. 0 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.00s', 'test result: ok. 0 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.00s', 'test fallback_composition_updates_only_the_refill_state_and_consumes_word_zero ... ok', 'test fallback_matches_the_standalone_refill_contract ... ok', 'test result: ok. 2 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.00s', 'test corrupted_target_rows_are_rejected ... ok', 'test safe_policy_matches_every_emulated_node115_row ... ok', 'test result: ok. 2 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.00s', 'test result: ok. 0 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.00s', '# cargo +1.95.0 test --offline --locked --release --manifest-path src/node115-rng-buffer-selection/Cargo.toml', 'test result: ok. 0 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.00s', 'test result: ok. 0 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.00s', 'test fallback_matches_the_standalone_refill_contract ... ok', 'test fallback_composition_updates_only_the_refill_state_and_consumes_word_zero ... ok', 'test result: ok. 2 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.00s', 'test corrupted_target_rows_are_rejected ... ok', 'test safe_policy_matches_every_emulated_node115_row ... ok', 'test result: ok. 2 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.00s', 'test result: ok. 0 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.00s', '# cargo +1.95.0 clippy --all-targets --offline --locked -- -D warnings', '    Finished `dev` profile [unoptimized + debuginfo] target(s)', '# cargo +1.95.0 fmt --check', 'fmt clean']

def after_exact_mismatch(value):
    return None if list(value) == EXPECTED_AFTER_EXACT else 'after.log'

EXPECTED_BEFORE_EXACT = ['# base ccea7b919ecec0e87a34d9b3d8814a136cdcacaa: unmodified src/node115-rng-buffer-selection/src/lib.rs (sha256 712d1639d9ae8a0279af93812fb7fe50c1a29941d8186eb96b6cc2047aff32d5) with the new target-derived test', '# cargo +1.95.0 test --offline --locked --manifest-path src/node115-rng-buffer-selection/Cargo.toml --test target_emulation', '', 'running 2 tests', 'test corrupted_target_rows_are_rejected ... FAILED', 'test safe_policy_matches_every_emulated_node115_row ... FAILED', '', 'failures:', '', '---- corrupted_target_rows_are_rejected stdout ----', '', 'thread corrupted_target_rows_are_rejected panicked at tests/target_emulation.rs:149:5:', 'assertion failed: replay(&row).is_empty()', '', '---- safe_policy_matches_every_emulated_node115_row stdout ----', '', "thread 'safe_policy_matches_every_emulated_node115_row' (118222) panicked at tests/target_emulation.rs:137:5:", '7 mismatches:', 'reseed-b-9223372036854775808-ok: remaining 0 != target -9223372036854775808', 'reseed-b-9223372036854775807-ok: remaining 0 != target -9223372036854775807', 'reseed-b-9223372036854775553-ok: remaining 0 != target -9223372036854775553', 'arm-detect-sse-b-9223372036854775553: remaining 0 != target -9223372036854775553', 'arm-detect-avx-b-9223372036854775553: remaining 0 != target -9223372036854775553', 'arm-cached-avx-b-9223372036854775553: remaining 0 != target -9223372036854775553', 'arm-cached-no-avx-b-9223372036854775553: remaining 0 != target -9223372036854775553', '', '', 'failures:', '    corrupted_target_rows_are_rejected', '    safe_policy_matches_every_emulated_node115_row', '', 'test result: FAILED. 0 passed; 2 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.00s', '', 'error: test failed, to rerun pass `--test target_emulation`']

def before_exact_mismatch(value):
    return None if list(value) == EXPECTED_BEFORE_EXACT else 'before.log'

def _exact_packet_check():
    _packet = __import__('pathlib').Path(__file__).resolve().parent
    if after_exact_mismatch((_packet / 'after.log').read_text().splitlines()):
        raise SystemExit('after.log exact mismatch')
    if before_exact_mismatch((_packet / 'before.log').read_text().splitlines()):
        raise SystemExit('before.log exact mismatch')

def main():
    _exact_packet_check()
    parser = argparse.ArgumentParser()
    parser.add_argument("--write", action="store_true")
    args = parser.parse_args()
    image = x.load_image()
    facts = static_facts(image)
    text, traces, seen = derive(image)
    window_rows = {va for va in seen if WINDOW <= va < STOP}
    helper_rows = {va for va in seen if HELPER <= va < HELPER_END}
    init_rows = {va for va in seen if INIT <= va < INIT_END}
    reference = text.splitlines()
    controls = {}
    for name, (patches, must_differ) in CONTROLS.items():
        mutated, _, _ = derive(image, patches)
        diff = [i for i, (a, b) in enumerate(zip(reference, mutated.splitlines())) if a != b]
        need(bool(diff) == must_differ, "control %s" % name)
        controls[name] = {"rows_changed": len(diff), "first": reference[diff[0]].split("\t")[0] if diff else None,
                          "expected_to_differ": must_differ}
    kinds = {}
    for line in reference[1:]:
        kind = line.split("\t")[10]
        kinds[kind] = kinds.get(kind, 0) + 1
    result = {
        "target_sha256": x.SHA256, "capstone": CAPSTONE, "coordinate_system": "ELF virtual addresses",
        "fde_bodies": facts, "slots": {"%#x" % k: "%#x" % v for k, v in SLOTS.items()},
        "locations": {"%#x" % k: "%s:%d:%d" % v for k, v in LOCATIONS.items()},
        "cases": len(reference) - 1, "kinds": kinds,
        "executed_instructions": {"window": len(window_rows), "helper": len(helper_rows), "initializer": len(init_rows)},
        "write_orders": {"%s/%s" % key: sorted(" > ".join(t) for t in value) for key, value in sorted(traces.items())},
        "vectors": str(VECTORS.relative_to(ROOT)), "vectors_sha256": hashlib.sha256(text.encode()).hexdigest(),
        "controls": controls,
        "limits": "Provider bodies (entropy, allocator, CPU detection, refill, panic) are hooks; the captured node is not run.",
    }
    rendered = json.dumps(result, indent=2, sort_keys=True) + "\n"
    if args.write:
        VECTORS.write_text(text)
        RESULT.write_text(rendered)
    else:
        need(VECTORS.read_text() == text, "vector drift: rerun with --write after review")
        need(RESULT.read_text() == rendered, "verification.json drift")
    print(json.dumps({"cases": result["cases"], "kinds": kinds, "controls": len(controls),
                      "executed": result["executed_instructions"]}, sort_keys=True))


if __name__ == "__main__":
    main()
