#!/usr/bin/env python3
"""RE-001: emulate all five node #115 block-refill dispatch arms and derive vectors for node115-rng-refill.

Target: Linux x86-64 node #115, SHA-256 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
The captured node is never executed. tools/x86_115.py interprets the authenticated refill entry FDE
0x5bba800..0x5bbb030 (CPU dispatch plus the in-function fallback) and the four tail-called alternatives
0x5bba120 (mask 0x200), 0x5bb9a60 (0x400), 0x5bbb030 (0x4000) and 0x5bbb630 (bit 15). Vector instructions the
shared decoder rejects (legacy paddd/psrld/pslldq/pshufhw/shufps/pshufb/pinsrd and every VEX form) are decoded by
Capstone and executed by the packet-local Rig below. The CPU-feature cache and detection are hooks; nothing else is.
Vectors are frozen in src/node115-rng-refill/tests/target_emulation.tsv, replayed by Rust tests in
node115-rng-refill and node115-rng-buffer-selection.

    python3 research/work-items/RE-001-node115-rng-refill-emulation/verify.py           # re-derive and compare
    python3 research/work-items/RE-001-node115-rng-refill-emulation/verify.py --write   # regenerate after review
"""
import argparse
import hashlib
import json
import sys
from pathlib import Path

PACKET = Path(__file__).resolve().parent
ROOT = PACKET.parents[2]
sys.path.insert(0, str(ROOT / "tools"))

import x86_115 as x  # noqa: E402
from capstone import CS_ARCH_X86, CS_MODE_64, Cs, __version__ as CAPSTONE  # noqa: E402
from capstone.x86 import X86_OP_IMM, X86_OP_MEM, X86_OP_REG  # noqa: E402

VECTORS = ROOT / "src/node115-rng-refill/tests/target_emulation.tsv"
RESULT = PACKET / "verification.json"

ENTRY = 0x5BBA800
ARMS = {  # name: (FDE start, FDE end, initialized cache value that selects it)
    "fallback": (0x5BBA800, 0x5BBB030, 0x80000000),
    "mask200": (0x5BBA120, 0x5BBA7FE, 0x80000200),
    "mask400": (0x5BB9A60, 0x5BBA11A, 0x80000400),
    "mask4000": (0x5BBB030, 0x5BBB62A, 0x80004000),
    "bit15": (0x5BBB630, 0x5BBB994, 0x80008000),
}
FALLBACK_BODY = 0x5BBA86E                         # first instruction after the four dispatch tests
DISPATCH_TAIL = 0x5BBAF66                         # first detection block after the fallback's ret
FLAG_WRITERS = {"test", "dec", "inc", "cmp", "add", "sub", "and", "or", "xor", "neg", "shr", "shl", "sar"}
CACHE_SLOT, CACHE = 0x64DFA60, 0x6500098           # R_X86_64_RELATIVE slot -> .bss feature word
DETECT_SLOT, DETECT = 0x64DFA68, 0x5CADD50
SIGMA = 0x4519C0                                   # "expand 32-byte k"
STATE = x.HEAP_BASE + 0x1000
OUT = x.HEAP_BASE + 0x2000
M32, M64, M128 = (1 << 32) - 1, (1 << 64) - 1, (1 << 128) - 1
GPR64 = ("rax", "rcx", "rdx", "rbx", "rsp", "rbp", "rsi", "rdi", "r8", "r9", "r10", "r11", "r12", "r13", "r14", "r15")
GPR32 = ("eax", "ecx", "edx", "ebx", "esp", "ebp", "esi", "edi", "r8d", "r9d", "r10d", "r11d", "r12d", "r13d",
         "r14d", "r15d")


def split(value, width, size):
    return [(value >> (8 * size * i)) & ((1 << (8 * size)) - 1) for i in range(width // size)]


def join(items, size):
    return sum(item << (8 * size * i) for i, item in enumerate(items))


def per_lane(value, width, fn):
    return sum(fn((value >> (128 * k)) & M128) << (128 * k) for k in range(width // 16))


def shuffle_bytes(source, control):
    src, ctl = split(source, 16, 1), split(control, 16, 1)
    return join([0 if c & 0x80 else src[c & 15] for c in ctl], 1)


SEMANTICS = {  # values: sources in Intel order after the destination (legacy forms include the destination)
    "paddd": lambda v, w: join([(a + b) & M32 for a, b in zip(split(v[0], w, 4), split(v[1], w, 4))], 4),
    "pxor": lambda v, w: v[0] ^ v[1],
    "por": lambda v, w: v[0] | v[1],
    "psrld": lambda v, w: join([a >> v[1] if v[1] < 32 else 0 for a in split(v[0], w, 4)], 4),
    "pslld": lambda v, w: join([(a << v[1]) & M32 if v[1] < 32 else 0 for a in split(v[0], w, 4)], 4),
    "pslldq": lambda v, w: per_lane(v[0], w, lambda lane: (lane << (8 * min(v[1], 16))) & M128),
    "pshufd": lambda v, w: per_lane(v[0], w, lambda lane: join(
        [split(lane, 16, 4)[(v[1] >> (2 * i)) & 3] for i in range(4)], 4)),
    "pshuflw": lambda v, w: per_lane(v[0], w, lambda lane: join(
        [split(lane, 16, 2)[(v[1] >> (2 * i)) & 3] for i in range(4)] + split(lane, 16, 2)[4:], 2)),
    "pshufhw": lambda v, w: per_lane(v[0], w, lambda lane: join(
        split(lane, 16, 2)[:4] + [split(lane, 16, 2)[4 + ((v[1] >> (2 * i)) & 3)] for i in range(4)], 2)),
    "pshufb": lambda v, w: sum(shuffle_bytes((v[0] >> (128 * k)) & M128, (v[1] >> (128 * k)) & M128) << (128 * k)
                               for k in range(w // 16)),
    "shufps": lambda v, w: join([split(v[0], 16, 4)[v[2] & 3], split(v[0], 16, 4)[(v[2] >> 2) & 3],
                                 split(v[1], 16, 4)[(v[2] >> 4) & 3], split(v[1], 16, 4)[(v[2] >> 6) & 3]], 4),
    "pinsrd": lambda v, w: (v[0] & ~(M32 << (32 * (v[2] & 3)))) | ((v[1] & M32) << (32 * (v[2] & 3))),
}
SOURCE_ONLY = {"pshufd", "pshuflw", "pshufhw"}    # legacy forms whose destination is not a source


class Rig(x.Machine):
    """Shared interpreter plus Capstone-decoded vector instructions on a 256-bit register file."""

    def __init__(self, image, patches=None):
        super().__init__(image, patches)
        self.ymm_high = [0] * 16
        self.simd_rows = 0
        self.cumulative = set()
        md = Cs(CS_ARCH_X86, CS_MODE_64)
        md.detail = True
        for start, end, _ in ARMS.values():
            insns = list(md.disasm(bytes(self.read_code(start, end - start)), start))
            if sum(i.size for i in insns) != end - start:
                raise x.EvidenceError("Capstone partition of %#x" % start)
            for insn in insns:
                try:
                    row = x.decode(self.read_code, insn.address)
                except x.EvidenceError:
                    row = x.Insn(insn.address, insn.size, "simd",
                                 target=(insn.mnemonic, [self.static_operand(insn, op) for op in insn.operands]))
                    self.simd_rows += 1
                if row.size != insn.size:
                    raise x.EvidenceError("decoder length disagreement at %#x" % insn.address)
                self.cache[insn.address] = row
        self.memory.statics[CACHE_SLOT] = CACHE
        self.memory.statics[DETECT_SLOT] = DETECT
        self.slots = {DETECT: self.detect}

    def detect(self, m):
        m.detections += 1
        if m.store_cache:
            m.memory.statics[CACHE] = m.detected
        m.regs[x.RAX] = m.detected

    @staticmethod
    def static_operand(insn, op):
        if op.type == X86_OP_REG:
            name = insn.reg_name(op.reg)
            if name[:3] in ("xmm", "ymm"):
                return ("v", int(name[3:]), 16 if name[0] == "x" else 32)
            if name in GPR32:
                return ("r", GPR32.index(name), 4)
            return ("r", GPR64.index(name), 8)
        if op.type == X86_OP_IMM:
            return ("i", op.imm & 0xFF, 1)
        if op.type == X86_OP_MEM and op.mem.segment == 0:
            mem = op.mem
            base = insn.reg_name(mem.base) if mem.base else None
            if base == "rip":
                return ("a", (insn.address + insn.size + mem.disp) & M64, op.size)
            index = GPR64.index(insn.reg_name(mem.index)) if mem.index else None
            return ("e", (GPR64.index(base) if base else None, index, mem.scale, mem.disp), op.size)
        raise x.EvidenceError("unmodelled operand at %#x" % insn.address)

    def operand(self, static):
        kind, at, size = static
        if kind == "a":
            return ("m", at, size)
        if kind == "e":
            base, index, scale, disp = at
            address = disp + (self.regs[base] if base is not None else 0)
            if index is not None:
                address += self.regs[index] * scale
            return ("m", address & M64, size)
        return static

    def load(self, operand):
        kind, at, size = operand
        if kind == "v":
            return (self.xmm[at] & M128) | ((self.ymm_high[at] << 128) if size == 32 else 0)
        if kind == "r":
            return self.regs[at] & ((1 << (8 * size)) - 1)
        if kind == "m":
            return int.from_bytes(self.memory.bytes_at(at, size), "little")
        return at

    def store(self, operand, value, vex):
        kind, at, size = operand
        value &= (1 << (8 * size)) - 1
        if kind == "m":
            self.memory.put_bytes(at, value.to_bytes(size, "little"))
        elif kind == "v":
            self.xmm[at] = value & M128
            if size == 32:
                self.ymm_high[at] = value >> 128
            elif vex:
                self.ymm_high[at] = 0                     # VEX.128 zeroes bits 255:128
        else:
            raise x.Halt("vector result to a general register")

    def step_vector(self, row, op):
        if op != "simd":
            return super().step_vector(row, op)
        name, statics = row.target
        if name == "vzeroupper":
            self.ymm_high = [0] * 16
            return
        vex = name.startswith("v")
        core = name[1:] if vex else name
        ops = [self.operand(op) for op in statics]
        if core in ("movdqa", "movdqu", "movaps", "movups"):
            self.store(ops[0], self.load(ops[1]), vex)
        elif core == "extracti128":
            self.store(ops[0], (self.load(ops[1]) >> (128 * (ops[2][1] & 1))) & M128, vex)
        elif core == "inserti128":
            halves = [self.load(ops[1]) & M128, self.load(ops[1]) >> 128]
            halves[ops[3][1] & 1] = self.load(ops[2]) & M128
            self.store(ops[0], halves[0] | halves[1] << 128, vex)
        elif core in SEMANTICS:
            sources = ops[1:] if vex or core in SOURCE_ONLY else ops
            values = [self.load(source) for source in sources]
            self.store(ops[0], SEMANTICS[core](values, ops[0][2]), vex)
        else:
            raise x.Halt("unmodelled vector operation %s at %#x" % (name, row.va))


def chacha(key, tail, drounds):
    """Independent ChaCha reference: four blocks, 64-bit little-endian counter in tail[0..2]."""
    def rotl(v, n):
        return ((v << n) | (v >> (32 - n))) & M32
    counter = tail[0] | tail[1] << 32
    out = []
    for j in range(4):
        n = (counter + j) & M64
        base = [0x61707865, 0x3320646E, 0x79622D32, 0x6B206574] + list(key) + [n & M32, n >> 32, tail[2], tail[3]]
        s = list(base)
        for _ in range(drounds):
            for a, b, c, d in ((0, 4, 8, 12), (1, 5, 9, 13), (2, 6, 10, 14), (3, 7, 11, 15),
                               (0, 5, 10, 15), (1, 6, 11, 12), (2, 7, 8, 13), (3, 4, 9, 14)):
                s[a] = (s[a] + s[b]) & M32
                s[d] = rotl(s[d] ^ s[a], 16)
                s[c] = (s[c] + s[d]) & M32
                s[b] = rotl(s[b] ^ s[c], 12)
                s[a] = (s[a] + s[b]) & M32
                s[d] = rotl(s[d] ^ s[a], 8)
                s[c] = (s[c] + s[d]) & M32
                s[b] = rotl(s[b] ^ s[c], 7)
        out += [(s[i] + base[i]) & M32 for i in range(16)]
    after = (counter + 4) & M64
    return out, [after & M32, after >> 32, tail[2], tail[3]]


MODES = ("cached", "detected", "detected-unstored")  # initialized cache; detection stores it; detection does not


def run(machine, key, tail, drounds, value, mode):
    machine.memory.statics[CACHE] = value if mode == "cached" else 0
    machine.detected, machine.detections, machine.store_cache = value, 0, mode == "detected"
    machine.seen = set()
    machine.memory.put_bytes(STATE, b"".join(w.to_bytes(4, "little") for w in list(key) + list(tail)))
    machine.memory.put_bytes(OUT, bytes([0xC3]) * 0x110)
    guard = machine.memory.bytes_at(STATE + 0x30, 0x40)
    machine.run(ENTRY, {x.RDI: STATE, x.RSI: drounds, x.RDX: OUT})
    machine.cumulative |= machine.seen
    raw = machine.memory.bytes_at(STATE, 48)
    if machine.memory.bytes_at(OUT + 0x100, 0x10) != bytes([0xC3]) * 0x10 or \
            machine.memory.bytes_at(STATE + 0x30, 0x40) != guard:
        raise x.EvidenceError("write past the 48-byte state or the 256-byte output")
    words = [int.from_bytes(machine.memory.bytes_at(OUT + 4 * i, 4), "little") for i in range(64)]
    state = [int.from_bytes(raw[4 * i:4 * i + 4], "little") for i in range(12)]
    arms = [name for name, (start, end, _) in ARMS.items()
            if name != "fallback" and any(start <= va < end for va in machine.seen)]
    if FALLBACK_BODY in machine.seen:
        arms.append("fallback")
    if len(arms) != 1:
        raise x.EvidenceError("expected exactly one executed refill arm, got %s" % arms)
    return words, state, arms[0]


def vectors():
    rows, seed = [], 0x2545F4914F6CDD1D
    counters = (0, 1, 2, 0xFFFFFFFE, 0xFFFFFFFF, 1 << 32, (1 << 32) + 3, 1 << 63, M64 - 4, M64 - 3, M64 - 2, M64 - 1,
                M64)
    for index in range(24):
        seed = (seed * 6364136223846793005 + 1442695040888963407) & M64
        if index == 0:
            key, nonce = [0] * 8, [0, 0]
        elif index == 1:
            key, nonce = [M32] * 8, [M32, M32]
        else:
            key = [((seed >> (5 * i)) * 0x9E3779B1 + i) & M32 for i in range(8)]
            nonce = [(seed >> 7) & M32, (seed >> 29) & M32]
        counter = counters[index % len(counters)]
        rows.append(("v%02d" % index, key, [counter & M32, (counter >> 32) & M32] + nonce))
    return rows


def derive(image, patches=None, quick=False):
    machine = Rig(image, patches)
    lines, arm_hits, results = [], {}, {}
    rounds = (0, 1, 6, 10)
    for name, key, tail in vectors():
        for drounds in ((6,) if quick else rounds):
            want, want_tail = chacha(key, tail, drounds)
            for arm, (_, _, cache) in ARMS.items():
                for mode in MODES:
                    words, state, ran = run(machine, key, tail, drounds, cache, mode)
                    arm_hits[(arm, ran, mode)] = arm_hits.get((arm, ran, mode), 0) + 1
                    results[(name, drounds, arm, mode)] = (words, state)
                    if state[:8] != key:
                        raise x.EvidenceError("key words written by %s" % ran)
            if drounds == 6:
                words, state = results[(name, 6, "fallback", "cached")]
                lines.append("\t".join([name, "".join("%08x" % w for w in key), "".join("%08x" % w for w in tail),
                                        "".join("%08x" % w for w in words), "".join("%08x" % w for w in state[8:])]))
            results[(name, drounds, "oracle")] = (want, want_tail)
    text = "#case\tkey\ttail\twords\ttail_after\n" + "\n".join(lines) + "\n"
    return text, results, arm_hits, machine


def need(value, message):
    if not value:
        raise x.EvidenceError(message)


CONTROLS = {  # code-byte mutations: (patches, arm whose rows must change; None = no row may change)
    "fallback-rotate-12-as-13": ({0x5BBA9FB: 0x13}, "fallback"),
    "fallback-counter-plus-5": ({0x5BBAE66: 0x05}, "fallback"),
    "mask200-rotate-12-as-13": ({0x5BBA520: 0x13}, "mask200"),
    "mask200-counter-plus-5": ({0x5BBA700: 0x05}, "mask200"),
    "mask400-rotate-12-as-13": ({0x5BB9E41: 0x13}, "mask400"),
    "mask400-counter-plus-5": ({0x5BBA03E: 0x05}, "mask400"),
    "mask4000-rotate-12-as-13": ({0x5BBB126: 0x13}, "mask4000"),
    "bit15-rotate-12-as-13": ({0x5BBB70C: 0x13}, "bit15"),
    "fallback-cache-routed-to-mask200": ({0x5BBA869: 0x81}, None),   # jne -> jno: the 0x200 test always jumps
}


EXPECTED_AFTER_EXACT = ['# base 1733d82ac45b69a8231eeb19d0b8f29f264f0a55 + this change; Python 3.12.3, rustc 1.95.0 (59807616e 2026-04-14)', '# src/node115-rng-refill/src/lib.rs sha256 436501a8527d08c33b54a0b09cb9754860beba97778f7af9abe16705de7cbe95 (unchanged); src/node115-rng-buffer-selection/src/lib.rs sha256 c12a5971f15cf6a543a464f0ce221a688712e14e0c86dde82838b13833e0e65c', '# python3 -B research/work-items/RE-001-node115-rng-refill-emulation/verify.py', '{"controls": 9, "executed": {"bit15": "173/173", "fallback": "433/433", "mask200": "340/340", "mask400": "324/324", "mask4000": "301/301"}, "runs": 1440, "vectors": 24}', '# cargo +1.95.0 test --offline --locked  --manifest-path src/node115-rng-refill/Cargo.toml', 'test consecutive_refills_equal_corresponding_block_positions ... ok', 'test corrupted_target_rows_are_rejected ... ok', 'test counter_wrap_preserves_key_and_other_tail_words ... ok', 'test refill_matches_every_emulated_node115_row ... ok', 'test zero_input_first_block_matches_independent_reference ... ok', '# cargo +1.95.0 test --offline --locked --release --manifest-path src/node115-rng-refill/Cargo.toml', 'test consecutive_refills_equal_corresponding_block_positions ... ok', 'test corrupted_target_rows_are_rejected ... ok', 'test counter_wrap_preserves_key_and_other_tail_words ... ok', 'test refill_matches_every_emulated_node115_row ... ok', 'test zero_input_first_block_matches_independent_reference ... ok', '# cargo +1.95.0 clippy --all-targets --offline --locked --manifest-path src/node115-rng-refill/Cargo.toml -- -D warnings', '    Finished `dev` profile [unoptimized + debuginfo] target(s)', '# cargo +1.95.0 fmt --check --manifest-path src/node115-rng-refill/Cargo.toml', 'fmt clean', '# cargo +1.95.0 test --offline --locked  --manifest-path src/node115-rng-buffer-selection/Cargo.toml', 'test composed_fallback_matches_every_emulated_refill_row ... ok', 'test corrupted_target_rows_are_rejected ... ok', 'test fallback_composition_updates_only_the_refill_state_and_consumes_word_zero ... ok', 'test fallback_matches_the_standalone_refill_contract ... ok', 'test safe_policy_matches_every_emulated_node115_row ... ok', '# cargo +1.95.0 test --offline --locked --release --manifest-path src/node115-rng-buffer-selection/Cargo.toml', 'test composed_fallback_matches_every_emulated_refill_row ... ok', 'test corrupted_target_rows_are_rejected ... ok', 'test fallback_composition_updates_only_the_refill_state_and_consumes_word_zero ... ok', 'test fallback_matches_the_standalone_refill_contract ... ok', 'test safe_policy_matches_every_emulated_node115_row ... ok', '# cargo +1.95.0 clippy --all-targets --offline --locked --manifest-path src/node115-rng-buffer-selection/Cargo.toml -- -D warnings', '    Finished `dev` profile [unoptimized + debuginfo] target(s)', '# cargo +1.95.0 fmt --check --manifest-path src/node115-rng-buffer-selection/Cargo.toml', 'fmt clean', '# python3 -B research/work-items/RE-001-node115-rng-refill-rust/verify.py (pinned refill sources unchanged)', 'exit 0']

def after_exact_mismatch(lines):
    return None if list(lines) == EXPECTED_AFTER_EXACT else 'after.log'


def main():
    from pathlib import Path as _ExactPath
    import json as _exact_json
    _exact_dir = _ExactPath(__file__).resolve().parent
    if after_exact_mismatch(open(_exact_dir / 'after.log').read().splitlines()):
        raise AssertionError('after.log exact mismatch')
    parser = argparse.ArgumentParser()
    parser.add_argument("--write", action="store_true")
    args = parser.parse_args()
    image = x.load_image()
    relative = image.relative()
    need(relative.get(CACHE_SLOT) == CACHE and relative.get(DETECT_SLOT) == DETECT, "feature slots")
    need(relative.get(0x64E0980) == ENTRY, "refill slot")
    need(image.blob[image.offset(SIGMA):image.offset(SIGMA) + 16] == b"expand 32-byte k", "sigma constant")
    bodies = {}
    for name, (start, end, _) in ARMS.items():
        need(image.exact_fde(start) == (start, end), "FDE %s" % name)
        body = image.blob[image.offset(start):image.offset(start) + end - start]
        bodies[name] = {"start": "%#x" % start, "end": "%#x" % end, "sha256": hashlib.sha256(body).hexdigest()}
    text, results, arm_hits, machine = derive(image)
    mismatches = []
    for key_, value in results.items():
        if key_[2] == "oracle":
            continue
        want, want_tail = results[(key_[0], key_[1], "oracle")]
        if value[0] != want or value[1][8:] != want_tail:
            mismatches.append("%s/%d/%s/%s" % key_)
    need(not mismatches, "arm/oracle mismatch: %s" % mismatches[:5])
    for (arm, ran, _mode), count in arm_hits.items():
        need(arm == ran, "cache value for %s ran %s" % (arm, ran))
    reference = {k: v for k, v in results.items() if k[2] != "oracle" and k[1] == 6}
    controls = {}
    for label, (patches, arm) in CONTROLS.items():
        _, mutated, hits, _ = derive(image, patches, quick=True)
        changed = sorted({k[2] for k, v in reference.items() if mutated[k] != v} |
                         {"dispatch:%s->%s" % (a, r) for (a, r, _i) in hits if a != r})
        if arm is None:
            need(not [c for c in changed if not c.startswith("dispatch:")], "equivalence control %s" % label)
        else:
            need(changed == [arm], "control %s changed %s" % (label, changed))
        controls[label] = {"changed": changed, "rows_changed": sum(1 for k, v in reference.items() if mutated[k] != v)}
    executed, branches = {}, {}
    md = Cs(CS_ARCH_X86, CS_MODE_64)
    md.detail = True
    for name, (start, end, _) in ARMS.items():
        total = list(md.disasm(image.blob[image.offset(start):image.offset(start) + end - start], start))
        executed[name] = "%d/%d" % (sum(1 for i in total if i.address in machine.cumulative), len(total))
        # Conditional branches of the ChaCha body (the fallback FDE's dispatcher and detection blocks excluded)
        # and the last general-purpose flag writer before each one.
        setter, census = None, []
        for insn in total:
            if name == "fallback" and not FALLBACK_BODY <= insn.address < DISPATCH_TAIL:
                continue
            if insn.mnemonic in FLAG_WRITERS:
                setter = "%s %s" % (insn.mnemonic, insn.op_str)
            elif insn.mnemonic.startswith("j") and insn.mnemonic != "jmp":
                census.append("%#x %s after %s" % (insn.address, insn.mnemonic, setter))
        need(all(row.endswith(("after test esi, esi", "after dec esi")) for row in census), "data branch in %s" % name)
        branches[name] = census
    result = {
        "target_sha256": x.SHA256, "capstone": CAPSTONE, "coordinate_system": "ELF virtual addresses",
        "arms": bodies, "vectors": len(text.splitlines()) - 1, "double_rounds": [0, 1, 6, 10],
        "runs": len(results) - len({k for k in results if k[2] == "oracle"}),
        "capstone_vector_rows": machine.simd_rows, "executed_instructions": executed, "body_branches": branches,
        "dispatch": {"%s/%s" % (a, mode): n for (a, _r, mode), n in sorted(arm_hits.items())},
        "controls": controls, "vectors_file": str(VECTORS.relative_to(ROOT)),
        "vectors_sha256": hashlib.sha256(text.encode()).hexdigest(),
        "limits": "CPU-feature detection is a hook; host CPUs, entropy, reseeding and callers are outside this packet.",
    }
    rendered = json.dumps(result, indent=2, sort_keys=True) + "\n"
    if args.write:
        VECTORS.write_text(text)
        RESULT.write_text(rendered)
    else:
        need(VECTORS.read_text() == text, "vector drift: rerun with --write after review")
        need(RESULT.read_text() == rendered, "verification.json drift")
    print(json.dumps({"vectors": result["vectors"], "runs": result["runs"], "executed": executed,
                      "controls": len(controls)}, sort_keys=True))


if __name__ == "__main__":
    main()
