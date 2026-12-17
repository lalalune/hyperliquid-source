#!/usr/bin/env python3
"""Execute the transient-storage arm (tag 10) of the node #115 journal undo
dispatcher 0x5be3400 with tools/x86_115.py and write exact vectors for the
crosscheck of src/node115-transient-rollback-branches
(crosscheck/tests/emulated-undo-transient.txt).

Real #115 code (interpreted from the authenticated ELF, never run natively):
the dispatch of 0x5be3400 through jump table 0x942248 and its tag-10 arm
0x5be372b, the zero-value path 0x5be3340 with the outer lookup 0x5be2460,
the key hasher 0x5be2d40 and the inner erase 0x5be1140, the outer entry
0x5be1e70 and the inner restore/insert 0x5be1fd0. Stubbed, arguments
checked: the two table reserves behind GOT 0x64e6d78 (0x5be16e0, outer) and
0x64ec280 (0x5be12a0, inner), modelled as a hashbrown rehash into a fresh
table (only when no growth is left). Memory: nested hashbrown images
(outer 0x40-byte buckets: address, 4 padding bytes, inner RawTable, inner
seed; inner 0x40-byte buckets: key, value) built with the binary's
folded-multiply hashes over the synthetic .bss seed of
RE-011-node115-sstore-journaled-db/emulate.py, whose Env this script reuses.

Five instructions are handled locally (the shared decoder is not edited):
`mov rax, fs:[0]` at 0x5be3809 reads a cell holding the synthetic thread
pointer, whose -0x578 word is the foldhash per-thread state the base Env
seeds; `shld rax, r10, cl` at 0x5be2d78 is decoded through its `shrd` twin
and run by the shared shld rule; `movmskps eax, xmm1` at 0x5be3792 packs
the four dword sign bits; `psubq xmm1, xmm0` at 0x5be218d subtracts both
qword lanes modulo 2^64; `bsr r9w, dx` at 0x5be1232 with a zero source
leaves r9w (preset to 0x1f at 0x5be122d) unchanged and sets ZF, as AMD
documents and the preset relies on (a nonzero source runs the shared rule).

    python3 emulate.py           # write the vectors
    python3 emulate.py --check   # regenerate, compare, run the crate and the code-byte controls

--check runs the crosscheck crate on the committed vectors (must pass) and on
the vectors of every code-byte control (each must be recorded by this
generator, change the vectors and fail the crate).
"""
import argparse
import hashlib
import importlib.util
import os
import random
import struct
import subprocess
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
BASE = ROOT / "research/work-items/RE-011-node115-sstore-journaled-db/emulate.py"


def load_base():
    spec = importlib.util.spec_from_file_location("re11_journaled_db_emulate", BASE)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


B = load_base()
X = B.X
CRATE = HERE / "crosscheck"
VECTORS = CRATE / "tests"
WORK = ROOT / "work/re11-undo-transient-arm"
FILE = "emulated-undo-transient.txt"
FILES = (FILE,)
DISPATCH = 0x5BE3400
REAL_HERE = frozenset({0x5BE3340, 0x5BE1E70, 0x5BE1FD0, 0x5BE2460, 0x5BE1140, 0x5BE2D40})
OUTER_RESERVE, INNER_RESERVE = 0x5BE16E0, 0x5BE12A0
# GOT slots and the empty inner-table template the arm copies (0x5be3857, 0x5be3863)
GOT_HERE = {0x64E6D78: OUTER_RESERVE, 0x64EC280: INNER_RESERVE, 0x64BF8C8: B.EMPTY_GROUP}
FS_SELF = (0x5BE3809, "66666664488b042500000000")
SHLD_CL = (0x5BE2D78, "4c0fa5d0")
BSR_R9W = (0x5BE1232, "66440fbdca")
MOVMSKPS = (0x5BE3792, "0f50c1")
PSUBQ = (0x5BE218D, "660ffbc8")
S_OUTER, S_INNER = B.S_ACCOUNTS, B.S_STORAGE
ACCOUNTS = 0x7E0000E00   # rsi: an unmapped account map; any read by tag 10 halts
SEED_MUL = 0x5BE3829     # mul rbx: rbx is the stack address foldhash mixes into the seed


class Fail(Exception):
    pass


def require(condition, label):
    if not condition:
        raise Fail(label)


class Env(B.Env):
    def __init__(self, image, patches=None):
        super().__init__(image, patches)
        rel = image.relative()
        for slot, target in GOT_HERE.items():
            require(rel.get(slot) == target, "relocation %#x -> %#x" % (slot, target))
            self.memory.statics[slot] = target
        self.m.real = B.REAL | REAL_HERE
        self.m.slots[OUTER_RESERVE] = lambda m: self.reserve_at(m, "outer", 20, B.hash_address)
        self.m.slots[INNER_RESERVE] = lambda m: self.reserve_at(m, "inner", 32, B.hash_word)
        code = lambda va, n: image.blob[image.offset(va):image.offset(va) + n]
        for va, raw in (FS_SELF, SHLD_CL, BSR_R9W, MOVMSKPS, PSUBQ):
            require(code(va, len(raw) // 2).hex() == raw, "local decode site bytes at %#x" % va)
        twin = bytes.fromhex(SHLD_CL[1].replace("0fa5", "0fad")) + bytes(16)
        row = X.decode(lambda at, n: twin[at - SHLD_CL[0]:at - SHLD_CL[0] + n], SHLD_CL[0])
        require(row.op == "shrd" and row.target is None and row.size == 4, "shld by cl decodes through its shrd twin")
        row.op = "shld"
        self.m.cache[SHLD_CL[0]] = row
        self.m.cache[MOVMSKPS[0]] = X.Insn(MOVMSKPS[0], 3, "local-movmskps", ("r", X.RAX), ("x", 1), 4)
        self.m.cache[PSUBQ[0]] = X.Insn(PSUBQ[0], 4, "local-psubq", ("x", 1), ("x", 0), 16)
        self.local = {"shld": 0, "bsr-zero": 0, "bsr": 0, "fs": 0, "movmskps": 0, "psubq": 0}
        shared_step = self.m.step

        def step(row):
            if row.op == "local-movmskps":
                self.local["movmskps"] += 1
                value = self.m.xmm[1]
                self.m.regs[X.RAX] = sum(((value >> (32 * i + 31)) & 1) << i for i in range(4))
                return row.next
            if row.op == "local-psubq":
                self.local["psubq"] += 1
                a, b = self.m.xmm[1], self.m.xmm[0]
                lanes = [((a >> s) - (b >> s)) & B.M64 for s in (0, 64)]
                self.m.xmm[1] = lanes[0] | lanes[1] << 64
                return row.next
            if row.va == BSR_R9W[0]:
                require(row.op == "bsr" and row.width == 2, "bsr r9w, dx")
                if self.m.regs[X.RDX] & 0xFFFF == 0:
                    self.local["bsr-zero"] += 1
                    self.m.zf = True
                    self.m.unsupported_flags.discard("zf")
                    self.m.unsupported_flags.update(("cf", "of", "sf", "pf"))
                    return row.next
                self.local["bsr"] += 1
            elif row.va == SHLD_CL[0]:
                self.local["shld"] += 1
            elif row.va == FS_SELF[0]:
                self.local["fs"] += 1
            elif row.va == SEED_MUL:
                self.stack_seen.append(self.m.regs[X.RBX])
            return shared_step(row)
        self.m.step = step
        self.fs_cell = None

    def reset(self):
        super().reset()
        cell = self.arena.alloc(0x10)
        if self.fs_cell is None:
            self.fs_cell = cell
            mem = ("m", None, None, 1, cell, False)
            self.m.cache[FS_SELF[0]] = X.Insn(FS_SELF[0], 12, "mov", ("r", X.RAX), mem, 8)
        require(cell == self.fs_cell, "fixed fs:[0] cell")
        self.memory.write(cell, 8, self.tls_base)
        self.ctx = None
        self.stack_seen = []

    def reserve_at(self, m, which, key_len, hasher):
        require((m.regs[X.RDI] == self.ctx) == (which == "outer"), "reserve receiver")
        self.reserve(m, 0x40, key_len, hasher)
        self.log[-1] = ("reserve", which)


def inner_table(env, bucket):
    """The inner map of the outer bucket at `bucket` (header +0x18, seed +0x38)."""
    return B.Table(env.memory, bucket + 0x18, 0x40, 32, B.hash_word, env.memory.read(bucket + 0x38, 8))


def decode_transient(env, ctx):
    """{address: {key: value}} of the nested images, validating every table."""
    out = {}
    for at, raw in B.Table(env.memory, ctx, 0x40, 20, B.hash_address, S_OUTER).entries():
        out[raw[:20]] = {r[:32]: r[32:64] for _, r in inner_table(env, at).entries()}
    return out


def regions(env, ctx):
    """Byte ranges of every table image and header reachable from `ctx`."""
    spans = [(ctx, 0x28)]
    for table in [B.Table(env.memory, ctx, 0x40, 20, B.hash_address, S_OUTER)] + \
            [inner_table(env, at) for at, _ in B.Table(env.memory, ctx, 0x40, 20, B.hash_address, S_OUTER).entries()]:
        ctrl, mask, _, _ = table.read()
        if ctrl != B.EMPTY_GROUP:
            spans.append((ctrl - (mask + 1) * 0x40, (mask + 1) * 0x41 + 16))
    return spans


def put_inner(env, rng, table, members, shape):
    if not members and shape == "singleton":
        table.empty_singleton()
        return
    buckets = {"dense": 32, "wide": 64}.get(shape) or B.buckets_for(len(members) + (0 if shape == "full" else rng.choice((0, 1, 3))))
    table.allocate(env.arena, buckets)
    for key, value in members:
        table.insert(key + B.word_bytes(value))
    if shape == "tombstone":
        table.tombstone(rng)


def put_outer(env, rng, pools, ctx, chosen, shape):
    outer = B.Table(env.memory, ctx, 0x40, 20, B.hash_address, S_OUTER)
    env.memory.write(ctx + 0x20, 8, S_OUTER)
    if not chosen and shape == "singleton":
        outer.empty_singleton()
        return {}
    outer.allocate(env.arena, 32 if shape == "dense" else B.buckets_for(len(chosen) + (0 if shape == "full" else rng.choice((0, 1, 3)))))
    keys = pools["keys"][:B.BASE_KEYS]
    members = {}
    for address in chosen:
        raw = bytearray(rng.getrandbits(8) for _ in range(0x40))
        raw[0:20] = address
        raw[0x18:0x38] = struct.pack("<4Q", B.EMPTY_GROUP, 0, 0, 0)
        raw[0x38:0x40] = S_INNER.to_bytes(8, "little")
        at = outer.insert(bytes(raw))
        kind = rng.random()
        if kind < 0.18:
            inner_shape = rng.choice(("dense", "dense", "wide"))
            pool = pools["keys"]
            n = {"dense": rng.choice((20, 24, 26, 27, 28)), "wide": rng.choice((33, 38, 42))}[inner_shape]
            chosen_keys = rng.sample(pool, n)
        else:
            inner_shape = rng.choice(("singleton", "roomy", "roomy", "full", "tombstone"))
            chosen_keys = rng.sample(keys, rng.choice((0, 1, 1, 2, 3, 5)))
        values = [(k, rng.choice(pools["words"])) for k in chosen_keys]
        put_inner(env, rng, inner_table(env, at), values, inner_shape)
        if inner_shape == "dense" and rng.random() < 0.6:
            inner_table(env, at).tombstone(rng)   # full groups holding DELETED (0x5be20e9)
        members[address] = chosen_keys
    if shape == "tombstone":
        outer.tombstone(rng)
    return members


def record(rng, address, key, old):
    raw = bytearray(rng.getrandbits(8) for _ in range(0x58))
    raw[0] = 10
    raw[1:21] = address
    raw[0x18:0x38] = key
    raw[0x38:0x58] = B.word_bytes(old)
    return bytes(raw)


def word_text(pools, raw):
    value = int.from_bytes(raw, "little")
    return "%d" % pools["words"].index(value) if value in pools["words"] else "x" + raw.hex()


def map_lines(pools, label, transient):
    lines = []
    for address in sorted(transient, key=lambda a: pools["addresses"].index(a)):
        inner = transient[address]
        slots = ",".join("%d=%s" % (pools["keys"].index(k), word_text(pools, inner[k]))
                         for k in sorted(inner, key=lambda k: pools["keys"].index(k))) or "-"
        lines.append("%s %d %s" % (label, pools["addresses"].index(address), slots))
    return lines


def erase_view(env, ctx, address, key):
    """Physical state of the inner table that holds `key` under `address`, or None."""
    for at, raw in B.Table(env.memory, ctx, 0x40, 20, B.hash_address, S_OUTER).entries():
        if raw[:20] != address:
            continue
        table = inner_table(env, at)
        ctrl, mask, growth, items = table.read()
        for slot_at, r in table.entries():
            if r[:32] == key:
                slot = (ctrl - slot_at) // 0x40 - 1
                return table, slot, (ctrl, mask, growth, items, env.memory.bytes_at(ctrl, mask + 17))
    return None


def run_cases(env, pools, count):
    rng = random.Random(0x5BE372B)
    addresses = pools["addresses"][:B.BASE_ADDRESSES]
    lines, outcomes = [], {}
    for case in range(count):
        env.reset()
        a = env.arena
        ctx = a.alloc(0x28)
        shape = "dense" if rng.random() < 0.05 else rng.choice(("singleton", "roomy", "roomy", "full", "tombstone"))
        if shape == "dense":
            target, chosen = B.adversarial(rng, pools["addresses"], 28 - rng.choice((0, 1, 2)), rng.random() < 0.6,
                                           B.hash_address, S_OUTER)
        else:
            chosen = rng.sample(addresses, rng.choice((0, 0, 1, 1, 2, 3, 5)))
            target = rng.choice(chosen) if chosen and rng.random() < 0.75 else rng.choice(addresses)
        members = put_outer(env, rng, pools, ctx, chosen, shape)
        present = members.get(target, [])
        key = rng.choice(present) if present and rng.random() < 0.65 else rng.choice(pools["keys"][:B.BASE_KEYS])
        old = 0 if rng.random() < 0.5 else rng.choice(pools["words"][1:])
        null = rng.random() < 0.05
        env.ctx = None if null else ctx
        flag = rng.choice((0, 1))
        entry = a.alloc(0x58)
        raw = record(rng, target, key, old)
        env.memory.put_bytes(entry, raw)
        before = decode_transient(env, ctx)
        view = erase_view(env, ctx, target, key) if old == 0 and not null else None
        spans_before = regions(env, ctx)
        snapshot = env.memory.bytes_at(X.HEAP_BASE, a.top - X.HEAP_BASE)
        tls = env.memory.read(env.tls_base - 0x578, 8)
        env.m.run(DISPATCH, {X.RDI: entry, X.RSI: ACCOUNTS, X.RDX: 0 if null else ctx, X.RCX: flag})
        after_bytes = env.memory.bytes_at(X.HEAP_BASE, a.top - X.HEAP_BASE)
        changed = {X.HEAP_BASE + i for i in range(len(snapshot)) if snapshot[i] != after_bytes[i]}
        allowed = set()
        if not null:
            for start, size in spans_before + regions(env, ctx):
                allowed.update(range(start, start + size))
            allowed.update(range(env.tls_base - 0x578, env.tls_base - 0x570))
        require(changed <= allowed, "tag 10 wrote outside the transient tables and the thread hash state")
        require(env.memory.bytes_at(entry, 0x58) == raw, "the record is unchanged")
        reserves = [e[1] for e in env.log if e[0] == "reserve"]
        after = decode_transient(env, ctx)
        new_tls = env.memory.read(env.tls_base - 0x578, 8)
        fresh = len(env.stack_seen)
        require(fresh <= 1, "at most one seed derivation")
        require(not fresh or (target not in before and target in after), "a seed is derived only for an inserted address")
        require(fresh or new_tls == tls, "the thread hash state changes only with a seed derivation")
        lines.append("case %d %d %d %s" % (case, 0 if null else 1, flag, raw.hex()))
        lines += map_lines(pools, "init", before)
        if view is not None:
            table, slot, (ctrl, mask, growth, items, controls) = view
            c2, m2, g2, i2 = table.read()
            lines.append("erase %d %d %d %d %s | %d %d %d %s" % (mask, slot, growth, items, controls.hex(), m2, g2, i2,
                                                               env.memory.bytes_at(c2, m2 + 17).hex()))
        if fresh:
            at = next(at for at, r in B.Table(env.memory, ctx, 0x40, 20, B.hash_address, S_OUTER).entries()
                      if r[:20] == target)
            lines.append("seed %016x %016x %016x %016x" % (env.stack_seen[0], tls, new_tls, env.memory.read(at + 0x38, 8)))
        lines += ["reserve " + r for r in reserves]
        lines += map_lines(pools, "final", after)
        lines.append("end")
        if null:
            kind = "null"
        elif old == 0:
            kind = "zero " + ("absent-address" if target not in before else "absent-key" if key not in before[target]
                              else "erase-%02x" % env.memory.read(view[2][0] + view[1], 1))
        else:
            kind = "restore " + ("new-address" if target not in before else "new-key" if key not in before[target]
                                 else "existing-key")
        outcomes[kind] = outcomes.get(kind, 0) + 1
        for r in reserves:
            outcomes["reserve " + r] = outcomes.get("reserve " + r, 0) + 1
        env.finish()
    return lines, outcomes


COUNTS = {"cases": 2400}


def build(patches=None, counts=COUNTS, image=None):
    env = Env(image or X.load_image(), patches)
    B.KECCAK = env.keccak_empty
    pools = B.pools()
    cases, outcomes = run_cases(env, pools, counts["cases"])
    head = ["# 0x5be3400 tag 10 (transient storage) undo: case n context flag record-hex | init/final address "
            "key=value | erase mask slot growth items controls | mask growth items controls | seed stack state "
            "state' inner-seed | reserve outer/inner",
            "# generated by research/work-items/RE-011-node115-undo-transient-arm/emulate.py from node #115",
            "# %s; executed #115 code, reserves stubbed" % X.SHA256]
    head += ["address %d %s" % (i, x.hex()) for i, x in enumerate(pools["addresses"])]
    head += ["key %d %s" % (i, k.hex()) for i, k in enumerate(pools["keys"])]
    head += ["word %d %s" % (i, B.word_bytes(w).hex()) for i, w in enumerate(pools["words"])]
    text = "\n".join(head + cases) + "\n"
    return {FILE: text}, {"outcomes": dict(sorted(outcomes.items())), "steps": env.m.steps,
                          "local_decodes": env.local, "coverage": coverage(env)}


def coverage(env):
    import capstone
    decoder = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    out = {}
    for va in sorted({DISPATCH} | REAL_HERE):
        start, end = env.image.exact_fde(va)
        rows = [r.address for r in decoder.disasm(env.image.blob[env.image.offset(start):env.image.offset(end)], start)]
        seen = env.m.seen.intersection(rows)
        out["%#x" % va] = "%d/%d" % (len(seen), len(rows))
    return out


# Code-byte controls: each patch must be recorded by the generator and change the vectors.
CONTROLS = [
    ("zero test requires dword lane 3 nonzero (0x5be3795 xor 0xf -> 0x7)", 0x5BE3795, "83f00f", "83f007"),
    ("outer lookup ignores the address tail (0x5be2505 pcmpeqb xmm5, xmm3 -> xmm5)", 0x5BE2505, "660f74eb", "660f74ed"),
    ("erase marks EMPTY below span 32 (0x5be124c cmp r8w, 0xf -> 0x1f)", 0x5BE124C, "664183f80f", "664183f81f"),
    ("restored value's high half from old +0x08 (0x5be37a6)", 0x5BE37A6, "f30f6f4f10", "f30f6f4f08"),
    ("seed multiplier ARBITRARY2 top byte 0xa4 -> 0xa5 (0x5be3836)", 0x5BE3836, "48b9d0319f29223809a4", "48b9d0319f29223809a5"),
]


def patched(image, label, va, old, new):
    old_b, new_b = bytes.fromhex(old), bytes.fromhex(new)
    require(image.blob[image.offset(va):image.offset(va) + len(old_b)] == old_b, "control anchor " + label)
    require(len(old_b) == len(new_b) and old_b != new_b, "control changes bytes in place " + label)
    return {va + i: b for i, b in enumerate(new_b)}


def build_control(image, control, counts=COUNTS):
    """Vectors of the patched code, or the generator check that rejected it."""
    try:
        return build(patched(image, *control), counts, image)[0], None
    except (Fail, B.Fail, X.Halt, X.EvidenceError, X.Panicked) as error:
        return None, "%s: %s" % (type(error).__name__, error)


def crate_test(cargo, vectors=None):
    """Run the crosscheck crate (optionally on other vectors); return (exit code, failed test names)."""
    env = dict(os.environ, CARGO_TARGET_DIR=str(WORK / "target"))
    env.pop("UNDO_TRANSIENT_VECTORS", None)
    if vectors is not None:
        env["UNDO_TRANSIENT_VECTORS"] = str(vectors)
    command = cargo + ["test", "--offline", "--locked", "--release", "--manifest-path", str(CRATE / "Cargo.toml")]
    process = subprocess.run(command, capture_output=True, text=True, env=env)
    failed = sorted({line.split()[1] for line in process.stdout.splitlines()
                     if line.startswith("test ") and line.endswith("FAILED")})
    return process.returncode, failed


def run_controls(cargo, base):
    """Every patch must be recorded by the generator (not rejected by one of
    its checks), change the vectors and fail the unchanged crate."""
    image = X.load_image()
    WORK.mkdir(parents=True, exist_ok=True)
    results = []
    for index, control in enumerate(CONTROLS):
        texts, error = build_control(image, control)
        require(error is None, "code-byte control rejected by the generator: %s (%s)" % (control[0], error))
        changed = sorted(name for name in texts if texts[name] != base[name])
        require(changed, "code-byte control survived: " + control[0])
        path = WORK / ("control-%d.txt" % index)
        path.write_text(texts[FILE])
        code, failed = crate_test(cargo, path)
        require(code != 0 and failed, "code-byte control passed the crate: " + control[0])
        results.append((control[0], changed, failed))
    return results


def main():
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--check", action="store_true", help="compare with the committed vectors and run the controls")
    parser.add_argument("--cargo", default="cargo +1.95.0", help="cargo command for the crosscheck crate")
    args = parser.parse_args()
    texts, stats = build()
    if args.check:
        cargo = args.cargo.split()
        for name, text in texts.items():
            require((VECTORS / name).read_text() == text, name + " equals the regenerated emulation")
        code, failed = crate_test(cargo)
        require(code == 0, "crosscheck crate fails on the committed vectors: %s" % failed)
        for label, changed, failed in run_controls(cargo, texts):
            print("control:", label, "->", ", ".join(changed), "; crate fails", ", ".join(failed))
        stats["controls"] = len(CONTROLS)
    else:
        VECTORS.mkdir(parents=True, exist_ok=True)
        for name, text in texts.items():
            (VECTORS / name).write_text(text)
    for name, text in texts.items():
        stats[name] = {"lines": text.count("\n"), "sha256": hashlib.sha256(text.encode()).hexdigest()}
    for key in sorted(stats):
        print(key, stats[key])


if __name__ == "__main__":
    try:
        main()
    except (Fail, B.Fail) as error:
        print("emulate: " + str(error), file=sys.stderr)
        sys.exit(1)
