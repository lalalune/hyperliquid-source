#!/usr/bin/env python3
"""RE-010 #3914: node #115 nonce-ring vectors from the original bytes, for src/l1-shared.

The admission check 0x4228080 and its wrapper 0x4228310 (with the real special-address tests,
ring search, evict fold, pending-container searches, VecDeque insertion and grow fix-up) are run
from the pinned ELF bytes by the offline x86-64 interpreter of tools/action_wire_nonce_admission_115.py.
The binary is never executed. The outputs become vectors for the independently authored Rust
model l1_shared::nonce_set (tests/nonce_ring_target_vectors.rs).

    python3 verify.py            re-derive both vector files from the ELF, compare, run controls
    python3 verify.py --write    rewrite check.tsv, sequences.tsv, addresses.tsv
    python3 verify.py --rust     also run the Rust test, then four corrupted-vector controls
"""
import datetime
import hashlib
import json
import multiprocessing
import os
import pathlib
import random
import shutil
import subprocess
import sys
import tempfile

HERE = pathlib.Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.path.insert(0, str(ROOT / "tools"))
import action_wire_nonce_admission_115 as m  # noqa: E402

TARGET = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
M32, M64 = (1 << 32) - 1, (1 << 64) - 1
SEED = 3914
CHECK_CASES = 2000
SENTINEL = m.SENTINEL_OUT
EPOCH = datetime.date(1970, 1, 1)
CHECK_HEADER = ("id\tyear\tordinal\tflags\tsecs\tnanos\tfa\tfb\tbase\tstep\tlen\tcap\thead\tnonce"
                "\tpkind\tpcap\tphead\tkeys\ttag\tw1\tw2")
SEQ_HEADER = "kind\tseq\tstep\ta\tb\tc\td\te\tf\tg\th\ti\tj\tk"

# (address, original byte, patched byte, description); every byte is checked before patching.
PATCHES = [
    (0x42280A5, 0x64, 0x65, "check: ring window 100 -> 101"),
    (0x422809F, 0x90, 0x91, "check: ring window 400 -> 401"),
    (0x42281AA, 0x00, 0x01, "check: upper bound 86,400,000 -> 86,400,001"),
    (0x42281B1, 0x40, 0x41, "check: tight upper bound 86,280,000 -> 86,280,001"),
    (0x42281DA, 0x00, 0x01, "check: lower bound 172,800,000 -> 172,800,001"),
    (0x42281D5, 0x40, 0x41, "check: tight lower bound 172,680,000 -> 172,680,001"),
    (0x422843F, 0x64, 0x65, "wrapper: trim window 100 -> 101"),
    (0x422843A, 0x90, 0x91, "wrapper: trim window 400 -> 401"),
    (0x42283F7, 0x00, 0x01, "wrapper: second flag byte 0 -> 1"),
    (0x4228340, 0x01, 0x00, "wrapper: set-a/set-b hit no longer selects 400"),
    (0x42283D1, 0x94, 0x95, "wrapper: third inline compare sete -> setne"),
]


def require(test, message):
    if not test:
        raise SystemExit("verify failed: " + message)


def ring_values(base, step, length):
    """Strictly ascending: consecutive differences are step + j(i+1) - j(i) >= 1 with 0 <= j < step."""
    return [base + i * step + (i * 7919) % step for i in range(length)]


def fnv64(values):
    h = 0xCBF29CE484222325
    for v in values:
        for b in v.to_bytes(8, "little"):
            h = ((h ^ b) * 0x100000001B3) & M64
    return h


def pack(year, ordinal, flags):
    return ((year << 13) | (ordinal << 4) | flags) & M32


def h64(v):
    return "%016x" % v


def keys_text(keys):
    return ",".join("%x" % k for k in keys) if keys else "-"


# ------------------------------------------------------------------ check level (0x4228080)

def check_cases(seed=SEED, count=CHECK_CASES):
    rnd = random.Random(seed)
    for n in range(count):
        mode = n % 8
        if mode == 0:
            year = rnd.randint(-900, 3000)
        elif mode == 1:
            year = rnd.choice([0, 1, -1, 400, -400, 401, -399, 1969, 1970, 2000, 2100, 2400, 1900, 1600, 262143, -262144])
        else:
            year = rnd.randint(1970, 2100)
        ordinal = rnd.choice([1, 59, 60, 365, 366, rnd.randint(1, 366)])
        flags = rnd.randrange(16)
        secs = rnd.choice([0, 86399, rnd.randint(0, 86399)])
        nanos = rnd.choice([0, 999_999_999, 1_000_000, 999_999, 1_999_999_999, rnd.randint(0, 999_999_999)])
        fa, fb = rnd.randrange(2), rnd.randrange(2)
        date = pack(year, ordinal, flags)
        now = m.clock_ms(date, secs, nanos, m.DEFAULT)  # placement only, never an expected value
        limit = 400 if fa else 100
        length = rnd.choice([0, 1, 2, 99, 100, 101, limit - 1, limit, limit, limit + 1, rnd.randint(0, limit + 40)])
        step = rnd.choice([1, 1, 2, 3, 1000, rnd.randint(1, 5000)])
        shape = rnd.randint(0, 11)
        if shape == 0:
            base = now + 10 ** 9
        elif shape == 1:
            base = rnd.randint(1, 10 ** 6)
        elif shape == 2:
            base = M64 - (length + 2) * step - rnd.randint(0, 1000)
        else:
            base = max(now + rnd.randint(-100000, 100000) - length * step, 0)
        ring = ring_values(base, step, length)
        cap = max(length, 1) + rnd.choice([0, 0, 1, 3, 17])
        head = rnd.randrange(cap) if rnd.random() < 0.6 else rnd.choice([0, cap - 1, max(cap - 2, 0), max(cap - 6, 0)])
        pick = rnd.randint(0, 11)
        if pick == 0 and ring:
            nonce = rnd.choice(ring)
        elif pick == 1:
            nonce = now + (86_280_000 if fb else 86_400_000) + rnd.choice([-1, 0, 1])
        elif pick == 2:
            nonce = max(now - (172_680_000 if fb else 172_800_000) + rnd.choice([-1, 0, 1]), 0)
        elif pick in (3, 4) and len(ring) >= limit:
            nonce = ring[len(ring) - limit] + rnd.choice([-1, 0, 1])
        elif pick == 5:
            nonce = rnd.choice([0, 1, M64, M64 - 1, 1 << 63])
        elif pick == 6 and ring:
            nonce = rnd.choice(ring) + 1
        else:
            nonce = max(now + rnd.randint(-200000, 200000), 0)
        nonce &= M64
        kind = rnd.choice(["none", "none", "ring", "ring", "tree", "tree", "empty-ring", "empty-tree"])
        sec = None
        if kind in ("empty-ring", "empty-tree"):
            sec = ("ring", [], rnd.choice([1, 4]), 0) if kind == "empty-ring" else ("tree", [])
        elif kind != "none":
            evict = max(len(ring) + 1 - limit, 1)
            pool = set()
            for _ in range(rnd.choice([1, 2, 5, 12, 30])):
                roll = rnd.random()
                if ring and roll < 0.4:
                    pool.add(ring[rnd.randrange(min(evict + 2, len(ring)))])
                elif ring and roll < 0.6:
                    pool.add(rnd.choice(ring))
                else:
                    pool.add(rnd.randint(1, 1 << 45))
            keys = sorted(pool)
            if kind == "tree":
                sec = ("tree", keys)
            else:
                cap2 = max(len(keys) + rnd.choice([0, 1, 5]), 1)
                sec = ("ring", keys, cap2, rnd.randrange(cap2))
        yield dict(year=year, ordinal=ordinal, flags=flags, secs=secs, nanos=nanos, fa=fa, fb=fb, base=base,
                   step=step, length=length, cap=cap, head=head, nonce=nonce, sec=sec, ring=ring, date=date)


def check_rows(machine, seed=SEED, count=CHECK_CASES):
    yield CHECK_HEADER
    for n, c in enumerate(check_cases(seed, count)):
        case = (c["ring"], c["cap"], c["head"], c["nonce"], c["sec"], c["date"], c["secs"], c["nanos"], c["fa"], c["fb"])
        tag, w1, w2, _ = m.run_case(machine, case)
        sec = c["sec"]
        if sec is None:
            pk = ("none", "-", "-", "-")
        elif sec[0] == "ring":
            pk = ("ring", str(sec[2]), str(sec[3]), keys_text(sec[1]))
        else:
            pk = ("tree", "-", "-", keys_text(sec[1]))
        yield "\t".join([str(n), str(c["year"]), str(c["ordinal"]), str(c["flags"]), str(c["secs"]), str(c["nanos"]),
                         str(c["fa"]), str(c["fb"]), "%x" % c["base"], "%x" % c["step"], str(c["length"]), str(c["cap"]),
                         str(c["head"]), "%x" % c["nonce"], *pk, "%x" % tag, h64(w1), h64(w2)])


# ------------------------------------------------------------------ addresses and persistent sequences (0x4228310)

def address_table(image):
    set_a = [c for c in m.constants_of(image, m.SPEC_A) if c]
    set_b = [c for c in m.constants_of(image, m.SPEC_B) if c]
    inline = m.constants_of(image, m.WRAP)
    require(len(set_a) == 8 and len(set_b) == 8 and len(inline) == 3 and all(inline), "19 special addresses")
    rows = [(a, "set-a 0x421a520") for a in set_a] + [(a, "set-b 0x421a3c0") for a in set_b]
    rows += [(a, "inline 0x4228310") for a in inline]
    rng = random.Random(SEED)
    rows += [(bytes(20), "normal"), (bytes([0xFF]) * 20, "normal"), (bytes([0x42]) * 20, "normal"),
             (bytes(rng.randrange(256) for _ in range(20)), "normal")]
    for k in range(19):
        for pos in (0, 15, 16, 19):
            near = bytearray(rows[k][0])
            near[pos] ^= 1
            rows.append((bytes(near), "near-miss of %d at byte %d" % (k, pos)))
    require(len(set(a for a, _ in rows)) == len(rows), "distinct addresses")
    return rows


SPECIALS = range(0, 19)
NORMALS = range(19, 23)
NEAR = range(23, 23 + 76)
# (signer pattern, initial ring length, steps)
SEQUENCES = [
    ("normal", 0, 170), ("normal", 0, 170), ("normal", 97, 120), ("normal", 140, 80),
    ("special", 393, 140), ("special", 0, 110), ("special", 405, 60),
    ("mixed", 405, 150), ("mixed", 120, 150), ("mixed", 0, 150),
    ("near", 98, 130), ("near", 396, 90),
    ("replay", 0, 160), ("replay", 99, 140), ("replay", 398, 120),
    ("clock", 0, 150), ("clock", 100, 150),
    ("restart", 0, 170), ("restart", 395, 150), ("restart", 101, 150),
]


def clock_words(now, rnd):
    days, rem = divmod(now, 86_400_000)
    day = EPOCH + datetime.timedelta(days=days)
    secs, ms = divmod(rem, 1000)
    nanos = ms * 1_000_000 + rnd.randrange(1_000_000)
    if rnd.random() < 0.01:
        nanos += 1_000_000_000  # leap-second representation
    return pack(day.year, day.timetuple().tm_yday, rnd.randrange(16)), secs, nanos


def machine_now(date, secs, nanos):
    return m.clock_ms(date, secs, nanos, m.DEFAULT)


def prepare_wrap(machine):
    def memmove(cpu):
        cpu.memory.copy(cpu.regs[m.RDI], cpu.regs[m.RSI], cpu.regs[m.RDX])
        cpu.regs[m.RAX] = cpu.regs[m.RDI]
        cpu.keep_rdx = False

    m.install_grow(machine)
    machine.memory.statics[m.GOT_MEMMOVE] = m.FAKE_MEMMOVE
    machine.memory.statics[m.GOT_A] = m.SPEC_A
    machine.memory.statics[m.GOT_B] = m.SPEC_B
    machine.slots[m.FAKE_MEMMOVE] = memmove
    machine.real = frozenset([m.SEARCH, m.FOLD, 0x4555F40, 0x35BD8A0, m.ENTRY, m.SPEC_A, m.SPEC_B, m.INSERT, m.GROW_FIX])


def layout(machine, ring, cap, head):
    mem = machine.memory
    mem.reset(0xA000)
    mem.write(m.SET, 8, cap)
    mem.write(m.SET + 8, 8, m.BUF)
    mem.write(m.SET + 0x10, 8, head)
    mem.write(m.SET + 0x18, 8, len(ring))
    for i, v in enumerate(ring):
        mem.write(m.BUF + ((head + i) % cap) * 8, 8, v)


def logical(machine):
    mem = machine.memory
    cap, head, length = mem.read(m.SET, 8), mem.read(m.SET + 0x10, 8), mem.read(m.SET + 0x18, 8)
    require(cap < 1100 and length <= cap, "ring geometry stays inside the buffer region")
    return [mem.read(m.BUF + ((head + i) % cap) * 8, 8) for i in range(length)]


def wrap_step(machine, addr, nonce, date, secs, nanos):
    mem = machine.memory
    mem.put_bytes(m.ADDR_AT, addr)
    mem.write(m.TIME_AT, 4, date)
    mem.write(m.TIME_AT + 4, 4, secs)
    mem.write(m.TIME_AT + 8, 4, nanos)
    for k in range(14):
        mem.write(m.WOUT + 8 * k, 8, SENTINEL)
    machine.run(m.WRAP, {m.RDI: m.WOUT, m.RSI: m.SET, m.RDX: m.TIME_AT, m.RCX: m.ADDR_AT, m.R8: nonce, m.R9: 0})
    return mem.read(m.WOUT, 2), mem.read(m.WOUT + 8, 8), mem.read(m.WOUT + 16, 8)


def pick_signer(rnd, pattern, step):
    if pattern == "normal":
        return rnd.choice(NORMALS)
    if pattern == "special":
        return rnd.choice(SPECIALS)
    if pattern == "near":
        return rnd.choice(NEAR)
    if pattern == "mixed":
        return rnd.choice(SPECIALS) if (step // 7) % 2 == 0 else rnd.choice([*NORMALS, *NEAR])
    return rnd.choice([*SPECIALS, *NORMALS, *NEAR]) if rnd.random() < 0.3 else NORMALS[0]


def sequence_rows(machine, image, seed=SEED):
    table = address_table(image)
    yield SEQ_HEADER
    rnd = random.Random(seed + 1)
    for s, (pattern, init_len, steps) in enumerate(SEQUENCES):
        now = rnd.randint(1_600_000_000_000, 1_800_000_000_000)
        step_size = rnd.choice([1, 3, 1000, rnd.randint(1, 5000)])
        base = max(now - 1000 - init_len * step_size, 0)
        ring = ring_values(base, step_size, init_len)
        cap = init_len + rnd.choice([0, 0, 1, 7]) if init_len else rnd.choice([0, 4])
        head = rnd.randrange(cap) if cap else 0
        layout(machine, ring, cap, head)
        yield "\t".join(["S", str(s), "-", "%x" % base, "%x" % step_size, str(init_len), str(cap), str(head), pattern,
                         *["-"] * 5])
        admitted = list(ring)
        for t in range(steps):
            if pattern == "restart" and t % 37 == 36:
                ring = logical(machine)
                cap = len(ring) + rnd.choice([0, 0, 1, 9])
                head = rnd.randrange(cap) if cap else 0
                layout(machine, ring, cap, head)
                yield "\t".join(["R", str(s), str(t), str(cap), str(head), *["-"] * 9])
            jump = rnd.random()
            if pattern == "clock" and jump < 0.15:
                now += rnd.choice([86_400_000, 172_800_001, 3 * 86_400_000])
            elif pattern == "clock" and jump < 0.25:
                now = max(now - rnd.randint(1, 10 ** 8), 0)
            else:
                now += rnd.choice([0, 1, rnd.randint(1, 1000), rnd.randint(1, 600_000)])
            date, secs, nanos = clock_words(now, rnd)
            exact = machine_now(date, secs, nanos)
            signer = pick_signer(rnd, pattern, t)
            current = logical(machine)
            limit = 400 if signer in SPECIALS else 100
            roll = rnd.random()
            if pattern == "replay" and roll < 0.35 and admitted:
                nonce = rnd.choice(admitted)
            elif roll < 0.45:
                nonce = exact + rnd.randint(-3000, 3000)
            elif roll < 0.55 and len(current) >= limit:
                nonce = current[len(current) - limit] + rnd.choice([-1, 0, 1])
            elif roll < 0.62:
                nonce = exact + 86_400_000 + rnd.choice([-1, 0, 1])
            elif roll < 0.69:
                nonce = max(exact - 172_800_000 + rnd.choice([-1, 0, 1]), 0)
            elif roll < 0.75 and current:
                nonce = rnd.choice(current) + rnd.choice([0, 1])
            elif roll < 0.78:
                nonce = rnd.choice([0, M64])
            else:
                nonce = max(exact + rnd.randint(-200_000, 200_000), 0)
            tag, w1, w2 = wrap_step(machine, table[signer][0], nonce, date, secs, nanos)
            after = logical(machine)
            if tag == 0x1A2:
                admitted.append(nonce)
            yield "\t".join(["A", str(s), str(t), str(signer), "%x" % nonce, "%x" % date, str(secs), str(nanos),
                             "%x" % tag, h64(w1), h64(w2), str(len(after)),
                             "%x/%x" % (after[0], after[-1]) if after else "-", h64(fnv64(after))])


def address_rows(image):
    yield "index\taddress\tsource"
    for i, (addr, source) in enumerate(address_table(image)):
        yield "%d\t%s\t%s" % (i, addr.hex(), source)


# ------------------------------------------------------------------ reference census

SLOT = 0x64E7EF0
CENSUS = (m.ENTRY, m.WRAP, SLOT)


def reference_census(image):
    """Every .text rel32 / RIP-relative operand that resolves to the check, the wrapper or the wrapper slot,
    and every .rela.dyn record whose addend is the check or the wrapper (PIE: data code pointers need one)."""
    import capstone
    import numpy as np

    base, text = image.text_bytes()
    buf = np.frombuffer(text, dtype=np.uint8)
    n = len(buf) - 4
    disp = (buf[:n].astype(np.int64) | buf[1:n + 1].astype(np.int64) << 8 | buf[2:n + 2].astype(np.int64) << 16
            | buf[3:n + 3].astype(np.int64) << 24)
    disp = np.where(disp >= 1 << 31, disp - (1 << 32), disp)
    pos = np.arange(n, dtype=np.int64) + base
    cs = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    out = {}
    for target in CENSUS:
        found = set()
        for tail in (0, 1, 2, 4):  # immediate bytes that may follow the displacement
            for p in np.nonzero(pos + 4 + tail + disp == target)[0]:
                at = int(p) + base
                for back in range(1, 10):
                    start = at - back
                    ins = next(cs.disasm(text[start - base:start - base + 16], start), None)
                    if ins is None or not (start < at and at + 4 <= start + ins.size):
                        continue
                    if ins.mnemonic in ("call", "jmp") and ins.op_str.startswith("0x"):
                        ref = int(ins.op_str, 16)
                    elif "rip" in ins.op_str:
                        ref = start + ins.size + int(disp[int(p)])
                    else:
                        continue
                    if ref == target:
                        found.add((start, ins.size, (ins.mnemonic + " " + ins.op_str).strip()))
        out["%#x" % target] = [dict(site="%#x" % s, size=z, insn=t) for s, z, t in sorted(found)]
    relocs = [dict(slot="%#x" % slot, type=kind, addend="%#x" % add)
              for slot, kind, add, _ in image.relocations() if add in (m.ENTRY, m.WRAP)]
    require(out["%#x" % m.ENTRY] == [dict(site="0x422840a", size=5, insn="call 0x4228080")], "check callers")
    require(out["%#x" % m.WRAP] == [], "no code reference to the wrapper itself")
    require(relocs == [dict(slot="%#x" % SLOT, type=8, addend="%#x" % m.WRAP)], "wrapper relocations")
    sites = []
    for row in out["%#x" % SLOT]:
        site = int(row["site"], 16)
        require(row["insn"].startswith("call qword ptr [rip"), "slot use is a call")
        before = bytes(image.blob[image.offset(site - 3):image.offset(site)])
        require(before == b"\x45\x31\xc9", "xor r9d, r9d before %#x" % site)  # null pending container
        start, end = image.fde(site)
        sites.append(dict(site=row["site"], fde="%#x..%#x" % (start, end), pending_argument="xor r9d, r9d"))
    require(len(sites) == 5, "five slot callers")
    flag_b = bytes(image.blob[image.offset(0x42283F3):image.offset(0x42283F8)])
    require(flag_b == b"\xc6\x44\x24\x2d\x00", "wrapper stores flag_b = 0 at 0x42283f3")
    return dict(references=out, relocations=relocs, slot_callers=sites,
                wrapper_flag_b_store="0x42283f3 movb $0x0, 0x2d(%rsp)")


def census_controls(image):
    """The census must reject a copy of the ELF with a non-null pending argument or a retargeted call."""
    import struct

    cases = [
        ("pending argument becomes r12 at 0x5484bdd (mov r9, r12)", [(0x5484BDD, b"\x4d\x89\xe1")]),
        ("call at 0x422840a retargeted from the check to the wrapper",
         [(0x422840A, b"\xe8" + struct.pack("<i", m.WRAP - (0x422840A + 5)))]),
    ]
    results = []
    for what, edits in cases:
        blob = bytearray(image.blob)
        for va, data in edits:
            at = image.offset(va)
            blob[at:at + len(data)] = data
        try:
            reference_census(m.Image(bytes(blob)))
            rejected = False
        except SystemExit:
            rejected = True
        require(rejected, "census control not rejected: " + what)
        results.append(dict(what=what, rejected=rejected))
    return results


# ------------------------------------------------------------------ verification and controls

def texts(machine, image):
    prepare_wrap(machine)
    seq = "\n".join(sequence_rows(machine, image)) + "\n"
    machine.real = frozenset()
    chk = "\n".join(check_rows(machine)) + "\n"
    return chk, seq


def differing(new, old):
    a, b = new.splitlines(), old.splitlines()
    require(len(a) == len(b), "row count changed under a patch")
    return sum(x != y for x, y in zip(a, b))


def control(args):
    va, before, after, _ = args
    image = m.load_image(expected=TARGET)
    machine = m.Machine(image, patches={va: after})
    try:
        chk, seq = texts(machine, image)
    except (m.Halt, m.EvidenceError) as err:
        return va, "halt: %s" % err, None
    return va, differing(chk, (HERE / "check.tsv").read_text()), differing(seq, (HERE / "sequences.tsv").read_text())


def summarize(chk, seq):
    tags = {}
    for row in chk.splitlines()[1:]:
        f = row.split("\t")
        key = "check %s pending=%s" % (f[18], f[14])
        tags[key] = tags.get(key, 0) + 1
    steps = trims = restarts = 0
    for row in seq.splitlines()[1:]:
        f = row.split("\t")
        if f[0] == "R":
            restarts += 1
        if f[0] != "A":
            continue
        steps += 1
        key = "wrapper %s" % f[8]
        tags[key] = tags.get(key, 0) + 1
    return dict(tags=dict(sorted(tags.items())), sequence_steps=steps, restarts=restarts)


def rust(env_dir=None):
    env = dict(os.environ)
    if env_dir:
        env["L1_SHARED_NONCE_VECTORS"] = str(env_dir)
    env.setdefault("CARGO_TARGET_DIR", str(ROOT / "work" / "target" / "l1-shared"))
    cmd = ["cargo", "test", "--offline", "--locked", "--manifest-path", str(ROOT / "src/l1-shared/Cargo.toml"),
           "--test", "nonce_ring_target_vectors"]
    return subprocess.run(cmd, env=env, capture_output=True, text=True).returncode


def flip(field):
    return field[:-1] + "%x" % (int(field[-1], 16) ^ 1)


# (file, row selector, column, description); each corrupts one compared field of the first selected row.
CORRUPTIONS = [
    ("check.tsv", lambda f: f[18] == "1a2", 20, "check success insertion position"),
    ("check.tsv", lambda f: f[18] == "cb", 18, "check rejection tag"),
    ("check.tsv", lambda f: f[18] == "cc", 20, "check upper bound word"),
    ("sequences.tsv", lambda f: f[0] == "A" and f[8] == "1a2" and f[11] != "0", 13, "sequence ring digest"),
    ("sequences.tsv", lambda f: f[0] == "A" and f[8] == "cd", 8, "sequence rejection tag"),
    ("sequences.tsv", lambda f: f[0] == "A" and f[8] == "1a2", 11, "sequence ring length"),
]


def corrupt(name, select, column):
    tmp = pathlib.Path(tempfile.mkdtemp(prefix="nonce-vectors-", dir=ROOT / "work"))
    for f in ("check.tsv", "sequences.tsv", "addresses.tsv"):
        shutil.copy(HERE / f, tmp / f)
    lines = (tmp / name).read_text().splitlines()
    index = next(i for i, line in enumerate(lines) if i and select(line.split("\t")))
    fields = lines[index].split("\t")
    fields[column] = flip(fields[column]) if column != 11 else str(int(fields[column]) + 1)
    lines[index] = "\t".join(fields)
    (tmp / name).write_text("\n".join(lines) + "\n")
    return tmp, index


def main():
    image = m.load_image(expected=TARGET)
    require(hashlib.sha256(image.blob).hexdigest() == TARGET, "target digest")
    for va in (m.ENTRY, m.WRAP, m.SPEC_A, m.SPEC_B, m.INSERT, m.GROW_FIX, m.SEARCH, m.FOLD, 0x4555F40, 0x35BD8A0):
        image.exact_fde(va)
    for va, before, _, what in PATCHES:
        require(image.blob[image.offset(va)] == before, "patch site %#x (%s)" % (va, what))
    machine = m.Machine(image)
    chk, seq = texts(machine, image)
    adr = "\n".join(address_rows(image)) + "\n"
    if "--write" in sys.argv:
        (HERE / "check.tsv").write_text(chk)
        (HERE / "sequences.tsv").write_text(seq)
        (HERE / "addresses.tsv").write_text(adr)
    for name, text in (("check.tsv", chk), ("sequences.tsv", seq), ("addresses.tsv", adr)):
        require((HERE / name).read_text() == text, name + " differs from the re-derived vectors")
    result = dict(target=TARGET, check_rows=len(chk.splitlines()) - 1, sequence_rows=len(seq.splitlines()) - 1,
                  address_rows=len(adr.splitlines()) - 1, reachability=reference_census(image),
                  census_controls=census_controls(image), **summarize(chk, seq))
    with multiprocessing.Pool(min(len(PATCHES), os.cpu_count() or 1)) as pool:
        outcomes = pool.map(control, PATCHES)
    controls = []
    for (va, before, after, what), (_, dchk, dseq) in zip(PATCHES, outcomes):
        detected = isinstance(dchk, str) or (dchk or 0) + (dseq or 0) > 0
        controls.append(dict(va="%#x" % va, bytes="%02x->%02x" % (before, after), what=what,
                             check_rows_changed=dchk, sequence_rows_changed=dseq, detected=detected))
        require(detected, "patch control not detected: " + what)
    result["patch_controls"] = controls
    if "--rust" in sys.argv:
        require(rust() == 0, "Rust vector test fails on the committed vectors")
        rust_controls = []
        for name, select, column, what in CORRUPTIONS:
            tmp, index = corrupt(name, select, column)
            code = rust(tmp)
            shutil.rmtree(tmp)
            rust_controls.append(dict(file=name, line=index, column=column, what=what, rust_test_exit=code))
            require(code != 0, "corrupted %s line %d (%s) not rejected by the Rust test" % (name, index, what))
        result["rust_corruption_controls"] = rust_controls
    text = json.dumps(result, indent=1, sort_keys=True) + "\n"
    if "--write" in sys.argv:
        (HERE / "verification.json").write_text(text)
    else:
        kept = json.loads((HERE / "verification.json").read_text())
        for key, value in result.items():
            require(kept.get(key) == value, "verification.json field %s differs" % key)
    print(text, end="")


if __name__ == "__main__":
    main()
