#!/usr/bin/env python3
"""RE-011 #3918: run the three CoreWriter user checks of node #115 0x38bf120 as real code.

Round 1 (RE-011-i3918-corewriter-parser-emulation) stubbed the checks at 0x38c01ea, 0x38c0205 and 0x38c023e.
Here the parser runs with real maps behind ctx+0x40, ctx+0x38 and ctx+0x28, and the checks
0x3bf1e20 (with 0x4554610), 0x46dc450 and 0x3cb1c20 (with 0x4553090), the built-action drop 0x38f74f0 run as real
code. Stubbed as in round 1: the allocator, libc memcpy/memset/memcmp, the Bytes vtable drop, std_detect and
jemalloc realloc; also the lazy accessor 0x1560a40 (GOT 0x64e0b20), whose two return registers 0x38c02c6 discards. The binary is never executed.

    python3 -B gate.py            # interpret every case and compare with gate.tsv
    python3 -B gate.py --write    # regenerate gate.tsv
"""
import argparse
import importlib.util
import struct
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.path.insert(0, str(ROOT / "tools"))
import x86_115 as X  # noqa: E402
from x86_115 import RAX, RCX, RDI, RDX, RSI, R8, Halt, load_image  # noqa: E402

spec = importlib.util.spec_from_file_location(
    "r1", ROOT / "research/work-items/RE-011-i3918-corewriter-parser-emulation/emulate.py")
R1 = importlib.util.module_from_spec(spec)
spec.loader.exec_module(R1)

MEMCMP_SLOT = 0x64DFB50
IMPORTS = {**R1.IMPORTS, MEMCMP_SLOT: "memcmp"}
NICHE = 0x8000000000000000
CHECKS = (0x3BF1E20, 0x46DC450, 0x3CB1C20)
DROP = 0x38F74F0
HEAP = R1.HEAP_BASE
MSIG, UST, VLT, MSIG_NODE, VLT_NODE, UST_ROWS = (HEAP + 0x40000 + i * 0x2000 for i in range(6))
UST_TABLE = HEAP + 0x40000 + 6 * 0x2000
USER = b"\x77" * 20

spec = importlib.util.spec_from_file_location("hashed", HERE / "hashed.py")
H = importlib.util.module_from_spec(spec)
spec.loader.exec_module(H)


def u64(v):
    return struct.pack("<Q", v & 0xFFFFFFFFFFFFFFFF)


def put_tracker(mem, keys, form):
    """exchange.multi_sig_tracker (+0x4018), searched by 0x3bf1e20."""
    keys = sorted(keys)
    if form == "deque":
        rows = b"".join(k + bytes(0x38 - 20) for k in keys) or bytes(0x38)
        mem.put_bytes(MSIG_NODE, rows)
        mem.put_bytes(MSIG, u64(max(len(keys), 1)) + u64(MSIG_NODE) + u64(0) + u64(len(keys)))
        return
    if not keys:
        mem.put_bytes(MSIG, u64(NICHE) + u64(0) + u64(0) + u64(0))
        return
    node = bytearray(0x248)
    for i, k in enumerate(keys):
        node[0x168 + 20 * i:0x168 + 20 * i + 20] = k
    node[0x246:0x248] = struct.pack("<H", len(keys))
    mem.put_bytes(MSIG_NODE, bytes(node))
    mem.put_bytes(MSIG, u64(NICHE) + u64(MSIG_NODE) + u64(0) + u64(len(keys)))


def put_vaults(mem, keys, form):
    """exchange.locus.vlt (+0xa18), searched by 0x3cb1c20."""
    keys = sorted(keys)
    if form == "deque":
        rows = b"".join(k + bytes(0xD0 - 20) for k in keys) or bytes(0xD0)
        mem.put_bytes(VLT_NODE, rows)
        mem.put_bytes(VLT, u64(max(len(keys), 1)) + u64(VLT_NODE) + u64(0) + u64(len(keys)))
        return
    if not keys:
        mem.put_bytes(VLT, u64(NICHE) + u64(0) + u64(0) + u64(0))
        return
    node = bytearray(0x8D0)
    for i, k in enumerate(keys):
        node[0x7F0 + 20 * i:0x7F0 + 20 * i + 20] = k
    node[0x8CE:0x8D0] = struct.pack("<H", len(keys))
    mem.put_bytes(VLT_NODE, bytes(node))
    mem.put_bytes(VLT, u64(NICHE) + u64(VLT_NODE) + u64(0) + u64(len(keys)))


def put_users(mem, keys):
    """exchange.locus.ust (+0x968), searched by 0x46dc450. Two or more entries take the hashed path (0x4717440,
    0x3ed26e0), built as an index map by hashed.py; hashed.py runs that path on its own for 337 lookups."""
    if len(keys) >= 2:
        table = H.Table(1, 2, 8)
        for k in keys:
            table.insert(k)
        table.place(mem, at=(UST, UST_ROWS, UST_TABLE))
        return
    row = bytearray(0x60)
    if keys:
        row[0x48:0x5C] = keys[0]
    mem.put_bytes(UST_ROWS, bytes(row))
    mem.put_bytes(UST, u64(0) + u64(UST_ROWS) + u64(len(keys)) + bytes(0x48))


def run_case(image, raw, *, tracker=(), users=(USER,), vaults=(), tracker_form="btree", vault_form="btree",
             patches=None):
    m = R1.Run(image, patches)
    m.real = m.real | set(CHECKS) | {0x4554610, 0x4553090, DROP}
    mem = m.memory
    mem.reset()
    for i, slot in enumerate(IMPORTS):
        mem.statics[slot] = R1.MARK + 0x10 * i
    ev = m.events
    sizes = {}

    def alloc(mm):
        size = mm.regs[RDI]
        mm.regs[RAX] = m.bump(size)
        sizes[mm.regs[RAX]] = size

    def realloc(mm):
        old, size = mm.regs[RDI], mm.regs[RSI]
        new = m.bump(size)
        mem.copy(new, old, min(size, sizes.get(old, 0)))
        sizes[new] = size
        mm.regs[RAX] = new

    def detect(mm):
        mm.regs[RAX] = 0
        mm.regs[RDX] = 0
        mm.keep_rdx = True

    def dealloc(mm):
        ev.append("dealloc")

    def memcpy(mm):
        mem.copy(mm.regs[RDI], mm.regs[RSI], mm.regs[RDX])
        mm.regs[RAX] = mm.regs[RDI]

    def memset(mm):
        mem.put_bytes(mm.regs[RDI], bytes([mm.regs[RSI] & 0xFF]) * mm.regs[RDX])
        mm.regs[RAX] = mm.regs[RDI]

    def memcmp(mm):
        a = mem.bytes_at(mm.regs[RDI], mm.regs[RDX])
        b = mem.bytes_at(mm.regs[RSI], mm.regs[RDX])
        mm.regs[RAX] = 0 if a == b else (1 if a > b else 0xFFFFFFFF)

    def bytes_drop(mm):
        ev.append("data-drop")

    def lazy(mm):
        # 0x1560a40 reads a lazily initialised .data pair (0x64f01c8/0x64f01d0) and runs its Once initialiser
        # if 0x64f01d8 is set; 0x38c02c6 discards both returned registers. Modelled as already initialised.
        ev.append("lazy")

    relative = image.relative()
    hooks = {relative[0x64DF480]: alloc, relative[0x64DF4A0]: dealloc, R1.REALLOC: realloc, R1.DETECT: detect}
    for vt in (0x64040E8, 0x64040C0, 0x6403FC0):
        hooks[relative[vt + 0x20]] = bytes_drop
    for i, name in enumerate(IMPORTS.values()):
        hooks[R1.MARK + 0x10 * i] = {"memcpy": memcpy, "memset": memset, "memcmp": memcmp}[name]
    m.slots = hooks
    hooks[0x1560A40] = lazy
    m.calls = {R1.REALLOC: realloc, R1.DETECT: detect}
    m.real = m.real - set(hooks) - set(m.calls)

    t0 = b"".join(image.blob[image.offset(a):image.offset(a) + 16] for a in R1.TOPIC0)
    data = R1.word(0x20) + R1.word(len(raw)) + raw + bytes(-len(raw) % 32)
    mem.put_bytes(R1.TOPICS, t0 + bytes(12) + USER)
    mem.put_bytes(R1.DATA, data)
    mem.put_bytes(R1.LOG, u64(2) + u64(R1.TOPICS) + u64(2) + u64(0x6403FC0) + u64(R1.DATA) + u64(len(data))
                  + u64(0) + b"\x33" * 20 + bytes(4))
    put_tracker(mem, tracker, tracker_form)
    put_users(mem, list(users))
    put_vaults(mem, vaults, vault_form)
    ctx = bytearray(0x100)
    ctx[0x28:0x30] = u64(VLT)
    ctx[0x38:0x40] = u64(UST)
    ctx[0x40:0x48] = u64(MSIG)
    mem.put_bytes(R1.CTX, bytes(ctx))
    mem.put_bytes(R1.VEC, bytes(R1.ELEMENT * 4))
    mem.put_bytes(R1.OUT, bytes(0x18) + u64(4) + u64(R1.VEC) + u64(0))
    mem.put_bytes(R1.DISABLED, u64(0) + u64(0))
    mem.put_bytes(R1.HASH, bytes(range(32)))
    seen = []
    real_step = m.step

    def step(row):
        if row.va in CHECKS + (DROP, 0x1560A40, H.HASH, H.PROBE) and (not seen or seen[-1] != row.va):
            seen.append(row.va)
        return real_step(row)
    m.step = step
    try:
        m.run(R1.PARSER, {RDI: R1.LOG, RSI: R1.CTX, RDX: R1.OUT, RCX: R1.DISABLED, R8: R1.HASH})
    except (Halt, X.EvidenceError) as exc:
        return "halt:%s" % exc, ""
    count = mem.read(R1.OUT + 0x28, 8)
    path = ">".join("%x" % v for v in seen)
    return ("pushed" if count == 1 else "dropped" if count == 0 else "count:%d" % count), path


OTHER = b"\x55" * 20
LOW, HIGH = b"\x10" * 20, b"\xf0" * 20


def cases():
    """(name, raw, kwargs). Each user-signed or system action id is tried with every check outcome."""
    out = []
    actions = {a: R1.frame(a, R1.action9() if a == 9 else R1.payload_words(a, R1.default_values(a)))
               for a in (1, 2, 4, 6, 9, 13, 17) if a in R1.WORDS or a == 9}
    actions[17] = R1.frame(17, R1.payload_words(17, [0, 0, 1, 100000]))
    for a, raw in sorted(actions.items()):
        for msig in (False, True):
            for known in (False, True):
                for vault in (False, True):
                    for form in ("btree", "deque"):
                        name = "a%d-%s-%s-%s-%s" % (a, "msig" if msig else "plain", "known" if known else "unknown",
                                                    "vault" if vault else "user", form)
                        out.append((name, raw, dict(tracker=[LOW, USER, HIGH] if msig else [LOW, HIGH],
                                                    users=[USER] if known else [],
                                                    vaults=[LOW, USER, HIGH] if vault else [LOW, HIGH],
                                                    tracker_form=form, vault_form=form)))
    good = actions[4]
    out.append(("a4-known-other", good, dict(users=[OTHER])))
    out.append(("a4-empty-maps", good, dict(tracker=[], vaults=[])))
    out.append(("a4-empty-deques", good, dict(tracker=[], vaults=[], tracker_form="deque", vault_form="deque")))
    out.append(("a4-msig-only-other", good, dict(tracker=[OTHER])))
    out.append(("a4-vault-only-other", good, dict(vaults=[OTHER])))
    out.append(("a4-ust-hashed-known", good, dict(users=[LOW, USER, HIGH])))
    out.append(("a4-ust-hashed-unknown", good, dict(users=[LOW, OTHER, HIGH])))
    out.append(("a1-ust-hashed-known", actions[1], dict(users=[OTHER, USER])))
    bad = R1.frame(4, R1.payload_words(4, [1])[:-1])
    out.append(("a4-short-msig", bad, dict(tracker=[USER])))
    return out


def model(kw):
    """Mirror of evm::core_writer_user_admitted."""
    msig = USER in kw.get("tracker", ())
    known = USER in kw.get("users", (USER,))
    vault = USER in kw.get("vaults", ())
    return "pushed" if not msig and known and not vault else "dropped"


CONTROLS = (
    # (patched byte, value, why, cases that must change)
    (0x38C01F3, 0x84, "`jne` after the tracker lookup becomes `je` (0x38c01f3: 0f 85 -> 0f 84)",
     ("a4-plain-known-user-btree", "a4-msig-known-user-btree")),
    (0x38C020D, 0x85, "`je` after the user-state lookup becomes `jne` (0x38c020c: 0f 84 -> 0f 85)",
     ("a4-plain-known-user-btree", "a4-plain-unknown-user-btree")),
    (0x38C0246, 0x84, "`jne` after the vault lookup becomes `je` (0x38c0245: 0f 85 -> 0f 84)",
     ("a4-plain-known-user-btree", "a4-plain-known-vault-btree")),
)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--write", action="store_true")
    args = ap.parse_args()
    image = load_image()
    rows, bad, results = [], 0, {}
    for name, raw, kw in cases():
        outcome, path = run_case(image, raw, **kw)
        results[name] = outcome
        want = "dropped" if name == "a4-short-msig" else model(kw)
        flag = "" if outcome == want or (name == "a4-short-msig" and outcome == "dropped") else "  <-- model differs"
        if outcome.startswith("halt") or flag:
            print(name, outcome, path, flag)
            bad += 1
        rows.append("%s\t%s\t%s\t%s" % (name, raw.hex(), outcome, path or "-"))
    text = "name\traw_hex\toutcome\tchecks_reached\n" + "\n".join(rows) + "\n"
    table = HERE / "gate.tsv"
    if args.write:
        table.write_text(text)
    elif table.read_text() != text:
        print("gate.tsv differs from a fresh interpretation")
        bad += 1
    print("cases %d pushed %d dropped %d" % (len(rows), sum(v == "pushed" for v in results.values()),
                                              sum(v == "dropped" for v in results.values())))
    case_map = {n: (r, kw) for n, r, kw in cases()}
    for va, value, why, names in CONTROLS:
        changed = [n for n in names if run_case(image, case_map[n][0], patches={va: value}, **case_map[n][1])[0]
                   != results[n]]
        print("control %#x=%#04x (%s): %d of %d outcomes changed" % (va, value, why, len(changed), len(names)))
        bad += len(changed) != len(names)
    if bad:
        print("FAIL %d" % bad)
        sys.exit(1)
    print("OK")


if __name__ == "__main__":
    main()
