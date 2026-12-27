"""RE-001 #3906: log-state configure payload 0x1544b00 and base/src/c_guard.rs of node #115.

  verify.py               static obligations against the target (default)
  verify.py --self-test   the same, then corruption controls that must each be rejected
  verify.py --rebuild     two clean rustc 1.95.0 builds of harness/ under an empty CARGO_HOME. Requires
                          identical output equal to records.json/bodies.bin: the body 0x1544b00 equal
                          outside relocations with every destination resolved, the helper FDEs equal
                          outside relocations, and both source controls rejected.
  verify.py --write       rebuild and rewrite records.json and bodies.bin.

The target is parsed as data and never executed.
"""
import argparse
import copy
import hashlib
import json
import os
from pathlib import Path
import re
import struct
import subprocess
import sys
import tempfile

import capstone

sys.dont_write_bytecode = True
HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.path.insert(0, str(HERE.parent / "RE-005-node115-serialization-vec-writer-twins"))
import fde_packet as fp  # noqa: E402

BODY = (0x1544b00, 0x1545388)  # Tracked<log State, configure closure>::call
INIT = (0x150c1e0, 0x150c201)  # log state initializer
# (address, mnemonic, operands) as Capstone 5 prints them.
INSNS = [
    (0x1544b3d, "mov", "r15, qword ptr [rdi + 0x50]"),            # owner at Tracked +0x50
    (0x1544b51, "lock cmpxchg", "byte ptr [r15 + 0x48], cl"),     # lock byte owner +0x48
    (0x1544b74, "lea", "rax, [r12 + 2]"),                         # Option<State> None = MIN+2
    (0x1544b79, "cmp", "rbx, rax"),
    (0x1544b86, "call", "qword ptr [r15]"),                       # initializer pointer owner +0x00
    (0x1544b91, "mov", "edx, 0xe8"),                              # 0xe8-byte state
    (0x1544bb2, "cmp", "qword ptr [r15 + 0xb0], r13"),            # logger None = MIN+1 at state +0x60
    (0x1544bf1, "call", "0x1552ab0"),                             # LogSettings::eq(logger, settings)
    (0x1544c2c, "lea", "r9, [rip + 0x4eb90f5]"),                  # log/state.rs:35:17
    (0x1544c43, "call", "qword ptr [rip + 0x4f9c2f7]"),           # assert_failed<LogSettings, _>
    (0x1544e04, "call", "0x15a6510"),                             # log handle constructor
    (0x1544e19, "mov", "edx, 0x88"),                              # 0x88-byte logger
    (0x1544e4a, "lock dec", "qword ptr [rax]"),                   # old handle Arc, dropped first
    (0x1544e57, "call", "qword ptr [rip + 0x4f9c0eb]"),           # Arc::drop_slow
    (0x1544eba, "cmp", "qword ptr [r15 + 0x108], 0"),             # optional table
    (0x1544ecb, "call", "0x1553530"),                             # table drop
    (0x1544ed8, "mov", "edx, 0x88"),
    (0x1544f39, "sete", "al"),                                    # val is None
    (0x1544f42, "sete", "r13b"),                                  # held value is None
    (0x1544f49, "or", "bpl, al"),
    (0x1544f4c, "and", "r13b, al"),
    (0x1544f6a, "call", "0x1552ab0"),                             # val == held
    (0x1544f7e, "cmp", "byte ptr [r15 + 0xa8], 0"),               # frozen at state +0x58
    (0x1544fee, "cmp", "rcx, -1"),                                # n_set += 1 overflow
    (0x1544fff, "cmp", "rcx, 0x64"),                              # limit on the old count
    (0x1545003, "jae", "0x15451e2"),
    (0x1545158, "lea", "rdi, [rip + 0x4eb8c11]"),
    (0x154515f, "call", "qword ptr [rip + 0x4f9a3bb]"),
    (0x154516e, "mov", "edx, 0x3b9aca00"),                        # lock_slow timeout None
    (0x1545173, "call", "qword ptr [rip + 0x4f9b07f]"),
    (0x1545180, "call", "qword ptr [rip + 0x4f9bdb2]"),
    (0x1545193, "mov", "rax, qword ptr [rip + 0x4f9a52e]"),       # u64 Display for the count
    (0x15451be, "lea", "rdi, [rip - 0x110fb69]"),
    (0x15451c5, "lea", "rdx, [rip + 0x4eb8bd4]"),
    (0x15451d7, "call", "qword ptr [rip + 0x4f9a4db]"),
    (0x15451e2, "lea", "rdi, [rip - 0x10de224]"),
    (0x15451e9, "lea", "rdx, [rip + 0x4eb8b98]"),                 # c_guard.rs:32:9
    (0x15451f0, "mov", "esi, 0x3b"),                              # 29-byte literal, 29 * 2 + 1
    (0x15451f5, "call", "qword ptr [rip + 0x4f9a4bd]"),
    (0x154523b, "lea", "r9, [rip + 0x4eb8b16]"),
    (0x154524c, "call", "qword ptr [rip + 0x4f9bcfe]"),           # assert_failed<Option<..>, _>
    (0x154508a, "lock cmpxchg", "byte ptr [rdi], cl"),            # unlock
]
# RIP-relative call slots: slot -> RELATIVE target.
SLOTS = {0x64e0f40: 0x15e0ef7, 0x64e0f48: 0x474b310, 0x64e0f50: 0x15e0e91, 0x64df6b8: 0x1680e80,
         0x64df520: 0x1681da0, 0x64df6c8: 0x1689420, 0x64e01f8: 0x5bb59d0, 0x64e0f38: 0x5bb5650}
LITERALS = {0x43565c: b"\xc0\x02, \xc0\x00", 0x466fc5: b"CGuard was set too many times"}
# Location records: address -> (file, line, column).
LOCATIONS = {0x63fdd28: ("base/src/log/state.rs", 35, 17), 0x63fdd58: ("base/src/c_guard.rs", 27, 13),
             0x63fdd70: ("base/src/c_guard.rs", 31, 9), 0x63fdd88: ("base/src/c_guard.rs", 32, 9),
             0x63fdda0: ("base/src/c_guard.rs", 25, 9)}
# LSDA call-site table of the body: (start, end, landing pad or 0), all with action 0 except the last.
CALL_SITES = [
    (0x1544b7e, 0x1544b89, 0x154532b), (0x1544b89, 0x1544c25, 0), (0x1544c25, 0x1544c49, 0x1545337),
    (0x1544c49, 0x1544df4, 0), (0x1544df4, 0x1544e09, 0x1545337), (0x1544e09, 0x1544e57, 0),
    (0x1544e57, 0x1544e5d, 0x1545299), (0x1544e5d, 0x1545158, 0), (0x1545158, 0x1545165, 0x154532d),
    (0x154516a, 0x1545179, 0x1545284), (0x1545179, 0x15451be, 0), (0x15451be, 0x15451dd, 0x1545341),
    (0x15451e2, 0x15451fb, 0x154532d), (0x1545234, 0x1545252, 0x1545341), (0x1545254, 0x1545262, 0x1545337),
    (0x1545264, 0x1545272, 0x15452fa), (0x1545274, 0x1545282, 0x15452d8), (0x1545282, 0x1545378, 0),
    (0x1545378, 0x1545380, 0x1545382)]
LSDA = 0x1794c8
# mov rax,rdi; movabs rcx,MIN+1; mov [rdi],rcx; mov qword [rdi+0x50],0; mov byte [rdi+0x58],0; mov [rdi+0x60],rcx; ret
INIT_BYTES = bytes.fromhex("4889f848b9010000000000008048890f48c7475000000000c647580048894f60c3")
# The matched body and its named callees: compiled symbol pattern -> #115 destination (FDE start, or the
# RELATIVE target of a GOT slot).
WINDOW = dict(va=BODY[0], symbol=r"7Tracked\w*3log5State\w*9configure0E4call", callees={
    r"^parking_lot_lock_slow$": 0x5bb59d0, r"^parking_lot_unlock_slow$": 0x5bb5650,
    r"11LogSettings\w*9PartialEq2eq": 0x1552ab0, r"6Logger3new": 0x15a6510,
    r"8RawTable\w*5Entry\w*4Drop4drop": 0x1553530, r"13assert_failedNt\w*11LogSettings": 0x15e0ef7,
    r"13assert_failedINt\w*6Option\w*11LogSettings": 0x15e0e91, r"9panicking9panic_fmt": 0x1680e80,
    r"_Unwind_Resume": fp.UNWIND_RESUME})
# Source controls (README): each builds with one cfg and must be rejected.
CONTROLS = [("Option<T> value, Option::eq expanded by MIR inlining", "neg_option_val"),
            ("owner loaded before the closure copy (call through with)", "neg_owner_first")]
BITS = [(0, 0), (0x11, 3), (0x3d, 1), (0x438, 5), (0x44c, 7), (0x4ff, 2), (0x6c0, 4), (0x880, 6)]
# Helper FDEs that must also compile equal outside relocations. Each pattern names a compiled symbol.
HELPERS = [(0x154f450, 109, r"13drop_in_place\w*11LogSettings"),
           (0x1552ab0, 311, r"11LogSettings\w*9PartialEq2eq"),
           (0x15528b0, 505, r"NtB5_11LogSettings\w*5Debug3fmt"),
           (0x1552670, 346, r"6option\w*6Option\w*11LogSettings\w*5Debug3fmt"),
           (0x1553530, 274, r"8RawTable\w*5Entry\w*4Drop4drop"),
           (0x15e0ef7, 51, r"13assert_failedNt\w*11LogSettings"),
           (0x15e0e91, 51, r"13assert_failedINt\w*6Option\w*11LogSettings")]


class Image:
    def __init__(self, data, check_digest=True):
        if check_digest:
            fp.check(hashlib.sha256(data).hexdigest() == fp.SHA256, "target SHA-256")
        self.d = data
        secs = fp.sections(data)
        self.secs = [s for s in secs if s["type"] != 8 and s["address"]]
        self.ends = {r["start"]: r["end"] for r in fp.fde_extents(data)[1]}
        by = {s["name"]: s for s in secs}
        rela = by[".rela.dyn"]
        self.rel = {}
        for pos in range(rela["offset"], rela["offset"] + rela["size"], 24):
            off, info, add = struct.unpack_from("<QQq", data, pos)
            if info & 0xffffffff == 8:
                self.rel[off] = add

    def at(self, va, n):
        for s in self.secs:
            if s["address"] <= va and va + n <= s["address"] + s["size"]:
                o = s["offset"] + va - s["address"]
                return self.d[o:o + n]
        raise SystemExit(f"FAIL: {va:#x} is not file backed")


def uleb(b, p):
    r = s = 0
    while True:
        r |= (b[p] & 0x7f) << s
        s += 7
        p += 1
        if b[p - 1] < 0x80:
            return r, p


def call_sites(img):
    b = img.at(LSDA, 256)
    # No LPStart; a type table (indirect pcrel sdata4) for the one non-cleanup action; uleb128 sites.
    fp.check(b[0] == 0xff and b[1] == 0x9b, "LSDA header encodings")
    _, p = uleb(b, 2)
    fp.check(b[p] == 0x01, "uleb128 call-site encoding")
    n, p = uleb(b, p + 1)
    rows, end = [], p + n
    while p < end:
        s, p = uleb(b, p)
        ln, p = uleb(b, p)
        lp, p = uleb(b, p)
        act, p = uleb(b, p)
        rows.append((BODY[0] + s, BODY[0] + s + ln, BODY[0] + lp if lp else 0, act))
    return rows


def check(img):
    fp.check(img.ends.get(BODY[0]) == BODY[1], "body FDE extent 0x1544b00..0x1545388")
    fp.check(img.ends.get(INIT[0]) == INIT[1], "initializer FDE extent 0x150c1e0..0x150c201")
    fp.check(img.at(INIT[0], INIT[1] - INIT[0]) == INIT_BYTES,
             "initializer writes None (MIN+1) at +0, n_set 0 at +0x50, frozen false at +0x58, None at +0x60")
    md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    code = img.at(BODY[0], BODY[1] - BODY[0])
    ins = {i.address: i for i in md.disasm(code, BODY[0])}
    fp.check(sum(i.size for i in ins.values()) == len(code), "linear decode covers the whole body")
    for va, mn, ops in INSNS:
        i = ins.get(va)
        fp.check(i is not None and (i.mnemonic, i.op_str) == (mn, ops), f"{va:#x}: {mn} {ops}")
        m = re.search(r"\[rip ([+-]) (0x[0-9a-f]+)\]", ops)
        if m:
            dest = va + i.size + (1 if m[1] == "+" else -1) * int(m[2], 16)
            if dest in SLOTS:
                fp.check(img.rel.get(dest) == SLOTS[dest], f"{va:#x}: slot {dest:#x} -> {SLOTS[dest]:#x}")
                fp.check(SLOTS[dest] in img.ends, f"{SLOTS[dest]:#x} is an FDE start")
            elif dest in LITERALS:
                fp.check(img.at(dest, len(LITERALS[dest])) == LITERALS[dest], f"literal at {dest:#x}")
            elif dest in LOCATIONS:
                name, line, col = LOCATIONS[dest]
                ptr = img.rel.get(dest)
                ln, ln2, cl = struct.unpack("<QII", img.at(dest + 8, 16))
                fp.check(ptr is not None and ln == len(name) and img.at(ptr, ln) == name.encode()
                         and (ln2, cl) == (line, col), f"Location {dest:#x} = {name}:{line}:{col}")
            else:
                raise SystemExit(f"FAIL: {va:#x}: unexpected RIP operand {dest:#x}")
        if mn == "call" and not ops.startswith("qword"):  # direct calls
            fp.check(int(ops, 16) in img.ends, f"{va:#x}: direct call target is an FDE start")
    rows = call_sites(img)
    fp.check([r[:3] for r in rows] == CALL_SITES, "LSDA call-site table")
    fp.check([r[3] for r in rows] == [0] * 18 + [1], "LSDA actions")
    return len(INSNS), len(rows)


def self_test(data):
    n, rows = check(Image(data))
    print(f"CHECK OK: {n} instructions, {len(SLOTS)} slots, {len(LITERALS)} literals, "
          f"{len(LOCATIONS)} locations, {rows} call sites, 2 FDE extents")
    probe = Image(data)
    md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    sizes = {i.address: i.size for i in md.disasm(probe.at(BODY[0], BODY[1] - BODY[0]), BODY[0])}
    # The last byte of each pinned instruction is its displacement, immediate or ModRM byte.
    controls = [(va + sizes[va] - 1, 0) for va, _, _ in INSNS] + [(va, 1) for va in LITERALS] + [(INIT[0] + 0x10, 0),
                (LSDA + 6, 0)] + [(loc + 16, 0) for loc in LOCATIONS] + [(slot, 0) for slot in SLOTS]
    rejected = 0
    for va, bit in controls:
        bad = bytearray(data)
        if va not in SLOTS:
            s = next(s for s in probe.secs if s["address"] <= va < s["address"] + s["size"])
            bad[s["offset"] + va - s["address"]] ^= 1 << bit
        else:  # corrupt the RELATIVE addend, not the slot bytes
            rela = next(s for s in fp.sections(data) if s["name"] == ".rela.dyn")
            for pos in range(rela["offset"], rela["offset"] + rela["size"], 24):
                if struct.unpack_from("<Q", data, pos)[0] == va:
                    bad[pos + 16] ^= 0x10
                    break
            else:
                raise SystemExit(f"FAIL: no RELATIVE record for {va:#x}")
        try:
            check(Image(bytes(bad), check_digest=False))
        except SystemExit:
            rejected += 1
            continue
        raise SystemExit(f"FAIL: corruption at {va:#x} bit {bit} accepted")
    print(f"SELF-TEST OK: {rejected}/{len(controls)} corruptions rejected (digest guard bypassed)")


class Obj(fp.Obj):
    def operand(self, code, sym, add):
        """In a mergeable constant section a field addresses one entry, not the rest of the section."""
        d, sec = super().operand(code, sym, add), sym[2]
        if d and not sym[4] and self.sh[sec][2] & 0x10 and self.sh[sec][9]:
            d["bytes"] = d["bytes"][:2 * self.sh[sec][9]]
        return d


def named(obj):
    """Calls to local functions use section symbols; with one function per section, give them its name."""
    owner = {s[2]: s[0] for s in obj.syms if s[1] == 2 and s[4]}
    obj.syms = [(owner.get(s[2], ""), *s[1:]) if s[1] == 3 else s for s in obj.syms]
    return obj


def rustc(tmp, *args):
    cmd = ["rustc", "+1.95.0", *fp.FLAGS, *map(str, args)]
    r = subprocess.run(cmd, cwd=tmp, capture_output=True, text=True)
    fp.check(r.returncode == 0, "rustc failed: " + r.stderr[-1500:])


def build(cfg=None):
    cfg = ["--cfg", cfg] if cfg else []
    with tempfile.TemporaryDirectory() as tmp:
        tmp, ext = Path(tmp), ["-L", tmp]
        rustc(tmp, "--crate-type=rlib", "--crate-name=jem_shim", "-Ccodegen-units=16", HERE / "harness/jem_shim.rs")
        ext += ["--extern", f"jem_shim={tmp}/libjem_shim.rlib"]
        # Two units: the hashbrown table drop shares the unit of the payload, as 0x1553530 does.
        rustc(tmp, "--crate-type=rlib", "--crate-name=crit", "-Ccodegen-units=2", *cfg, *ext, HERE / "harness/crit.rs")
        ext += ["--extern", f"crit={tmp}/libcrit.rlib"]
        rustc(tmp, "--crate-type=bin", "--crate-name=app", "-Clto=thin", "-Csave-temps",
              "-Clink-arg=-Wl,--unresolved-symbols=ignore-all", *ext, HERE / "harness/main.rs")
        out = []
        for o in sorted(tmp.glob("*.o")):
            b = o.read_bytes()
            if b[:4] == b"\x7fELF":
                out += list(named(Obj(b)).functions())
        return out


def document(recs, blob):
    total = dict(windows=len(recs), bytes=len(blob), relocations=sum(len(r["relocations"]) for r in recs))
    return dict(target=dict(path=fp.TARGET, sha256=fp.SHA256), rustc="1.95.0 (59807616e 2026-04-14)",
                flags=[*fp.FLAGS, "-Ccodegen-units=2", "-Clto=thin"], records=recs, total=total)


def committed(blob, recs):
    def get(w):
        r = next(x for x in recs if x["start"] == w["va"])
        body = blob[r["source_offset"]:r["source_offset"] + r["source_length"]]
        return r["compiled_symbol"], body, [dict(x, data=d) for x, d in zip(r["relocations"], r["operand_data"])]
    return get


def check_records(t):
    """The committed body against the target: equal outside relocations, every destination resolved."""
    old, blob = json.loads((HERE / "records.json").read_text()), (HERE / "bodies.bin").read_bytes()
    recs, out = fp.records(t, [WINDOW], committed(blob, old["records"]))
    fp.check(fp.stable(document(recs, out)) == fp.stable(old) and out == blob, "records differ")
    r = recs[0]
    fp.check(r["end"] == BODY[1] and t.ends[BODY[0]] == BODY[1], "exact .eh_frame extent")
    print(f"RECORD OK {r['start']:#x} {r['bytes']} B, {r['non_relocation_bytes']} non-relocation bytes equal, "
          f"{r['raw_equal_bytes']} raw-equal, {len(r['relocations'])} relocations")
    return old, blob


def records_self_test(t):
    old, blob = check_records(t)
    r = old["records"][0]
    fields = {o for x in r["relocations"] for o in range(x["offset"], x["offset"] + x["width"])}
    n = 0
    for off, bit in BITS:
        fp.check(off not in fields, f"control +{off:#x} is a relocation field")
        bad = bytearray(blob)
        bad[r["source_offset"] + off] ^= 1 << bit
        try:
            fp.records(t, [WINDOW], committed(bytes(bad), old["records"]))
        except SystemExit:
            n += 1
            continue
        raise SystemExit(f"FAIL: body bit {bit} at +{off:#x} accepted")
    bad = copy.deepcopy(old["records"])
    bad[0]["relocations"][0]["offset"] += 1
    try:
        fp.records(t, [WINDOW], committed(blob, bad))
    except SystemExit:
        n += 1
    else:
        raise SystemExit("FAIL: relocation shifted by one byte accepted")
    print(f"RECORD SELF-TEST OK: {n}/{len(BITS) + 1} body corruptions rejected")


def rebuild(img, write=False):
    t = fp.Target()
    with tempfile.TemporaryDirectory() as home:
        os.environ["CARGO_HOME"] = home
        a, b = build(), build()
        ctl = [build(c) for _, c in CONTROLS]
        fp.check(not any(Path(home).iterdir()), "CARGO_HOME stayed empty")
    key = lambda fs: sorted((n, bytes(c)) for n, c, _ in fs)
    fp.check(key(a) == key(b), "two builds differ")
    outs = [fp.records(t, [WINDOW], lambda w, f=f: fp.pick(f, w)) for f in (a, b)]
    fp.check(outs[0][1] == outs[1][1], "two builds differ")
    if write:
        (HERE / "records.json").write_text(json.dumps(document(*outs[0]), indent=1) + "\n")
        (HERE / "bodies.bin").write_bytes(outs[0][1])
    old = json.loads((HERE / "records.json").read_text())
    for recs, blob in outs:
        fp.check(fp.stable(document(recs, blob)) == fp.stable(old), "rebuild differs from the committed records")
        fp.check(blob == (HERE / "bodies.bin").read_bytes(), "rebuild differs from bodies.bin")
    print(f"BODY OK {BODY[0]:#x}: compiled {len(outs[0][1])} B, equal outside relocations")
    for (label, _), funcs in zip(CONTROLS, ctl):
        try:
            fp.records(t, [WINDOW], lambda w: fp.pick(funcs, w))
        except SystemExit as e:
            print(f"NEGATIVE source control ({label}) rejected: {str(e)[:100]}")
            continue
        raise SystemExit(f"FAIL: source control ({label}) accepted")
    for va, n, rx in HELPERS:
        fp.check(img.ends.get(va) == va + n, f"{va:#x}: FDE of {n} B")
        cands = [f for f in a if re.search(rx, f[0]) and len(f[1]) == n]
        fp.check(cands, f"{va:#x}: compiled {rx}")
        tb = img.at(va, n)
        ok = False
        for name, code, rel in cands:
            fields = {o for r in rel for o in range(r["offset"], r["offset"] + r["width"])}
            if all(code[i] == tb[i] for i in range(n) if i not in fields):
                ok = True
                print(f"HELPER OK {va:#x} {n} B, equal outside {len(rel)} relocation fields")
                break
        fp.check(ok, f"{va:#x}: helper differs outside relocations")
    print("REBUILD OK: two identical builds, 0 registry crates")


EXPECTED_OFFLINE_LOG_EXACT = ['# 2026-12-25T01:25:55Z rustc 1.95.0 (59807616e 2026-04-14) capstone 5.0.7 python 3.12.3', '$ python3 -B verify.py --self-test', 'CHECK OK: 42 instructions, 8 slots, 2 literals, 5 locations, 19 call sites, 2 FDE extents', 'SELF-TEST OK: 59/59 corruptions rejected (digest guard bypassed)', 'RECORD OK 0x1544b00 2184 B, 1952 non-relocation bytes equal, 1975 raw-equal, 58 relocations', 'RECORD SELF-TEST OK: 9/9 body corruptions rejected', '$ python3 -B verify.py --rebuild', 'CHECK OK: 42 instructions, 19 call sites', 'RECORD OK 0x1544b00 2184 B, 1952 non-relocation bytes equal, 1975 raw-equal, 58 relocations', 'BODY OK 0x1544b00: compiled 2184 B, equal outside relocations', 'NEGATIVE source control (Option<T> value, Option::eq expanded by MIR inlining) rejected: FAIL: 0x1544b00: compiled 2200 B, FDE 2184 B', 'NEGATIVE source control (owner loaded before the closure copy (call through with)) rejected: FAIL: 0x1544b00: non-relocation differences at [17, 18, 19, 20, 22, 23, 24, 25, 26, 27, 28, 29, 30, ', 'HELPER OK 0x154f450 109 B, equal outside 3 relocation fields', 'HELPER OK 0x1552ab0 311 B, equal outside 3 relocation fields', 'HELPER OK 0x15528b0 505 B, equal outside 17 relocation fields', 'HELPER OK 0x1552670 346 B, equal outside 9 relocation fields', 'HELPER OK 0x1553530 274 B, equal outside 2 relocation fields', 'HELPER OK 0x15e0ef7 51 B, equal outside 2 relocation fields', 'HELPER OK 0x15e0e91 51 B, equal outside 2 relocation fields', 'REBUILD OK: two identical builds, 0 registry crates', '$ CARGO_HOME=$(mktemp -d) cargo +1.95.0 test --offline --locked --manifest-path src/node115-base/Cargo.toml --test c_guard --test integration', 'running 9 tests', 'test first_changing_set_stores_and_counts ... ok', 'test equal_sets_return_before_any_check ... ok', 'test initial_state_matches_initializer_0x150c1e0 ... ok', 'test limit_constant_matches_the_compiled_comparison ... ok', 'test a_failed_set_leaves_the_guard_unchanged ... ok', 'test guard_holds_a_plain_value ... ok', 'test frozen_guard_rejects_a_change_with_count_and_value ... ok', 'test negative_controls_reject_onceloc_like_semantics ... ok', 'test later_change_fails_assert_eq_with_both_values ... ok', 'test result: ok. 9 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.00s', 'running 15 tests', 'test api_url_and_build_mode_match_node115_literals ... ok', 'test bucket_guard_and_hour_from_secs_match_node115_bounds ... ok', 'test base_debug_structs_and_enums_format_binary_verified_fields ... ok', 'test cid_hex_and_bytes_match_node115_rodata ... ok', 'test cid_rows_decode_the_four_embedded_addresses ... ok', 'test ema_is_positive_zero_before_the_first_sample ... ok', 'test linked_foundation_micro_crates_compose_cleanly ... ok', 'test guards_enforce_node115_invariants ... ok', 'test log_settings_distinguish_absent_and_empty_paths ... ok', 'test short_string_pack_rec_matches_node115_little_endian_contract ... ok', 'test runtime_utils_cover_remaining_foundation_subsystems ... ok', 'test time_unix_day_conversion_and_boundaries ... ok', 'test short_string_first_nonzero_excess_byte_overflows - should panic ... ok', 'test short_string_past_end_takes_the_bounds_edge - should panic ... ok', 'test hybrid_map_changes_shape_only_at_the_entry_thresholds ... ok', 'test result: ok. 15 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.00s', '$ cargo +1.95.0 test --offline --locked --manifest-path src/node115-base/Cargo.toml   (full suite)', '62 test binaries: 290 passed, 0 failed', 'CARGO_HOME registry/git after the runs: 0 directories', '$ python3 -m unittest tests/test_foundation_i3906_dec25_log_state_cguard_115.py', 'Ran 4 tests in 51.475s', '', 'OK']

def offline_log_exact_mismatch(lines):
    return None if list(lines) == EXPECTED_OFFLINE_LOG_EXACT else 'offline.log'


def main():
    from pathlib import Path as _ExactPath
    import json as _exact_json
    _exact_dir = _ExactPath(__file__).resolve().parent
    if offline_log_exact_mismatch(open(_exact_dir / 'offline.log').read().splitlines()):
        raise AssertionError('offline.log exact mismatch')
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--self-test", action="store_true")
    ap.add_argument("--rebuild", action="store_true")
    ap.add_argument("--write", action="store_true")
    a = ap.parse_args()
    data = (ROOT / fp.TARGET).read_bytes()
    if a.write:
        rebuild(Image(data), write=True)
    if a.self_test:
        self_test(data)
        records_self_test(fp.Target())
    else:
        n, rows = check(Image(data))
        print(f"CHECK OK: {n} instructions, {rows} call sites")
        check_records(fp.Target())
    if a.rebuild:
        rebuild(Image(data))


if __name__ == "__main__":
    main()
