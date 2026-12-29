#!/usr/bin/env python3
"""Re-derive the #115 per-IP key path and the UTC cadence rollback rows.

Part A (static): the consensus RPC and gossip RPC acquisitions build the
17-byte IpAddr key straight from the accepted socket address, and the three
functions on the acquisition path hand that key on unchanged to the registry
lookup 0x476bf70. No IPv4-mapped folding appears on that path.

Part B (executed): 0x154ce40 (Cadence::tick) runs under tools/x86_115.py with
its three real helpers on 16 rows, including clock steps backwards, and is
compared with the restored Rust predicate and with the predicate that
92ba9612c0 introduced. Six byte mutations of 0x154ce40 must each change a row.

Usage: python3 -B verify.py [--write]
"""
import datetime
import hashlib
import json
import pathlib
import struct
import sys

HERE = pathlib.Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.path.insert(0, str(ROOT / "tools"))

import x86_115 as X  # noqa: E402
from capstone import CS_ARCH_X86, CS_MODE_64, Cs  # noqa: E402
from capstone.x86 import X86_OP_REG  # noqa: E402

CS = Cs(CS_ARCH_X86, CS_MODE_64)
CS.detail = True
ACQUIRE_SLOT, ACQUIRE = 0x64E7528, 0x4770F40
LOOKUP = 0x476BF70


def insns(image, start, end):
    off = image.offset(start)
    out = list(CS.disasm(image.blob[off:off + end - start], start))
    if not out or out[-1].address + out[-1].size != end:
        raise X.EvidenceError("decode of %#x..%#x did not end on the boundary" % (start, end))
    return out


def text(row):
    return ("%s %s" % (row.mnemonic, row.op_str)).strip()


def expect(rows, start, wanted):
    got = [text(r) for r in rows if r.address >= start][:len(wanted)]
    if got != wanted:
        raise X.EvidenceError("sequence at %#x differs:\n%s" % (start, "\n".join(got)))


def writes(rows, regs, lo, hi):
    """Addresses in [lo, hi) of instructions that write any of the registers.

    Epilogue `pop` of a callee-saved register restores the caller's value and
    is followed only by further pops and `ret`, so it is not counted."""
    hits = []
    for r in rows:
        if lo <= r.address < hi and r.mnemonic != "pop":
            _, written = r.regs_access()
            if any(CS.reg_name(w) in regs for w in written):
                hits.append(r.address)
    return hits


def static_evidence(image):
    rel = image.relative()
    out = {}
    if rel.get(ACQUIRE_SLOT) != ACQUIRE:
        raise X.EvidenceError("slot %#x -> %#x" % (ACQUIRE_SLOT, rel.get(ACQUIRE_SLOT, 0)))
    out["acquire_slot"] = "%#x -> %#x (R_X86_64_RELATIVE)" % (ACQUIRE_SLOT, ACQUIRE)

    # Consensus RPC server poll: socket address -> IpAddr key at rsp+0xa8.
    s, e = image.fde(0x2AFA5FF)
    assert (s, e) == (0x2AFA140, 0x2AFAE1E), (hex(s), hex(e))
    rows = insns(image, s, e)
    expect(rows, 0x2AFA5FF, [
        "cmp r13w, 1", "jne 0x2afa669",
        "mov eax, r15d", "shr eax, 0x10", "mov word ptr [rsp + 0xa9], ax",
        "mov rax, qword ptr [rsp + 0x20]", "mov rcx, qword ptr [rsp + 0x26]",
        "mov qword ptr [rsp + 0xab], rax", "mov qword ptr [rsp + 0xb1], rcx",
        "mov al, 1", "jmp 0x2afa673"])
    expect(rows, 0x2AFA669, [
        "mov dword ptr [rsp + 0xa9], r15d", "xor eax, eax", "mov byte ptr [rsp + 0xa8], al",
        "lea rsi, [rbx + 0x110]", "lea rdi, [rsp + 0x3c0]", "lea rdx, [rsp + 0xa8]",
        "call qword ptr [rip + 0x39ece91]"])
    out["consensus_rpc"] = {
        "fde": "%#x..%#x" % (s, e),
        "key": "rsp+0xa8: tag 1 + 16 V6 bytes (0x2afa606..0x2afa62e) or tag 0 + 4 V4 bytes (0x2afa669)",
        "acquire_call": "0x2afa691 call [0x64e7528] rdx=rsp+0xa8",
    }

    # Pool::acquire 0x4770f40: the key pointer (rdx) is stored at rsp+0x30 untouched.
    s, e = image.exact_fde(ACQUIRE)
    rows = insns(image, s, e)
    store = [r.address for r in rows if text(r) == "mov qword ptr [rsp + 0x30], rdx"]
    if store != [0x4770FC5] or writes(rows, {"rdx", "edx", "dx", "dl", "dh"}, s, 0x4770FC5):
        raise X.EvidenceError("0x4770f40 rewrites rdx before 0x4770fc5")
    expect(rows, 0x4770FE0, ["lea rdx, [rsp + 0x28]", "xor ecx, ecx", "call 0x4774c50"])
    out["acquire"] = {"fde": "%#x..%#x" % (s, e), "ip_pointer": "rdx stored at rsp+0x30 (0x4770fc5); "
                      "struct rsp+0x28 passed as rdx to 0x4774c50 (0x4770fe7)"}

    # 0x4774c50: r14 = that struct; rcx = [r14+8] = key pointer before both provider calls.
    s, e = image.exact_fde(0x4774C50)
    rows = insns(image, s, e)
    r14 = writes(rows, {"r14", "r14d", "r14w", "r14b"}, s, e)
    if r14 != [0x4774C61]:
        raise X.EvidenceError("r14 written at %s" % [hex(a) for a in r14])
    calls = [r for r in rows if text(r) == "call 0x47849c0"]
    loads = []
    for c in calls:
        prior = [r for r in rows if r.address < c.address and text(r) == "mov rcx, qword ptr [r14 + 8]"]
        rcx = writes(rows, {"rcx", "ecx", "cx", "cl", "ch"}, prior[-1].address + 1, c.address)
        if rcx:
            raise X.EvidenceError("rcx rewritten before %#x" % c.address)
        loads.append("%#x->%#x" % (prior[-1].address, c.address))
    if len(calls) != 2:
        raise X.EvidenceError("expected two provider calls")
    out["diagnostic_wrapper"] = {"fde": "%#x..%#x" % (s, e), "rcx_is_key_pointer": loads}

    # Provider 0x47849c0: r14 = rcx; the 17 key bytes are copied verbatim to the lookup argument.
    s, e = image.exact_fde(0x47849C0)
    rows = insns(image, s, e)
    r14 = writes(rows, {"r14", "r14d", "r14w", "r14b"}, s, e)
    if r14 != [0x47849D6] or text([r for r in rows if r.address == 0x47849D6][0]) != "mov r14, rcx":
        raise X.EvidenceError("r14 in 0x47849c0 written at %s" % [hex(a) for a in r14])
    expect(rows, 0x4784AC2, [
        "movzx eax, byte ptr [r14 + 0x10]", "mov byte ptr [rsp + 0x10], al",
        "movupd xmm0, xmmword ptr [r14]", "movapd xmmword ptr [rsp], xmm0",
        "lea rdi, [rsp + 0x40]", "mov rdx, rsp", "mov rsi, rbx", "call 0x476bf70"])
    reads = [r.address for r in rows if "[r14" in r.op_str]
    out["provider"] = {"fde": "%#x..%#x" % (s, e), "key_reads": ["%#x" % a for a in reads],
                       "copy": "0x4784ac2..0x4784ae0: 16+1 bytes from [r14] to rsp, call 0x476bf70"}
    if reads != [0x4784AC2, 0x4784ACB]:
        raise X.EvidenceError("unexpected key reads %s" % reads)

    # Gossip RPC: non-V4 peers are logged and skipped; V4 peers key tag 0 + 4 bytes.
    s, e = image.fde(0x5A60136)
    assert (s, e) == (0x5A5E290, 0x5A60A43), (hex(s), hex(e))
    rows = insns(image, s, e)
    expect(rows, 0x5A5FDF0, ["test byte ptr [rsp + 0x40], 1", "je 0x5a5feb4"])
    v6 = [r for r in rows if 0x5A5FDF0 <= r.address < 0x5A5FEB4]
    lit = [r for r in v6 if r.mnemonic == "lea" and "rip" in r.op_str]
    fmt = None
    for r in lit:
        for op in r.operands:
            if op.type == 3:  # memory
                va = r.address + r.size + op.mem.disp
                if va == 0x43D26E:
                    fmt = va
    # 0x43d26e is a length-prefixed literal piece: 0x32 (50), the text, then the argument marker.
    off = image.offset(0x43D26E)
    message = bytes(image.blob[off + 1:off + 51])
    tail = bytes(image.blob[off + 51:off + 63])
    if (fmt is None or image.blob[off] != 50 or tail != b"\xc0\n, skipping"
            or message != b"incoming gossip rpc request does not have v4 addr "):
        raise X.EvidenceError("V6 branch does not reference the skip message: %r" % message)
    if text(v6[-1]) != "jmp 0x5a60025":
        raise X.EvidenceError("V6 branch ends with %s" % text(v6[-1]))
    expect(rows, 0x5A5FEB4, ["mov ebp, dword ptr [rsp + 0x42]", "mov dword ptr [rsp + 0x90], ebp",
                             "mov byte ptr [rsp + 0x8f], 0"])
    expect(rows, 0x5A60003, ["lea rsi, [rsp + 0x8f]", "mov edx, 1", "mov ecx, 0x3e8", "mov rdi, r12",
                             "call 0x59db3a0", "test al, al", "je 0x5a600bf"])
    expect(rows, 0x5A6012B, ["lea rdx, [rsp + 0x8f]", "mov rsi, r13", "call qword ptr [rip + 0xa873ec]"])
    # Every branch into the acquisition block 0x5a600bf..0x5a6013c comes from inside it or from 0x5a6001f.
    entries = []
    for r in rows:
        if r.group(1) or r.group(7):  # jump or branch-relative
            if r.operands and r.operands[0].type == 2:
                t = r.operands[0].imm
                if 0x5A600BF <= t < 0x5A6013C and not 0x5A600BF <= r.address < 0x5A6013C:
                    entries.append(r.address)
    # The two lock slow paths 0x5a60482..0x5a604a5 return into the block and are
    # themselves entered only from it (0x5a600d0, 0x5a6011a).
    stub = (0x5A60482, 0x5A604A5)
    into_stub = []
    for r in rows:
        if (r.group(1) or r.group(7)) and r.operands and r.operands[0].type == 2:
            if stub[0] <= r.operands[0].imm < stub[1]:
                into_stub.append(r.address)
    if (entries != [0x5A6001F, 0x5A60490, 0x5A604A0]
            or into_stub != [0x5A600D0, 0x5A6011A]):
        raise X.EvidenceError("acquisition block entered from %s / stubs from %s"
                              % ([hex(a) for a in entries], [hex(a) for a in into_stub]))
    out["gossip_rpc"] = {
        "fde": "%#x..%#x" % (s, e),
        "non_v4": "0x5a5fdf0 test tag; V6 branch formats %r{addr}', skipping' and jumps to 0x5a60025 "
                  "past charge and acquire" % message.decode(),
        "v4_key": "0x5a5feb8/0x5a5febf: 4 bytes at rsp+0x90, tag 0 at rsp+0x8f",
        "charge": "0x5a60018 call 0x59db3a0 rsi=rsp+0x8f",
        "acquire": "0x5a60136 call [0x64e7528] rdx=rsp+0x8f, reached only from 0x5a6001f (lock slow paths 0x5a60482..0x5a604a5 only from the block)",
    }
    return out


# ---------------------------------------------------------------- part B
GATE, GATE_END = 0x154CE40, 0x154CFE0
HELPERS = {0x64E0F70: 0x15ED960, 0x64E0F78: 0x162A9A0, 0x64E0AA0: 0x16290D0}
STATE = X.HEAP_BASE + 0x100
NOW = X.HEAP_BASE + 0x200
S = 1_000_000_000
HOUR = 3600 * S
DAY1 = 86400 * S


def days_from_civil(y, m, d):
    """Days since 1970-01-01 in the proleptic Gregorian calendar."""
    y -= m <= 2
    era = y // 400
    yoe = y - era * 400
    doy = (153 * (m + (-3 if m > 2 else 9)) + 2) // 5 + d - 1
    doe = yoe * 365 + yoe // 4 - yoe // 100 + doy
    return era * 146097 + doe - 719468


def ymdf(days):
    """chrono 0.4.38 NaiveDate: (year << 13) | (ordinal << 4) | flags.

    Leap and weekday flags repeat every 400 years (146,097 days, a whole
    number of weeks), so they are taken from the same year of 2000..2399."""
    year = 1970
    while days_from_civil(year + 1, 1, 1) <= days:
        year += max(1, (days - days_from_civil(year + 1, 1, 1)) // 366)
    while days_from_civil(year, 1, 1) > days:
        year -= 1
    ordinal = days - days_from_civil(year, 1, 1) + 1
    alias = 2000 + year % 400
    iso = datetime.date(alias - 1, 12, 31).isoweekday()
    leap = year % 4 == 0 and (year % 100 != 0 or year % 400 == 0)
    flags = (0 if leap else 8) | (iso - 1 if iso > 1 else 7)
    return (year << 13) | (ordinal << 4) | flags


def sample(ns):
    days, rem = divmod(ns, DAY1)
    return ymdf(days), rem // S, rem % S


# NaiveDateTime::MAX (262142-12-31 23:59:59.999999999), the literal at 0x4679d0.
MAX_LITERAL = 0x4679D0
MAX_NS = days_from_civil(262142, 12, 31) * DAY1 + 86399 * S + (S - 1)


# (name, interval seconds, previous ns or None, now ns)
ROWS = [
    ("first_sample", 5.0, None, 100 * S),
    ("equal_deadline", 5.0, 100 * S, 105 * S),
    ("one_ns_past_deadline", 5.0, 100 * S, 105 * S + 1),
    ("one_ns_before_deadline", 5.0, 100 * S, 105 * S - 1),
    ("same_sample", 5.0, 100 * S, 100 * S),
    ("back_1ns", 5.0, 100 * S, 100 * S - 1),
    ("back_1s", 5.0, 100 * S, 99 * S),
    ("back_1h", 5.0, HOUR + 100 * S, 100 * S),
    ("back_1h_then_past_old_interval", 5.0, HOUR, 5 * S + 1),
    ("back_across_midnight", 5.0, DAY1 + S, DAY1 - S),
    ("back_one_day_same_time", 60.0, DAY1 + 30 * S, 30 * S),
    ("forward_across_midnight", 5.0, DAY1 - S, DAY1 + 4 * S + 1),
    ("forward_equal_across_midnight", 5.0, DAY1 - S, DAY1 + 4 * S),
    ("interval_60_equal", 60.0, 7 * S, 67 * S),
    ("interval_60_past", 60.0, 7 * S, 67 * S + 1),
    ("interval_60_back_59s", 60.0, 67 * S, 8 * S),
    # The deadline overflows NaiveDateTime and is replaced by the literal at 0x4679d0.
    ("overflow_now_below_max", 60.0, MAX_NS - 30 * S, MAX_NS - 1),
    ("overflow_now_is_max", 60.0, MAX_NS - 30 * S, MAX_NS),
    ("overflow_now_previous_day", 60.0, MAX_NS - 30 * S, MAX_NS - DAY1),
]


def restored(interval, prev, now):
    """src/net-utils Cadence::tick after this change: previous + interval < now."""
    return prev is None or min(prev + round(interval * S), MAX_NS) < now


def reanchor_92ba(interval, prev, now):
    """The predicate 92ba9612c0 introduced: now < last || previous + interval < now."""
    return prev is None or now < prev or min(prev + round(interval * S), MAX_NS) < now


def run_gate(image, row, patches=None):
    name, interval, prev, now = row
    m = X.Machine(image, patches)
    rel = image.relative()
    for slot, target in HELPERS.items():
        if rel.get(slot) != target:
            raise X.EvidenceError("slot %#x -> %#x" % (slot, rel.get(slot, 0)))
        m.memory.statics[slot] = target
    m.real = frozenset(HELPERS.values())
    m.memory.put_bytes(X.HEAP_BASE, bytes(0x400))
    p = (0, 0, 0) if prev is None else sample(prev)
    m.memory.put_bytes(STATE, struct.pack("<dIII", interval, *p))
    n = sample(now)
    m.memory.put_bytes(NOW, struct.pack("<III", *n))
    due = m.run(GATE, {X.RDI: STATE, X.RSI: NOW}) & 0xFF
    after = struct.unpack_from("<III", m.memory.bytes_at(STATE + 8, 12))
    return {"case": name, "interval": interval, "due": bool(due), "stored_now": after == n,
            "kept_previous": after == p, "steps": m.steps,
            "literal_maximum_path": 0x154CF86 in m.seen}


def emulate(image, patches=None):
    out = []
    for row in ROWS:
        try:
            out.append(run_gate(image, row, patches))
        except (X.Halt, X.EvidenceError) as exc:
            out.append({"case": row[0], "halt": str(exc)})
    return out


# Each mutation flips one comparison or the store path of 0x154ce40.
MUTATIONS = [
    ("date_setl_to_setg", {0x154CF78: 0x9F}),         # 0f 9c c2 -> 0f 9f c2 at 0x154cf77
    ("overflow_date_setl_to_setg", {0x154CF9F: 0x9F}),
    ("secs_setb_to_seta", {0x154CFAA: 0x97}),         # 0f 92 -> 0f 97 at 0x154cfa9
    ("nanos_jb_to_jbe", {0x154CFB4: 0x76}),           # 72 08 -> 76 08
    ("no_store_when_due", {0x154CFBE: 0xEB, 0x154CFBF: 0x0F}),  # jmp to mov al,1 at 0x154cfcf
    ("none_not_due", {0x154CE5B: 0x57}),     # je 0x154cfbe -> je 0x154cfb6 at 0x154ce59
]


def main():
    write = "--write" in sys.argv[1:]
    image = X.load_image()
    s, e = image.exact_fde(GATE)
    assert (s, e) == (GATE, GATE_END)
    static = static_evidence(image)
    off = image.offset(MAX_LITERAL)
    literal = struct.unpack_from("<III", image.blob, off)
    if literal != sample(MAX_NS):
        raise X.EvidenceError("literal %s != model maximum %s" % (literal, sample(MAX_NS)))
    rows = emulate(image)
    table = []
    bad = 0
    for row, spec in zip(rows, ROWS):
        if "halt" in row:
            raise X.EvidenceError("%s halted: %s" % (row["case"], row["halt"]))
        name, interval, prev, now = spec
        want = restored(interval, prev, now)
        alt = reanchor_92ba(interval, prev, now)
        stored_ok = row["stored_now"] if row["due"] else row["kept_previous"]
        ok = row["due"] == want and stored_ok and row["literal_maximum_path"] == name.startswith("overflow")
        bad += not ok
        table.append("%s\t%g\t%s\t%s\t%d\t%d\t%d\t%s" % (
            row["case"], interval, "-" if prev is None else prev, now, row["due"], want, alt,
            "stored" if row["due"] else "kept"))
    agree_92ba = sum(1 for r, spec in zip(rows, ROWS) if r["due"] == reanchor_92ba(*spec[1:]))
    controls = []
    for name, patch in MUTATIONS:
        got = emulate(image, patch)
        changed = [a["case"] for a, b in zip(got, rows) if a != b]
        controls.append({"mutation": name, "patch": {"%#x" % k: "%#04x" % v for k, v in patch.items()},
                         "changed_rows": changed})
    killed = sum(1 for c in controls if c["changed_rows"])
    tsv = "case\tinterval_s\tprevious_ns\tnow_ns\t115_due\trestored_rust\t92ba9612c0\t115_state\n" + \
        "\n".join(table) + "\n"
    doc = {
        "target": {"path": "artifacts/node/115/hl-node", "sha256": X.SHA256},
        "static_key_path": static,
        "cadence_gate": {"fde": "%#x..%#x" % (s, e), "helpers": {"%#x" % k: "%#x" % v for k, v in HELPERS.items()},
                         "rows": rows, "controls": controls},
        "vectors_sha256": hashlib.sha256(tsv.encode()).hexdigest(),
    }
    blob = json.dumps(doc, indent=1, sort_keys=True) + "\n"
    if write:
        (HERE / "vectors.tsv").write_text(tsv, encoding="utf-8")
        (HERE / "records.json").write_text(blob, encoding="utf-8")
    else:
        if (HERE / "vectors.tsv").read_text(encoding="utf-8") != tsv or (HERE / "records.json").read_text(encoding="utf-8") != blob:
            raise X.EvidenceError("retained vectors.tsv/records.json differ from the re-derivation")
    print("static key path: consensus_rpc, acquire, wrapper, provider, gossip_rpc OK")
    print("cadence rows=%d match_restored=%d match_92ba9612c0=%d controls_killed=%d/%d vectors_sha256=%s" % (
        len(rows), len(rows) - bad, agree_92ba, killed, len(controls), doc["vectors_sha256"]))
    if bad or killed != len(controls):
        sys.exit(1)


if __name__ == "__main__":
    main()
