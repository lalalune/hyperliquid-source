#!/usr/bin/env python3
"""RE-004 #3908: a spot amount from wire text to token units, run from node #115 bytes.

Stage 1 executes 0x43099f0 (amount text -> rust_decimal 96-bit decimal) in the shared
offline interpreter tools/x86_115.py, including everything it reaches in the binary:
Decimal::from_str_exact (GOT 0x64e95c0 -> 0x5c44210), the core f64 parser
(GOT 0x64e0048 -> 0x16876b0), the binary64 -> decimal kernel 0x5c43c60 and the
error drop 0x42320d0. Only libc and allocator entries are served by Python:
memcpy/memmove/memset/bcmp/memcmp (GLOB_DAT slots), jemalloc malloc
(GOT 0x64df480 -> 0x6355830) and sdallocx (GOT 0x64df4a0 -> 0x635de30).
Stage 2 feeds every accepted decimal to 0x421e9d0 (decimal x 10^digits -> u64) with
the vetted runner of tools/decimal_amount_scaler_115.py, for modes 0 (exact, the
named-asset path at 0x3c4a7bc) and 1 (tolerant, spotSend at 0x2c00539) and several
token digit counts (token record +0x49).

The captured binary is never executed: its bytes are read as data after the SHA-256
check. Output: vectors.tsv (one row per text and stage-2 setting).

  python3 emulate.py --write      regenerate vectors.tsv and summary.json
  python3 emulate.py --verify     regenerate in memory and require the committed files
  python3 emulate.py --self-test  --verify plus byte-patch corruption controls
"""
from __future__ import annotations

import argparse
import hashlib
import json
import random
import struct
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.path.insert(0, str(ROOT / "tools"))
import x86_115 as X  # noqa: E402
import decimal_amount_scaler_115 as S  # noqa: E402

SHA = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
PARSE = 0x43099F0
GOT_FROM_STR_EXACT, FROM_STR_EXACT = 0x64E95C0, 0x5C44210
GOT_F64_PARSE, F64_PARSE = 0x64E0048, 0x16876B0
GOT_MALLOC, MALLOC = 0x64DF480, 0x6355830
GOT_SDALLOCX, SDALLOCX = 0x64DF4A0, 0x635DE30
LIBC = {0x64DF508: "memcpy", 0x64DF568: "memmove", 0x64DF750: "memset", 0x64DF9F8: "bcmp", 0x64DFB50: "memcmp"}
OK_TAG, F64_REFUSED = 0x1A2, 0xB0
OUT = X.HEAP_BASE
TEXT = X.HEAP_BASE + 0x100
ARENA = X.HEAP_BASE + 0x1000
FAKE = 0xF0000000
MODES = (0, 1)
DIGITS = (0, 2, 6, 8, 18)

# Directed texts: grammar edges, signs, scales 0..29, the 96-bit edge, exponent and
# special-value fallbacks, and the tolerant-rounding edges of 0x421e9d0.
DIRECTED = [
    "0", "-0", "+0", "00", "0.0", "-0.0", ".5", "5.", ".", "", "-", "+", " 1", "1 ", "1_000", "_1", "1__0",
    "1.23", "123.45", "1234.5", "0.1", "0.01", "0.001", "0.0001", "1.230009", "1.23001", "1.2300049",
    "2.0005", "2.0015", "0.0005", "0.0015", "0.00049999", "0.000999", "0.001", "2.5", "3.5", "-2.5",
    "1e3", "1E3", "1e-3", "1.5e-7", "1e28", "1e29", "1e-28", "1e-29", "1e400", "1e-400", "-1e3",
    "inf", "-inf", "infinity", "NaN", "nan", "0x10", "1,0", "1.2.3", "abc", "1a", "a1", "--1", "+-1",
    "9223372036854775807", "9223372036854775806", "9223372036854775808", "18446744073709551615",
    "18446744073709551616", "922337203685.4775807", "92233720368.54775807", "0.9223372036854775807",
    "79228162514264337593543950335", "79228162514264337593543950336", "-79228162514264337593543950335",
    "792281625142643375935439503350", "7922816251426433759354395033.5", "7.9228162514264337593543950335",
    "0.0000000000000000000000000001", "0.00000000000000000000000000001", "0.0000000000000000000000000005",
    "1.0000000000000000000000000001", "1.00000000000000000000000000001", "0.1000000000000000000000000000",
    "12345678901234567890.12345678", "4294967296", "4294967295.5", "18446744073709551615.5",
    "100000000", "0.00000001", "0.000000005", "0.000000015", "99999999.99999999",
    "4.9e-324", "1e-310", "-1e-310", "2.2250738585072014e-308", "1.7976931348623157e308", "-1.5e-7",
]


def random_texts(seed=3908, count=160):
    rng = random.Random(seed)
    out = []
    for _ in range(count):
        whole = str(rng.choice([0, rng.randrange(10), rng.randrange(10**6), rng.randrange(10**12), rng.randrange(10**20)]))
        frac_len = rng.choice([0, 1, 2, 3, 4, 6, 8, 12, 18, 27, 28, 29, 30])
        frac = "".join(rng.choice("0123456789") for _ in range(frac_len))
        text = whole + ("." + frac if frac_len else "")
        if rng.random() < 0.15:
            text = "-" + text
        if rng.random() < 0.1:
            text += "e" + str(rng.randrange(-12, 13))
        out.append(text)
    return out


class Arena:
    def __init__(self):
        self.next = ARENA

    def malloc(self, m):
        size = m.regs[X.RDI]
        at = self.next
        self.next += (size + 15) // 16 * 16 + 16
        if self.next > X.HEAP_BASE + X.HEAP_SIZE:
            raise X.Halt("arena exhausted")
        m.regs[X.RAX] = at


def build_machine(image, patches=None):
    """x86_115 Machine that runs every reached #115 function and serves libc and the allocator."""
    m = X.Machine(image, patches)
    m.step_limit = 3_000_000
    bss = image.named[".bss"]
    bss_bytes = bytearray(bss["size"])
    locate = m.memory.locate

    def locate_with_bss(addr, count):
        buf, at = locate(addr, count)
        if buf is None and bss["address"] <= addr and addr + count <= bss["address"] + bss["size"]:
            return bss_bytes, addr - bss["address"]
        return buf, at

    m.memory.locate = locate_with_bss
    m.memory.statics.update(image.relative())
    externals = {}
    for slot, kind, _addend, sym in image.relocations():
        if kind == 6:
            fake = FAKE + 16 * len(externals)
            externals[fake] = (slot, sym)
            m.memory.statics[slot] = fake
    arena = Arena()
    hooks = {}

    def memcpy(mm):
        d, s, n = mm.regs[X.RDI], mm.regs[X.RSI], mm.regs[X.RDX]
        if n:
            mm.memory.put_bytes(d, mm.memory.bytes_at(s, n))
        mm.regs[X.RAX] = d

    def memset(mm):
        d, c, n = mm.regs[X.RDI], mm.regs[X.RSI] & 0xFF, mm.regs[X.RDX]
        if n:
            mm.memory.put_bytes(d, bytes([c]) * n)
        mm.regs[X.RAX] = d

    def compare(mm):
        a, b, n = mm.regs[X.RDI], mm.regs[X.RSI], mm.regs[X.RDX]
        r = 0
        for p, q in zip(mm.memory.bytes_at(a, n), mm.memory.bytes_at(b, n)):
            if p != q:
                r = p - q
                break
        mm.regs[X.RAX] = r & X.MASK[8]

    served = {"memcpy": memcpy, "memmove": memcpy, "memset": memset, "bcmp": compare, "memcmp": compare}
    by_slot = {slot: fake for fake, (slot, _) in externals.items()}
    for slot, name in LIBC.items():
        hooks[by_slot[slot]] = served[name]
    if image.relative()[GOT_MALLOC] != MALLOC or image.relative()[GOT_SDALLOCX] != SDALLOCX:
        raise X.EvidenceError("allocator GOT slots moved")
    hooks[MALLOC] = arena.malloc
    hooks[SDALLOCX] = lambda mm: None

    class Slots(dict):
        def get(self, key, default=None):
            if key in hooks:
                return hooks[key]
            if key in externals:
                def refuse(mm, slot=externals[key][0]):
                    raise X.Halt("unserved external slot %#x" % slot)
                return refuse
            return default

    class Reached:
        def __contains__(self, target):
            return target not in hooks and not FAKE <= target < FAKE + 16 * len(externals)

    m.slots = Slots()
    m.calls = hooks
    m.real = Reached()
    m.arena = arena
    return m


def parse_text(m, text):
    """Run 0x43099f0 once; returns ('ok', flags, hi, lo, mid) or ('err', tag)."""
    data = text.encode()
    m.memory.reset()
    m.arena.next = ARENA
    m.memory.put_bytes(TEXT, data or b"\0")
    m.run(PARSE, {X.RDI: OUT, X.RSI: TEXT, X.RDX: len(data)})
    tag = m.memory.read(OUT, 2)
    if tag == OK_TAG:
        return ("ok",) + struct.unpack("<IIII", m.memory.bytes_at(OUT + 4, 16))
    return ("err", tag)


def scale(scaler_image, parsed, mode, digits):
    _, flags, hi, lo, mid = parsed
    outcome, touches, _steps, _seen = S.run_scaler(scaler_image, flags, hi, lo, mid, mode, digits)
    if outcome[0] == "ok":
        return "ok:%d" % outcome[1], touches
    return "err", touches


def all_texts():
    seen, out = set(), []
    for t in DIRECTED + random_texts():
        if t not in seen:
            seen.add(t)
            out.append(t)
    return out


def generate(image, scaler_image, patches=None, texts=None):
    m = build_machine(image, patches)
    rows = ["text_hex\tparse\tflags\thi\tlo\tmid\tmode\tdigits\tscaled\ttouches"]
    stats = {"texts": 0, "parse_ok": 0, "parse_refused": 0, "scaled_rows": 0, "scaled_ok": 0, "scaled_err": 0,
             "tolerant_touches": 0}
    for text in texts or all_texts():
        stats["texts"] += 1
        parsed = parse_text(m, text)
        hx = text.encode().hex()
        if parsed[0] == "err":
            stats["parse_refused"] += 1
            rows.append("%s\terr:%#x\t-\t-\t-\t-\t-\t-\t-\t-" % (hx, parsed[1]))
            continue
        stats["parse_ok"] += 1
        words = "\t".join("%#x" % w for w in parsed[1:])
        for mode in MODES:
            for digits in DIGITS:
                result, touches = scale(scaler_image, parsed, mode, digits)
                stats["scaled_rows"] += 1
                stats["scaled_ok" if result.startswith("ok") else "scaled_err"] += 1
                stats["tolerant_touches"] += touches
                rows.append("%s\tok\t%s\t%d\t%d\t%s\t%d" % (hx, words, mode, digits, result, touches))
    return "\n".join(rows) + "\n", stats


# ---------------------------------------------------------------------------
# Stage 3: the token units reach a stored SpotBalance through 0x3bfa910.
# ---------------------------------------------------------------------------
APPLY = 0x3BFA910
HOLD_ALERT, TOTAL_ALERT = 0x6487478, 0x6487460  # Location operands of the two qtys alerts
ALERT, UNWRAP_FAILED = 0x4524E40, 0x1680C10     # GOT 0x64e4ea8 and 0x64df830 targets
SC = X.HEAP_BASE + 0x10000
BAL = X.HEAP_BASE + 0x20000
USER = X.HEAP_BASE + 0x30000
ROWS = X.HEAP_BASE + 0x40000
PX = 7
NTL_LIMIT = 1 << 62  # the stand-in notional hook answers q * 3 below this, nothing above


class Unwrap(Exception):
    pass


def apply_machine(image, patches=None):
    """Run 0x3bfa910's own bytes; the map lookups and the notional scaler are stand-ins."""
    m = X.Machine(image, patches)
    m.memory.statics.update(image.relative())
    m.alerts, m.holders = [], 0

    def ret(value):
        def hook(mm):
            mm.regs[X.RAX] = value
        return hook

    def alert(mm):
        if mm.regs[X.RDI] & 0xFFFFFFFF:
            raise X.Halt("alert kind is not zero")
        mm.alerts.append(mm.regs[X.RSI])

    def unwrap(mm):
        raise Unwrap()

    def holder(mm):
        mm.holders += 1

    def ntl(mm):
        q = mm.regs[X.RDI]
        if mm.regs[X.RDX] != PX:
            raise X.Halt("price operand is not the passed price")
        mm.keep_rdx = True
        if q < NTL_LIMIT:
            mm.regs[X.RAX], mm.regs[X.RDX] = 1, q * 3
        else:
            mm.regs[X.RAX], mm.regs[X.RDX] = 0, 0

    m.calls = {0x4717440: ret(0x1234), 0x3EE69C0: ret(0), 0x4717FB0: ret(ROWS), 0x3CCABB0: ret(0),
               0x3F16820: ret(BAL), 0x3C003C0: holder, 0x434F660: ntl}
    m.slots = {ALERT: alert, UNWRAP_FAILED: unwrap}
    return m


def apply_once(m, total, hold, entry_ntl, token, debit, units, px):
    m.memory.reset(0x50000)
    m.alerts, m.holders = [], 0
    m.memory.put_bytes(BAL, struct.pack("<QQQ", total, hold, entry_ntl))
    m.memory.put_bytes(USER, bytes(range(1, 21)))
    try:
        m.run(APPLY, {X.RDI: SC, X.RSI: USER, X.RDX: token, X.RCX: int(debit), X.R8: units, X.R9: px})
    except Unwrap:
        return "panic", m.alerts, m.holders
    return "%d,%d,%d" % struct.unpack("<QQQ", m.memory.bytes_at(BAL, 24)), m.alerts, m.holders


def starts(u):
    top = (1 << 64) - 1
    return sorted({(0, 0, 0), (u, u, 0), (u, 0, 5), (u + 1 & top, u, 1000), (u // 2, u // 2, 0),
                   (top, 0, 0), (top - u, 3, 9), (1 << 63, 1 << 62, 0x28F5C28F5C28F5B),
                   (12345, 12345, 0x28F5C28F5C28F5C), (3 * u & top, u, 17)})


def generate_balances(image, vectors, patches=None):
    units = sorted({int(f.split("\t")[8][3:]) for f in vectors.splitlines()[1:]
                    if f.split("\t")[8].startswith("ok:")})
    m = apply_machine(image, patches)
    rows = ["units\ttoken\tdebit\tpx\ttotal\thold\tentry_ntl\tresult\talerts\tholder_notes"]
    stats = {"units": len(units), "rows": 0, "panics": 0, "alerts": 0}
    for u in units:
        for total, hold, entry_ntl in starts(u):
            for token in (0, 1):
                for debit in (0, 1):
                    for px in (0, PX):
                        result, alerts, notes = apply_once(m, total, hold, entry_ntl, token, debit, u, px)
                        stats["rows"] += 1
                        stats["panics"] += result == "panic"
                        stats["alerts"] += len(alerts)
                        rows.append("%d\t%d\t%d\t%d\t%d\t%d\t%d\t%s\t%s\t%d" % (
                            u, token, debit, px, total, hold, entry_ntl, result,
                            ",".join("%#x" % a for a in alerts) or "-", notes))
    return "\n".join(rows) + "\n", stats


# Byte patches inside 0x43099f0 and 0x3bfa910; each must change at least one emitted row.
CONTROLS = [
    ("exact_tag_6_to_7", 0x4309A1B, 0x06, 0x07),            # cmp ebp,6: exact parse no longer accepted
    ("f64_error_byte_1_to_0", 0x4309A52, 0x01, 0x00),       # cmp byte [rsp+0x50],1: float error not seen
    ("sign_setns_to_sets", 0x4309AEC, 0x99, 0x98),           # setns cl: fallback sign inverted
    ("normal_bias_fbcd_to_fbce", 0x4309AC2, 0xCD, 0xCE),    # normal exponent bias 1075 -> 1074
    ("kernel_round_flag_1_to_0", 0x4309B00, 0x01, 0x00),    # r9d=1 rounding flag of 0x5c43c60
    ("credit_saturate_cmovae_to_cmovb", 0x3BFAC02, 0x43, 0x42),  # cmovae rax,rbp: credit overflow value
    ("hold_clamp_jae_to_jb", 0x3BFAA17, 0x73, 0x72),       # jae after hold - amount
    ("ntl_limit_5c_to_5d", 0x3BFAAB5, 0x5C, 0x5D),        # 0x28f5c28f5c28f5c proportional limit
    ("ntl_credit_cmovne_to_cmove", 0x3BFAB93, 0x45, 0x44),  # cmovne r14,r13: first credit prices the sum
]


def load():
    blob = (ROOT / "artifacts/node/115/hl-node").read_bytes()
    if hashlib.sha256(blob).hexdigest() != SHA:
        raise SystemExit("target digest differs from node #115")
    return X.Image(blob), S.load_image(blob), blob


def main(argv=None):
    ap = argparse.ArgumentParser()
    g = ap.add_mutually_exclusive_group(required=True)
    g.add_argument("--write", action="store_true")
    g.add_argument("--verify", action="store_true")
    g.add_argument("--self-test", action="store_true")
    a = ap.parse_args(argv)
    image, scaler_image, blob = load()
    for va, old, _new in [(c[1], c[2], c[3]) for c in CONTROLS]:
        if blob[image.offset(va)] != old:
            raise SystemExit("control byte at %#x is not %#x" % (va, old))
    text, stats = generate(image, scaler_image)
    balances, bstats = generate_balances(image, text)
    summary = {"parse_and_scale": stats, "apply_delta": bstats}
    if a.write:
        (HERE / "vectors.tsv").write_text(text)
        (HERE / "balances.tsv").write_text(balances)
        (HERE / "summary.json").write_text(json.dumps(summary, indent=1, sort_keys=True) + "\n")
        print("wrote", summary)
        return 0
    if (HERE / "vectors.tsv").read_text() != text:
        raise SystemExit("vectors.tsv differs from the #115 emulation")
    if (HERE / "balances.tsv").read_text() != balances:
        raise SystemExit("balances.tsv differs from the #115 emulation")
    if json.loads((HERE / "summary.json").read_text()) != summary:
        raise SystemExit("summary.json differs")
    print("%d texts, %d parsed, %d refused, %d scaler rows re-derived from #115 bytes" % (
        stats["texts"], stats["parse_ok"], stats["parse_refused"], stats["scaled_rows"]))
    print("%d apply-delta rows over %d distinct unit amounts re-derived from #115 bytes" % (
        bstats["rows"], bstats["units"]))
    if a.self_test:
        rejected = 0
        texts = all_texts()
        for name, va, old, new in CONTROLS:
            try:
                if APPLY <= va < 0x3BFAC09:
                    mutated, _ = generate_balances(image, text, {va: new})
                    changed = mutated != balances
                else:
                    mutated, _ = generate(image, scaler_image, {va: new}, texts)
                    changed = mutated != text
            except (X.Halt, X.EvidenceError, S.cpu.ToolError) as exc:
                changed = True
                print("  halted: %s" % exc)
            rejected += changed
            print("control %-30s %s" % (name, "rejected" if changed else "NOT DETECTED"))
        print("%d/%d byte-patch controls rejected" % (rejected, len(CONTROLS)))
        if rejected != len(CONTROLS):
            return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
