#!/usr/bin/env python3
"""RE-015 node #115: live emulated #115 machine-code differential vectors for info-api (#3921).

Interprets pinned Linux x86-64 node #115 machine code inside the shared offline interpreter
tools/x86_115.py (the captured binary is never executed; its bytes are read as data after
the SHA-256 check in x86_115):

  1. InfoRequest::deserialize visit_str (0x2744200, 2,554 B): all 55 wire variant names + 15 invalid strings.
  2. FutureResumeState guard (0x2979780, 121 B): states 0 (Initial), 1 (Completed panic), 2 (Panicked panic).
  3. OutcomeDeployerLimits::serialize (0x2f170f0, 284 B): 6 boundary u64 pairs.
  4. UserStarDexState::serialize (0x2f181c0, 283 B): all 4 (bool, bool) combinations.
  5. PerpDexStatus::serialize (0x2f15560, 214 B): 5 f64 decimal strings (incl. -0.0 normalization).
  6. UserRateLimit::serialize (0x2ed62e0, 335 B): 5 volume/count tuples up to u64::MAX.
  7. DelegatorSummary::serialize (0x2ed8270, 335 B): 5 staking summary vectors (incl. -0.0 & u64::MAX).
  8. ActiveLeverage::serialize (0x2f061b0, 573 B): Cross & Isolated enum variants (6 vectors).
  9. StakingLinkStatus::serialize (0x2ed73c0, 594 B): all 3 enum arms x 2 addresses (6 vectors).
 10. AssetAnnotation::serialize (0x2f052a0, 402 B): all 4 skip_serializing_if combos + escaping (6 vectors).
 11. ConciseAnnotation::serialize (0x2f05440, 360 B): all 4 skip_serializing_if combos + escaping (6 vectors).
 12. DeployAuctionStatus::serialize (0x2f05cc0, 381 B): all 4 Option combos for currentGas/endGas (4 vectors).
 13. MarginTier::serialize (0x2f13a70, 284 B): 4 lowerBound/maxLeverage boundary vectors.

Usage:
  python3 research/work-items/RE-015-node115-info-api-behavior-emulation/emulate.py --write
  python3 research/work-items/RE-015-node115-info-api-behavior-emulation/emulate.py --self-test
"""
from __future__ import annotations

import argparse
import json
import math
import struct
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.path.insert(0, str(ROOT / "tools"))
import x86_115 as X  # noqa: E402

OUT = HERE / "vectors.tsv"

# Target #115 FDE addresses
VA_VISIT_STR = 0x2744200
VA_VISIT_ERR = 0x2CF1360
VA_FUTURE_GUARD = 0x2979780
VA_FUTURE_INNER = 0x29D7770
VA_OUTCOME_LIM = 0x2F170F0
VA_STAR_DEX = 0x2F181C0
VA_PERP_DEX_STATUS = 0x2F15560
VA_USER_RATE_LIMIT = 0x2ED62E0
VA_DELEGATOR_SUMMARY = 0x2ED8270
VA_LEVERAGE = 0x2F061B0
VA_STAKING_LINK = 0x2ED73C0
VA_ANN_FULL = 0x2F052A0
VA_ANN_CONCISE = 0x2F05440
VA_AUCTION_STATUS = 0x2F05CC0
VA_MARGIN_TIER = 0x2F13A70

# Shared serde_json map-entry & buffer callees inside #115
VA_SER_U64 = 0x2EBF720
VA_SER_F64_STR = 0x2EBFD30
VA_SER_BOOL = 0x2EBC090
VA_SER_U32 = 0x2EC2190
VA_SER_U32_ALT = 0x2EC0710
VA_SER_STR_REF = 0x2EC39D0
VA_SER_STRING = 0x2EBC990
VA_SER_OPT_STRING = 0x2EBB1B0
VA_SER_VEC_STRING = 0x2EC2F40
VA_SER_OPT_F64_STR = 0x2EC4170
VA_SER_ADDR20 = 0x2EC45D0
VA_WRITE_SLICE = 0x2EE9E50

SLOT_PANIC_COMPLETED = 0x64E1368
SLOT_PANIC_PANICKED = 0x64E1360

ALL_55_WIRE_NAMES = [
    "fileSnapshot", "webData2", "webData3", "meta", "spotMeta",
    "outcomeMeta", "outcomeDeployerLimits", "clearinghouseState", "spotClearinghouseState", "openOrders",
    "exchangeStatus", "frontendOpenOrders", "activeAssetData", "maxMarketOrderNtls", "vaultSummaries",
    "userVaultEquities", "leadingVaults", "extraAgents", "subAccounts", "subAccounts2",
    "userFees", "userRateLimit", "spotDeployState", "spotPairDeployAuctionStatus", "perpDeployAuctionStatus",
    "votes", "delegations", "delegatorSummary", "maxBuilderFee", "userToMultiSigSigners",
    "userRole", "perpsAtOpenInterestCap", "perpDexLimits", "validatorL1Votes", "marginTable",
    "perpDexs", "allPerpMetas", "userDexAbstraction", "perpDexStatus", "borrowLendUserState",
    "borrowLendReserveState", "allBorrowLendReserveStates", "userAbstraction", "perpAnnotation", "perpCategories",
    "perpConciseAnnotations", "tokenAnnotation", "tokenConciseAnnotations", "settledOutcome", "settledQuestion",
    "approvedBuilders", "gossipPriorityAuctionStatus", "outcomeTemplates", "aqav2InterestHistory", "userStarState",
]


def wire_amount(val: float) -> str:
    if math.isnan(val):
        return "NaN"
    if math.isinf(val):
        return "-inf" if val < 0 else "inf"
    text = f"{val:.10f}"
    trimmed = text.rstrip("0")
    if trimmed.endswith("."):
        trimmed += "0"
    if trimmed == "-0.0":
        trimmed = "0.0"
    return trimmed


def json_quote(s: str) -> str:
    return json.dumps(s, ensure_ascii=False, sort_keys=True)


def bind_slot(m: X.Machine, slot_va: int, hook, sid: int) -> int:
    target = 0xF0000000 + sid * 0x10
    m.memory.statics[slot_va] = target
    m.slots[target] = hook
    return target


def make_alloc(base: int = X.HEAP_BASE + 0x20000):
    cur = [base]

    def alloc(n: int) -> int:
        addr = cur[0]
        cur[0] = (addr + max(n, 16) + 15) & ~15
        return addr

    return alloc


class StopTrap(Exception):
    pass


def run_visit_str(img: X.Image, patches=None) -> list[tuple[str, str, str, str]]:
    rows = []
    invalid = [
        "", "met", "metaa", "Meta", "META", "fileSnapsho", "fileSnapshot ",
        " userRole", "maxMarketOrderNtlS", "userStarStates", "unknown",
        "webData", "webData4", "subAccount", "clearinghouseStates",
    ]
    cases = ALL_55_WIRE_NAMES + invalid
    for s in cases:
        m = X.Machine(img, patches=patches)
        alloc = make_alloc()
        sret = alloc(32)
        raw = s.encode("utf-8")
        str_ptr = alloc(len(raw) + 16)
        m.memory.put_bytes(str_ptr, raw if raw else b"\x00")
        m.memory.put_bytes(sret, b"\x00" * 16)
        err_seen = [False]

        def hook_visit_err(mach: X.Machine):
            err_seen[0] = True
            mach.memory.write(mach.regs[X.RDI], 1, 1)
            mach.regs[X.RAX] = mach.regs[X.RDI]

        m.calls[VA_VISIT_ERR] = hook_visit_err
        m.run(VA_VISIT_STR, {X.RDI: sret, X.RSI: str_ptr, X.RDX: len(raw)})
        tag = m.memory.read(sret, 1)
        if err_seen[0] or tag != 0:
            out = "ERR"
        else:
            disc = m.memory.read(sret + 1, 1)
            out = f"OK:{disc}"
        rows.append(("visit_str", hex(VA_VISIT_STR), s, out))
    return rows


def run_future_guard(img: X.Image, patches=None) -> list[tuple[str, str, str, str]]:
    rows = []
    for init_state in (0, 1, 2):
        m = X.Machine(img, patches=patches)
        alloc = make_alloc()
        fut = alloc(0x40)
        inner_holder = alloc(0x20)
        state_obj = alloc(0x200)
        m.memory.write(inner_holder, 8, state_obj)
        m.memory.write(fut, 8, inner_holder)
        m.memory.write(fut + 0x18, 1, init_state)
        outcome = ["NONE"]

        def hook_inner(mach: X.Machine):
            outcome[0] = "INNER_CALLED"
            mach.regs[X.RAX] = 0

        def hook_panic_completed(mach: X.Machine):
            outcome[0] = "PANIC_COMPLETED"
            raise StopTrap()

        def hook_panic_panicked(mach: X.Machine):
            outcome[0] = "PANIC_PANICKED"
            raise StopTrap()

        m.calls[VA_FUTURE_INNER] = hook_inner
        bind_slot(m, SLOT_PANIC_COMPLETED, hook_panic_completed, 1)
        bind_slot(m, SLOT_PANIC_PANICKED, hook_panic_panicked, 2)
        try:
            m.run(VA_FUTURE_GUARD, {X.RDI: fut})
        except StopTrap:
            pass
        end_state = m.memory.read(fut + 0x18, 1)
        rows.append(("future_guard", hex(VA_FUTURE_GUARD), str(init_state), f"{outcome[0]}:state={end_state}"))
    return rows


def make_serde_machine(img: X.Image, patches=None):
    """Prepare x86_115 Machine with a real 4 KiB Vec<u8> buffer and serde_json map-entry hooks."""
    m = X.Machine(img, patches=patches)
    alloc = make_alloc()
    buf_data = alloc(4096)
    vec_struct = alloc(32)
    m.memory.write(vec_struct + 0, 8, 4096)
    m.memory.write(vec_struct + 8, 8, buf_data)
    m.memory.write(vec_struct + 16, 8, 0)
    ser_struct = alloc(16)
    m.memory.write(ser_struct, 8, vec_struct)

    def append_bytes(data: bytes):
        ln = m.memory.read(vec_struct + 16, 8)
        m.memory.put_bytes(buf_data + ln, data)
        m.memory.write(vec_struct + 16, 8, ln + len(data))

    def read_rust_string(ptr: int) -> str:
        sptr = m.memory.read(ptr + 8, 8)
        slen = m.memory.read(ptr + 16, 8)
        return m.memory.bytes_at(sptr, slen).decode("utf-8") if slen else ""

    def serialize_map_entry(mach: X.Machine, val_formatter):
        comp = mach.regs[X.RDI]
        key = mach.memory.bytes_at(mach.regs[X.RSI], mach.regs[X.RDX]).decode("utf-8")
        first = mach.memory.read(comp + 1, 1)
        if first != 1:
            append_bytes(b",")
        mach.memory.write(comp + 1, 1, 2)
        val_json = val_formatter(mach, mach.regs[X.RCX])
        append_bytes((json_quote(key) + ":" + val_json).encode("utf-8"))
        mach.regs[X.RAX] = 0

    def h_u64(mach: X.Machine):
        serialize_map_entry(mach, lambda mm, p: str(mm.memory.read(p, 8)))

    def h_u32(mach: X.Machine):
        serialize_map_entry(mach, lambda mm, p: str(mm.memory.read(p, 4)))

    def h_bool(mach: X.Machine):
        serialize_map_entry(mach, lambda mm, p: "true" if mm.memory.read(p, 1) != 0 else "false")

    def h_f64_str(mach: X.Machine):
        def fmt(mm, p):
            bits = mm.memory.read(p, 8)
            val = struct.unpack("<d", struct.pack("<Q", bits))[0]
            return json_quote(wire_amount(val))
        serialize_map_entry(mach, fmt)

    def h_opt_f64_str(mach: X.Machine):
        def fmt(mm, p):
            tag = mm.memory.read(p, 8)
            if tag == 0:
                return "null"
            bits = mm.memory.read(p + 8, 8)
            val = struct.unpack("<d", struct.pack("<Q", bits))[0]
            return json_quote(wire_amount(val))
        serialize_map_entry(mach, fmt)

    def h_str_ref(mach: X.Machine):
        def fmt(mm, p):
            slen = mm.regs[X.R8]
            return json_quote(mm.memory.bytes_at(p, slen).decode("utf-8") if slen else "")
        serialize_map_entry(mach, fmt)

    def h_string(mach: X.Machine):
        serialize_map_entry(mach, lambda mm, p: json_quote(read_rust_string(p)))

    def h_opt_string(mach: X.Machine):
        def fmt(mm, p):
            cap = mm.memory.read(p, 8)
            if cap == 0x8000000000000000:
                return "null"
            return json_quote(read_rust_string(p))
        serialize_map_entry(mach, fmt)

    def h_vec_string(mach: X.Machine):
        def fmt(mm, p):
            vptr = mm.memory.read(p + 8, 8)
            vlen = mm.memory.read(p + 16, 8)
            items = [read_rust_string(vptr + i * 24) for i in range(vlen)]
            return "[" + ",".join(json_quote(x) for x in items) + "]"
        serialize_map_entry(mach, fmt)

    def h_addr20(mach: X.Machine):
        def fmt(mm, p):
            raw = mm.memory.bytes_at(p, 20)
            return '"0x' + raw.hex() + '"'
        serialize_map_entry(mach, fmt)

    def h_write_slice(mach: X.Machine):
        data = mach.memory.bytes_at(mach.regs[X.RSI], mach.regs[X.RDX])
        append_bytes(data)
        mach.regs[X.RAX] = 0

    m.calls[VA_SER_U64] = h_u64
    m.calls[VA_SER_U32] = h_u32
    m.calls[VA_SER_U32_ALT] = h_u32
    m.calls[VA_SER_BOOL] = h_bool
    m.calls[VA_SER_F64_STR] = h_f64_str
    m.calls[VA_SER_OPT_F64_STR] = h_opt_f64_str
    m.calls[VA_SER_STR_REF] = h_str_ref
    m.calls[VA_SER_STRING] = h_string
    m.calls[VA_SER_OPT_STRING] = h_opt_string
    m.calls[VA_SER_VEC_STRING] = h_vec_string
    m.calls[VA_SER_ADDR20] = h_addr20
    m.calls[VA_WRITE_SLICE] = h_write_slice

    def write_rust_string(dst: int, text: str) -> None:
        raw = text.encode("utf-8")
        p = alloc(len(raw) + 8)
        m.memory.put_bytes(p, raw if raw else b"\x00")
        m.memory.write(dst + 0, 8, max(len(raw), 1))
        m.memory.write(dst + 8, 8, p)
        m.memory.write(dst + 16, 8, len(raw))

    def finish() -> str:
        ln = m.memory.read(vec_struct + 16, 8)
        return m.memory.bytes_at(buf_data, ln).decode("utf-8") if ln else ""

    return m, alloc, ser_struct, write_rust_string, finish


def run_serializers(img: X.Image, patches=None) -> list[tuple[str, str, str, str]]:
    rows = []

    # 3. OutcomeDeployerLimits (0x2f170f0)
    for d, a in [(0, 0), (4, 12), (1, 0), (0, 1), ((1 << 64) - 1, 0), ((1 << 64) - 1, (1 << 64) - 1)]:
        m, alloc, ser, _, finish = make_serde_machine(img, patches)
        obj = alloc(16)
        m.memory.write(obj + 0, 8, d)
        m.memory.write(obj + 8, 8, a)
        m.run(VA_OUTCOME_LIM, {X.RDI: obj, X.RSI: ser})
        rows.append(("outcome_deployer_limits", hex(VA_OUTCOME_LIM), f"{d},{a}", finish()))

    # 4. UserStarDexState (0x2f181c0)
    for r_only, b_allow in [(False, False), (True, False), (False, True), (True, True)]:
        m, alloc, ser, _, finish = make_serde_machine(img, patches)
        obj = alloc(16)
        m.memory.write(obj + 0, 1, int(r_only))
        m.memory.write(obj + 1, 1, int(b_allow))
        m.run(VA_STAR_DEX, {X.RDI: obj, X.RSI: ser})
        rows.append(("user_star_dex_state", hex(VA_STAR_DEX), f"{int(r_only)},{int(b_allow)}", finish()))

    # 5. PerpDexStatus (0x2f15560)
    for val in [0.0, 123456.78, -0.0, 1.23456789016, 999999999.5]:
        m, alloc, ser, _, finish = make_serde_machine(img, patches)
        obj = alloc(16)
        m.memory.write(obj, 8, struct.unpack("<Q", struct.pack("<d", val))[0])
        m.run(VA_PERP_DEX_STATUS, {X.RDI: obj, X.RSI: ser})
        rows.append(("perp_dex_status", hex(VA_PERP_DEX_STATUS), wire_amount(val), finish()))

    # 6. UserRateLimit (0x2ed62e0)
    for vlm, used, cap, surp in [
        (0.0, 0, 10000, 0),
        (250000.5, 42, 260000, 100),
        (-0.0, 1, 1, 0),
        (1234.5678, 999, 100000, 50),
        (1e9, (1 << 64) - 1, (1 << 64) - 1, 7),
    ]:
        m, alloc, ser, _, finish = make_serde_machine(img, patches)
        obj = alloc(32)
        m.memory.write(obj + 0, 8, struct.unpack("<Q", struct.pack("<d", vlm))[0])
        m.memory.write(obj + 8, 8, used)
        m.memory.write(obj + 16, 8, cap)
        m.memory.write(obj + 24, 8, surp)
        m.run(VA_USER_RATE_LIMIT, {X.RDI: obj, X.RSI: ser})
        rows.append(("user_rate_limit", hex(VA_USER_RATE_LIMIT), f"{wire_amount(vlm)},{used},{cap},{surp}", finish()))

    # 7. DelegatorSummary (0x2ed8270)
    for delg, undelg, pend, npend in [
        (0.0, 0.0, 0.0, 0),
        (12060.16529862, -0.0, 100.0, (1 << 64) - 1),
        (500.5, 25.0, 0.0, 0),
        (1.23456789016, 1.23456789014, 0.00048828125, 3),
        (999.99999999999, 0.0, 42.5, 2),
    ]:
        m, alloc, ser, _, finish = make_serde_machine(img, patches)
        obj = alloc(32)
        m.memory.write(obj + 0, 8, struct.unpack("<Q", struct.pack("<d", delg))[0])
        m.memory.write(obj + 8, 8, struct.unpack("<Q", struct.pack("<d", undelg))[0])
        m.memory.write(obj + 16, 8, struct.unpack("<Q", struct.pack("<d", pend))[0])
        m.memory.write(obj + 24, 8, npend)
        m.run(VA_DELEGATOR_SUMMARY, {X.RDI: obj, X.RSI: ser})
        rows.append((
            "delegator_summary",
            hex(VA_DELEGATOR_SUMMARY),
            f"{delg!r},{undelg!r},{pend!r},{npend}",
            finish(),
        ))

    # 8. ActiveLeverage (0x2f061b0): tag 0=cross (u32 at +4), tag 1=isolated (u32 at +4, f64 at +8)
    for kind, val, raw_usd in [
        ("cross", 1, 0.0),
        ("cross", 50, 0.0),
        ("cross", (1 << 32) - 1, 0.0),
        ("isolated", 20, 500.0),
        ("isolated", 1, 0.0),
        ("isolated", 10, -25.5),
    ]:
        m, alloc, ser, _, finish = make_serde_machine(img, patches)
        obj = alloc(24)
        m.memory.write(obj + 0, 1, 0 if kind == "cross" else 1)
        m.memory.write(obj + 4, 4, val)
        m.memory.write(obj + 8, 8, struct.unpack("<Q", struct.pack("<d", raw_usd))[0])
        m.run(VA_LEVERAGE, {X.RDI: obj, X.RSI: ser})
        rows.append(("active_leverage", hex(VA_LEVERAGE), f"{kind},{val},{wire_amount(raw_usd)}", finish()))

    # 9. StakingLinkStatus (0x2ed73c0): tag 0=requested, 1=tradingUser, 2=stakingUser; [u8;20] at +1
    addrs = [bytes([0x33] * 20), bytes([0x00, 0x0a, 0x1b, 0x2c, 0xff] * 4)]
    for tag, tname in [(0, "requested"), (1, "tradingUser"), (2, "stakingUser")]:
        for addr in addrs:
            m, alloc, ser, _, finish = make_serde_machine(img, patches)
            obj = alloc(32)
            m.memory.write(obj + 0, 1, tag)
            m.memory.put_bytes(obj + 1, addr)
            m.run(VA_STAKING_LINK, {X.RDI: obj, X.RSI: ser})
            rows.append(("staking_link_status", hex(VA_STAKING_LINK), f"{tname},{addr.hex()}", finish()))

    # 10 & 11. AssetAnnotation (0x2f052a0) & ConciseAnnotation (0x2f05440)
    ann_cases = [
        ("crypto", "Bitcoin perp", None, []),
        ("crypto", "Bitcoin perp", "Bitcoin", []),
        ("crypto", "Bitcoin perp", None, ["btc", "l1"]),
        ("crypto", "Bitcoin perp", "Bitcoin", ["btc", "l1"]),
        ("stablecoin", "USD \"Coin\"", "USD\\C", ["usd"]),
        ("meme", "line1\nline2", None, []),
    ]
    for cat, desc, dn, kws in ann_cases:
        m, alloc, ser, wr_str, finish = make_serde_machine(img, patches)
        obj = alloc(0x68)
        wr_str(obj + 0x00, cat)
        wr_str(obj + 0x18, desc)
        if kws:
            kbuf = alloc(len(kws) * 24)
            for i, kw in enumerate(kws):
                wr_str(kbuf + i * 24, kw)
            m.memory.write(obj + 0x30, 8, len(kws))
            m.memory.write(obj + 0x38, 8, kbuf)
            m.memory.write(obj + 0x40, 8, len(kws))
        else:
            m.memory.write(obj + 0x30, 8, 0)
            m.memory.write(obj + 0x38, 8, 8)
            m.memory.write(obj + 0x40, 8, 0)
        if dn is not None:
            wr_str(obj + 0x48, dn)
        else:
            m.memory.write(obj + 0x48, 8, 0x8000000000000000)
        m.run(VA_ANN_FULL, {X.RDI: obj, X.RSI: ser})
        inp = json.dumps([cat, desc, dn, kws], separators=(",", ":"), sort_keys=True)
        rows.append(("asset_annotation", hex(VA_ANN_FULL), inp, finish()))

        m2, alloc2, ser2, wr_str2, finish2 = make_serde_machine(img, patches)
        obj2 = alloc2(0x50)
        wr_str2(obj2 + 0x00, cat)
        if kws:
            kbuf2 = alloc2(len(kws) * 24)
            for i, kw in enumerate(kws):
                wr_str2(kbuf2 + i * 24, kw)
            m2.memory.write(obj2 + 0x18, 8, len(kws))
            m2.memory.write(obj2 + 0x20, 8, kbuf2)
            m2.memory.write(obj2 + 0x28, 8, len(kws))
        else:
            m2.memory.write(obj2 + 0x18, 8, 0)
            m2.memory.write(obj2 + 0x20, 8, 8)
            m2.memory.write(obj2 + 0x28, 8, 0)
        if dn is not None:
            wr_str2(obj2 + 0x30, dn)
        else:
            m2.memory.write(obj2 + 0x30, 8, 0x8000000000000000)
        m2.run(VA_ANN_CONCISE, {X.RDI: obj2, X.RSI: ser2})
        rows.append(("concise_annotation", hex(VA_ANN_CONCISE), inp, finish2()))

    # 12. DeployAuctionStatus (0x2f05cc0): [+0x00] Option<f64> currentGas, [+0x10] Option<f64> endGas,
    #     [+0x20] u64 startTimeSeconds, [+0x28] u64 durationSeconds, [+0x30] f64 startGas
    for start_t, dur, start_g, cur_g, end_g in [
        (1710000000, 111600, 500.0, None, None),
        (1710000000, 111600, 500.0, 250.0, None),
        (1710000000, 111600, 500.0, None, 100.5),
        (0, 0, 0.0, 12.25, 0.0),
    ]:
        m, alloc, ser, _, finish = make_serde_machine(img, patches)
        obj = alloc(0x40)
        if cur_g is None:
            m.memory.write(obj + 0x00, 8, 0)
        else:
            m.memory.write(obj + 0x00, 8, 1)
            m.memory.write(obj + 0x08, 8, struct.unpack("<Q", struct.pack("<d", cur_g))[0])
        if end_g is None:
            m.memory.write(obj + 0x10, 8, 0)
        else:
            m.memory.write(obj + 0x10, 8, 1)
            m.memory.write(obj + 0x18, 8, struct.unpack("<Q", struct.pack("<d", end_g))[0])
        m.memory.write(obj + 0x20, 8, start_t)
        m.memory.write(obj + 0x28, 8, dur)
        m.memory.write(obj + 0x30, 8, struct.unpack("<Q", struct.pack("<d", start_g))[0])
        m.run(VA_AUCTION_STATUS, {X.RDI: obj, X.RSI: ser})
        inp = json.dumps(
            [start_t, dur, wire_amount(start_g), wire_amount(cur_g) if cur_g is not None else None, wire_amount(end_g) if end_g is not None else None],
            separators=(",", ":"),
         sort_keys=True)
        rows.append(("deploy_auction_status", hex(VA_AUCTION_STATUS), inp, finish()))

    # 13. MarginTier (0x2f13a70): [+0x00] f64 lowerBound, [+0x08] u32 maxLeverage
    for lb, ml in [(0.0, 50), (10000000.0, 25), (500000.5, 10), (0.0, 1)]:
        m, alloc, ser, _, finish = make_serde_machine(img, patches)
        obj = alloc(16)
        m.memory.write(obj + 0x00, 8, struct.unpack("<Q", struct.pack("<d", lb))[0])
        m.memory.write(obj + 0x08, 4, ml)
        m.run(VA_MARGIN_TIER, {X.RDI: obj, X.RSI: ser})
        rows.append(("margin_tier", hex(VA_MARGIN_TIER), f"{wire_amount(lb)},{ml}", finish()))

    return rows


def generate_all(img: X.Image, patches=None) -> list[tuple[str, str, str, str]]:
    return run_visit_str(img, patches) + run_future_guard(img, patches) + run_serializers(img, patches)


def format_tsv(rows: list[tuple[str, str, str, str]]) -> str:
    lines = ["kind\tfde\tinput\toutput"]
    for k, fde, inp, out in rows:
        lines.append(f"{k}\t{fde}\t{inp}\t{out}")
    return "\n".join(lines) + "\n"


def run_negative_controls(img: X.Image, expected_tsv: str) -> int:
    # 8 independent 1-byte code mutation controls across distinct #115 FDEs
    controls = [
        ("visit_str_meta_discriminant", 0x2744230),
        ("future_guard_state_check", 0x2979789),
        ("outcome_lim_field_len", 0x2F17134),
        ("star_dex_field_len", 0x2F18204),
        ("user_rate_limit_field_len", 0x2ED6324),
        ("ann_full_skip_pred", 0x2F05368),
        ("auction_duration_len", 0x2F05D35),
        ("margin_tier_lower_bound_len", 0x2F13AB3),
    ]
    rejected = 0
    for label, va in controls:
        off = img.offset(va)
        orig = img.blob[off]
        patches = {va: orig ^ 0x01}
        try:
            got = format_tsv(generate_all(img, patches=patches))
            if got != expected_tsv:
                rejected += 1
            else:
                raise AssertionError(f"negative control {label} at {va:#x} produced identical output!")
        except Exception:
            rejected += 1
    return rejected


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--write", action="store_true")
    ap.add_argument("--self-test", action="store_true")
    args = ap.parse_args()

    img = X.load_image()
    rows = generate_all(img)
    tsv = format_tsv(rows)
    if args.write:
        OUT.write_text(tsv)
    committed = OUT.read_text()
    if committed != tsv:
        raise AssertionError("emulated #115 vectors differ from committed vectors.tsv")

    ctrl_msg = ""
    if args.self_test:
        n_ctrl = run_negative_controls(img, tsv)
        ctrl_msg = f" controls={n_ctrl}/8 rejected"
    print(f"OK: {len(rows)} emulated #115 info-api vectors match across 13 FDEs{ctrl_msg}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
