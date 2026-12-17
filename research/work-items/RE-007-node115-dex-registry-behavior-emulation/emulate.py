#!/usr/bin/env python3
"""RE-007 node #115 dex-registry behavior: live emulated differential vectors via tools/x86_115.py.

Runs pinned Linux x86-64 node #115 machine code inside the shared offline interpreter tools/x86_115.py
(the captured binary is never executed; its bytes are read as data after the SHA-256 check in x86_115):

  1. HIP-3 schema / record decode & encode (7 FDEs):
     - DexKind RMP visit_str (0x2b94d80) & visit_bytes (0x2b94ca0)
     - DisabledState RMP visit_str (0x2b955c0) & JSON visit_str (0x2b954f0)
     - Hip3Star 8-variant RMP visit_str (0x2ba41c0) & JSON visit_str (0x2ba4030)
     - Hip3DisabledRecord / Hip3State 5-field MessagePack encoder (0x2bc06a0, Array & Map modes)
  2. PerpDexes / Clearinghouses indexing, name/symbol lookup & zipped scans (10 FDEs):
     - PerpDexes::get / get_mut (0x4201750, 0x42017d0; stride 0x200; perp_dex.rs:29/34)
     - Clearinghouses::get / get_mut (0x446b2f0, 0x446b370, 0x446b3f0; stride 0x510; clearinghouses.rs:11/17)
     - Clearinghouses::get_by_name / get_mut_by_name (0x446af70, 0x446b070)
     - pdi_by_symbol colon prefix splitter (0x446aef0, tail-jumping via 0x64e6a68 to 0x446af70)
     - DexRegistry zipped (perp_dexes, clearinghouses) account scan, both copies (0x2c774c0, 0x560f890)
  3. Clearinghouse slot apply (1 FDE):
     - ClearinghouseSlot::apply (0x38b4700..0x38b4a38): Existing (tag 1) bounds checks (clearinghouse
       before perp_dex), prepare/apply success & error preservation; New (tag 0) box+0x200 routing,
       prepare/apply error 3-step cleanup (0x38f9d40 + 0x38fb820 + sdallocx 0x710) & Ok preservation.

Deploy/sub-deployer admission gates (0x29467e0, 0x2c47660) are already live-emulated in
RE-010-node115-set-sub-deployers-adapter, RE-010-node115-set-sub-deployers-action, and
RE-010-node115-dex-disable-precedence/authorization-emulation and re-verified alongside this script
by tests/test_dex_registry_behavior_emulation_115.py.

    python3 -B research/work-items/RE-007-node115-dex-registry-behavior-emulation/emulate.py
    python3 -B research/work-items/RE-007-node115-dex-registry-behavior-emulation/emulate.py --write
    python3 -B research/work-items/RE-007-node115-dex-registry-behavior-emulation/emulate.py --self-test
"""
from __future__ import annotations

import argparse
import struct
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.path.insert(0, str(ROOT / "tools"))
import x86_115 as X  # noqa: E402

OUT = HERE / "vectors.tsv"
HEADER = ("kind", "input", "status", "output", "note")

# Shared slots & addresses in node #115
SLOT_SDALLOCX = 0x64DF4A0
SLOT_FROM_UTF8 = 0x64DF640
SLOT_UNWRAP_FAILED = 0x64DF6A0
SLOT_ONCE = 0x64DF9F0
SLOT_BCMP = 0x64DF9F8
SLOT_LEN_DIAG = 0x64E4EA8
SLOT_GET_BY_NAME = 0x64E6A68
SLOT_SLOT_PREPARE = 0x64E6B18
SLOT_SLOT_APPLY = 0x64E6B20

VA_RMP_UNK = 0x17FBBA0
VA_JSON_UNK = 0x2CF1360
VA_CHAR_NEXT_MATCH = 0x43CD290

VA_DEX_KIND_RMP = 0x2B94D80
VA_DEX_KIND_BYTES = 0x2B94CA0
VA_DISABLED_RMP = 0x2B955C0
VA_DISABLED_JSON = 0x2B954F0
VA_HIP3_STAR_RMP = 0x2BA41C0
VA_HIP3_STAR_JSON = 0x2BA4030
VA_DISABLED_REC = 0x2BC06A0

TBL_DEX_KIND = 0x644CBB0
TBL_DISABLED = 0x644CBE8
TBL_HIP3_STAR = 0x644D2A0

VA_DROP_PERP_ERR = 0x42320D0
VA_DROP_CH_ERR = 0x44E0810
VA_DROP_PERP_BOX = 0x38F9D40
VA_DROP_CH_BOX = 0x38FB820
VA_SLOT_APPLY = 0x38B4700

VA_GET_BY_NAME = 0x446AF70
VA_GET_MUT_BY_NAME = 0x446B070
VA_PDI_BY_SYMBOL = 0x446AEF0

FLAG_ONCE = 0x64FDAF8
DEFAULT_ROW = 0x64FDA80

ACCESSORS = [
    ("perp_dexes_get", 0x4201750, 0x200, VA_DROP_PERP_ERR, 0x6483E08),
    ("perp_dexes_get_mut", 0x42017D0, 0x200, VA_DROP_PERP_ERR, 0x6483E20),
    ("clearinghouses_get", 0x446B2F0, 0x510, VA_DROP_CH_ERR, 0x648B990),
    ("clearinghouses_get_copy", 0x446B370, 0x510, VA_DROP_CH_ERR, 0x648B990),
    ("clearinghouses_get_mut", 0x446B3F0, 0x510, VA_DROP_CH_ERR, 0x648B9A8),
]
SCANS = [
    ("scan_0x2c774c0", 0x2C774C0, 0x4716BE0, 0x2D357D0, 0x2D35520),
    ("scan_0x560f890", 0x560F890, 0x4716BE0, 0x5A1D500, 0x5A1D230),
]


def bind_slot(m: X.Machine, slot_va: int, hook, sentinel_id: int) -> None:
    target = 0xF0000000 + sentinel_id * 0x10
    m.memory.statics[slot_va] = target
    m.slots[target] = hook


def read_str_table(img: X.Image, table_va: int, count: int) -> list[str]:
    rel = img.relative()
    out = []
    for i in range(count):
        entry = table_va + i * 16
        ptr = rel[entry]
        off = img.offset(entry + 8)
        ln = struct.unpack_from("<Q", img.blob, off)[0]
        p_off = img.offset(ptr)
        out.append(img.blob[p_off:p_off + ln].decode("utf-8"))
    return out


def location(img: X.Image, m: X.Machine, va: int) -> str:
    rel = img.relative()
    path_va = rel[va]
    length, line, col = struct.unpack("<QII", m.memory.bytes_at(va + 8, 16))
    path = m.memory.bytes_at(path_va, length).decode("ascii")
    return f"{path.rsplit('/', 1)[-1]}:{line}:{col}"


def msgpack_str(b: bytes) -> bytes:
    if len(b) < 32:
        return bytes([0xA0 | len(b)]) + b
    return bytes([0xD9, len(b)]) + b


def msgpack_u64(v: int) -> bytes:
    if v < 128:
        return bytes([v])
    if v <= 0xFF:
        return bytes([0xCC, v])
    if v <= 0xFFFF:
        return b"\xcd" + struct.pack(">H", v)
    if v <= 0xFFFFFFFF:
        return b"\xce" + struct.pack(">I", v)
    return b"\xcf" + struct.pack(">Q", v)


# ---------------------------------------------------------------------------
# 1. HIP-3 schema / record decode & encode
# ---------------------------------------------------------------------------

def run_rmp_visit_str(img: X.Image, patches: dict | None, kind: str, va: int,
                      expected_table: int, expected_names: list[str], inputs: list[str]) -> list[tuple]:
    rows = []
    for s in inputs:
        raw = s.encode("utf-8")
        sret = X.HEAP_BASE + 0x100
        buf = X.HEAP_BASE + 0x200
        m = X.Machine(img, patches=patches)
        m.memory.put_bytes(sret, b"\x00" * 32)
        m.memory.put_bytes(buf, raw + b"\x00" * 32)
        err_info = {}

        def hook_unk(mm: X.Machine, err_info=err_info):
            err_info["got"] = mm.memory.bytes_at(mm.regs[X.RSI], mm.regs[X.RDX]).decode("utf-8", "replace")
            err_info["table"] = mm.regs[X.RCX]
            err_info["count"] = mm.regs[X.R8]
            mm.memory.write(mm.regs[X.RDI], 2, 0x0001)  # Err discriminant (low byte != 9)

        m.calls[VA_RMP_UNK] = hook_unk
        m.run(va, {X.RDI: sret, X.RSI: buf, X.RDX: len(raw)})
        word = m.memory.read(sret, 2)
        if not err_info:
            assert (word & 0xFF) == 0x09, (kind, s, hex(word))
            tag = (word >> 8) & 0xFF
            rows.append((kind, raw.hex(), "ok", f"word=0x{word:04x}|tag={tag}", s))
        else:
            names = read_str_table(img, err_info["table"], err_info["count"]) if err_info["count"] <= 32 else []
            rows.append((kind, raw.hex(), "err",
                         f"unk|table=0x{err_info['table']:x}|n={err_info['count']}|exp={','.join(names)}", s))
    return rows


def run_json_visit_str(img: X.Image, patches: dict | None, kind: str, va: int,
                       expected_table: int, expected_names: list[str], inputs: list[str]) -> list[tuple]:
    rows = []
    for s in inputs:
        raw = s.encode("utf-8")
        sret = X.HEAP_BASE + 0x100
        buf = X.HEAP_BASE + 0x200
        m = X.Machine(img, patches=patches)
        m.memory.put_bytes(sret, b"\x00" * 32)
        m.memory.put_bytes(buf, raw + b"\x00" * 32)
        err_info = {}

        def hook_unk(mm: X.Machine, err_info=err_info):
            err_info["got"] = mm.memory.bytes_at(mm.regs[X.RDI], mm.regs[X.RSI]).decode("utf-8", "replace")
            err_info["table"] = mm.regs[X.RDX]
            err_info["count"] = mm.regs[X.RCX]
            mm.regs[X.RAX] = 0xCAFE0001

        m.calls[VA_JSON_UNK] = hook_unk
        m.run(va, {X.RDI: sret, X.RSI: buf, X.RDX: len(raw)})
        disc = m.memory.read(sret, 1)
        if disc == 0:
            tag = m.memory.read(sret + 1, 1)
            rows.append((kind, raw.hex(), "ok", f"tag={tag}", s))
        else:
            assert disc == 1 and err_info
            names = read_str_table(img, err_info["table"], err_info["count"]) if err_info["count"] <= 32 else []
            rows.append((kind, raw.hex(), "err",
                         f"unk|table=0x{err_info['table']:x}|n={err_info['count']}|exp={','.join(names)}", s))
    return rows


def run_dex_kind_visit_bytes(img: X.Image, patches: dict | None) -> list[tuple]:
    cases = [
        ("Main", b"Main"),
        ("Hip3", b"Hip3"),
        ("empty", b""),
        ("main_lc", b"main"),
        ("hip3_lc", b"hip3"),
        ("Main_sp", b"Main "),
        ("Hip4", b"Hip4"),
        ("non_utf8", b"\xff\xfe\xfd\xfc"),
    ]
    rows = []
    for label, raw in cases:
        sret = X.HEAP_BASE + 0x100
        buf = X.HEAP_BASE + 0x200
        owned_buf = X.HEAP_BASE + 0x400
        m = X.Machine(img, patches=patches)
        m.memory.put_bytes(sret, b"\x00" * 32)
        m.memory.put_bytes(buf, raw + b"\x00" * 16)
        events = {"freed": 0}

        def hook_utf8(mm: X.Machine, raw=raw, events=events):
            # Cow::Borrowed => cap=0, ptr=rsi, len=rdx; Cow::Owned => cap=len, ptr=owned_buf, len=len
            out = mm.regs[X.RDI]
            try:
                raw.decode("utf-8")
                mm.memory.put_bytes(out, struct.pack("<QQQ", 0, mm.regs[X.RSI], mm.regs[X.RDX]))
            except UnicodeDecodeError:
                rep = b"\xef\xbf\xbd" * len(raw)
                mm.memory.put_bytes(owned_buf, rep)
                mm.memory.put_bytes(out, struct.pack("<QQQ", len(rep), owned_buf, len(rep)))

        def hook_unk(mm: X.Machine, events=events):
            events["table"] = mm.regs[X.RCX]
            events["count"] = mm.regs[X.R8]
            mm.memory.put_bytes(mm.regs[X.RDI], struct.pack("<QQQQ", 1, 2, 3, 4))

        def hook_free(mm: X.Machine, events=events):
            events["freed"] += 1
            events["free_ptr"] = mm.regs[X.RDI]
            events["free_cap"] = mm.regs[X.RSI]

        bind_slot(m, SLOT_FROM_UTF8, hook_utf8, 1)
        bind_slot(m, SLOT_SDALLOCX, hook_free, 2)
        m.calls[VA_RMP_UNK] = hook_unk
        m.run(VA_DEX_KIND_BYTES, {X.RDI: sret, X.RSI: buf, X.RDX: len(raw)})
        word = m.memory.read(sret, 2)
        if "table" not in events:
            rows.append(("dex_kind_bytes", raw.hex(), "ok", f"word=0x{word:04x}|tag={word >> 8}", label))
        else:
            rows.append(("dex_kind_bytes", raw.hex(), "err",
                         f"unk|table=0x{events['table']:x}|n={events['count']}|freed={events['freed']}", label))
    return rows


def run_disabled_record_encode(img: X.Image, patches: dict | None) -> list[tuple]:
    """Emulate 0x2bc06a0 (Hip3DisabledRecord / Hip3State 5-field MessagePack encoder)."""
    ts_last = b"2026-01-02T03:04:05"
    ts_deploy = b"2025-12-31T23:59:59.500"
    cases = [
        (0, 0, 0, 0, "array_na_false_0"),
        (0, 1, 1, 1, "array_user_true_1"),
        (0, 2, 0, 127, "array_val_false_127"),
        (0, 3, 1, 128, "array_m_true_128"),
        (1, 0, 0, 0, "map_na_false_0"),
        (1, 1, 0, 255, "map_user_false_255"),
        (1, 2, 1, 65535, "map_val_true_65535"),
        (1, 3, 1, 0x1_0000_0000, "map_m_true_u64"),
        (1, 0, 1, (1 << 64) - 1, "map_na_true_u64max"),
    ]
    rows = []
    for mode, dtag, mflag, nres, label in cases:
        sret = X.HEAP_BASE + 0x100
        rec = X.HEAP_BASE + 0x200
        ser = X.HEAP_BASE + 0x300
        buf = bytearray()
        m = X.Machine(img, patches=patches)
        m.memory.put_bytes(sret, b"\x00" * 32)
        # Record layout: +0x00 n_reserve(u64), +0x08 last_ts(12B), +0x14 deploy_ts(12B), +0x20 disabled(u8), +0x21 m(u8)
        m.memory.put_bytes(rec, struct.pack("<Q12s12sBB", nres, b"L" * 12, b"D" * 12, dtag, mflag))
        ser_bytes = bytearray(0x20)
        ser_bytes[0x0B] = mode
        m.memory.put_bytes(ser, bytes(ser_bytes))

        def hook_map(mm: X.Machine, buf=buf):
            n = mm.regs[X.RDX]
            assert n == 5
            buf.append(0x80 | n)
            mm.memory.write(mm.regs[X.RDI], 8, 2)

        def hook_arr(mm: X.Machine, buf=buf):
            n = mm.regs[X.RDX]
            assert n == 5
            buf.append(0x90 | n)
            mm.memory.write(mm.regs[X.RDI], 8, 2)

        def hook_str(mm: X.Machine, buf=buf):
            s = mm.memory.bytes_at(mm.regs[X.RSI], mm.regs[X.RDX])
            buf.extend(msgpack_str(s))
            mm.regs[X.RAX] = 2

        def hook_ts(mm: X.Machine, buf=buf, rec=rec):
            ptr = mm.regs[X.R8]
            if ptr == rec + 0x08:
                buf.extend(msgpack_str(ts_last))
            elif ptr == rec + 0x14:
                buf.extend(msgpack_str(ts_deploy))
            else:
                raise AssertionError(f"unexpected ts ptr 0x{ptr:x}")
            mm.memory.write(mm.regs[X.RDI], 8, 0x8000000000000004)

        def hook_u64(mm: X.Machine, buf=buf):
            buf.extend(msgpack_u64(mm.regs[X.RDX]))
            mm.memory.write(mm.regs[X.RDI], 8, 2)

        def hook_bool(mm: X.Machine, buf=buf):
            v = mm.regs[X.RDX] & 0xFF
            buf.append(0xC3 if v else 0xC2)
            mm.memory.write(mm.regs[X.RDI], 8, 0x8000000000000004)

        m.calls[0x25E7670] = hook_map
        m.calls[0x25E7940] = hook_arr
        m.calls[0x25E8750] = hook_str
        m.calls[0x226F130] = hook_ts
        m.calls[0x25E9C70] = hook_u64
        m.calls[0x226A240] = hook_bool
        m.run(VA_DISABLED_REC, {X.RDI: sret, X.RSI: rec, X.RDX: ser})
        status = m.memory.read(sret, 8)
        assert status == 0x8000000000000004, hex(status)
        rows.append(("hip3_record_encode",
                     f"mode={mode};dtag={dtag};m={mflag};nres={nres}",
                     "ok", bytes(buf).hex(), label))
    return rows


def run_schema_and_record(img: X.Image, patches: dict | None = None) -> list[tuple]:
    rows = []
    dk_inputs = ["Main", "Hip3", "", "main", "MAIN", "hip3", "HIP3", "Main ", " Hip3", "Hip2", "Hip33", "Mai", "Hip"]
    rows += run_rmp_visit_str(img, patches, "dex_kind_rmp", VA_DEX_KIND_RMP, TBL_DEX_KIND, ["Main", "Hip3"], dk_inputs)
    rows += run_dex_kind_visit_bytes(img, patches)

    ds_inputs = [
        "Na", "UserDisabled", "ValidatorDisabled", "m",
        "", "N", "na", "NA", "Na ", "M", "mm", "m ",
        "UserDisable", "UserDisabled ", "userDisabled", "UserDisabledX",
        "ValidatorDisable", "ValidatorDisabled ", "ValidatorDisabledd",
        "ValidatorDisablex", "validatorDisabled", "XalidatorDisabled",
    ]
    ds_exp = ["Na", "UserDisabled", "ValidatorDisabled", "m"]
    rows += run_rmp_visit_str(img, patches, "disabled_rmp", VA_DISABLED_RMP, TBL_DISABLED, ds_exp, ds_inputs)
    rows += run_json_visit_str(img, patches, "disabled_json", VA_DISABLED_JSON, TBL_DISABLED, ds_exp, ds_inputs)

    star_valid = [
        "modifyApproval",
        "modifyBackstopLiquidatorApproval",
        "setReduceOnly",
        "cancel",
        "cancelAll",
        "order",
        "sendAsset",
        "setOracle",
    ]
    star_invalid = [
        "", "orde", "order ", "Order", "cancelAl", "cancelAll ", "cance", "cancels",
        "sendAsse", "sendAsset ", "setOracl", "setOracle ", "setReduceOnl", "setReduceOnly ",
        "modifyApprova", "modifyApproval ",
        "modifyBackstopLiquidatorApprova", "modifyBackstopLiquidatorApproval ",
        "modifyBackstopLiquidatorApprovaX", "XodifyBackstopLiquidatorApproval",
    ]
    rows += run_rmp_visit_str(img, patches, "hip3_star_rmp", VA_HIP3_STAR_RMP, TBL_HIP3_STAR,
                              star_valid, star_valid + star_invalid)
    rows += run_json_visit_str(img, patches, "hip3_star_json", VA_HIP3_STAR_JSON, TBL_HIP3_STAR,
                               star_valid, star_valid + star_invalid)
    rows += run_disabled_record_encode(img, patches)
    return rows


# ---------------------------------------------------------------------------
# 2. PerpDexes / Clearinghouses indexing, name/symbol lookup & zipped scans
# ---------------------------------------------------------------------------

def lengths_and_indices() -> list[tuple[int, int]]:
    cases = []
    for length in (0, 1, 2, 3, 7, 64, 2000):
        picks = {0, 1, 2, length - 1, length, length + 1, 0xFFFF, 0xFFFFFFFF, 1 << 32,
                 (1 << 63) - 1, 1 << 63, (1 << 64) - 1}
        for idx in sorted(p for p in picks if 0 <= p < 1 << 64):
            cases.append((length, idx))
    return cases


def run_accessors(img: X.Image, patches: dict | None = None) -> list[tuple]:
    vec_va = X.HEAP_BASE + 0x100
    ptr_va = X.HEAP_BASE + 0x10000
    rows = []
    for name, va, stride, drop, loc in ACCESSORS:
        for length, idx in lengths_and_indices():
            events = {}
            m = X.Machine(img, patches=patches)
            m.memory.put_bytes(vec_va, struct.pack("<QQQ", length, ptr_va, length))

            def hook_drop(mm: X.Machine, events=events):
                events["drop_tag"] = mm.memory.read(mm.regs[X.RDI], 2)

            def hook_unwrap(mm: X.Machine, events=events):
                events["msg"] = mm.memory.bytes_at(mm.regs[X.RDI], mm.regs[X.RSI]).decode("ascii")
                events["tag"] = mm.memory.read(mm.regs[X.RDX], 2)
                events["loc"] = mm.regs[X.R8]
                raise X.Panicked("unwrap_failed")

            m.calls[drop] = hook_drop
            bind_slot(m, SLOT_UNWRAP_FAILED, hook_unwrap, 1)
            note = f"{name} stride=0x{stride:x}"
            try:
                m.run(va, {X.RDI: vec_va, X.RSI: idx})
            except X.Panicked:
                where = location(img, m, events["loc"])
                rows.append(("index", f"fn=0x{va:x};len={length};idx={idx}", "panic",
                             f"{events['msg']}|tag=0x{events['tag']:x}|loc={where}", note))
                continue
            off = m.regs[X.RAX] - ptr_va
            rows.append(("index", f"fn=0x{va:x};len={length};idx={idx}", "ok",
                         f"offset=0x{off:x}|drop_tag=0x{events.get('drop_tag', 0):x}", note))
    return rows


def run_name_and_symbol_lookups(img: X.Image, patches: dict | None = None) -> list[tuple]:
    """Emulate Clearinghouses::get_by_name (0x446af70), get_mut_by_name (0x446b070) & pdi_by_symbol (0x446aef0)."""
    rows = []
    row_defs = [None, "xyz", "abc", None, "vntl"]  # None => Main (kind_niche == i64::MIN), str => HIP-3
    queries = ["", "xyz", "abc", "vntl", "XYZ", "xy", "xyzz", "missing"]
    for fn_name, va in [("get_by_name", VA_GET_BY_NAME), ("get_mut_by_name", VA_GET_MUT_BY_NAME)]:
        # (a) Empty vector: "" panics, non-empty returns 0x156
        for q in ("", "xyz"):
            sret = X.HEAP_BASE + 0x100
            vec_va = X.HEAP_BASE + 0x200
            q_va = X.HEAP_BASE + 0x300
            m = X.Machine(img, patches=patches)
            m.memory.put_bytes(vec_va, struct.pack("<QQQ", 0, X.HEAP_BASE + 0x10000, 0))
            m.memory.put_bytes(q_va, q.encode("utf-8") + b"\x00")
            events = {}

            def hook_unwrap(mm: X.Machine, events=events):
                events["tag"] = mm.memory.read(mm.regs[X.RDX], 2)
                events["loc"] = mm.regs[X.R8]
                raise X.Panicked("unwrap")

            bind_slot(m, SLOT_UNWRAP_FAILED, hook_unwrap, 1)
            try:
                m.run(va, {X.RDI: sret, X.RSI: vec_va, X.RDX: q_va, X.RCX: len(q)})
            except X.Panicked:
                where = location(img, m, events["loc"])
                rows.append(("by_name", f"fn=0x{va:x};rows=0;q={q}", "panic",
                             f"tag=0x{events['tag']:x}|loc={where}", fn_name))
                continue
            tag = m.memory.read(sret, 2)
            rows.append(("by_name", f"fn=0x{va:x};rows=0;q={q}", "err", f"tag=0x{tag:x}", fn_name))

        # (b) Populated vector of 5 rows
        for q in queries:
            sret = X.HEAP_BASE + 0x100
            vec_va = X.HEAP_BASE + 0x200
            q_va = X.HEAP_BASE + 0x300
            base_va = X.HEAP_BASE + 0x10000
            str_cur = X.HEAP_BASE + 0x40000
            m = X.Machine(img, patches=patches)
            m.memory.put_bytes(vec_va, struct.pack("<QQQ", len(row_defs), base_va, len(row_defs)))
            m.memory.put_bytes(q_va, q.encode("utf-8") + b"\x00")
            for idx, rname in enumerate(row_defs):
                rptr = base_va + idx * 0x510
                m.memory.put_bytes(rptr, b"\x00" * 0x510)
                if rname is None:
                    m.memory.write(rptr + 0x378, 8, 0x8000000000000000)  # i64::MIN sentinel => Main
                else:
                    m.memory.write(rptr + 0x378, 8, 0)
                    schema_va = str_cur
                    str_cur += 0x40
                    name_bytes = rname.encode("utf-8")
                    buf_va = str_cur
                    str_cur += 0x40
                    m.memory.put_bytes(buf_va, name_bytes)
                    m.memory.put_bytes(schema_va, struct.pack("<QQQ", len(name_bytes), buf_va, len(name_bytes)))
                    m.memory.write(rptr + 0x4A0, 8, schema_va)

            def hook_drop(mm: X.Machine):
                pass

            def hook_bcmp(mm: X.Machine):
                a = mm.memory.bytes_at(mm.regs[X.RDI], mm.regs[X.RDX])
                b = mm.memory.bytes_at(mm.regs[X.RSI], mm.regs[X.RDX])
                mm.regs[X.RAX] = 0 if a == b else 1

            m.calls[VA_DROP_CH_ERR] = hook_drop
            bind_slot(m, SLOT_BCMP, hook_bcmp, 2)
            m.run(va, {X.RDI: sret, X.RSI: vec_va, X.RDX: q_va, X.RCX: len(q)})
            tag = m.memory.read(sret, 2)
            if tag == 0x1A2:
                found_ptr = m.memory.read(sret + 8, 8)
                idx = (found_ptr - base_va) // 0x510
                assert (found_ptr - base_va) % 0x510 == 0
                rows.append(("by_name", f"fn=0x{va:x};rows=5;q={q}", "ok", f"tag=0x1a2|pdi={idx}", fn_name))
            else:
                rows.append(("by_name", f"fn=0x{va:x};rows=5;q={q}", "err", f"tag=0x{tag:x}", fn_name))

    # (c) pdi_by_symbol colon prefix splitter 0x446aef0 (runs real sysroot CharSearcher 0x43cd290!)
    sym_inputs = ["BTC", "xyz:BTC", ":BTC", "a:b:c", "xyz:", "", "::", "é:BTC", "vntl:ETH-PERP"]
    for sym in sym_inputs:
        raw = sym.encode("utf-8")
        sret = X.HEAP_BASE + 0x100
        vec_va = X.HEAP_BASE + 0x200
        sym_va = X.HEAP_BASE + 0x300
        m = X.Machine(img, patches=patches)
        m.real = frozenset({VA_CHAR_NEXT_MATCH})
        m.memory.put_bytes(sym_va, raw + b"\x00" * 16)
        captured = {}

        def hook_tail(mm: X.Machine, captured=captured):
            ptr, ln = mm.regs[X.RDX], mm.regs[X.RCX]
            captured["prefix"] = mm.memory.bytes_at(ptr, ln).decode("utf-8") if ln else ""
            captured["empty_nonnull"] = (ln == 0 and ptr == 1)
            mm.regs[X.RAX] = mm.regs[X.RDI]

        def hook_bcmp_sym(mm: X.Machine):
            a = mm.memory.bytes_at(mm.regs[X.RDI], mm.regs[X.RDX])
            b = mm.memory.bytes_at(mm.regs[X.RSI], mm.regs[X.RDX])
            mm.regs[X.RAX] = 0 if a == b else 1

        bind_slot(m, SLOT_BCMP, hook_bcmp_sym, 2)
        bind_slot(m, SLOT_GET_BY_NAME, hook_tail, 3)
        m.run(VA_PDI_BY_SYMBOL, {X.RDI: sret, X.RSI: vec_va, X.RDX: sym_va, X.RCX: len(raw)})
        rows.append(("by_symbol", raw.hex(), "ok",
                     f"prefix={captured['prefix']}|empty_dangling={int(captured['empty_nonnull'])}", sym))
    return rows


def scan_cases() -> list[tuple[int, int, str]]:
    cases = []
    for nperp, nhouse in [(0, 0), (1, 1), (2, 2), (3, 3), (2, 1), (1, 2), (0, 2), (2, 0), (5, 3), (3, 5)]:
        n = min(nperp, nhouse)
        hits = ["none", "global", "final"]
        for i in range(n):
            hits += [f"house{i}", f"perp{i}"]
        cases += [(nperp, nhouse, h) for h in hits]
    return cases


def run_one_scan(img: X.Image, patches: dict | None, name: str, va: int, house_fn: int, perp_fn: int,
                 final_fn: int, nperp: int, nhouse: int, hit: str, flag: int) -> tuple:
    m = X.Machine(img, patches=patches)
    clr_base = X.HEAP_BASE + 0x20000
    perp_base = X.HEAP_BASE + 0x80000
    obj = X.HEAP_BASE + 0x200
    chv, pdv = X.HEAP_BASE + 0x300, X.HEAP_BASE + 0x320
    keyp = X.HEAP_BASE + 0x400
    inner = X.HEAP_BASE + 0x500
    holder = X.HEAP_BASE + 0x600  # [obj+0x20] -> struct whose +0x20 is tested != 0
    hit_rec = X.HEAP_BASE + 0x800
    m.memory.put_bytes(obj, struct.pack("<QQQQQ", chv, pdv, inner, keyp, holder))
    m.memory.put_bytes(chv, struct.pack("<QQQ", nhouse, clr_base, nhouse))
    m.memory.put_bytes(pdv, struct.pack("<QQQ", nperp, perp_base, nperp))
    m.memory.put_bytes(keyp, bytes(range(1, 21)))
    m.memory.put_bytes(holder, struct.pack("<QQQQQ", 0, 0, 0, 0, 1 if hit == "final" else 0))
    m.memory.put_bytes(hit_rec, struct.pack("<QQQQQ", 0, 0, 0, 0, 1))
    m.memory.statics[FLAG_ONCE] = flag
    m.memory.statics[DEFAULT_ROW + 0x20] = 0
    events: list[str] = []
    keys = []

    def row_index(arg: int, base: int, stride: int, skew: int) -> int:
        delta = arg - (base + skew)
        assert delta >= 0 and delta % stride == 0, (hex(arg), hex(base))
        return delta // stride

    def hook_house(mm: X.Machine):
        i = row_index(mm.regs[X.RDI], clr_base, 0x510, 0x60)
        keys.append(mm.memory.bytes_at(mm.regs[X.RSI], 20))
        events.append(f"H{i}")
        mm.regs[X.RAX] = hit_rec if hit == f"house{i}" else 0

    def hook_perp(mm: X.Machine):
        i = row_index(mm.regs[X.RDI], perp_base, 0x200, 0x188)
        keys.append(mm.memory.bytes_at(mm.regs[X.RSI], 20))
        events.append(f"P{i}")
        mm.regs[X.RAX] = 1 if hit == f"perp{i}" else 0

    def hook_global(mm: X.Machine):
        assert mm.regs[X.RDI] == inner
        keys.append(mm.memory.bytes_at(mm.regs[X.RSI], 20))
        events.append("G")
        mm.regs[X.RAX] = 1 if hit == "global" else 0

    def hook_diag(mm: X.Machine):
        assert mm.regs[X.RDI] == 5
        events.append("D")

    def hook_once(mm: X.Machine):
        events.append("I")

    m.calls[house_fn] = hook_house
    m.calls[perp_fn] = hook_perp
    m.calls[final_fn] = hook_global
    bind_slot(m, SLOT_LEN_DIAG, hook_diag, 2)
    bind_slot(m, SLOT_ONCE, hook_once, 3)
    m.run(va, {X.RDI: obj})
    result = m.regs[X.RAX] & 0xFF
    assert all(k == bytes(range(1, 21)) for k in keys)
    return ("scan", f"fn=0x{va:x};perp={nperp};house={nhouse};hit={hit};once={flag}", "ok",
            f"result={result}|events={''.join(events) or '-'}", f"{name} once_flag={flag}")


def run_scans(img: X.Image, patches: dict | None = None) -> list[tuple]:
    rows = []
    for name, va, house_fn, perp_fn, final_fn in SCANS:
        for nperp, nhouse, hit in scan_cases():
            rows.append(run_one_scan(img, patches, name, va, house_fn, perp_fn, final_fn, nperp, nhouse, hit, 0))
        for nperp, nhouse, hit in [(2, 2, "none"), (2, 2, "perp1"), (1, 2, "house0"), (0, 0, "final")]:
            rows.append(run_one_scan(img, patches, name, va, house_fn, perp_fn, final_fn, nperp, nhouse, hit, 1))
    return rows


# ---------------------------------------------------------------------------
# 3. Clearinghouse slot apply (0x38b4700)
# ---------------------------------------------------------------------------

def run_slot_apply(img: X.Image, patches: dict | None = None) -> list[tuple]:
    """Emulate 0x38b4700..0x38b4a38 across Existing (tag 1) & New (tag 0), OOB panics, Err & Ok."""
    cases = [
        # (slot_tag, ch_len, perp_len, idx, prep_status, apply_status, note)
        (1, 0, 0, 0, 0x1A2, 0x1A2, "existing_ch_oob_empty"),
        (1, 2, 2, 2, 0x1A2, 0x1A2, "existing_ch_oob_eq"),
        (1, 2, 1, 1, 0x1A2, 0x1A2, "existing_perp_oob"),
        (1, 3, 3, 0, 0x158, 0x1A2, "existing_pdi0_prepare_err"),
        (1, 3, 3, 1, 0x154, 0x1A2, "existing_pdi1_prepare_err"),
        (1, 3, 3, 1, 0x1A2, 0x0F4, "existing_pdi1_apply_err"),
        (1, 3, 3, 2, 0x1A2, 0x156, "existing_pdi2_apply_err"),
        (1, 3, 3, 0, 0x1A2, 0x1A2, "existing_pdi0_ok"),
        (1, 3, 3, 1, 0x1A2, 0x1A2, "existing_pdi1_ok"),
        (1, 3, 3, 2, 0x1A2, 0x1A2, "existing_pdi2_ok"),
        (0, 0, 0, 0, 0x158, 0x1A2, "new_prepare_err_drops_box"),
        (0, 0, 0, 0, 0x1A2, 0x0F4, "new_apply_err_drops_box"),
        (0, 0, 0, 0, 0x1A2, 0x1A2, "new_ok_keeps_box"),
        (0, 2, 2, 0, 0x1A2, 0x1A2, "new_nonempty_reg_ok"),
    ]
    rows = []
    for tag, ch_len, perp_len, idx, prep_st, app_st, note in cases:
        sret = X.HEAP_BASE + 0x100
        slot_va = X.HEAP_BASE + 0x200
        arg_va = X.HEAP_BASE + 0x240
        reg_va = X.HEAP_BASE + 0x300
        perp_vec = X.HEAP_BASE + 0x320
        ch_vec = X.HEAP_BASE + 0x340
        ch_base = X.HEAP_BASE + 0x10000
        perp_base = X.HEAP_BASE + 0x20000
        box_va = X.HEAP_BASE + 0x30000

        m = X.Machine(img, patches=patches)
        m.memory.put_bytes(sret, b"\x00" * 0x80)
        m.memory.put_bytes(arg_va, b"ARG!" * 16)
        m.memory.put_bytes(reg_va, struct.pack("<QQ", perp_vec, ch_vec))
        m.memory.put_bytes(perp_vec, struct.pack("<QQQ", perp_len, perp_base, perp_len))
        m.memory.put_bytes(ch_vec, struct.pack("<QQQ", ch_len, ch_base, ch_len))
        # Seed unique word_58 in each clearinghouse slot & in the New box (+0x200 + 0x58)
        for i in range(ch_len):
            m.memory.put_bytes(ch_base + i * 0x510, b"\x00" * 0x510)
            m.memory.write(ch_base + i * 0x510 + 0x58, 8, 0x1000 + i)
        m.memory.put_bytes(box_va, b"\x00" * 0x710)
        m.memory.write(box_va + 0x200 + 0x58, 8, 0x9999)

        payload_word = idx if tag == 1 else box_va
        m.memory.put_bytes(slot_va, struct.pack("<QQQ", tag, payload_word, reg_va))

        trace: list[str] = []
        expected_prep_payload = bytes((0x30 + i) for i in range(0x40))
        prep_err_body = struct.pack("<H", prep_st) + bytes((0xA0 + (i & 0x1F)) for i in range(0x6E))
        app_err_body = struct.pack("<H", app_st) + bytes((0xC0 + (i & 0x1F)) for i in range(0x6E))

        def hook_drop_ch_err(mm: X.Machine, trace=trace):
            trace.append(f"drop_ch_err(0x{mm.memory.read(mm.regs[X.RDI], 2):x})")

        def hook_drop_perp_err(mm: X.Machine, trace=trace):
            trace.append(f"drop_perp_err(0x{mm.memory.read(mm.regs[X.RDI], 2):x})")

        def hook_unwrap(mm: X.Machine, trace=trace):
            t = mm.memory.read(mm.regs[X.RDX], 2)
            where = location(img, mm, mm.regs[X.R8])
            trace.append(f"panic(0x{t:x}@{where})")
            raise X.Panicked(where)

        def hook_prepare(mm: X.Machine, trace=trace, prep_st=prep_st, prep_err_body=prep_err_body):
            assert mm.regs[X.RSI] == arg_va
            w58 = mm.regs[X.RDX]
            trace.append(f"prep(w58=0x{w58:x})")
            out = mm.regs[X.RDI]
            if prep_st == 0x1A2:
                mm.memory.put_bytes(out, struct.pack("<Q", 0x1A2) + expected_prep_payload)
            else:
                mm.memory.put_bytes(out, prep_err_body)

        def hook_apply(mm: X.Machine, trace=trace, app_st=app_st, app_err_body=app_err_body,
                       tag=tag, idx=idx, ch_base=ch_base, box_va=box_va):
            ch_ptr = mm.regs[X.RSI]
            want_ch = (ch_base + idx * 0x510) if tag == 1 else (box_va + 0x200)
            assert ch_ptr == want_ch, (hex(ch_ptr), hex(want_ch))
            got_payload = mm.memory.bytes_at(mm.regs[X.RDX], 0x40)
            assert got_payload == expected_prep_payload
            trace.append(f"apply(ch_ok=1)")
            out = mm.regs[X.RDI]
            if app_st == 0x1A2:
                mm.memory.write(out, 2, 0x1A2)
            else:
                mm.memory.put_bytes(out, app_err_body)

        def hook_drop_perp_box(mm: X.Machine, trace=trace, box_va=box_va):
            assert mm.regs[X.RDI] == box_va
            trace.append("drop_perp_box")

        def hook_drop_ch_box(mm: X.Machine, trace=trace, box_va=box_va):
            assert mm.regs[X.RDI] == box_va + 0x200
            trace.append("drop_ch_box")

        def hook_sdallocx(mm: X.Machine, trace=trace, box_va=box_va):
            assert mm.regs[X.RDI] == box_va and mm.regs[X.RSI] == 0x710 and mm.regs[X.RDX] == 0
            trace.append("sdallocx(0x710)")

        m.calls[VA_DROP_CH_ERR] = hook_drop_ch_err
        m.calls[VA_DROP_PERP_ERR] = hook_drop_perp_err
        m.calls[VA_DROP_PERP_BOX] = hook_drop_perp_box
        m.calls[VA_DROP_CH_BOX] = hook_drop_ch_box
        bind_slot(m, SLOT_UNWRAP_FAILED, hook_unwrap, 1)
        bind_slot(m, SLOT_SLOT_PREPARE, hook_prepare, 2)
        bind_slot(m, SLOT_SLOT_APPLY, hook_apply, 3)
        bind_slot(m, SLOT_SDALLOCX, hook_sdallocx, 4)

        inp = f"tag={tag};ch={ch_len};perp={perp_len};idx={idx};prep=0x{prep_st:x};app=0x{app_st:x}"
        try:
            m.run(VA_SLOT_APPLY, {X.RDI: sret, X.RSI: slot_va, X.RDX: arg_va})
        except X.Panicked:
            rows.append(("slot_apply", inp, "panic", "|".join(trace), note))
            continue

        out_tag = m.memory.read(sret, 2)
        if out_tag == 0x1A2:
            out_slot = struct.unpack("<QQQ", m.memory.bytes_at(sret + 8, 24))
            assert out_slot == (tag, payload_word, reg_va), out_slot
            rows.append(("slot_apply", inp, "ok", f"ret=0x1a2|slot_preserved=1|trace={','.join(trace)}", note))
        else:
            got_err = m.memory.bytes_at(sret, 0x70)
            want_err = prep_err_body if prep_st != 0x1A2 else app_err_body
            exact = int(got_err == want_err)
            rows.append(("slot_apply", inp, "err",
                         f"ret=0x{out_tag:x}|err_exact={exact}|trace={','.join(trace)}", note))
    return rows


def build(patches: dict | None = None) -> list[tuple]:
    img = X.load_image()
    return (
        run_schema_and_record(img, patches)
        + run_accessors(img, patches)
        + run_name_and_symbol_lookups(img, patches)
        + run_scans(img, patches)
        + run_slot_apply(img, patches)
    )


def render(rows: list[tuple]) -> str:
    return "\n".join("\t".join(r) for r in [HEADER, *rows]) + "\n"


def run_controls(img: X.Image, baseline: dict[str, list[tuple]]) -> list[str]:
    """12 targeted single-byte machine-code mutations across all emulated families; every one must change output."""
    # Each entry: (name, family_runner, patch_va, old_byte_check, xor_mask)
    specs = [
        ("c01_dex_kind_rmp_tag", lambda p: run_schema_and_record(img, p), 0x2B94D9A, 0x01, 0x03),
        ("c02_disabled_rmp_m_byte", lambda p: run_schema_and_record(img, p), 0x2B95649, 0x6D, 0x01),
        ("c03_disabled_json_na_tag", lambda p: run_schema_and_record(img, p), 0x2B9551B, 0x00, 0x02),
        ("c04_hip3_star_rmp_order_tag", lambda p: run_schema_and_record(img, p), 0x2BA41F8, 0x05, 0x01),
        ("c05_disabled_record_len5", lambda p: run_schema_and_record(img, p), 0x2BC06CE, 0x05, 0x01),
        ("c06_perp_dexes_get_stride", lambda p: run_accessors(img, p), 0x4201761, 0x09, 0x01),
        ("c07_clearinghouses_get_tag", lambda p: run_accessors(img, p), 0x446B30A, 0x56, 0x01),
        ("c08_get_by_name_ok_tag", lambda p: run_name_and_symbol_lookups(img, p), 0x446B00D, 0xA2, 0x01),
        ("c09_pdi_by_symbol_colon", lambda p: run_name_and_symbol_lookups(img, p), 0x446AF21, 0x3A, 0x01),
        ("c10_scan_2c774c0_final_cmp", lambda p: run_scans(img, p), 0x2C7762C, 0x95, 0x01),  # setne -> sete
        ("c11_scan_560f890_diag_arg", lambda p: run_scans(img, p), 0x560F8BA, 0x05, 0x01),
        ("c12_slot_apply_new_guard", lambda p: run_slot_apply(img, p), 0x38B4720, 0x01, 0x02),
    ]
    log = []
    for name, fn, va, expect_old, mask in specs:
        off = img.offset(va)
        actual = img.blob[off]
        if actual != expect_old:
            raise AssertionError(f"{name}: byte at 0x{va:x} is 0x{actual:02x}, expected 0x{expect_old:02x}")
        patches = {va: actual ^ mask}
        base_rows = baseline[name]
        try:
            mut_rows = fn(patches)
        except (AssertionError, X.Halt, X.Panicked, X.EvidenceError) as exc:
            log.append(f"{name}: rejected ({type(exc).__name__}: {str(exc)[:55]})")
            continue
        diffs = sum(1 for a, b in zip(base_rows, mut_rows) if a != b) + abs(len(base_rows) - len(mut_rows))
        if diffs == 0:
            raise AssertionError(f"control {name} did not change any emulated vector!")
        log.append(f"{name}: rejected ({diffs}/{len(base_rows)} vectors changed)")
    return log


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--write", action="store_true", help="regenerate vectors.tsv")
    ap.add_argument("--self-test", action="store_true", help="verify vectors and run 12 binary-patch controls")
    args = ap.parse_args()

    img = X.load_image()
    r_schema = run_schema_and_record(img)
    r_acc = run_accessors(img)
    r_name = run_name_and_symbol_lookups(img)
    r_scan = run_scans(img)
    r_slot = run_slot_apply(img)
    rows = r_schema + r_acc + r_name + r_scan + r_slot
    text = render(rows)

    if args.write:
        OUT.write_text(text)
        print(f"wrote {len(rows)} vectors (schema={len(r_schema)}, index={len(r_acc)}, "
              f"name_sym={len(r_name)}, scan={len(r_scan)}, slot_apply={len(r_slot)})")
        return 0

    if not OUT.is_file() or OUT.read_text() != text:
        print("FAIL: vectors.tsv differs from live #115 emulation", file=sys.stderr)
        return 1

    msg = (f"OK: {len(rows)} emulated #115 dex-registry vectors match "
           f"(schema_record={len(r_schema)}, index={len(r_acc)}, name_sym={len(r_name)}, "
           f"scan={len(r_scan)}, slot_apply={len(r_slot)})")
    if args.self_test:
        baseline = {
            "c01_dex_kind_rmp_tag": r_schema,
            "c02_disabled_rmp_m_byte": r_schema,
            "c03_disabled_json_na_tag": r_schema,
            "c04_hip3_star_rmp_order_tag": r_schema,
            "c05_disabled_record_len5": r_schema,
            "c06_perp_dexes_get_stride": r_acc,
            "c07_clearinghouses_get_tag": r_acc,
            "c08_get_by_name_ok_tag": r_name,
            "c09_pdi_by_symbol_colon": r_name,
            "c10_scan_2c774c0_final_cmp": r_scan,
            "c11_scan_560f890_diag_arg": r_scan,
            "c12_slot_apply_new_guard": r_slot,
        }
        log = run_controls(img, baseline)
        for line in log:
            print(line)
        msg += f", controls={len(log)}/{len(log)} rejected"
    print(msg)
    return 0


if __name__ == "__main__":
    sys.exit(main())
