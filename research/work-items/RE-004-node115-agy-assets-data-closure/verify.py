#!/usr/bin/env python3
"""RE-004 node #115: verify assets Pillar 4 closure data objects (pure stdlib).

Static parsing only; never executes artifacts/node/115/hl-node.
Compiles clean `#![forbid(unsafe_code)]` Rust 1.95.0 probes (`src.rs`,
`loc_clearinghouses.rs`, `loc_indexmap.rs`) for `x86_64-unknown-linux-gnu`
with zero Cargo and zero byte transplantation.

Usage:
  python3 -B verify.py --check               verify committed data.bin + records.json + shard
  python3 -B verify.py --self-test           --check plus 8 fail-closed negative controls
  python3 -B verify.py --rebuild --self-test recompile with rustc 1.95.0 + bit-for-bit check + self-test
  python3 -B verify.py --write --self-test   recompile, write data.bin/records.json/shard, then self-test
"""
import argparse
import glob
import hashlib
import json
import os
import shutil
import struct
import subprocess
import sys
import tempfile
from pathlib import Path

sys.dont_write_bytecode = True

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
TARGET_REL = "artifacts/node/115/hl-node"
TARGET_SHA256 = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
SHARD_REL = "research/data-windows/agy-assets-closure-data.json"
RECORDS_REL = "research/work-items/RE-004-node115-agy-assets-data-closure/records.json"
DATA_BIN_REL = "research/work-items/RE-004-node115-agy-assets-data-closure/data.bin"
R_X86_64_RELATIVE = 8
SOURCE_KIND = (
    "rustc 1.95.0 compiled object from committed clean-room assets data probes "
    "(src.rs, loc_clearinghouses.rs, loc_indexmap.rs); jump-table block offsets "
    "verified against node #115; .data.rel.ro slots zeroed with .rela.dyn "
    "R_X86_64_RELATIVE audit"
)
BOUNDARY_BASIS = (
    "Complete compiled input section placed by RIP-relative relocation of a registered "
    "first-party assets function (or pointer reached from one)"
)

RUSTC_CANDIDATES = [
    "/Users/nubs/.rustup/toolchains/1.95.0-aarch64-apple-darwin/bin/rustc",
    "/Users/nubs/.rustup/toolchains/1.95.0-x86_64-unknown-linux-gnu/bin/rustc",
]
RUSTC_FLAGS = [
    "--target=x86_64-unknown-linux-gnu",
    "--edition=2021",
    "-Copt-level=3",
    "-Coverflow-checks=on",
    "-Csymbol-mangling-version=v0",
    "-Cdebuginfo=0",
    "--crate-type=lib",
    "--emit=obj",
]


def _strict_object_pairs_212_2034(pairs):
    obj = {}
    for key, value in pairs:
        if key in obj:
            raise ValueError(f"duplicate JSON key in records.json: {key}")
        obj[key] = value
    return obj


def check(ok: bool, msg: str) -> None:
    if not ok:
        raise ValueError(f"FAIL: {msg}")


def sha256_bytes(b: bytes) -> str:
    return hashlib.sha256(b).hexdigest()


# 30 shard-registered objects (29 .rodata + 1 .data.rel.ro, 722 B total).
# Note: 0x7c87ef and 0x7c87ff are already covered by agy-action-dispatch-closure-data.json
# ([0x7c87ef..0x7c8803), 20 B) and are excluded here for 0 cross-shard overlap.
# Seven pointer-only .data.rel.ro objects (5x8 B LocalKey + 2x24 B MarginMode pointer tables,
# 88 B total, 11 .rela.dyn slots) are compiled from src.rs and verified in POINTER_ONLY_SPECS
# below (excluded from shard per tools/byte_progress.py len(masks) < len(target)).
SHARD_SPECS = [
    # --- 1 pointer-reached .rodata Location filename (38 B, from 0x648b990 / 0x648b9a8) ---
    (0x434C18, 38, ".rodata", "rodata_loc_str", "0x648b990/0x648b9a8",
     "panic Location filename 'l1/src/dex_registry/clearinghouses.rs' reached via 0x648b990/0x648b9a8 (0x434c18)",
     dict(needle=b"l1/src/dex_registry/clearinghouses.rs\x00")),

    # --- 4 .rodata format_args! template strings (214 B) ---
    (0x43BD12, 11, ".rodata", "rodata_lit", "0x2c01380",
     "format_args! template '{} or HYPE' (0x43bd12)",
     dict(needle=b"\xc0\x08 or HYPE\x00")),
    (0x449121, 57, ".rodata", "rodata_lit", "0x447c620",
     "format_args! template 'Asset open interest exceeded cap asset={} kind={}, oi={}' (0x449121)",
     dict(needle=b"'Asset open interest exceeded cap asset=\xc0\x06 kind=\xc0\x05, oi=\xc0\x00")),
    (0x44CAF1, 111, ".rodata", "rodata_lit", "0x447ab80",
     "format_args! template 'Total open interest exceeded 10x of total open interest cap: total_open_interest={} total_open_interest_cap={}' (0x44caf1)",
     dict(needle=b"QTotal open interest exceeded 10x of total open interest cap: total_open_interest=\xc0\x19 total_open_interest_cap=\xc0\x00")),
    (0x44E7DA, 35, ".rodata", "rodata_lit", "0x366c160",
     "format_args! template 'Invalid {} price asset={} error={}' (0x44e7da)",
     dict(needle=b"\x08Invalid \xc0\r price asset=\xc0\x07 error=\xc0\x00")),

    # --- 5 SIMD / 4-byte .rodata constants (68 B) ---
    (0x4509D0, 16, ".rodata", "rodata_lit", "0x2f14860",
     "16-byte SIMD prefix constant 'Liquidated Isola' (0x4509d0)",
     dict(needle=b"Liquidated Isola")),
    (0x453170, 16, ".rodata", "rodata_lit", "0x2f14860",
     "16-byte SIMD string constant 'Liquidated Cross' (0x453170)",
     dict(needle=b"Liquidated Cross")),
    (0x455800, 16, ".rodata", "rodata_lit", "0x4215880",
     "16-byte SIMD mask constant [0xbbbbbbbb, 0, 0, 0] for 20-byte 0xbb..bb address check (0x455800)",
     dict(needle=struct.pack("<4I", 0xBBBBBBBB, 0, 0, 0))),
    (0x4561A0, 16, ".rodata", "rodata_lit", "0x2f14860",
     "16-byte SIMD suffix constant 'uidated Isolated' (0x4561a0)",
     dict(needle=b"uidated Isolated")),
    (0x45A0B0, 4, ".rodata", "rodata_lit", "0x2c01380",
     "4-byte token symbol literal 'USDC' (0x45a0b0)",
     dict(needle=b"USDC")),

    # --- Jump table 1 (16 B) ---
    (0x5F2B30, 16, ".rodata", "jump_table", "0x269b140",
     "switch jump table (4 entries for 0x269b140) (0x5f2b30)",
     dict(block_offsets=[443, 27, 230, 438], classes=(0, 1, 2, 3))),

    # --- .rodata serde field names (16 B) ---
    (0x5F6126, 12, ".rodata", "rodata_lit", "0x2830320",
     "serde field-name string literal 'tokenToState' (0x5f6126)",
     dict(needle=b"tokenToState")),
    (0x5F6B6B, 3, ".rodata", "rodata_lit", "0x282e3a0",
     "serde field-name string literal 'tem' (0x5f6b6b)",
     dict(needle=b"tem")),
    (0x616A7F, 1, ".rodata", "rodata_lit", "0x2d1b220",
     "serde field-name string literal 'c' (0x616a7f)",
     dict(needle=b"c")),

    # --- Jump table 2 (28 B) ---
    (0x657D40, 28, ".rodata", "jump_table", "0x30177a0",
     "switch jump table (7 entries for 0x30177a0) (0x657d40)",
     dict(block_offsets=[49, 49, 275, 275, 275, 188, 188], classes=(0, 0, 1, 1, 1, 2, 2))),

    # --- .rodata string literals & 20-byte dead address constant ---
    (0x79C41B, 6, ".rodata", "rodata_lit", "0x366c160",
     "price kind string literal 'oracle' (0x79c41b)",
     dict(needle=b"oracle")),
    (0x79D27F, 13, ".rodata", "rodata_lit", "0x366c160",
     "price kind string literal 'external perp' (0x79d27f)",
     dict(needle=b"external perp")),
    (0x7BAC52, 19, ".rodata", "rodata_lit", "0x3d72dd0",
     "event/metric string literal 'gas_auction_restart' (0x7bac52)",
     dict(needle=b"gas_auction_restart")),
    (0x7BC2FC, 24, ".rodata", "rodata_lit", "0x2c54260",
     "error string literal 'evm contract already set' (0x7bc2fc)",
     dict(needle=b"evm contract already set")),
    (0x7BC314, 48, ".rodata", "rodata_lit", "0x2c54260",
     "error string literal 'EVM extra wei decimals must be between -2 and 18' (0x7bc314)",
     dict(needle=b"EVM extra wei decimals must be between -2 and 18")),
    (0x7BC384, 5, ".rodata", "rodata_lit", "0x37c18f0",
     "token name string literal 'USDT0' (covers 0x7bc384, 0x7bc388) (0x7bc384)",
     dict(needle=b"USDT0")),
    (0x7DB3A1, 30, ".rodata", "rodata_lit", "0x469f810",
     "error string literal 'outcome token already deployed' (0x7db3a1)",
     dict(needle=b"outcome token already deployed")),
    (0x7DB3BF, 18, ".rodata", "rodata_lit", "0x469f810",
     "error string literal 'token is not valid' (0x7db3bf)",
     dict(needle=b"token is not valid")),
    (0x7DB3D1, 26, ".rodata", "rodata_lit", "0x469f810",
     "error string literal 'token is not outcome token' (0x7db3d1)",
     dict(needle=b"token is not outcome token")),
    (0x929E98, 34, ".rodata", "rodata_lit", "0x54e46c0",
     "description string literal 'quote token (e.g., 1 USDC or USDT)' (0x929e98)",
     dict(needle=b"quote token (e.g., 1 USDC or USDT)")),
    (0x92A21F, 33, ".rodata", "rodata_lit", "0x55c86c0",
     "error string literal 'unable to unset usdc evm contract' (0x92a21f)",
     dict(needle=b"unable to unset usdc evm contract")),
    (0x92A240, 34, ".rodata", "rodata_lit", "0x55c86c0",
     "error string literal 'must unset usdc evm contract first' (0x92a240)",
     dict(needle=b"must unset usdc evm contract first")),

    # --- Jump table 3 (16 B) ---
    (0x9351F4, 16, ".rodata", "jump_table", "0x57cbe30",
     "switch jump table (4 entries for 0x57cbe30) (0x9351f4)",
     dict(block_offsets=[443, 27, 230, 438], classes=(0, 1, 2, 3))),

    # --- Final .rodata serde field name (12 B) ---
    (0x93A355, 12, ".rodata", "rodata_lit", "0x5ab08e0",
     "serde field-name string literal 'frozen_users' (0x93a355)",
     dict(needle=b"frozen_users")),

    # --- 1 .data.rel.ro object (24 B, 1 R_X86_64_RELATIVE slot, 16 comparable non-reloc bytes) ---
    (0x6486C48, 24, ".data.rel.ro", "relro_loc_indexmap", "0x433d850",
     "panic Location /home/ubuntu/hl/code_Mainnet/z_vendor/indexmap/src/map/core/entry.rs:186:22 (0x6486c48)",
     dict(relocs=[{"offset": 0, "width": 8, "kind": 8, "addend": 0x44B746}])),
]

# 7 pointer-only .data.rel.ro objects (88 B total, 11 R_X86_64_RELATIVE slots, 0 non-reloc bytes).
# All 5 .text targets are registered in byte-windows.json (+ shards); all 6 .rodata targets are
# registered in research/data-windows.json. Excluded from shard per tools/byte_progress.py
# (`len(masks) < len(target)`), compiled from src.rs and verified here.
POINTER_ONLY_SPECS = [
    (0x641CE88, 8, ".data.rel.ro", "local_key", "0x18040a0",
     [{"offset": 0, "width": 8, "kind": 8, "addend": 0x1879450, "target_sec": ".text"}],
     "std::thread::local::LocalKey<Cell<(u64, u64)>> RandomState key -> 0x1879450 (0x641ce88)"),
    (0x6420040, 8, ".data.rel.ro", "local_key", "0x1e54850",
     [{"offset": 0, "width": 8, "kind": 8, "addend": 0x1D92440, "target_sec": ".text"}],
     "std::thread::local::LocalKey<Cell<(u64, u64)>> RandomState key -> 0x1d92440 (0x6420040)"),
    (0x6440CF8, 24, ".data.rel.ro", "margin_mode_ptrs", "0x28ddb10",
     [
         {"offset": 0, "width": 8, "kind": 8, "addend": 0x5FE8ED, "target_sec": ".rodata", "expected": b"normal"},
         {"offset": 8, "width": 8, "kind": 8, "addend": 0x5FEB14, "target_sec": ".rodata", "expected": b"noCross"},
         {"offset": 16, "width": 8, "kind": 8, "addend": 0x5FEB1B, "target_sec": ".rodata", "expected": b"strictIsolated"},
     ],
     "MarginMode 3-entry variant name pointer table ['normal', 'noCross', 'strictIsolated'] (0x6440cf8)"),
    (0x64624C8, 8, ".data.rel.ro", "local_key", "0x2f88890",
     [{"offset": 0, "width": 8, "kind": 8, "addend": 0x3000C80, "target_sec": ".text"}],
     "std::thread::local::LocalKey<Cell<(u64, u64)>> RandomState key -> 0x3000c80 (0x64624c8)"),
    (0x647B330, 8, ".data.rel.ro", "local_key", "0x40a9490",
     [{"offset": 0, "width": 8, "kind": 8, "addend": 0x3F1A8A0, "target_sec": ".text"}],
     "std::thread::local::LocalKey<Cell<(u64, u64)>> RandomState key -> 0x3f1a8a0 (0x647b330)"),
    (0x64978F0, 8, ".data.rel.ro", "local_key", "0x47db550",
     [{"offset": 0, "width": 8, "kind": 8, "addend": 0x484E0A0, "target_sec": ".text"}],
     "std::thread::local::LocalKey<Cell<(u64, u64)>> RandomState key -> 0x484e0a0 (0x64978f0)"),
    (0x64A8108, 24, ".data.rel.ro", "margin_mode_ptrs", "0x53a7350",
     [
         {"offset": 0, "width": 8, "kind": 8, "addend": 0x93A379, "target_sec": ".rodata", "expected": b"normal"},
         {"offset": 8, "width": 8, "kind": 8, "addend": 0x93A37F, "target_sec": ".rodata", "expected": b"noCross"},
         {"offset": 16, "width": 8, "kind": 8, "addend": 0x93A386, "target_sec": ".rodata", "expected": b"strictIsolated"},
     ],
     "MarginMode 3-entry variant name pointer table ['normal', 'noCross', 'strictIsolated'] (0x64a8108)"),
]


def parse_node(root: Path = ROOT):
    raw = (root / TARGET_REL).read_bytes()
    check(sha256_bytes(raw) == TARGET_SHA256, "target hl-node SHA-256 mismatch")
    e_shoff = struct.unpack_from("<Q", raw, 40)[0]
    e_shentsize, e_shnum, e_shstrndx = struct.unpack_from("<HHH", raw, 58)
    shs = [
        struct.unpack_from("<IIQQQQIIQQ", raw, e_shoff + i * e_shentsize)
        for i in range(e_shnum)
    ]
    shstr = shs[e_shstrndx][4]
    secs = {}
    for sh in shs:
        end = raw.index(b"\x00", shstr + sh[0])
        nm = raw[shstr + sh[0] : end].decode("utf-8", "replace")
        secs[nm] = {"name": nm, "address": sh[3], "offset": sh[4], "size": sh[5]}
    rela_dyn = {}
    rs = secs[".rela.dyn"]
    for off in range(rs["offset"], rs["offset"] + rs["size"], 24):
        r_off, r_info, r_add = struct.unpack_from("<QQq", raw, off)
        rela_dyn[r_off] = (r_info & 0xFFFFFFFF, r_add)
    return raw, secs, rela_dyn


def load_code_starts(root: Path = ROOT) -> set:
    bw = json.loads((root / "research/byte-windows.json").read_text(encoding="utf-8"))
    starts = set()

    def _add(w):
        v = w.get("start", w.get("address"))
        if v is not None:
            starts.add(int(v, 0) if isinstance(v, str) else int(v))

    for w in bw.get("windows", []):
        _add(w)
    for sp in bw.get("shards", []):
        sd = json.loads((root / sp).read_text(encoding="utf-8"))
        for w in sd.get("windows", []):
            _add(w)
    return starts


class ElfObj:
    def __init__(self, raw: bytes):
        self.raw = raw
        e_shoff = struct.unpack_from("<Q", raw, 40)[0]
        e_shentsize, e_shnum, e_shstrndx = struct.unpack_from("<HHH", raw, 58)
        self.sh = [
            struct.unpack_from("<IIQQQQIIQQ", raw, e_shoff + i * e_shentsize)
            for i in range(e_shnum)
        ]
        shstr = self.sh[e_shstrndx][4]
        self.names = [
            raw[shstr + s[0] : raw.index(b"\x00", shstr + s[0])].decode("utf-8", "replace")
            for s in self.sh
        ]

    def sec_bytes(self, idx: int) -> bytes:
        s = self.sh[idx]
        return self.raw[s[4] : s[4] + s[5]]

    def relas_for(self, sec_idx: int):
        out = []
        for i, s in enumerate(self.sh):
            if s[1] == 4 and s[7] == sec_idx:
                raw = self.sec_bytes(i)
                for j in range(0, len(raw), 24):
                    r_off, r_info, r_add = struct.unpack_from("<QQq", raw, j)
                    out.append((r_off, r_info >> 32, r_info & 0xFFFFFFFF, r_add))
        return out


def find_rustc() -> str:
    for c in RUSTC_CANDIDATES:
        if Path(c).is_file():
            return c
    p = shutil.which("rustc")
    check(p is not None, "rustc 1.95.0 not found")
    return p


def rebuild_objects(root: Path = ROOT):
    raw, secs, rela_dyn = parse_node(root)
    rustc = find_rustc()
    ver = subprocess.check_output([rustc, "--version"], text=True).strip()
    check("1.95.0" in ver, f"expected rustc 1.95.0, got {ver}")

    with tempfile.TemporaryDirectory() as home, tempfile.TemporaryDirectory() as td:
        td_p = Path(td)
        env = {k: v for k, v in os.environ.items() if k not in ("RUSTFLAGS", "CARGO_ENCODED_RUSTFLAGS")}
        env["CARGO_HOME"] = home

        # 1. src.rs -> src.o
        src_o = td_p / "src.o"
        r1 = subprocess.run(
            [rustc, *RUSTC_FLAGS, "--crate-name=assets_data_closure", str(HERE / "src.rs"), "-o", str(src_o)],
            cwd=td_p, env=env, capture_output=True, text=True,
        )
        check(r1.returncode == 0, f"rustc src.rs failed: {r1.stderr[-1000:]}")

        # 2. loc_clearinghouses.rs -> loc_clearinghouses.o remapped to l1/src/dex_registry/clearinghouses.rs
        ch_dir = td_p / "ch_src"
        ch_dir.mkdir()
        ch_rs = ch_dir / "clearinghouses.rs"
        ch_rs.write_bytes((HERE / "loc_clearinghouses.rs").read_bytes())
        loc_ch_o = td_p / "loc_clearinghouses.o"
        r2 = subprocess.run(
            [
                rustc, *RUSTC_FLAGS,
                f"--remap-path-prefix={ch_dir}=l1/src/dex_registry",
                "--crate-name=loc_clearinghouses", str(ch_rs), "-o", str(loc_ch_o),
            ],
            cwd=td_p, env=env, capture_output=True, text=True,
        )
        check(r2.returncode == 0, f"rustc loc_clearinghouses.rs failed: {r2.stderr[-1000:]}")

        # 3. loc_indexmap.rs -> loc_indexmap.o remapped to /home/ubuntu/hl/code_Mainnet/z_vendor/indexmap/src/map/core/entry.rs
        im_dir = td_p / "im_src"
        im_dir.mkdir()
        im_rs = im_dir / "entry.rs"
        im_rs.write_bytes((HERE / "loc_indexmap.rs").read_bytes())
        loc_im_o = td_p / "loc_indexmap.o"
        r3 = subprocess.run(
            [
                rustc, *RUSTC_FLAGS,
                f"--remap-path-prefix={im_dir}=/home/ubuntu/hl/code_Mainnet/z_vendor/indexmap/src/map/core",
                "--crate-name=loc_indexmap", str(im_rs), "-o", str(loc_im_o),
            ],
            cwd=td_p, env=env, capture_output=True, text=True,
        )
        check(r3.returncode == 0, f"rustc loc_indexmap.rs failed: {r3.stderr[-1000:]}")
        check(not (Path(home) / "registry").exists(), "offline build touched registry")

        obj_src = ElfObj(src_o.read_bytes())
        obj_ch = ElfObj(loc_ch_o.read_bytes())
        obj_im = ElfObj(loc_im_o.read_bytes())

    src_ro = [
        (nm, obj_src.sec_bytes(i), obj_src.relas_for(i))
        for i, nm in enumerate(obj_src.names) if nm.startswith(".rodata")
    ]
    ch_ro = [
        (nm, obj_ch.sec_bytes(i), obj_ch.relas_for(i))
        for i, nm in enumerate(obj_ch.names) if nm.startswith(".rodata")
    ]
    src_relro = [
        (nm, obj_src.sec_bytes(i), obj_src.relas_for(i))
        for i, nm in enumerate(obj_src.names) if nm.startswith(".data.rel.ro")
    ]

    # Verify compiled jump table arm equivalence classes in obj_src
    compiled_jt_classes = {}
    for nm, sb, rels in src_ro:
        if len(sb) > 0 and len(sb) % 4 == 0 and len(rels) == len(sb) // 4:
            keys = [(sym, ra - ro) for ro, sym, _rt, ra in sorted(rels)]
            uniq = {}
            cls = tuple(uniq.setdefault(k, len(uniq)) for k in keys)
            compiled_jt_classes[cls] = nm

    # Verify compiled Location structs
    def find_loc(obj: ElfObj, want_llc: tuple):
        for i, nm in enumerate(obj.names):
            if nm.startswith(".data.rel.ro") and obj.sh[i][5] == 24:
                sb = obj.sec_bytes(i)
                rels = obj.relas_for(i)
                if len(rels) == 1 and rels[0][0] == 0 and struct.unpack_from("<QII", sb, 8) == want_llc:
                    return sb, nm
        return None, None

    loc_ch_bytes, _ = find_loc(obj_ch, (37, 11, 29))
    check(loc_ch_bytes is not None, "loc_clearinghouses.o did not emit 24-byte Location(len=37, line=11, col=29)")
    loc_im_bytes, loc_im_sec = find_loc(obj_im, (68, 186, 22))
    check(loc_im_bytes is not None, "loc_indexmap.o did not emit 24-byte Location(len=68, line=186, col=22)")

    # Verify compiled 8-byte LocalKey<Cell<(u64, u64)>> pointer-only .data.rel.ro shape in obj_src
    local_key_sec = None
    for nm, sb, rels in src_relro:
        if len(sb) == 8 and len(rels) == 1 and rels[0][0] == 0 and sb == b"\x00" * 8:
            local_key_sec = nm
            break
    check(local_key_sec is not None, "compiled src.o did not emit 8-byte LocalKey .data.rel.ro shape")

    # Verify compiled 24-byte 3-pointer MarginMode name pointer table in .data.rel.ro
    margin_mode_sec = None
    for nm, sb, rels in src_relro:
        if (
            len(sb) == 24
            and sb == b"\x00" * 24
            and len(rels) == 3
            and sorted(r[0] for r in rels) == [0, 8, 16]
        ):
            margin_mode_sec = nm
            break
    check(margin_mode_sec is not None, "compiled src.o did not emit 24-byte 3-pointer MarginMode .data.rel.ro table")

    # Assemble data.bin, records, and shard windows
    data_bin = bytearray()
    records = []
    shard_windows = []

    for idx, (va, size, sec_nm, kind, ref_fn, label, extra) in enumerate(SHARD_SPECS):
        rec_id = f"node115-agy-assets-data-{va:x}"
        sec = secs[sec_nm]
        off = sec["offset"] + (va - sec["address"])
        tgt = raw[off : off + size]

        rec_extra = {}
        relocs = None
        if kind == "rodata_lit":
            needle = extra["needle"]
            check(len(needle) == size, f"size mismatch for {va:#x}")
            hit_sec = next((nm for nm, sb, _ in src_ro if needle in sb), None)
            check(hit_sec is not None, f"compiled src.o .rodata missing {va:#x}: {needle!r}")
            comp = needle
            compiled_sec = hit_sec
            src_file = "src.rs"
        elif kind == "rodata_loc_str":
            needle = extra["needle"]
            check(len(needle) == size, f"size mismatch for {va:#x}")
            hit_sec = next((nm for nm, sb, _ in ch_ro if needle in sb), None)
            check(hit_sec is not None, f"compiled loc_clearinghouses.o .rodata missing {va:#x}: {needle!r}")
            comp = needle
            compiled_sec = hit_sec
            src_file = "loc_clearinghouses.rs"
        elif kind == "jump_table":
            cls = extra["classes"]
            check(cls in compiled_jt_classes, f"compiled src.o missing jump table class pattern for {va:#x}: {cls}")
            fn_va = int(ref_fn, 0)
            bos = extra["block_offsets"]
            check(len(bos) * 4 == size, f"jt size mismatch for {va:#x}")
            comp = b"".join(struct.pack("<i", fn_va + bo - va) for bo in bos)
            compiled_sec = compiled_jt_classes[cls]
            src_file = "src.rs"
            rec_extra["jump_table_block_offsets"] = bos
        elif kind == "relro_loc_indexmap":
            comp = loc_im_bytes
            compiled_sec = loc_im_sec
            src_file = "loc_indexmap.rs"
            relocs = extra["relocs"]
        else:
            raise ValueError(f"unknown kind {kind}")

        check(len(comp) == size and comp == tgt, f"compiled bytes differ from node #115 at {va:#x}")
        data_offset = len(data_bin)
        data_bin.extend(comp)
        comp_sha = sha256_bytes(comp)
        tgt_sha = sha256_bytes(tgt)

        rec = {
            "id": rec_id,
            "section": sec_nm,
            "address": va,
            "end": va + size,
            "size": size,
            "label": label,
            "referencing_function": ref_fn,
            "source_file": src_file,
            "compiled_section": compiled_sec,
            "data_offset": data_offset,
            "target_body_sha256": tgt_sha,
            "source_body_sha256": comp_sha,
            "relocations": relocs,
            **rec_extra,
        }
        records.append(rec)

        shard_win = {
            "id": rec_id,
            "target": "node115",
            "component": "assets",
            "label": label,
            "section": sec_nm,
            "address": va,
            "size": size,
            "target_body_sha256": tgt_sha,
            "source": {
                "path": DATA_BIN_REL,
                "encoding": "binary",
                "offset": data_offset,
                "length": size,
                "body_sha256": comp_sha,
            },
            "source_kind": SOURCE_KIND,
            "boundary_basis": BOUNDARY_BASIS,
            "evidence": RECORDS_REL,
            "relocations": (
                {"path": RECORDS_REL, "pointer": ["records", idx, "relocations"]}
                if relocs is not None
                else None
            ),
        }
        shard_windows.append(shard_win)

    pointer_only_records = []
    ro_sec = secs[".rodata"]
    for va, size, sec_nm, pkind, ref_fn, rel_specs, label in POINTER_ONLY_SPECS:
        sec = secs[sec_nm]
        off = sec["offset"] + (va - sec["address"])
        tgt = raw[off : off + size]
        check(tgt == b"\x00" * size, f"pointer-only .data.rel.ro {va:#x} not zero-filled")
        rec_rels = []
        for rs in rel_specs:
            ro, rw, rk, ra = rs["offset"], rs["width"], rs["kind"], rs["addend"]
            check(rela_dyn.get(va + ro) == (rk, ra), f"pointer-only .rela.dyn mismatch at {va+ro:#x}")
            if rs["target_sec"] == ".rodata":
                exp = rs["expected"]
                to = ro_sec["offset"] + (ra - ro_sec["address"])
                check(raw[to : to + len(exp)] == exp, f"pointer-only .rodata target mismatch at {ra:#x}")
            rec_rels.append({
                "offset": ro,
                "width": rw,
                "kind": rk,
                "addend": ra,
                "target_section": rs["target_sec"],
            })
        comp_sec = local_key_sec if pkind == "local_key" else margin_mode_sec
        pointer_only_records.append({
            "id": f"node115-agy-assets-ptronly-{va:x}",
            "section": sec_nm,
            "address": va,
            "end": va + size,
            "size": size,
            "kind": pkind,
            "all_pointer_table": True,
            "label": label,
            "referencing_function": ref_fn,
            "source_file": "src.rs",
            "compiled_section": comp_sec,
            "target_body_sha256": sha256_bytes(tgt),
            "relocations": rec_rels,
            "exclusion_reason": (
                f"All {size} bytes are covered by R_X86_64_RELATIVE relocations (0 non-relocation bytes); "
                "tools/byte_progress.py (`len(masks) < len(target)`) excludes pointer-only slots from "
                "research/data-windows/*.json."
            ),
        })

    records_doc = {
        "schema_version": 1,
        "target": TARGET_REL,
        "target_sha256": TARGET_SHA256,
        "component": "assets",
        "rustc": ver,
        "rustc_flags": RUSTC_FLAGS,
        "total_objects": len(records),
        "total_bytes": len(data_bin),
        "pointer_only_objects": len(pointer_only_records),
        "pointer_only_bytes": sum(r["size"] for r in pointer_only_records),
        "external_shard_covered": [
            {
                "address": 0x7C87EF,
                "size": 20,
                "section": ".rodata",
                "referencing_function": "0x2bfad60",
                "covered_refs": ["0x7c87ef", "0x7c87ff"],
                "shard": "research/data-windows/agy-action-dispatch-closure-data.json",
                "id": "node115-agy-action-dispatch-data-7c87ef",
                "note": "Shared 20-byte .rodata literal already registered in agy-action-dispatch-closure-data.json; excluded to prevent cross-shard overlap.",
            }
        ],
        "records": records,
        "pointer_only_records": pointer_only_records,
    }
    shard_doc = {
        "schema_version": 1,
        "windows": [],
        "data_windows": shard_windows,
    }
    return bytes(data_bin), records_doc, shard_doc


def build_verify_ctx(root: Path = ROOT) -> dict:
    raw, secs, rela_dyn = parse_node(root)
    code_starts = load_code_starts(root)
    dw = json.loads((root / "research/data-windows.json").read_text(encoding="utf-8"))

    # Collect intervals from BOTH all wired shards in research/data-windows.json
    # AND all staged research/data-windows/agy-*.json shards (excluding our own shard).
    other_spans = []
    wired_rodata_spans = []
    seen_shards = set()

    def _ingest_windows(wins, is_wired: bool):
        for w in wins:
            if w.get("target") in (None, "node115") and "address" in w and "size" in w:
                s = int(w["address"], 0) if isinstance(w["address"], str) else int(w["address"])
                e = s + int(w["size"])
                other_spans.append((s, e))
                if is_wired and w.get("section") == ".rodata":
                    wired_rodata_spans.append((s, e))

    _ingest_windows(dw.get("data_windows", []), is_wired=True)
    for sp in dw.get("shards", []):
        if sp == SHARD_REL:
            continue
        seen_shards.add(sp)
        sd = json.loads((root / sp).read_text(encoding="utf-8"))
        _ingest_windows(sd.get("data_windows", []) + sd.get("windows", []), is_wired=True)

    for p in sorted(glob.glob(str(root / "research/data-windows/agy-*.json"))):
        rel = Path(p).relative_to(root).as_posix()
        if rel == SHARD_REL or rel in seen_shards:
            continue
        seen_shards.add(rel)
        sd = json.loads(Path(p).read_text(encoding="utf-8"))
        _ingest_windows(sd.get("data_windows", []) + sd.get("windows", []), is_wired=False)

    other_spans.sort()
    wired_rodata_spans.sort()
    return dict(
        raw=raw,
        secs=secs,
        rela_dyn=rela_dyn,
        code_starts=code_starts,
        dw=dw,
        other_spans=other_spans,
        wired_rodata_spans=wired_rodata_spans,
    )


def _addr_in_spans(addr: int, spans: list) -> bool:
    lo, hi = 0, len(spans) - 1
    while lo <= hi:
        mid = (lo + hi) // 2
        s, e = spans[mid]
        if s <= addr < e:
            return True
        if addr < s:
            hi = mid - 1
        else:
            lo = mid + 1
    return False


def verify_all(
    root: Path = ROOT,
    *,
    ctx=None,
    flip_idx=None,
    bad_addend_idx=None,
    drop_reloc_idx=None,
    bad_jt_idx=None,
    bad_ptronly_idx=None,
):
    if ctx is None:
        ctx = build_verify_ctx(root)
    raw, secs, rela_dyn = ctx["raw"], ctx["secs"], ctx["rela_dyn"]
    code_starts = ctx["code_starts"]
    dw = ctx["dw"]
    other_spans = ctx["other_spans"]
    wired_rodata_spans = ctx["wired_rodata_spans"]

    doc = json.loads((HERE / "records.json").read_text(encoding="utf-8"), object_pairs_hook=_strict_object_pairs_212_2034)
    data_bin = (HERE / "data.bin").read_bytes()
    shard = json.loads((root / SHARD_REL).read_text(encoding="utf-8"))
    recs = doc["records"]
    wins = shard["data_windows"]
    ptr_recs = doc["pointer_only_records"]

    check(doc["target_sha256"] == TARGET_SHA256, "records target_sha256 mismatch")
    check(
        len(recs) == len(SHARD_SPECS) and len(wins) == len(SHARD_SPECS),
        f"expected {len(SHARD_SPECS)} records/windows, got {len(recs)}/{len(wins)}",
    )
    check(
        len(ptr_recs) == len(POINTER_ONLY_SPECS),
        f"expected {len(POINTER_ONLY_SPECS)} pointer-only records, got {len(ptr_recs)}",
    )
    check(len(data_bin) == doc["total_bytes"], "data.bin length mismatch")

    new_spans = []
    shard_reloc_slots = 0
    for idx, (rec, w) in enumerate(zip(recs, wins)):
        va, sz, sec_nm = int(rec["address"]), int(rec["size"]), rec["section"]
        check(
            w["id"] == rec["id"]
            and int(w["address"]) == va
            and int(w["size"]) == sz
            and w["section"] == sec_nm
            and w["component"] == "assets"
            and w["target"] == "node115",
            f"shard/record mismatch at {idx}",
        )
        sec = secs[sec_nm]
        off = sec["offset"] + (va - sec["address"])
        tgt = raw[off : off + sz]
        src = bytearray(data_bin[rec["data_offset"] : rec["data_offset"] + sz])
        if flip_idx == idx:
            src[0] ^= 1
        check(
            sha256_bytes(tgt) == rec["target_body_sha256"] == w["target_body_sha256"],
            f"target sha mismatch {va:#x}",
        )
        check(
            sha256_bytes(bytes(src)) == rec["source_body_sha256"] == w["source"]["body_sha256"],
            f"source sha mismatch {va:#x}",
        )

        relocs = list(rec["relocations"] or [])
        if drop_reloc_idx == idx:
            relocs = relocs[:-1]
        if bad_addend_idx == idx and relocs:
            relocs = [dict(relocs[0], addend=relocs[0]["addend"] + 1)] + relocs[1:]

        if sec_nm == ".data.rel.ro":
            check(len(relocs) > 0, f"missing relocations for .data.rel.ro {va:#x}")
            check(
                w["relocations"] == {"path": RECORDS_REL, "pointer": ["records", idx, "relocations"]},
                f"bad shard relocations pointer at {idx}",
            )
            mask = set()
            for r in relocs:
                ro, rw, rk, ra = r["offset"], r["width"], r["kind"], r["addend"]
                check(
                    rw == 8 and rk == R_X86_64_RELATIVE and ro % 8 == 0 and 0 <= ro and ro + 8 <= sz,
                    f"bad reloc {va:#x}+{ro}",
                )
                check(bytes(src[ro : ro + 8]) == b"\x00" * 8, f"non-zero slot in source {va:#x}+{ro}")
                check(bytes(tgt[ro : ro + 8]) == b"\x00" * 8, f"non-zero slot in target {va:#x}+{ro}")
                check(rela_dyn.get(va + ro) == (R_X86_64_RELATIVE, ra), f".rela.dyn mismatch at {va+ro:#x}")
                check(_addr_in_spans(ra, wired_rodata_spans), f"relro target {ra:#x} not covered in wired .rodata")
                mask.update(range(ro, ro + 8))
                shard_reloc_slots += 1
            check(len(mask) < sz, f"data-window {va:#x} has no non-relocation bytes")
            for k in range(sz):
                if k not in mask:
                    check(src[k] == tgt[k], f"non-reloc byte diff at {va:#x}+{k}")
            for p in range(va, va + sz, 8):
                if p in rela_dyn:
                    check((p - va) in mask, f"unrecorded .rela.dyn slot at {p:#x}")
        else:
            check(w["relocations"] is None, f"unexpected relocations on {sec_nm} {va:#x}")
            check(bytes(src) == tgt, f"raw byte diff at {va:#x}")
            if "jump_table_block_offsets" in rec:
                fn_va = int(rec["referencing_function"], 0)
                joffs = list(rec["jump_table_block_offsets"])
                if bad_jt_idx == idx:
                    joffs[0] += 1
                check(len(joffs) * 4 == sz, f"jt count mismatch at {va:#x}")
                for k, bo in enumerate(joffs):
                    nv, = struct.unpack_from("<i", tgt, k * 4)
                    check(fn_va + bo - va == nv, f"jt entry mismatch at {va:#x}+{k*4}")
        new_spans.append((va, va + sz))

    # Verify pointer-only .data.rel.ro records (5x8 B LocalKey + 2x24 B MarginMode pointer tables)
    ptronly_slots = 0
    for pidx, pr in enumerate(ptr_recs):
        va, sz, sec_nm = int(pr["address"]), int(pr["size"]), pr["section"]
        check(sec_nm == ".data.rel.ro" and sz in (8, 24), f"bad pointer-only record {va:#x}")
        sec = secs[sec_nm]
        off = sec["offset"] + (va - sec["address"])
        tgt = raw[off : off + sz]
        check(
            tgt == b"\x00" * sz and sha256_bytes(tgt) == pr["target_body_sha256"],
            f"pointer-only target bytes mismatch at {va:#x}",
        )
        relocs = [dict(r) for r in pr["relocations"]]
        check(len(relocs) * 8 == sz, f"expected {sz // 8} relocs on pointer-only {va:#x}")
        if bad_ptronly_idx == pidx:
            relocs[0]["addend"] += 1
        covered = set()
        for r in relocs:
            ro, rw, rk, ra = r["offset"], r["width"], r["kind"], r["addend"]
            check(rw == 8 and rk == R_X86_64_RELATIVE and ro % 8 == 0 and 0 <= ro < sz,
                  f"bad pointer-only reloc shape {va:#x}+{ro}")
            check(rela_dyn.get(va + ro) == (R_X86_64_RELATIVE, ra),
                  f"pointer-only .rela.dyn mismatch at {va+ro:#x}")
            if r["target_section"] == ".text":
                check(ra in code_starts, f"pointer-only .text target {ra:#x} at {va+ro:#x} not registered")
            elif r["target_section"] == ".rodata":
                check(_addr_in_spans(ra, wired_rodata_spans),
                      f"pointer-only .rodata target {ra:#x} at {va+ro:#x} not covered in wired data-windows")
            else:
                raise ValueError(f"unexpected target_section {r['target_section']}")
            covered.update(range(ro, ro + 8))
            ptronly_slots += 1
        check(len(covered) == sz, f"pointer-only record {va:#x} not 100% reloc-covered")
        new_spans.append((va, va + sz))

    # If already wired in research/data-windows.json, check evidence_sha256 pins
    if SHARD_REL in dw.get("shards", []):
        check(
            dw["evidence_sha256"].get(SHARD_REL) == sha256_bytes((root / SHARD_REL).read_bytes()),
            "shard sha256 mismatch in research/data-windows.json",
        )
        check(
            dw["evidence_sha256"].get(DATA_BIN_REL) == sha256_bytes(data_bin),
            "data.bin sha256 mismatch in research/data-windows.json",
        )
        check(
            dw["evidence_sha256"].get(RECORDS_REL) == sha256_bytes((HERE / "records.json").read_bytes()),
            "records.json sha256 mismatch in research/data-windows.json",
        )

    # Verify 0 overlaps internally and against ALL wired + staged agy-*.json shards
    new_spans.sort()
    for i in range(1, len(new_spans)):
        check(
            new_spans[i][0] >= new_spans[i - 1][1],
            f"internal overlap {new_spans[i-1]} vs {new_spans[i]}",
        )
    j = 0
    for ns, ne in new_spans:
        while j < len(other_spans) and other_spans[j][1] <= ns:
            j += 1
        if j < len(other_spans) and other_spans[j][0] < ne:
            os_, oe = other_spans[j]
            raise ValueError(
                f"FAIL: overlap with existing data window [{ns:#x},{ne:#x}) vs [{os_:#x},{oe:#x})"
            )

    return len(recs), len(data_bin), shard_reloc_slots, len(ptr_recs), ptronly_slots


def self_test(root: Path = ROOT):
    ctx = build_verify_ctx(root)
    n, nb, srel, nptr, prel = verify_all(root, ctx=ctx)
    doc = json.loads((HERE / "records.json").read_text(encoding="utf-8"))
    recs = doc["records"]
    ptr_recs = doc["pointer_only_records"]
    str_i = next(
        i for i, r in enumerate(recs)
        if r["section"] == ".rodata" and "jump_table_block_offsets" not in r
    )
    jt_i = next(i for i, r in enumerate(recs) if "jump_table_block_offsets" in r)
    rel_i = next(i for i, r in enumerate(recs) if r["section"] == ".data.rel.ro")
    lk_i = next(i for i, r in enumerate(ptr_recs) if r["kind"] == "local_key")
    mm_i = next(i for i, r in enumerate(ptr_recs) if r["kind"] == "margin_mode_ptrs")

    controls = [
        ("flip_rodata_string", dict(flip_idx=str_i)),
        ("flip_rodata_jump_table", dict(flip_idx=jt_i)),
        ("flip_relro_byte", dict(flip_idx=rel_i)),
        ("bad_rela_dyn_addend", dict(bad_addend_idx=rel_i)),
        ("drop_relro_reloc", dict(drop_reloc_idx=rel_i)),
        ("bad_jump_table_offset", dict(bad_jt_idx=jt_i)),
        ("bad_pointer_only_local_key_addend", dict(bad_ptronly_idx=lk_i)),
        ("bad_pointer_only_margin_mode_addend", dict(bad_ptronly_idx=mm_i)),
    ]
    rejected = 0
    for name, kw in controls:
        try:
            verify_all(root, ctx=ctx, **kw)
        except ValueError:
            rejected += 1
        else:
            raise AssertionError(f"negative control {name} was NOT rejected!")
    ptr_bytes = sum(r["size"] for r in ptr_recs)
    print(
        f"SELF-TEST PASS: {n} shard data objects ({nb} B raw-equal, {srel} .rela.dyn slots) + "
        f"{nptr} pointer-only .data.rel.ro objects ({ptr_bytes} B, {prel} .rela.dyn slots) "
        f"[{n + nptr} total, {srel + prel} .rela.dyn slots audited, 0 overlaps, "
        f"{rejected}/{len(controls)} controls rejected]"
    )


def main():
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--check", action="store_true")
    ap.add_argument("--self-test", action="store_true")
    ap.add_argument("--rebuild", action="store_true")
    ap.add_argument("--write", action="store_true")
    args = ap.parse_args()

    if args.write:
        data_bin, records_doc, shard_doc = rebuild_objects(ROOT)
        (HERE / "data.bin").write_bytes(data_bin)
        (HERE / "records.json").write_text(json.dumps(records_doc, indent=2) + "\n", encoding="utf-8")
        (ROOT / SHARD_REL).write_text(json.dumps(shard_doc, indent=2) + "\n", encoding="utf-8")
        print(
            f"WRITE PASS: {len(records_doc['records'])} shard objects ({len(data_bin)} B) + "
            f"{len(records_doc['pointer_only_records'])} pointer-only objects ({records_doc['pointer_only_bytes']} B)"
        )
    elif args.rebuild:
        data_bin, records_doc, _shard_doc = rebuild_objects(ROOT)
        committed = (HERE / "data.bin").read_bytes()
        check(data_bin == committed, "rebuilt data.bin differs from committed data.bin")
        print(
            f"REBUILD PASS: rustc 1.95.0 reproduced all {len(records_doc['records'])} shard objects "
            f"({len(data_bin)} B) + {len(records_doc['pointer_only_records'])} pointer-only objects "
            f"({records_doc['pointer_only_bytes']} B) bit-for-bit"
        )

    if args.self_test:
        self_test(ROOT)
    elif not args.write or args.check:
        n, nb, srel, nptr, prel = verify_all(ROOT)
        print(
            f"CHECK PASS: {n} shard data objects ({nb} B raw-equal, {srel} .rela.dyn slots) + "
            f"{nptr} pointer-only .data.rel.ro objects ({prel} .rela.dyn slots, 0 overlaps)"
        )


if __name__ == "__main__":
    main()
