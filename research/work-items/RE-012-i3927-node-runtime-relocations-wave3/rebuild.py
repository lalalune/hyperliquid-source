#!/usr/bin/env python3
"""Zero-peeking relocation placement for 25 newly uncovered `node-runtime` windows (Wave 3, Issue #3927).

Target: Linux x86-64 hl-node #115, 105,896,032 bytes, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.

Strictly disjoint from:
  - `hl-swarm-main` RE-012-i3927 packets (67 excluded window IDs)
  - Batch 3 `RE-012-i3927-node-runtime-bound-relocations` (24 bound RE-012 windows)
  - Batch 4 `RE-012-i3927-node-runtime-serialize-relocations` (15 serialize-* windows)
  - Batch 5 `RE-012-i3927-node-runtime-relocations-wave2` (23 non-serialize windows)
  - Batch 7 `RE-012-i3927-node-runtime-first-party-logic-wave4` (7 net-new FDEs)

Covers all 25 newly landed uncovered masked `node-runtime` windows (7,328 B, 261 relocations)
across `node-time-lock-directory`, `node-disabler-launch`, `abci-latency-record`,
`visor-state-save-thread`, `node-checkpoint-worker`, `foundation-fde-twins`, `upper-twins`,
and `upper-twins-2`.

Strictly zero-peeking oracle construction (Phase 1 freezes every destination VA BEFORE reading
a single byte of target `node-runtime` `.text`):
  1. Pure ELF `.dynsym` GLOB_DAT (`memcpy`, `clock_nanosleep`) and `.rela.plt`+`.plt` (`_Unwind_Resume@plt`).
  2. Pure ELF `.rela.dyn` `.got` inversions of registered non-`node-runtime` windows (`foundation`,
     `abci`, `storage`, `transport`) and packet-internal registered siblings (`0x5a8e4c0`, `0x4d99160`, `0x4d98f80`).
  3. Direct calls to uniquely registered non-`node-runtime` windows, CGU-nearest `foundation`
     monomorphs (`format_u8`, `format_escaped_str_contents`, `RawVecInner::do_reserve_and_handle`,
     `drop_in_place::<ChildSpawnHooks>`), and packet-internal registered siblings (`0x5a4bab0`, `0x5a59220`).
  4. Unique `.rodata` literal strings (`count == 1` across `.rodata`).
  5. Unique `.data.rel.ro` `core::panic::Location` records (`.rela.dyn` -> unique `.rodata` filename + `(line, col)`)
     and the unique `.data.rel.ro` vtable referencing registered sibling `0x5a59220` (`size == 288`).

All multi-copy `.rodata` literals, CGU-ambiguous helpers, TLS offsets, and unregistered callees
remain honestly masked.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import struct
import sys
import tempfile
from pathlib import Path

PACKET_DIR = Path(__file__).resolve().parent
REPO_ROOT = PACKET_DIR.parents[2]
PACKET_REL = "research/work-items/RE-012-i3927-node-runtime-relocations-wave3"
sys.path.insert(0, str(REPO_ROOT / "tools"))

import byte_progress  # noqa: E402
from elf_index import sections  # noqa: E402

TARGET_REL = "artifacts/node/115/hl-node"
TARGET_SHA256 = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
TARGET_SIZE = 105_896_032

# Exact 25 newly uncovered masked `node-runtime` window IDs (7,328 B, 261 relocations).
TARGET_WINDOW_IDS = (
    "node115-fp-node-time-lock-directory-5a69c10",
    "node115-fp-node-disabler-5a6cfb0",
    "node115-fp-abci-latency-record-51c9a70",
    "node115-fp-node-visor-save-5a39630",
    "node115-fp-node-checkpoint-4d98f80",
    "node115-node-checkpoint-561fed0",
    "node115-fde-deptwin-159ca40",
    "node115-fde-deptwin-2ebacb0",
    "node115-fde-deptwin-2ec03f0",
    "node115-fde-deptwin-25bd380",
    "node115-fde-deptwin-25bd500",
    "node115-fde-deptwin-2ede2c0",
    "node115-upper-twin-50a2560",
    "node115-fp-node-disabler-5a59220",
    "node115-fde-deptwin-25a1b50",
    "node115-fp-node-disabler-2ab1370",
    "node115-fp-node-disabler-2c974e0",
    "node115-fp-node-disabler-5a4bab0",
    "node115-fde-deptwin-2df6070",
    "node115-node-checkpoint-562abd0",
    "node115-upper-twin-562f740",
    "node115-node-disabler-5a8e4c0",
    "node115-fde-deptwin-155f9e0",
    "node115-fde-deptwin-2c7bb40",
    "node115-node-checkpoint-4d99160",
)

# Direct witnesses whose window was retired from the registry (rule h, commit fe03a5a501): the
# call destination is the FDE start the retired window had; it is taken by VA, as RE-011 wave2 does.
RETIRED_DIRECT_WITNESS_VA = {
    "node115-upper-twin-582a0a0": 0x582A0A0,
}

# Registered window IDs inverted through .rela.dyn into unique .got slots.
GOT_WITNESS_IDS = {
    "got:sdallocx": "node115-native-w3-tls-0320",
    "got:malloc": "node115-native-w3-tls-0315",
    "got:handle_alloc_error": "node115-reserve-failure-141e251",
    "got:panic_in_cleanup": "node115-std-1680cab",
    "got:panic": "node115-std-1680e60",
    "got:unwrap_failed": "node115-std-1680c30",
    "got:expect_failed": "node115-std-1680bd0",
    "got:assert_failed": "node115-assert-5c754da",
    "got:once_call": "node115-std-5c87d50",
    "got:format_inner": "node115-thinlto-141e3a0",
    "got:storage_is_dir": "node115-fp-storage-hub-1500a60",
    "got:dir_create": "node115-thinlto-5c8f4c0",
    "got:anyhow_display": "node115-rateconfig-1457050",
    "got:utc_now": "node115-thinlto-1629690",
    "got:naive_dur_since": "node115-ovf-vendor-162a290",
    "got:child_spawn_run": "node115-rust-tls-rt-rust-std-5c908b0",
    "got:rust_panic_cleanup": "node115-unwind-5bb19f0",
    "got:arc_drop_5bc2a80": "node115-w4-thinlto-rust-alloc-5bc2a80",
    "got:arc_drop_5ce8da0": "node115-rust-vendor-w6-rust-alloc-5ce8da0",
    "got:arc_drop_5ce86d0": "node115-rust-vendor-w6-rust-alloc-5ce86d0",
    # Packet-internal registered node-runtime siblings inverted via .rela.dyn -> .got
    "got:sib_disabler_arc_drop": "node115-node-disabler-5a8e4c0",
    "got:sib_ckpt_worker": "node115-fp-node-checkpoint-4d98f80",
}

# Registered window IDs called directly via PC32/PLT32.
DIRECT_WITNESS_IDS = {
    "dir:abci_diag_str": "node115-abci-state-diagnostic-string-59dbfb0",
    "dir:abci_display_str": "node115-abci-display-str-5616320",
    "dir:ensure_dirs_diag": "node115-fp-foundation-record-writer-1500b90",
    "dir:abci_diag_msg": "node115-fp-abci-state-diagnostic-message-582a220",
    "dir:upper_twin_582a0a0": "node115-upper-twin-582a0a0",
    "dir:lock_snapshot": "node115-fp-foundation-lock-snapshot-4f16fb0",
    "dir:drop_box_write": "node115-rsc-15dacd0",
    "dir:rolling_writer": "node115-fp-abci-latency-record-4e3d2c0",
    "dir:lazy_append_writer": "node115-fp-foundation-liner-14c3950",
    "dir:bufwriter_flush": "node115-foundation-liner-1533e80",
    "dir:drop_io_error": "node115-w20-unattributed-a-14c4d00",
    "dir:sleep_retry_zip": "node115-fp-node-checkpoint-1560ff0",
    "dir:zip_retry_ctx": "node115-fp-node-checkpoint-1501af0",
    "dir:listen_timer_drop": "node115-listen-bind-5a52490",
    "dir:compound_ser_entry": "node115-w5-thinlto-vendored-crates-26077c0",
    "dir:collect_str_evm": "node115-revm-w18-2506190",
    # Packet-internal registered node-runtime siblings
    "dir:sib_disabler_req_drop": "node115-fp-node-disabler-5a4bab0",
    "dir:sib_disabler_fut_drop": "node115-fp-node-disabler-5a59220",
}

UNIQUE_RODATA_LITERALS = {
    "ro:publisher_visor_time_lock": b"publisher_visor_time_lock",
    "ro:fmt_hyperliquid_data": b"\xc0\x12/hyperliquid_data/\xc0\x00",
    "ro:fmt_could_not_create_dir": b"\x1bcould not create directory \xc0\x02: \xc0\x00",
    "ro:fmt_target_tag": b"\xc0\r @@ [target: \xc0\x01]\x00",
    "ro:is_main_signer": b"is_main_signer",
    "ro:node_disabler": b"node_disabler",
    "ro:no_home_public_ip": b"Could not get home public ip",
    "ro:visor_abci_states": b"visor_abci_states",
    "ro:get_visor_state": b"get_visor_state",
}

UNIQUE_LOCATIONS = {
    "loc:visor_time_lock:146:9": (b"node/src/visor_time_lock.rs", 146, 9),
    "loc:node:950:51": (b"node/src/node.rs", 950, 51),
    "loc:node:962:37": (b"node/src/node.rs", 962, 37),
    "loc:node:914:42": (b"node/src/node.rs", 914, 42),
    "loc:node:596:43": (b"node/src/node.rs", 596, 43),
    "loc:node:595:14": (b"node/src/node.rs", 595, 14),
    "loc:abci_lat:70:38": (b"node/src/abci_latency_sampler.rs", 70, 38),
    "loc:abci_lat:73:48": (b"node/src/abci_latency_sampler.rs", 73, 48),
}

# Per-window slot -> oracle key mapping (all keys resolved in Phase 1 before reading target .text).
# CGU-nearest keys ("nearest:<family>") resolve to the nearest registered non-node-runtime FDE
# in that family by abs(dest - window_start).
WINDOW_SLOT_MAP: dict[str, dict[int, str]] = {
    "node115-fp-node-time-lock-directory-5a69c10": {
        47: "ro:publisher_visor_time_lock",
        103: "dir:abci_diag_str",
        125: "dir:abci_display_str",
        137: "ro:fmt_hyperliquid_data",
        156: "got:format_inner",
        188: "got:storage_is_dir",
        229: "got:dir_create",
        251: "dir:ensure_dirs_diag",
        316: "got:anyhow_display",
        328: "ro:fmt_could_not_create_dir",
        365: "dir:abci_diag_msg",
        387: "dir:upper_twin_582a0a0",
        399: "ro:fmt_target_tag",
        406: "loc:visor_time_lock:146:9",
        519: "got:once_call",
        545: "got:panic_in_cleanup",
        571: "got:sdallocx",
        579: "plt:_Unwind_Resume",
    },
    "node115-fp-node-disabler-5a6cfb0": {
        58: "ro:is_main_signer",
        120: "loc:node:950:51",
        132: "dir:lock_snapshot",
        153: "got:sib_disabler_arc_drop",
        161: "dir:sib_disabler_req_drop",
        298: "got:malloc",
        325: "glob:memcpy",
        342: "ro:node_disabler",
        349: "vtable:sib_disabler_fut_288",
        387: "ro:no_home_public_ip",
        394: "loc:node:962:37",
        405: "got:expect_failed",
        423: "got:handle_alloc_error",
        474: "got:once_call",
        489: "vtable:sib_disabler_fut_288",
        497: "dir:drop_box_write",
        505: "got:panic_in_cleanup",
        523: "dir:sib_disabler_fut_drop",
        531: "got:panic_in_cleanup",
        551: "got:sib_disabler_arc_drop",
        559: "dir:sib_disabler_req_drop",
        567: "plt:_Unwind_Resume",
        573: "got:panic_in_cleanup",
    },
    "node115-fp-abci-latency-record-51c9a70": {
        43: "got:utc_now",
        178: "got:naive_dur_since",
        264: "loc:abci_lat:70:38",
        295: "got:naive_dur_since",
        409: "loc:abci_lat:73:48",
        500: "dir:rolling_writer",
        526: "dir:lazy_append_writer",
        534: "dir:bufwriter_flush",
        554: "dir:drop_io_error",
    },
    "node115-fp-node-visor-save-5a39630": {
        28: "ro:visor_abci_states",
        114: "glob:clock_nanosleep",
        144: "ro:get_visor_state",
        187: "loc:node:914:42",
        222: "got:sdallocx",
        366: "got:assert_failed",
        394: "loc:node:914:42",
        410: "got:unwrap_failed",
        453: "got:sdallocx",
        461: "got:panic_in_cleanup",
        514: "plt:_Unwind_Resume",
        520: "got:panic_in_cleanup",
    },
    "node115-fp-node-checkpoint-4d98f80": {
        90: "dir:sleep_retry_zip",
        171: "got:sdallocx",
        190: "got:sdallocx",
        230: "loc:node:596:43",
        246: "got:unwrap_failed",
        302: "got:once_call",
        327: "dir:zip_retry_ctx",
        353: "loc:node:595:14",
        369: "got:unwrap_failed",
        392: "got:panic_in_cleanup",
        434: "got:sdallocx",
        454: "got:sdallocx",
        462: "plt:_Unwind_Resume",
        468: "got:panic_in_cleanup",
    },
    "node115-node-checkpoint-561fed0": {
        90: "got:sib_ckpt_worker",
        177: "got:sdallocx",
        216: "got:arc_drop_5bc2a80",
        277: "got:sdallocx",
        309: "got:arc_drop_5bc2a80",
        318: "plt:_Unwind_Resume",
        324: "got:panic_in_cleanup",
        351: "got:sdallocx",
        360: "got:rust_panic_cleanup",
    },
    "node115-fde-deptwin-159ca40": {
        106: "nearest:format_escaped_str",
        233: "got:panic",
        266: "banded:do_reserve_and_handle",
        305: "banded:do_reserve_and_handle",
        338: "banded:do_reserve_and_handle",
        383: "banded:do_reserve_and_handle",
    },
    "node115-fde-deptwin-2ebacb0": {
        106: "nearest:format_escaped_str",
        233: "got:panic",
    },
    "node115-fde-deptwin-2ec03f0": {
        106: "nearest:format_escaped_str",
        233: "got:panic",
        266: "banded:do_reserve_and_handle",
        305: "banded:do_reserve_and_handle",
        338: "banded:do_reserve_and_handle",
        383: "banded:do_reserve_and_handle",
    },
    "node115-fde-deptwin-25bd380": {
        169: "nearest:format_u8",
        199: "nearest:format_u8",
        228: "nearest:format_u8",
        273: "nearest:format_escaped_str",
        339: "banded:do_reserve_and_handle",
        372: "banded:do_reserve_and_handle",
    },
    "node115-fde-deptwin-25bd500": {
        169: "nearest:format_u8",
        199: "nearest:format_u8",
        228: "nearest:format_u8",
        273: "nearest:format_escaped_str",
        339: "banded:do_reserve_and_handle",
        372: "banded:do_reserve_and_handle",
    },
    "node115-fde-deptwin-2ede2c0": {
        169: "nearest:format_u8",
        199: "nearest:format_u8",
        228: "nearest:format_u8",
        273: "nearest:format_escaped_str",
        339: "banded:do_reserve_and_handle",
        372: "banded:do_reserve_and_handle",
    },
    "node115-upper-twin-50a2560": {
        169: "nearest:format_u8",
        199: "nearest:format_u8",
        228: "nearest:format_u8",
        273: "nearest:format_escaped_str",
        339: "banded:do_reserve_and_handle",
        372: "banded:do_reserve_and_handle",
    },
    "node115-fp-node-disabler-5a59220": {
        68: "got:arc_drop_5ce8da0",
        90: "got:sib_disabler_arc_drop",
        115: "got:arc_drop_5ce86d0",
        127: "dir:listen_timer_drop",
        147: "got:sib_disabler_arc_drop",
        162: "dir:sib_disabler_req_drop",
        177: "dir:listen_timer_drop",
        185: "got:panic_in_cleanup",
        208: "got:sib_disabler_arc_drop",
        216: "dir:sib_disabler_req_drop",
        229: "dir:sib_disabler_req_drop",
        242: "dir:sib_disabler_req_drop",
        250: "plt:_Unwind_Resume",
        256: "got:panic_in_cleanup",
    },
    "node115-fde-deptwin-25a1b50": {
        16: "dir:compound_ser_entry",
        87: "dir:collect_str_evm",
        131: "got:panic",
        155: "banded:do_reserve_and_handle",
    },
    "node115-fp-node-disabler-2ab1370": {
        146: "plt:_Unwind_Resume",
        152: "got:panic_in_cleanup",
    },
    "node115-fp-node-disabler-2c974e0": {
        146: "plt:_Unwind_Resume",
        152: "got:panic_in_cleanup",
    },
    "node115-fp-node-disabler-5a4bab0": {
        146: "plt:_Unwind_Resume",
        152: "got:panic_in_cleanup",
    },
    "node115-fde-deptwin-2df6070": {
        24: "got:sdallocx",
        32: "nearest:drop_child_spawn_hooks",
        104: "plt:_Unwind_Resume",
        110: "got:panic_in_cleanup",
    },
    "node115-node-checkpoint-562abd0": {
        24: "got:sdallocx",
        32: "nearest:drop_child_spawn_hooks",
        62: "got:arc_drop_5bc2a80",
        96: "got:arc_drop_5bc2a80",
        104: "plt:_Unwind_Resume",
        110: "got:panic_in_cleanup",
    },
    "node115-upper-twin-562f740": {
        24: "got:sdallocx",
        32: "nearest:drop_child_spawn_hooks",
        104: "plt:_Unwind_Resume",
        110: "got:panic_in_cleanup",
    },
    "node115-node-disabler-5a8e4c0": {
        48: "got:sdallocx",
        88: "got:sdallocx",
        96: "plt:_Unwind_Resume",
    },
    "node115-fde-deptwin-155f9e0": {
        25: "got:child_spawn_run",
    },
    "node115-fde-deptwin-2c7bb40": {
        25: "got:child_spawn_run",
    },
    "node115-node-checkpoint-4d99160": {
        25: "got:child_spawn_run",
    },
}


def _require(cond: bool, msg: str) -> None:
    if not cond:
        raise RuntimeError(msg)


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def load_original_window(w: dict, repo_root: Path | None = None, cache: dict[str, object] | None = None) -> dict:
    cur = w
    while isinstance(cur.get("prior_candidate"), dict):
        pc = cur["prior_candidate"]
        if "source" not in pc and "path" in pc and "pointer" in pc and repo_root is not None:
            p = pc["path"]
            if cache is None:
                doc = json.loads((repo_root / p).read_text(encoding="utf-8"))
            else:
                if p not in cache:
                    cache[p] = json.loads((repo_root / p).read_text(encoding="utf-8"))
                doc = cache[p]
            node = doc
            for k in pc["pointer"]:
                node = node[k]
            if isinstance(node, dict):
                pc = node
            else:
                break
        if "source" not in pc and "evidence" not in pc and "relocations" not in pc:
            break
        cur = {**cur, **pc}
        if "prior_candidate" not in pc:
            cur.pop("prior_candidate", None)
    return cur


def load_source_bytes(repo_root: Path, w: dict) -> bytes:
    src = w["source"]
    n = w["end"] - w["start"]
    path = repo_root / src["path"]
    if src.get("encoding", "binary") == "hex":
        raw = bytes.fromhex("".join(path.read_text(encoding="utf-8").split()))
    else:
        raw = path.read_bytes()
    off = src.get("offset", 0)
    body = raw[off : off + n]
    _require(len(body) == n, f"Short source read for {w['id']}: {len(body)} != {n}")
    return body


def load_relocs(repo_root: Path, w: dict, cache: dict[str, object]) -> list[dict]:
    ri = w.get("relocations")
    if not ri:
        return []
    if isinstance(ri, list):
        return list(ri)
    p = ri["path"]
    if p not in cache:
        cache[p] = json.loads((repo_root / p).read_text(encoding="utf-8"))
    cur = cache[p]
    for k in ri["pointer"]:
        cur = cur[k]
    return list(cur) if isinstance(cur, list) else [cur]


def reserve_band(va: int) -> int | None:
    if 0x1480000 <= va < 0x1600000:
        return 0
    if 0x2300000 <= va < 0x2EC0000:
        return 1
    if 0x2EC0000 <= va < 0x3500000:
        return 2
    if 0x4B00000 <= va < 0x6400000:
        return 3
    return None


def build_phase1_oracles(repo_root: Path, img: bytes, smap: dict[str, dict], reg: dict) -> tuple[dict[str, int], dict[str, list[int]]]:
    """Build all zero-peeking oracles strictly BEFORE reading any target `node-runtime` `.text`."""
    oracle: dict[str, int] = {}

    rela_dyn = smap[".rela.dyn"]
    rela_plt = smap[".rela.plt"]
    dynsym = smap[".dynsym"]
    dynstr = smap[".dynstr"]
    got_sec = smap[".got"]
    dr_sec = smap[".data.rel.ro"]
    ro_sec = smap[".rodata"]
    plt_sec = smap[".plt"]

    by_addend: dict[int, list[int]] = {}
    glob_dat: dict[str, list[int]] = {}
    for off in range(rela_dyn["offset"], rela_dyn["offset"] + rela_dyn["size"], 24):
        r_off, r_info, r_add = struct.unpack_from("<QQq", img, off)
        rtype = r_info & 0xFFFFFFFF
        sym_idx = r_info >> 32
        if rtype == 8:
            by_addend.setdefault(r_add, []).append(r_off)
        elif rtype == 6:
            st_name = struct.unpack_from("<I", img, dynsym["offset"] + sym_idx * 24)[0]
            end = img.index(b"\x00", dynstr["offset"] + st_name)
            name = img[dynstr["offset"] + st_name : end].decode("ascii", "replace")
            glob_dat.setdefault(name, []).append(r_off)

    # 1. Pure ELF GLOB_DAT
    for sym in ("memcpy", "clock_nanosleep"):
        hits = glob_dat.get(sym, [])
        _require(len(hits) == 1, f"Expected unique GLOB_DAT for {sym}, got {hits}")
        oracle[f"glob:{sym}"] = hits[0]

    # 2. Pure ELF .plt + .rela.plt (_Unwind_Resume)
    got_plt_slot = None
    for off in range(rela_plt["offset"], rela_plt["offset"] + rela_plt["size"], 24):
        r_off, r_info, _ = struct.unpack_from("<QQq", img, off)
        sym_idx = r_info >> 32
        st_name = struct.unpack_from("<I", img, dynsym["offset"] + sym_idx * 24)[0]
        end = img.index(b"\x00", dynstr["offset"] + st_name)
        name = img[dynstr["offset"] + st_name : end].decode("ascii", "replace")
        if name == "_Unwind_Resume":
            got_plt_slot = r_off
            break
    _require(got_plt_slot is not None, "Missing _Unwind_Resume JUMP_SLOT")
    pbytes = img[plt_sec["offset"] : plt_sec["offset"] + plt_sec["size"]]
    plt_hits = []
    for i in range(0, len(pbytes) - 6):
        if pbytes[i : i + 2] == b"\xff\x25":
            disp = struct.unpack_from("<i", pbytes, i + 2)[0]
            if plt_sec["address"] + i + 6 + disp == got_plt_slot:
                plt_hits.append(plt_sec["address"] + i)
    _require(len(plt_hits) == 1, f"Expected unique _Unwind_Resume@plt stub, got {plt_hits}")
    oracle["plt:_Unwind_Resume"] = plt_hits[0]

    # 3. Registered window IDs -> unique .got inversions and direct starts
    by_id = {w["id"]: w for w in reg["windows"]}
    for key, wid in GOT_WITNESS_IDS.items():
        w = by_id.get(wid)
        _require(w is not None, f"Missing GOT witness window {wid}")
        gots = [
            slot
            for slot in by_addend.get(w["start"], [])
            if got_sec["address"] <= slot < got_sec["address"] + got_sec["size"]
        ]
        _require(len(gots) == 1, f"Expected unique .got slot for {key} ({wid}), got {gots}")
        oracle[key] = gots[0]

    for key, wid in DIRECT_WITNESS_IDS.items():
        w = by_id.get(wid)
        if w is None and wid in RETIRED_DIRECT_WITNESS_VA:
            oracle[key] = RETIRED_DIRECT_WITNESS_VA[wid]
            continue
        _require(w is not None, f"Missing direct witness window {wid}")
        oracle[key] = w["start"]

    # 4. Unique .rodata literal strings (count == 1)
    ro_bytes = img[ro_sec["offset"] : ro_sec["offset"] + ro_sec["size"]]

    def find_unique_ro(needle: bytes) -> int:
        pos = ro_bytes.find(needle)
        _require(pos >= 0, f"Missing .rodata literal {needle!r}")
        _require(ro_bytes.find(needle, pos + 1) == -1, f"Non-unique .rodata literal {needle!r}")
        return ro_sec["address"] + pos

    for key, needle in UNIQUE_RODATA_LITERALS.items():
        oracle[key] = find_unique_ro(needle)

    # 5. Unique .data.rel.ro Location records
    file_va_cache: dict[bytes, int] = {}
    for key, (fname, line_no, col_no) in UNIQUE_LOCATIONS.items():
        if fname not in file_va_cache:
            file_va_cache[fname] = find_unique_ro(fname)
        fva = file_va_cache[fname]
        hits = []
        for slot in by_addend.get(fva, []):
            if dr_sec["address"] <= slot and slot + 24 <= dr_sec["address"] + dr_sec["size"]:
                foff = dr_sec["offset"] + (slot - dr_sec["address"])
                _, length, ln, cl = struct.unpack_from("<QQII", img, foff)
                if length == len(fname) and ln == line_no and cl == col_no:
                    hits.append(slot)
        _require(len(hits) == 1, f"Expected unique Location for {key}, got {hits}")
        oracle[key] = hits[0]

    # 6. Unique .data.rel.ro vtable pointing to registered sibling 0x5a59220 with size == 288
    fut_va = by_id["node115-fp-node-disabler-5a59220"]["start"]
    vt_hits = []
    for slot in by_addend.get(fut_va, []):
        if dr_sec["address"] <= slot and slot + 24 <= dr_sec["address"] + dr_sec["size"]:
            foff = dr_sec["offset"] + (slot - dr_sec["address"])
            _, sz_field, align_field = struct.unpack_from("<QQQ", img, foff)
            if sz_field == 288 and align_field == 8:
                vt_hits.append(slot)
    _require(len(vt_hits) == 1, f"Expected unique vtable for 0x5a59220 (size 288), got {vt_hits}")
    oracle["vtable:sib_disabler_fut_288"] = vt_hits[0]

    # 7. Held-out non-node-runtime CGU-nearest families
    non_nr = [w for w in reg["windows"] if w.get("component") != "node-runtime"]
    families = {
        "format_u8": sorted({w["start"] for w in non_nr if "serde_core3ser5impls9format_u8" in w.get("label", "")}),
        "format_escaped_str": sorted({w["start"] for w in non_nr if "format_escaped_str_contents" in w.get("label", "")}),
        "drop_child_spawn_hooks": sorted({w["start"] for w in non_nr if "ChildSpawnHooks" in w.get("label", "") and "drop_in_place" in w.get("label", "")}),
    }
    for fname, vals in families.items():
        _require(len(vals) >= 2, f"Expected >=2 held-out candidates for nearest:{fname}, got {len(vals)}")

    # 8. Strictly held-out (component != "node-runtime") 4-band RawVecInner::do_reserve_and_handle witnesses
    text_sec = smap[".text"]
    reserve_fdes = {w["start"] for w in non_nr if "do_reserve_and_handle17h2a920b82417006b9E" in w.get("label", "")}
    band_sets: dict[int, set[int]] = {0: set(), 1: set(), 2: set(), 3: set()}
    jcache: dict[str, object] = {}
    for raw_w in non_nr:
        w0 = load_original_window(raw_w, repo_root, jcache)
        ev = w0.get("evidence", "")
        if "first-party-serialize" not in ev and "RE-001-node115-foundation-fde-twins" not in ev:
            continue
        b = reserve_band(w0["start"])
        if b is None:
            continue
        rels = load_relocs(repo_root, w0, jcache)
        if not rels:
            continue
        s0, e0 = w0["start"], w0["end"]
        tb = img[text_sec["offset"] + s0 - text_sec["address"] : text_sec["offset"] + e0 - text_sec["address"]]
        for r in rels:
            if r.get("kind", r.get("type")) != 4:
                continue
            dest = s0 + r["offset"] - r.get("addend", -4) + struct.unpack_from("<i", tb, r["offset"])[0]
            if dest in reserve_fdes:
                band_sets[b].add(dest)
    for b, vals in sorted(band_sets.items()):
        _require(len(vals) == 1, f"Expected unanimous held-out reserve witness in band {b}, got {vals}")
        oracle[f"banded:do_reserve_and_handle:{b}"] = next(iter(vals))

    return oracle, families


def build_packet(repo_root: Path = REPO_ROOT) -> tuple[bytes, dict, dict]:
    elf_path = repo_root / TARGET_REL
    img = elf_path.read_bytes()
    _require(len(img) == TARGET_SIZE, f"Target size mismatch: {len(img)} != {TARGET_SIZE}")
    _require(sha256_bytes(img) == TARGET_SHA256, "Target SHA-256 mismatch")

    smap = {s["name"]: s for s in sections(img)}
    text_sec = smap[".text"]
    reg = byte_progress.load_registry(repo_root)
    jcache_main: dict[str, object] = {}
    by_id = {w["id"]: load_original_window(w, repo_root, jcache_main) for w in reg["windows"]}

    # Phase 1: Pure ELF + held-out oracles (zero target `node-runtime` `.text` access)
    oracle, families = build_phase1_oracles(repo_root, img, smap, reg)

    # Phase 2: Freeze ALL predictions strictly before reading target `node-runtime` `.text`
    frozen: dict[str, dict[int, tuple[int, str]]] = {}
    for wid in TARGET_WINDOW_IDS:
        w = by_id[wid]
        _require(w.get("component") == "node-runtime", f"Expected node-runtime for {wid}")
        w_start = w["start"]
        slot_preds: dict[int, tuple[int, str]] = {}
        for off, okey in WINDOW_SLOT_MAP[wid].items():
            if okey.startswith("nearest:"):
                fam = okey.split(":", 1)[1]
                cands = families[fam]
                best = min(cands, key=lambda va: abs(va - w_start))
                slot_preds[off] = (best, okey)
            elif okey == "banded:do_reserve_and_handle":
                b = reserve_band(w_start)
                _require(b is not None, f"Window {wid} ({hex(w_start)}) outside reserve bands")
                slot_preds[off] = (oracle[f"banded:do_reserve_and_handle:{b}"], f"{okey}:{b}")
            else:
                slot_preds[off] = (oracle[okey], okey)
        frozen[wid] = slot_preds

    # Phase 3: Apply frozen predictions, verify against target `.text`, run 4 negative controls
    reloc_cache: dict[str, object] = {}
    placed_chunks: list[bytes] = []
    placed_offset = 0
    records: list[dict] = []
    delta_windows: list[dict] = []

    total_bytes = 0
    raw_equal_before = 0
    raw_equal_after = 0
    total_relocs = 0
    placed_relocs_count = 0
    surviving_relocs_count = 0
    newly_raw_equal_windows = 0
    newly_raw_equal_bytes = 0

    ctrl_shift_rejected = 0
    ctrl_bitflip_rejected = 0
    ctrl_start_shift_rejected = 0
    ctrl_sign_flip_rejected = 0

    for rec_idx, wid in enumerate(TARGET_WINDOW_IDS):
        w = by_id[wid]
        s, e = w["start"], w["end"]
        sz = e - s
        unlinked = load_source_bytes(repo_root, w)
        orig_relocs = load_relocs(repo_root, w, reloc_cache)
        _require(len(orig_relocs) > 0, f"Expected non-empty relocations for {wid}")

        preds = frozen[wid]
        orig_offsets = {r["offset"] for r in orig_relocs}
        for off in preds:
            _require(off in orig_offsets, f"Predicted offset {off} not in original relocations for {wid}")

        placed = bytearray(unlinked)
        placed_entries = []
        surviving_relocs = []
        for r in orig_relocs:
            off = int(r["offset"])
            addend = int(r.get("addend", -4))
            kind = int(r.get("kind", r.get("type", 2)))
            if off in preds:
                t_va, okey = preds[off]
                disp = t_va + addend - (s + off)
                struct.pack_into("<i", placed, off, disp)
                placed_entries.append(
                    {
                        "offset": off,
                        "kind": kind,
                        "addend": addend,
                        "oracle": okey,
                        "target_va": f"0x{t_va:x}",
                        "disp32": disp,
                    }
                )
            else:
                surviving_relocs.append({"offset": off, "width": 4, "kind": kind, "addend": addend})
        placed_bytes = bytes(placed)

        tgt = img[text_sec["offset"] + (s - text_sec["address"]) : text_sec["offset"] + (e - text_sec["address"])]
        _require(sha256_bytes(tgt) == w["target_body_sha256"], f"Target SHA-256 mismatch for {wid}")

        cmp_before = byte_progress.compare(unlinked, tgt, orig_relocs)
        cmp_after = byte_progress.compare(placed_bytes, tgt, surviving_relocs)
        _require(cmp_before["relocation_qualified"], f"Baseline compare failed for {wid}")
        _require(cmp_after["relocation_qualified"], f"Placed compare failed for {wid}")
        _require(
            cmp_after["non_relocation_difference_offsets"] == [],
            f"Non-reloc diffs after placement on {wid}: {cmp_after['non_relocation_difference_offsets']}",
        )

        # Negative control 1: +8B shift on every placed relocation must fail
        for pe in placed_entries:
            bad = bytearray(placed_bytes)
            struct.pack_into("<i", bad, pe["offset"], pe["disp32"] + 8)
            _require(
                not byte_progress.compare(bytes(bad), tgt, surviving_relocs)["relocation_qualified"],
                f"Negative control shift+8 passed on {wid} off={pe['offset']}",
            )
            ctrl_shift_rejected += 1

        # Negative control 2: 1-bit flip on non-reloc byte must fail
        orig_rel_bytes = set()
        for r in orig_relocs:
            orig_rel_bytes.update(range(r["offset"], r["offset"] + 4))
        flip_idx = next(i for i in range(sz) if i not in orig_rel_bytes)
        bad_flip = bytearray(placed_bytes)
        bad_flip[flip_idx] ^= 0x01
        _require(
            not byte_progress.compare(bytes(bad_flip), tgt, surviving_relocs)["relocation_qualified"],
            f"Negative control bitflip passed on {wid}",
        )
        ctrl_bitflip_rejected += 1

        # Negative control 3: +4B window start shift must fail
        bad_start = bytearray(unlinked)
        for pe in placed_entries:
            t_va = int(pe["target_va"], 16)
            bad_disp = t_va + pe["addend"] - (s + 4 + pe["offset"])
            struct.pack_into("<i", bad_start, pe["offset"], bad_disp)
        _require(
            not byte_progress.compare(bytes(bad_start), tgt, surviving_relocs)["relocation_qualified"],
            f"Negative control start+4 passed on {wid}",
        )
        ctrl_start_shift_rejected += 1

        # Negative control 4: negate first non-zero displacement must fail
        pe0 = next((pe for pe in placed_entries if pe["disp32"] != 0), None)
        if pe0 is not None:
            bad_sign = bytearray(placed_bytes)
            struct.pack_into("<i", bad_sign, pe0["offset"], -pe0["disp32"])
            _require(
                not byte_progress.compare(bytes(bad_sign), tgt, surviving_relocs)["relocation_qualified"],
                f"Negative control sign-flip passed on {wid}",
            )
            ctrl_sign_flip_rejected += 1

        placed_chunks.append(placed_bytes)
        records.append(
            {
                "id": wid,
                "label": w.get("label", ""),
                "component": "node-runtime",
                "start": s,
                "end": e,
                "size": sz,
                "source_evidence": w["evidence"],
                "source_offset": placed_offset,
                "source_body_sha256": sha256_bytes(placed_bytes),
                "placed_offset": placed_offset,
                "placed_body_sha256": sha256_bytes(placed_bytes),
                "target_body_sha256": w["target_body_sha256"],
                "raw_equal_before": cmp_before["raw_equal_bytes"],
                "raw_equal_after": cmp_after["raw_equal_bytes"],
                "raw_equal": cmp_after["raw_equal"],
                "relocation_qualified": True,
                "total_relocations": len(orig_relocs),
                "placed_relocations": placed_entries,
                "relocations": surviving_relocs,
            }
        )

        nw = dict(w)
        nw["evidence"] = f"{PACKET_REL}/comparison.json"
        nw["source"] = {
            "path": f"{PACKET_REL}/placed.bin",
            "encoding": "binary",
            "offset": placed_offset,
            "length": sz,
            "body_sha256": sha256_bytes(placed_bytes),
        }
        nw["relocations"] = (
            {"path": f"{PACKET_REL}/comparison.json", "pointer": ["records", rec_idx, "relocations"]}
            if surviving_relocs
            else None
        )
        nw["prior_candidate"] = {
            "evidence": w["evidence"],
            "source": w["source"],
            "relocations": w.get("relocations"),
        }
        delta_windows.append(nw)

        placed_offset += sz
        total_bytes += sz
        raw_equal_before += cmp_before["raw_equal_bytes"]
        raw_equal_after += cmp_after["raw_equal_bytes"]
        total_relocs += len(orig_relocs)
        placed_relocs_count += len(placed_entries)
        surviving_relocs_count += len(surviving_relocs)
        if cmp_after["raw_equal"]:
            newly_raw_equal_windows += 1
            newly_raw_equal_bytes += sz

    placed_blob = b"".join(placed_chunks)
    comparison = {
        "packet": "RE-012-i3927-node-runtime-relocations-wave3",
        "issue": 3927,
        "component": "node-runtime",
        "target": TARGET_REL,
        "target_sha256": TARGET_SHA256,
        "target_size": TARGET_SIZE,
        "placed_sha256": sha256_bytes(placed_blob),
        "oracle_addresses": {k: f"0x{v:x}" for k, v in sorted(oracle.items())},
        "summary": {
            "windows_upgraded": len(records),
            "newly_raw_equal_windows": newly_raw_equal_windows,
            "newly_raw_equal_bytes": newly_raw_equal_bytes,
            "total_bytes": total_bytes,
            "raw_equal_bytes_before": raw_equal_before,
            "raw_equal_bytes_after": raw_equal_after,
            "raw_equal_bytes_gain": raw_equal_after - raw_equal_before,
            "total_relocations": total_relocs,
            "relocations_placed": placed_relocs_count,
            "surviving_relocations": surviving_relocs_count,
        },
        "negative_controls": {
            "reloc_shift_plus8_rejected": ctrl_shift_rejected,
            "body_bitflip_rejected": ctrl_bitflip_rejected,
            "window_start_shift_plus4_rejected": ctrl_start_shift_rejected,
            "disp_sign_flip_rejected": ctrl_sign_flip_rejected,
        },
        "records": records,
    }
    delta = {
        "windows": delta_windows,
        "evidence_sha256": {
            f"{PACKET_REL}/placed.bin": sha256_bytes(placed_blob),
        },
    }
    return placed_blob, comparison, delta


def stage_check(repo_root: Path, placed_blob: bytes, comp_bytes: bytes, delta: dict) -> dict:
    """Component-scoped staged byte_progress.load_coverage verification (post-promotion safe)."""
    bw = byte_progress.load_registry(repo_root)
    bw.pop("shards", None)
    components = json.loads((repo_root / "research/components.json").read_text(encoding="utf-8"))["components"]

    by_id = {w["id"]: w for w in delta["windows"]}
    nr_wins = [by_id.get(w["id"], w) for w in bw["windows"] if w.get("component") == "node-runtime"]
    needed_ev: set[str] = set()
    for w in nr_wins:
        if w.get("evidence"):
            needed_ev.add(w["evidence"])
        if isinstance(w.get("source"), dict) and w["source"].get("path"):
            needed_ev.add(w["source"]["path"])
        if isinstance(w.get("relocations"), dict) and w["relocations"].get("path"):
            needed_ev.add(w["relocations"]["path"])

    ev_map = {k: v for k, v in bw.get("evidence_sha256", {}).items() if k in needed_ev}
    ev_map[f"{PACKET_REL}/placed.bin"] = sha256_bytes(placed_blob)
    ev_map[f"{PACKET_REL}/comparison.json"] = sha256_bytes(comp_bytes)
    bw["windows"] = nr_wins
    bw["evidence_sha256"] = ev_map

    work_dir = repo_root / "work"
    work_dir.mkdir(exist_ok=True)
    with tempfile.NamedTemporaryFile("w", suffix=".json", dir=work_dir, delete=True) as tf:
        json.dump(bw, tf, sort_keys=True)
        tf.flush()
        rel_tmp = str(Path(tf.name).relative_to(repo_root))
        return byte_progress.load_coverage(repo_root, rel_tmp, components)


def write_manifest(packet_dir: Path) -> None:
    rows = []
    for p in sorted(packet_dir.rglob("*")):
        if not p.is_file():
            continue
        rel = p.relative_to(packet_dir).as_posix()
        if rel == "MANIFEST.sha256":
            continue
        rows.append(f"{sha256_bytes(p.read_bytes())}  {rel}\n")
    (packet_dir / "MANIFEST.sha256").write_text("".join(rows), encoding="utf-8")


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--write", action="store_true")
    ap.add_argument("--check", action="store_true")
    args = ap.parse_args()

    placed_blob, comparison, delta = build_packet(REPO_ROOT)
    comp_bytes = (json.dumps(comparison, indent=2, sort_keys=True) + "\n").encode("utf-8")

    if args.write:
        (PACKET_DIR / "placed.bin").write_bytes(placed_blob)
        (PACKET_DIR / "comparison.json").write_bytes(comp_bytes)
        cov = stage_check(REPO_ROOT, placed_blob, comp_bytes, delta)
        write_manifest(PACKET_DIR)
        print("SUMMARY:", json.dumps(comparison["summary"], sort_keys=True))
        print("NEG:", json.dumps(comparison["negative_controls"], sort_keys=True))
        print("STAGED node-runtime:", json.dumps(cov["components"]["node-runtime"], sort_keys=True))
        return 0

    _require(placed_blob == (PACKET_DIR / "placed.bin").read_bytes(), "placed.bin drift")
    _require(comp_bytes == (PACKET_DIR / "comparison.json").read_bytes(), "comparison.json drift")
    stage_check(REPO_ROOT, placed_blob, comp_bytes, delta)
    print(json.dumps(comparison["summary"], indent=2, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
