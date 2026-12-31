#!/usr/bin/env python3
"""Verify 19 strictly disjoint pure first-party node #115 action-dispatch handler FDEs (20,712 B)."""

from __future__ import annotations

import argparse
import copy
import hashlib
import json
import os
import shutil
import struct
import subprocess
import sys
import tempfile
from pathlib import Path

PACKET_DIR = Path(__file__).resolve().parent
REPO_ROOT = PACKET_DIR.parents[2]
TOOLS_DIR = REPO_ROOT / "tools"
if str(TOOLS_DIR) not in sys.path:
    sys.path.insert(0, str(TOOLS_DIR))
import byte_progress as bp  # noqa: E402

BINARY_PATH = REPO_ROOT / "artifacts" / "node" / "115" / "hl-node"
FDE_TSV_PATH = REPO_ROOT / "work" / "index" / "node-115-fde.tsv"
BYTE_WINDOWS_PATH = REPO_ROOT / "research" / "byte-windows.json"
WORK_ITEMS_DIR = REPO_ROOT / "research" / "work-items"
HARNESS_DIR = PACKET_DIR / "harness"
RECORDS_PATH = PACKET_DIR / "records.json"
BODIES_PATH = PACKET_DIR / "bodies.bin"
LICENSES_PATH = PACKET_DIR / "licenses.json"

EXPECTED_BINARY_PATH = "artifacts/node/115/hl-node"
EXPECTED_BINARY_SIZE = 105_896_032
EXPECTED_BINARY_SHA256 = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"

TEXT_VA = 0x1419300
TEXT_OFF = 0x1418300
ROUTER_START_VA = 0x2BDA7C0
ROUTER_END_VA = 0x2BDB225

ALIAS_OVERRIDE_VA = 0x2A8AB70
CHECK1_VA = 0x2C202B0
CHECK2_VA = 0x2C206B0

SIBLING_PACKET_TAGS = (
    "byte-match",
    "thinlto",
    "census",
    "consolidation",
    "100pct",
    "gate-closure",
    "identity",
    "compiled",
)

FORBIDDEN_SYMBOL_TOKENS = (
    "drop_in_place",
    "core::",
    "alloc::",
    "std::",
    "hashbrown",
    "indexmap",
    "serde_json",
    "rmp_serde",
    "tikv_jemalloc",
    "write_fmt",
)

ALLOWED_BIN_CRATES = ("ad_val_ref", "ad_res_unit")
ALLOWED_FN_HINTS = ("e2b_1087", "e2b_1061", "e2b_1217", "e2b_1042")

# 19 strictly disjoint pure first-party action-dispatch router handler FDEs (20,712 B):
# (router_index, tag, crate_name, fn_hint, window_id, label, start_va, end_va)
WINDOW_SPECS: list[tuple[int, str, str, str, str, str, int, int]] = [
    # arg_shape=none unit-Ok wrapper (1 FDE = 1,042 B)
    (
        0,
        "0x86",
        "ad_res_unit",
        "e2b_1042",
        "node115-action-dispatch-logic-arm00-unit-ok",
        "exchange::action_handler[arm 0 / tag 0x86] (unit-Ok wrapper)",
        0x2C11290,
        0x2C116A2,
    ),
    # val-user sink wrapper clones (10 FDEs = 10,870 B)
    (
        1,
        "0x87",
        "ad_val_ref",
        "e2b_1087",
        "node115-action-dispatch-logic-arm01-val-sink",
        "exchange::action_handler[arm 1 / tag 0x87] (by-value user wrapper)",
        0x2C05C70,
        0x2C060AF,
    ),
    (
        6,
        "0x8c",
        "ad_val_ref",
        "e2b_1087",
        "node115-action-dispatch-logic-arm06-val-sink",
        "exchange::action_handler[arm 6 / tag 0x8c] (by-value user wrapper)",
        0x2C182B0,
        0x2C186EF,
    ),
    (
        8,
        "0x8e",
        "ad_val_ref",
        "e2b_1087",
        "node115-action-dispatch-logic-arm08-val-sink",
        "exchange::action_handler[arm 8 / tag 0x8e] (by-value user wrapper)",
        0x2C1C240,
        0x2C1C67F,
    ),
    (
        21,
        "0x9b",
        "ad_val_ref",
        "e2b_1087",
        "node115-action-dispatch-logic-arm21-val-sink",
        "exchange::action_handler[arm 21 / tag 0x9b] (by-value user wrapper)",
        0x2C13570,
        0x2C139AF,
    ),
    (
        25,
        "0x9f",
        "ad_val_ref",
        "e2b_1087",
        "node115-action-dispatch-logic-arm25-val-sink",
        "exchange::action_handler[arm 25 / tag 0x9f] (by-value user wrapper)",
        0x2C1AEE0,
        0x2C1B31F,
    ),
    (
        27,
        "0xa1",
        "ad_val_ref",
        "e2b_1087",
        "node115-action-dispatch-logic-arm27-val-sink",
        "exchange::action_handler[arm 27 / tag 0xa1] (by-value user wrapper)",
        0x2C0E9A0,
        0x2C0EDDF,
    ),
    (
        45,
        "0xb3",
        "ad_val_ref",
        "e2b_1087",
        "node115-action-dispatch-logic-arm45-val-sink",
        "exchange::action_handler[arm 45 / tag 0xb3] (by-value user wrapper)",
        0x2C14DE0,
        0x2C1521F,
    ),
    (
        55,
        "0xbd",
        "ad_val_ref",
        "e2b_1087",
        "node115-action-dispatch-logic-arm55-val-sink",
        "exchange::action_handler[arm 55 / tag 0xbd] (by-value user wrapper)",
        0x2C15220,
        0x2C1565F,
    ),
    (
        80,
        "0xd6",
        "ad_val_ref",
        "e2b_1087",
        "node115-action-dispatch-logic-arm80-val-sink",
        "exchange::action_handler[arm 80 / tag 0xd6] (by-value user wrapper)",
        0x2C16020,
        0x2C1645F,
    ),
    (
        84,
        "0xda",
        "ad_val_ref",
        "e2b_1087",
        "node115-action-dispatch-logic-arm84-val-sink",
        "exchange::action_handler[arm 84 / tag 0xda] (by-value user wrapper)",
        0x2C05370,
        0x2C057AF,
    ),
    # ref-user sink wrapper clones (6 FDEs = 6,366 B)
    (
        9,
        "0x8f",
        "ad_val_ref",
        "e2b_1061",
        "node115-action-dispatch-logic-arm09-ref-sink",
        "exchange::action_handler[arm 9 / tag 0x8f] (by-ref user wrapper)",
        0x2C08AD0,
        0x2C08EF5,
    ),
    (
        49,
        "0xb7",
        "ad_val_ref",
        "e2b_1061",
        "node115-action-dispatch-logic-arm49-ref-sink",
        "exchange::action_handler[arm 49 / tag 0xb7] (by-ref user wrapper)",
        0x2C1F910,
        0x2C1FD35,
    ),
    (
        83,
        "0xd9",
        "ad_val_ref",
        "e2b_1061",
        "node115-action-dispatch-logic-arm83-ref-sink",
        "exchange::action_handler[arm 83 / tag 0xd9] (by-ref user wrapper)",
        0x2C0D630,
        0x2C0DA55,
    ),
    (
        85,
        "0xdb",
        "ad_val_ref",
        "e2b_1061",
        "node115-action-dispatch-logic-arm85-ref-sink",
        "exchange::action_handler[arm 85 / tag 0xdb] (by-ref user wrapper)",
        0x2C149B0,
        0x2C14DD5,
    ),
    (
        86,
        "0xdc",
        "ad_val_ref",
        "e2b_1061",
        "node115-action-dispatch-logic-arm86-ref-sink",
        "exchange::action_handler[arm 86 / tag 0xdc] (by-ref user wrapper)",
        0x2C16EB0,
        0x2C172D5,
    ),
    (
        87,
        "0xdd",
        "ad_val_ref",
        "e2b_1061",
        "node115-action-dispatch-logic-arm87-ref-sink",
        "exchange::action_handler[arm 87 / tag 0xdd] (by-ref user wrapper)",
        0x2C19610,
        0x2C19A35,
    ),
    # Result<(), ActionError> sink wrapper clones (2 FDEs = 2,434 B)
    (
        47,
        "0xb5",
        "ad_res_unit",
        "e2b_1217",
        "node115-action-dispatch-logic-arm47-res-unit-sink",
        "exchange::action_handler[arm 47 / tag 0xb5] (Result<(), ActionError> wrapper)",
        0x2C08130,
        0x2C085F1,
    ),
    (
        74,
        "0xd0",
        "ad_res_unit",
        "e2b_1217",
        "node115-action-dispatch-logic-arm74-res-unit-sink",
        "exchange::action_handler[arm 74 / tag 0xd0] (Result<(), ActionError> wrapper)",
        0x2C07260,
        0x2C07721,
    ),
]


def parse_elf_sections(obj: bytes) -> list[tuple[int, str, int, int, int, int, int, int]]:
    if len(obj) < 64 or obj[:4] != b"\x7fELF":
        return []
    e_shoff = struct.unpack_from("<Q", obj, 40)[0]
    e_shentsize, e_shnum, e_shstrndx = struct.unpack_from("<HHH", obj, 58)
    if e_shoff == 0 or e_shnum == 0 or e_shstrndx >= e_shnum:
        return []
    shstr_off = struct.unpack_from("<Q", obj, e_shoff + e_shstrndx * e_shentsize + 24)[0]
    out = []
    for i in range(e_shnum):
        off = e_shoff + i * e_shentsize
        sh_name, sh_type, sh_flags, sh_addr, sh_offset, sh_size, sh_link, sh_info, _, _ = (
            struct.unpack_from("<IIQQQQIIQQ", obj, off)
        )
        end = obj.index(b"\x00", shstr_off + sh_name)
        name = obj[shstr_off + sh_name : end].decode("utf-8", "replace")
        out.append((i, name, sh_type, sh_addr, sh_offset, sh_size, sh_link, sh_info))
    return out


def extract_obj_functions(
    obj: bytes, filter_fn
) -> list[tuple[str, bytes, list[dict[str, int]]]]:
    secs = parse_elf_sections(obj)
    if not secs:
        return []
    relas_by_sec: dict[int, list[dict[str, int]]] = {}
    for s in secs:
        if s[2] == 4:  # SHT_RELA
            rs: list[dict[str, int]] = []
            for o in range(s[4], s[4] + s[5], 24):
                r_offset, r_info, r_addend = struct.unpack_from("<QQq", obj, o)
                r_kind = r_info & 0xFFFFFFFF
                rs.append(
                    {
                        "offset": int(r_offset),
                        "width": 8 if r_kind == 1 else 4,
                        "kind": int(r_kind),
                        "addend": int(r_addend),
                    }
                )
            rs.sort(key=lambda r: r["offset"])
            relas_by_sec[s[7]] = rs

    out: list[tuple[str, bytes, list[dict[str, int]]]] = []
    for idx, name, sh_type, _sh_addr, sh_offset, sh_size, _sh_link, _sh_info in secs:
        if sh_type != 1 or not name.startswith(".text.") or sh_size == 0:
            continue
        if not filter_fn(name):
            continue
        body = obj[sh_offset : sh_offset + sh_size]
        rels = [r for r in relas_by_sec.get(idx, []) if 0 <= r["offset"] < sh_size]
        out.append((name, body, rels))
    return out


def is_forbidden_symbol(sym: str) -> bool:
    if any(tok in sym for tok in FORBIDDEN_SYMBOL_TOKENS):
        return True
    if not any(crate in sym for crate in ALLOWED_BIN_CRATES):
        return True
    if not any(fn in sym for fn in ALLOWED_FN_HINTS):
        return True
    return False


def verify_harness_safe_rust() -> None:
    rs_files = sorted(HARNESS_DIR.rglob("*.rs"))
    if len(rs_files) != 5:
        raise AssertionError(f"expected 5 harness .rs files, found {len(rs_files)}")
    for p in rs_files:
        txt = p.read_text(encoding="utf-8")
        if "#![forbid(unsafe_code)]" not in txt:
            raise AssertionError(f"missing #![forbid(unsafe_code)] in {p}")
        for line in txt.splitlines():
            stripped = line.strip()
            if stripped.startswith("#![forbid(unsafe_code)]"):
                continue
            if "unsafe" in stripped:
                raise AssertionError(f"unexpected unsafe token in {p}: {stripped}")


def compile_sources(
    target_dir: Path | None = None,
) -> tuple[dict[str, list[tuple[str, bytes, list[dict[str, int]]]]], str]:
    verify_harness_safe_rust()
    ver = subprocess.check_output(["rustc", "+1.95.0", "--version"], text=True).strip()
    tdir = target_dir or Path(
        os.environ.get(
            "ACTION_DISPATCH_LOGIC_TARGET_DIR",
            str(REPO_ROOT / "work" / "target" / "action-dispatch-logic-115"),
        )
    )
    deps_dir = tdir / "release" / "deps"
    pools: dict[str, list[tuple[str, bytes, list[dict[str, int]]]]] = {
        crate: [] for crate in ALLOWED_BIN_CRATES
    }

    with tempfile.TemporaryDirectory(prefix="node115_action_dispatch_") as td:
        tmp = Path(td) / "harness"
        shutil.copytree(HARNESS_DIR, tmp)
        env = os.environ.copy()
        env["CARGO_TARGET_DIR"] = str(tdir.resolve())
        env["CARGO_BUILD_JOBS"] = env.get("CARGO_BUILD_JOBS", "4")

        for crate in ALLOWED_BIN_CRATES:
            subprocess.run(
                [
                    "cargo",
                    "+1.95.0",
                    "clean",
                    "--offline",
                    "--release",
                    "-p",
                    crate,
                ],
                cwd=tmp,
                env=env,
                check=True,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
            )
            if deps_dir.exists():
                for old_o in deps_dir.glob(f"{crate}-*.o"):
                    old_o.unlink()
            subprocess.run(
                [
                    "cargo",
                    "+1.95.0",
                    "rustc",
                    "--release",
                    "--offline",
                    "--locked",
                    "-p",
                    crate,
                    "--",
                    "-C",
                    "save-temps",
                ],
                cwd=tmp,
                env=env,
                check=True,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
            )
            for obj_path in sorted(deps_dir.glob(f"{crate}-*.{crate}.*.rcgu.o")):
                pools[crate].extend(
                    extract_obj_functions(
                        obj_path.read_bytes(),
                        lambda n, c=crate: c in n and "e2b_" in n,
                    )
                )

    for crate in ALLOWED_BIN_CRATES:
        if not pools[crate]:
            raise AssertionError(f"ThinLTO build produced empty function pool for {crate}")
    return pools, ver


def load_fde_map() -> dict[int, int]:
    fdes: dict[int, int] = {}
    with FDE_TSV_PATH.open("r", encoding="utf-8") as fh:
        for line in fh:
            parts = line.strip().split("\t")
            if len(parts) >= 2 and parts[0].startswith("0x"):
                fdes[int(parts[0], 16)] = int(parts[1], 16)
    return fdes


def collect_rel32_branch_targets(code: bytes, start_va: int) -> set[int]:
    targets: set[int] = set()
    for i in range(len(code) - 5):
        if code[i] in (0xE8, 0xE9):
            rel = struct.unpack_from("<i", code, i + 1)[0]
            targets.add(start_va + i + 5 + rel)
    return targets


def verify_handler_anchors(
    binary: bytes, router_targets: set[int], start: int, end: int
) -> None:
    if start not in router_targets:
        raise AssertionError(
            f"handler 0x{start:x} is not directly targeted by central_action_router 0x{ROUTER_START_VA:x}..0x{ROUTER_END_VA:x}"
        )
    tbytes = binary[TEXT_OFF + (start - TEXT_VA) : TEXT_OFF + (end - TEXT_VA)]
    calls = collect_rel32_branch_targets(tbytes, start)
    for name, expected_va in (
        ("alias_override", ALIAS_OVERRIDE_VA),
        ("admission_check1", CHECK1_VA),
        ("admission_check2", CHECK2_VA),
    ):
        if expected_va not in calls:
            raise AssertionError(
                f"anchor {name} (0x{expected_va:x}) missing in handler 0x{start:x}..0x{end:x}"
            )
    if b"\x20\x01" not in tbytes:
        raise AssertionError(f"prior-key error tag 0x0120 missing in 0x{start:x}..0x{end:x}")
    if b"\xa2\x01" not in tbytes:
        raise AssertionError(f"action-success tag 0x01a2 missing in 0x{start:x}..0x{end:x}")


def _to_int(val: object) -> int | None:
    if isinstance(val, int) and not isinstance(val, bool):
        return val
    if isinstance(val, str):
        s = val.strip()
        if s.startswith(("0x", "0X")):
            try:
                return int(s, 16)
            except ValueError:
                return None
        if s.isdigit():
            return int(s)
    return None


def _collect_json_intervals(obj: object, out: list[tuple[int, int]]) -> None:
    if isinstance(obj, dict):
        s: int | None = None
        e: int | None = None
        for sk, ek in (
            ("start", "end"),
            ("start_va", "end_va"),
            ("start_addr", "end_addr"),
            ("va_start", "va_end"),
            ("fde_start", "fde_end"),
            ("node115_start", "node115_end"),
        ):
            if sk in obj and ek in obj:
                s, e = _to_int(obj[sk]), _to_int(obj[ek])
                break
        if s is None:
            for sk in ("start", "start_va", "va", "va_start", "target_va", "addr", "address", "pc", "fde_start"):
                if sk not in obj:
                    continue
                for lk in ("size", "len", "length", "bytes", "size_bytes", "fde_size"):
                    if lk in obj:
                        sv, lv = _to_int(obj[sk]), _to_int(obj[lk])
                        if sv is not None and lv is not None and sv >= TEXT_VA and 0 < lv < 0x1000000:
                            s, e = sv, sv + lv
                            break
                if s is not None:
                    break
        if s is not None and e is not None and s >= TEXT_VA and e > s and (e - s) < 0x1000000:
            out.append((s, e))
        for v in obj.values():
            _collect_json_intervals(v, out)
    elif isinstance(obj, list):
        for v in obj:
            _collect_json_intervals(v, out)


def check_disjointness(windows: list[dict]) -> None:
    # 1. Internal strict disjointness
    intervals = sorted((int(w["start_va"], 16), int(w["end_va"], 16), w["id"]) for w in windows)
    for (s1, e1, id1), (s2, e2, id2) in zip(intervals, intervals[1:]):
        if s2 < e1:
            raise AssertionError(
                f"internal overlap: {id1} 0x{s1:x}..0x{e1:x} vs {id2} 0x{s2:x}..0x{e2:x}"
            )

    # 2. Consolidation-safe check against research/byte-windows.json
    bw = json.loads(BYTE_WINDOWS_PATH.read_text(encoding="utf-8"))
    for ew in bw.get("windows", []):
        bs = _to_int(ew.get("start"))
        be = _to_int(ew.get("end"))
        if bs is None or be is None:
            continue
        is_dep = "dependency" in ew
        for s, e, wid in intervals:
            if s < be and bs < e:
                if (
                    not is_dep
                    and (s, e) == (bs, be)
                    and str(ew.get("id", "")).startswith(
                        ("node115-action-dispatch-logic-", "node115-fp-w")
                    )
                ):
                    continue
                raise AssertionError(
                    f"overlap with research/byte-windows.json ({'dep' if is_dep else 'fp'}): "
                    f"{wid} 0x{s:x}..0x{e:x} vs 0x{bs:x}..0x{be:x} ({ew.get('id')})"
                )

    # 3. Exhaustive sibling compiled-byte / census packet check across all VA key spellings
    own_name = PACKET_DIR.name
    for jpath in sorted(WORK_ITEMS_DIR.glob("*/*.json")):
        pkt = jpath.parent.name
        if pkt == own_name or not any(tag in pkt for tag in SIBLING_PACKET_TAGS):
            continue
        sib_intervals: list[tuple[int, int]] = []
        _collect_json_intervals(json.loads(jpath.read_text(encoding="utf-8")), sib_intervals)
        for bs, be in sib_intervals:
            for s, e, wid in intervals:
                if s < be and bs < e:
                    if (
                        pkt.startswith("RE-001-node115-first-party-wave")
                        and pkt.endswith("-consolidation")
                        and (s, e) == (bs, be)
                    ):
                        continue
                    raise AssertionError(
                        f"overlap with sibling packet {pkt}: {wid} 0x{s:x}..0x{e:x} vs 0x{bs:x}..0x{be:x}"
                    )


def verify_licenses() -> None:
    licenses = json.loads(LICENSES_PATH.read_text(encoding="utf-8"))
    if not isinstance(licenses, dict) or len(licenses) < 5:
        raise AssertionError("licenses.json missing or unexpectedly small")
    for pkg, spdx in licenses.items():
        if not isinstance(spdx, str) or spdx == "UNKNOWN":
            raise AssertionError(f"unknown SPDX license for {pkg}")
        if not any(tok in spdx for tok in ("MIT", "Apache-2.0", "Unlicense", "BSD")):
            raise AssertionError(f"non-permissive SPDX license for {pkg}: {spdx}")


def build_records_and_bodies(
    binary: bytes,
    fdes: dict[int, int],
    router_targets: set[int],
    target_dir: Path | None = None,
) -> tuple[dict, bytes]:
    pools, rustc_ver = compile_sources(target_dir=target_dir)

    windows: list[dict] = []
    bodies = bytearray()
    by_family: dict[str, dict[str, int]] = {}
    total_raw = 0
    raw_equal_windows = 0

    for ridx, tag, crate, fn_hint, wid, label, start, end in WINDOW_SPECS:
        size = end - start
        if fdes.get(start) != end:
            raise AssertionError(f"FDE mismatch for {wid}: 0x{start:x}..0x{end:x}")
        verify_handler_anchors(binary, router_targets, start, end)
        target_bytes = binary[TEXT_OFF + (start - TEXT_VA) : TEXT_OFF + (end - TEXT_VA)]

        best = None
        for sym, cbytes, rels in pools[crate]:
            if len(cbytes) != size or fn_hint not in sym or is_forbidden_symbol(sym):
                continue
            try:
                cmp = bp.compare(cbytes, target_bytes, rels)
            except ValueError:
                continue
            if not cmp["relocation_qualified"]:
                continue
            raw_eq = cmp["raw_equal_bytes"]
            if best is None or raw_eq > best[3]:
                best = (sym, cbytes, rels, raw_eq, cmp)

        if best is None:
            raise AssertionError(
                f"No 0-diff byte_progress match for {wid} 0x{start:x}..0x{end:x} ({size} B)"
            )

        sym, cbytes, rels, raw_eq, cmp = best
        body_off = len(bodies)
        bodies.extend(cbytes)
        total_raw += raw_eq
        if raw_eq == size:
            raw_equal_windows += 1

        fstats = by_family.setdefault(
            fn_hint, {"windows": 0, "bytes": 0, "raw_equal_bytes": 0}
        )
        fstats["windows"] += 1
        fstats["bytes"] += size
        fstats["raw_equal_bytes"] += raw_eq

        windows.append(
            {
                "id": wid,
                "component": "action-dispatch",
                "router_index": ridx,
                "action_tag": tag,
                "crate": crate,
                "family": fn_hint,
                "label": label,
                "start_va": f"0x{start:x}",
                "end_va": f"0x{end:x}",
                "size": size,
                "body_offset": body_off,
                "raw_equal_bytes": raw_eq,
                "raw_equal": cmp["raw_equal"],
                "relocation_bytes": cmp["relocation_bytes"],
                "non_relocation_bytes": cmp["non_relocation_bytes"],
                "relocations": rels,
                "compiled_section": sym,
                "target_sha256": hashlib.sha256(target_bytes).hexdigest(),
                "compiled_sha256": hashlib.sha256(cbytes).hexdigest(),
                "anchors": {
                    "router_fde": f"0x{ROUTER_START_VA:x}..0x{ROUTER_END_VA:x}",
                    "alias_override_va": f"0x{ALIAS_OVERRIDE_VA:x}",
                    "check1_va": f"0x{CHECK1_VA:x}",
                    "check2_va": f"0x{CHECK2_VA:x}",
                    "prior_key_tag": "0x0120",
                    "action_ok_tag": "0x01a2",
                },
            }
        )

    rec = {
        "schema_version": 1,
        "work_item": "RE-010-node115-action-dispatch-logic-byte-matches",
        "component": "action-dispatch",
        "target_binary": {
            "path": EXPECTED_BINARY_PATH,
            "size": EXPECTED_BINARY_SIZE,
            "sha256": EXPECTED_BINARY_SHA256,
        },
        "toolchain": {
            "rustc_version": rustc_ver,
            "edition": "2021",
            "profile": "opt-level=3, overflow-checks=true, lto=thin, codegen-units=16",
            "dependencies": ["indexmap = \"=2.5.0\"", "tikv-jemallocator = \"=0.6.0\""],
        },
        "bodies_file": "bodies.bin",
        "bodies_sha256": hashlib.sha256(bytes(bodies)).hexdigest(),
        "summary": {
            "windows": len(windows),
            "total_bytes": len(bodies),
            "raw_equal_bytes": total_raw,
            "raw_equal_windows": raw_equal_windows,
            "relocation_qualified_windows": len(windows),
            "by_component": {
                "action-dispatch": {
                    "windows": len(windows),
                    "bytes": len(bodies),
                    "raw_equal_bytes": total_raw,
                }
            },
            "by_family": by_family,
        },
        "windows": windows,
    }
    return rec, bytes(bodies)


def verify_records(
    records: dict,
    bodies: bytes,
    binary: bytes,
    fdes: dict[int, int],
    router_targets: set[int],
) -> None:
    verify_harness_safe_rust()
    verify_licenses()

    tb = records["target_binary"]
    if len(binary) != tb["size"] or tb["size"] != EXPECTED_BINARY_SIZE:
        raise AssertionError("target binary size mismatch")
    actual_sha = hashlib.sha256(binary).hexdigest()
    if actual_sha != tb["sha256"] or tb["sha256"] != EXPECTED_BINARY_SHA256:
        raise AssertionError("target binary sha256 mismatch")
    if hashlib.sha256(bodies).hexdigest() != records["bodies_sha256"]:
        raise AssertionError("bodies_sha256 mismatch")

    windows = records["windows"]
    check_disjointness(windows)

    tot_bytes = tot_raw = raw_wins = 0
    by_family: dict[str, dict[str, int]] = {}
    for w in windows:
        start = int(w["start_va"], 16)
        end = int(w["end_va"], 16)
        size = int(w["size"])
        boff = int(w["body_offset"])
        if end - start != size or fdes.get(start) != end:
            raise AssertionError(f"FDE mismatch for {w['id']}: 0x{start:x}..0x{end:x}")
        if w["component"] != "action-dispatch":
            raise AssertionError(f"unexpected component: {w['component']}")
        if "dependency" in w:
            raise AssertionError(f"unexpected dependency attribution in {w['id']}")
        if is_forbidden_symbol(w["compiled_section"]):
            raise AssertionError(f"forbidden non-first-party symbol: {w['compiled_section']}")

        verify_handler_anchors(binary, router_targets, start, end)

        for rel in w["relocations"]:
            if rel.get("width") != 4 or rel.get("kind") not in (2, 4, 9):
                raise AssertionError(f"non-standard relocation in {w['id']}: {rel}")
            if "relaxation" in rel:
                raise AssertionError(f"unexpected relaxation in {w['id']}: {rel}")

        target_bytes = binary[TEXT_OFF + (start - TEXT_VA) : TEXT_OFF + (end - TEXT_VA)]
        if hashlib.sha256(target_bytes).hexdigest() != w["target_sha256"]:
            raise AssertionError(f"target_sha256 mismatch for {w['id']}")

        cbytes = bodies[boff : boff + size]
        if len(cbytes) != size or hashlib.sha256(cbytes).hexdigest() != w["compiled_sha256"]:
            raise AssertionError(f"compiled body mismatch for {w['id']}")

        try:
            cmp = bp.compare(cbytes, target_bytes, w["relocations"])
        except ValueError as exc:
            raise AssertionError(f"byte_progress.compare rejected {w['id']}: {exc}") from exc
        if not cmp["relocation_qualified"] or cmp["non_relocation_difference_offsets"]:
            raise AssertionError(
                f"non-reloc byte diffs in {w['id']}: {cmp['non_relocation_difference_offsets'][:6]}"
            )
        if cmp["raw_equal_bytes"] != w["raw_equal_bytes"]:
            raise AssertionError(f"raw_equal_bytes mismatch for {w['id']}")

        tot_bytes += size
        tot_raw += cmp["raw_equal_bytes"]
        if cmp["raw_equal"]:
            raw_wins += 1
        fs = by_family.setdefault(
            w["family"], {"windows": 0, "bytes": 0, "raw_equal_bytes": 0}
        )
        fs["windows"] += 1
        fs["bytes"] += size
        fs["raw_equal_bytes"] += cmp["raw_equal_bytes"]

    sm = records["summary"]
    expected_bc = {
        "action-dispatch": {
            "windows": len(windows),
            "bytes": tot_bytes,
            "raw_equal_bytes": tot_raw,
        }
    }
    if (
        sm["windows"] != len(windows)
        or sm["total_bytes"] != tot_bytes
        or sm["raw_equal_bytes"] != tot_raw
        or sm["raw_equal_windows"] != raw_wins
        or sm["relocation_qualified_windows"] != len(windows)
        or sm["by_component"] != expected_bc
        or sm["by_family"] != by_family
    ):
        raise AssertionError("summary mismatch")


def run_negative_controls(
    records: dict,
    bodies: bytes,
    binary: bytes,
    fdes: dict[int, int],
    router_targets: set[int],
) -> int:
    def mut_drop_reloc(r: dict, _b: bytearray) -> None:
        r["windows"][0]["relocations"] = r["windows"][0]["relocations"][1:]

    def mut_flip_byte(r: dict, b: bytearray) -> None:
        b[0] ^= 0x01
        r["bodies_sha256"] = hashlib.sha256(bytes(b)).hexdigest()
        w0 = r["windows"][0]
        w0["compiled_sha256"] = hashlib.sha256(bytes(b[: w0["size"]])).hexdigest()

    def mut_bad_digest(r: dict, _b: bytearray) -> None:
        r["target_binary"]["sha256"] = "0" * 64

    def mut_bad_fde(r: dict, _b: bytearray) -> None:
        r["windows"][0]["end_va"] = f"0x{int(r['windows'][0]['end_va'], 16) + 1:x}"
        r["windows"][0]["size"] += 1

    def mut_overlap(r: dict, _b: bytearray) -> None:
        r["windows"].append(copy.deepcopy(r["windows"][0]))

    rejected = 0
    for name, fn in (
        ("drop_reloc", mut_drop_reloc),
        ("flip_byte", mut_flip_byte),
        ("bad_binary_digest", mut_bad_digest),
        ("bad_fde_bound", mut_bad_fde),
        ("internal_overlap", mut_overlap),
    ):
        mut_r = copy.deepcopy(records)
        mut_b = bytearray(bodies)
        fn(mut_r, mut_b)
        try:
            verify_records(mut_r, bytes(mut_b), binary, fdes, router_targets)
        except AssertionError:
            rejected += 1
        else:
            raise AssertionError(f"negative control {name!r} was NOT rejected")
    return rejected


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument(
        "--generate",
        action="store_true",
        help="Compile live and write records.json + bodies.bin",
    )
    ap.add_argument(
        "--rebuild",
        action="store_true",
        help="Compile live and assert exact match with records.json + bodies.bin",
    )
    ap.add_argument(
        "--self-test",
        action="store_true",
        help="Run negative controls in addition to full verification",
    )
    args = ap.parse_args()

    binary = BINARY_PATH.read_bytes()
    fdes = load_fde_map()
    if fdes.get(ROUTER_START_VA) != ROUTER_END_VA:
        raise AssertionError("central_action_router FDE bounds mismatch")
    router_code = binary[
        TEXT_OFF + (ROUTER_START_VA - TEXT_VA) : TEXT_OFF + (ROUTER_END_VA - TEXT_VA)
    ]
    router_targets = collect_rel32_branch_targets(router_code, ROUTER_START_VA)

    if args.generate:
        rec, bodies = build_records_and_bodies(binary, fdes, router_targets)
        BODIES_PATH.write_bytes(bodies)
        RECORDS_PATH.write_text(json.dumps(rec, indent=2, sort_keys=True) + "\n", encoding="utf-8")

    records = json.loads(RECORDS_PATH.read_text(encoding="utf-8"))
    bodies = BODIES_PATH.read_bytes()
    verify_records(records, bodies, binary, fdes, router_targets)

    if args.rebuild:
        rebuilt_rec, rebuilt_bodies = build_records_and_bodies(binary, fdes, router_targets)
        if rebuilt_bodies != bodies:
            raise AssertionError("live ThinLTO rebuild bodies.bin differs from committed bodies.bin")
        if rebuilt_rec["summary"] != records["summary"]:
            raise AssertionError("live ThinLTO rebuild summary differs from committed records.json")
        for rw, lw in zip(records["windows"], rebuilt_rec["windows"]):
            for key in (
                "id",
                "component",
                "start_va",
                "end_va",
                "size",
                "raw_equal_bytes",
                "relocations",
                "compiled_sha256",
                "target_sha256",
            ):
                if rw[key] != lw[key]:
                    raise AssertionError(f"live rebuild mismatch in {rw['id']}.{key}")

    sm = records["summary"]
    raw_pct = 100.0 * sm["raw_equal_bytes"] / sm["total_bytes"]
    msg = (
        f"PASS: {sm['windows']}/{sm['windows']} relocation-qualified, "
        f"{sm['total_bytes']} B ({sm['raw_equal_bytes']} raw-equal = {raw_pct:.2f}%; "
        f"action-dispatch {sm['windows']}w/{sm['total_bytes']}B; "
        f"rebuild={args.rebuild})"
    )
    if args.self_test:
        neg = run_negative_controls(records, bodies, binary, fdes, router_targets)
        msg += f", {neg}/{neg} negative controls rejected"
    print(msg)
    return 0


if __name__ == "__main__":
    sys.exit(main())
