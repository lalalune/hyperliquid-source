#!/usr/bin/env python3
"""Compile harness/ (locked offline tikv-jemallocator + serde + rmp-serde ThinLTO) with rustc +1.95.0 and verify 9 strictly disjoint pure first-party Stream E1 (assets + orderbook) business-logic FDE byte matches against node #115 via tools/byte_progress.py::compare."""

from __future__ import annotations

import argparse
import copy
import hashlib
import json
import os
import struct
import subprocess
import sys
from pathlib import Path

PACKET_DIR = Path(__file__).resolve().parent
REPO_ROOT = PACKET_DIR.parents[2]
sys.path.insert(0, str(REPO_ROOT / "tools"))
import byte_progress  # noqa: E402

BINARY_PATH = REPO_ROOT / "artifacts" / "node" / "115" / "hl-node"
FDE_TSV = REPO_ROOT / "work" / "index" / "node-115-fde.tsv"
BYTE_WINDOWS_JSON = REPO_ROOT / "research" / "byte-windows.json"
WORK_ITEMS_DIR = REPO_ROOT / "research" / "work-items"
HARNESS_DIR = PACKET_DIR / "harness"
HARNESS_SOURCE = HARNESS_DIR / "src" / "main.rs"
RECORDS_PATH = PACKET_DIR / "records.json"
BODIES_PATH = PACKET_DIR / "bodies.bin"

EXPECTED_BINARY_SHA256 = (
    "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
)
EXPECTED_BINARY_SIZE = 105_896_032
TEXT_VA = 0x1419300
TEXT_OFF = 0x1418300
RODATA_VA = 0x430400
RODATA_OFF = 0x430400
RODATA_SZ = 0x76E640
DATA_REL_RO_VA = 0x63F2BA0
DATA_REL_RO_OFF = 0x63F0BA0
DATA_REL_RO_SZ = 0xFC000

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

# 9 strictly disjoint pure first-party Stream E1 business-logic FDEs (2,064 B):
# (component, label, start_va, size, anchor_kind, anchor_value, sym_hint)
TARGET_WINDOWS: list[tuple[str, str, int, int, str, str, str]] = [
    # assets: pure business logic in l1/src/spot_meta.rs (6 FDEs = 1,560 B)
    (
        "assets",
        "SpotMeta::token_usdc_spot",
        0x3C49DF0,
        122,
        "location",
        "l1/src/spot_meta.rs:119:33",
        "e1_assets_token_usdc_spot",
    ),
    (
        "assets",
        "SpotMeta::set_quote_tokens",
        0x3C4A190,
        203,
        "cgu_spot_meta",
        "0x3c49df0..0x3c4a25b",
        "e1_assets_set_quote_tokens",
    ),
    (
        "assets",
        "SpotMeta::token_ledger_entry",
        0x3C43300,
        308,
        "location",
        "l1/src/spot_meta.rs:119:33",
        "e1_assets_token_ledger_entry",
    ),
    (
        "assets",
        "SpotMeta::register_evm_contract",
        0x2C54260,
        309,
        "rodata",
        "Address is already used as EVM contract",
        "e1_assets_register_evm_contract",
    ),
    (
        "assets",
        "SpotMeta::register_evm_contract",
        0x55C5F40,
        309,
        "rodata",
        "Address is already used as EVM contract",
        "e1_assets_register_evm_contract",
    ),
    (
        "assets",
        "SpotMeta::register_evm_contract",
        0x55C6080,
        309,
        "rodata",
        "Address is already used as EVM contract",
        "e1_assets_register_evm_contract",
    ),
    # orderbook: validated GroupingSerde::deserialize (100_000_000 block cap; 3 FDEs = 504 B)
    (
        "orderbook",
        "GroupingSerde::deserialize",
        0x241C160,
        168,
        "rodata",
        "GroupingSerde",
        "GroupingSerdeValidated",
    ),
    (
        "orderbook",
        "GroupingSerde::deserialize",
        0x42211B0,
        168,
        "rodata",
        "GroupingSerde",
        "GroupingSerdeValidated",
    ),
    (
        "orderbook",
        "GroupingSerde::deserialize",
        0x50D88F0,
        168,
        "rodata",
        "GroupingSerde",
        "GroupingSerdeValidated",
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


def extract_obj_functions(obj: bytes) -> list[tuple[str, bytes, list[dict]]]:
    secs = parse_elf_sections(obj)
    if not secs:
        return []
    relas_by_sec: dict[int, list[dict]] = {}
    for s in secs:
        if s[2] == 4:  # SHT_RELA
            rows = []
            for o in range(s[4], s[4] + s[5], 24):
                r_off, r_info, r_addend = struct.unpack_from("<QQq", obj, o)
                rows.append(
                    {
                        "offset": int(r_off),
                        "width": 4,
                        "kind": int(r_info & 0xFFFFFFFF),
                        "addend": int(r_addend),
                    }
                )
            rows.sort(key=lambda r: r["offset"])
            relas_by_sec[s[7]] = rows
    out = []
    for idx, name, _sh_type, _sh_addr, sh_offset, sh_size, _sh_link, _sh_info in secs:
        if not name.startswith(".text.") or sh_size == 0:
            continue
        if not ("e1_assets_" in name or "GroupingSerdeValidated" in name):
            continue
        body = obj[sh_offset : sh_offset + sh_size]
        rels = [r for r in relas_by_sec.get(idx, []) if 0 <= r["offset"] < sh_size]
        out.append((name, body, rels))
    return out


def compile_harness(rebuild: bool = False) -> tuple[list[tuple[str, bytes, list[dict]]], str]:
    ver = subprocess.check_output(["rustc", "+1.95.0", "--version"], text=True).strip()
    target_dir = Path(
        os.environ.get(
            "E1_W3_TARGET_DIR",
            os.environ.get(
                "CARGO_TARGET_DIR",
                str(REPO_ROOT / "work" / "target" / "assets-fees-book-serde"),
            ),
        )
    )
    release_dir = target_dir / "release"
    deps_dir = release_dir / "deps"

    def _clean_harness_artifacts() -> None:
        bin_path = release_dir / "stream_e1_w3_harness"
        if bin_path.is_file():
            bin_path.unlink()
        if deps_dir.exists():
            for old in deps_dir.glob("stream_e1_w3_harness*"):
                if old.is_file():
                    old.unlink()

    if rebuild or not (deps_dir.exists() and any(deps_dir.glob("stream_e1_w3_harness*.rcgu.o"))):
        _clean_harness_artifacts()

    env = dict(
        os.environ,
        CARGO_BUILD_JOBS="4",
        CARGO_TARGET_DIR=str(target_dir),
        RUSTFLAGS="-C save-temps",
    )
    cmd = ["cargo", "+1.95.0", "build", "--release", "--offline", "--locked"]
    subprocess.check_call(
        cmd,
        cwd=HARNESS_DIR,
        env=env,
        stdout=subprocess.DEVNULL,
        stderr=subprocess.PIPE,
    )
    rcgu_objs = sorted(deps_dir.glob("stream_e1_w3_harness*.rcgu.o"))
    if not rcgu_objs:
        _clean_harness_artifacts()
        subprocess.check_call(
            cmd,
            cwd=HARNESS_DIR,
            env=env,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.PIPE,
        )
        rcgu_objs = sorted(deps_dir.glob("stream_e1_w3_harness*.rcgu.o"))

    pool: list[tuple[str, bytes, list[dict]]] = []
    for obj_path in rcgu_objs:
        raw = obj_path.read_bytes()
        if raw[:4] == b"\x7fELF":
            pool.extend(extract_obj_functions(raw))
    return pool, ver


def load_rela_dyn_map(binary: bytes) -> dict[int, int]:
    secs = parse_elf_sections(binary)
    rela_map: dict[int, int] = {}
    for _idx, name, _st, _addr, sh_offset, sh_size, _l, _i in secs:
        if name == ".rela.dyn":
            for o in range(sh_offset, sh_offset + sh_size, 24):
                r_offset, r_info, r_addend = struct.unpack_from("<QQq", binary, o)
                if (r_info & 0xFFFFFFFF) == 8:  # R_X86_64_RELATIVE
                    rela_map[r_offset] = r_addend
            break
    return rela_map


def verify_anchor(
    binary: bytes, rela_map: dict[int, int], start: int, size: int, anchor_kind: str, anchor_value: str
) -> None:
    tbytes = binary[TEXT_OFF + (start - TEXT_VA) : TEXT_OFF + (start - TEXT_VA) + size]
    if anchor_kind == "cgu_spot_meta":
        # Verify adjacent SpotMeta::token_usdc_spot (0x3c49df0) in same l1/src/spot_meta.rs CGU
        # plus direct max-10 quote token cap (cmp rcx, 0xa) and sdallocx GOT tail call.
        verify_anchor(binary, rela_map, 0x3C49DF0, 122, "location", "l1/src/spot_meta.rs:119:33")
        if b"\x48\x83\xf9\x0a" not in tbytes:
            raise RuntimeError(f"missing quote-token cap (cmp rcx, 0xa) in 0x{start:x}")
        return
    for i in range(len(tbytes) - 7):
        if tbytes[i] in (0x48, 0x4C) and tbytes[i + 1] == 0x8D and (tbytes[i + 2] & 0xC7) == 0x05:
            disp = struct.unpack_from("<i", tbytes, i + 3)[0]
            tgt = (start + i + 7) + disp
            if anchor_kind == "rodata" and RODATA_VA <= tgt < RODATA_VA + RODATA_SZ:
                needle = anchor_value.encode("ascii")
                ro_off = RODATA_OFF + (tgt - RODATA_VA)
                if binary[ro_off : ro_off + len(needle)] == needle:
                    return
            elif anchor_kind == "location" and DATA_REL_RO_VA <= tgt < DATA_REL_RO_VA + DATA_REL_RO_SZ:
                file_va = rela_map.get(tgt)
                if file_va is not None and RODATA_VA <= file_va < RODATA_VA + RODATA_SZ:
                    slot_off = DATA_REL_RO_OFF + (tgt - DATA_REL_RO_VA)
                    _fp, flen, line, col = struct.unpack_from("<QQII", binary, slot_off)
                    if 0 < flen < 256:
                        ro_off = RODATA_OFF + (file_va - RODATA_VA)
                        loc_str = f"{binary[ro_off : ro_off + flen].decode('ascii', 'replace')}:{line}:{col}"
                        if loc_str == anchor_value:
                            return
    raise RuntimeError(f"{anchor_kind} anchor {anchor_value!r} not found in 0x{start:x}")


def load_fde_map() -> dict[int, int]:
    fdes: dict[int, int] = {}
    with FDE_TSV.open("r", encoding="utf-8") as fh:
        for line in fh:
            parts = line.strip().split("\t")
            if len(parts) >= 2 and parts[0].startswith("0x"):
                fdes[int(parts[0], 16)] = int(parts[1], 16)
    return fdes


def _to_int(val: object) -> int | None:
    if isinstance(val, int) and not isinstance(val, bool):
        return val
    if isinstance(val, str):
        s = val.strip()
        if s.startswith(("0x", "0X")):
            try:
                return None if '_' in s else int(s, 16)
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
        ):
            if sk in obj and ek in obj:
                s, e = _to_int(obj[sk]), _to_int(obj[ek])
                break
        if s is None:
            for sk, lk in (
                ("start", "size"),
                ("start_va", "size"),
                ("va", "size"),
                ("va", "len"),
                ("start", "length"),
                ("start_va", "bytes"),
                ("start_va", "size_bytes"),
                ("fde_start", "fde_size"),
            ):
                if sk in obj and lk in obj:
                    sv, lv = _to_int(obj[sk]), _to_int(obj[lk])
                    if sv is not None and lv is not None and sv >= TEXT_VA and 0 < lv < 0x1000000:
                        s, e = sv, sv + lv
                        break
        if s is not None and e is not None and s >= TEXT_VA and e > s and (e - s) < 0x1000000:
            out.append((s, e))
        for v in obj.values():
            _collect_json_intervals(v, out)
    elif isinstance(obj, list):
        for v in obj:
            _collect_json_intervals(v, out)


def verify_non_overlap(records_windows: list[dict]) -> None:
    intervals = sorted((int(w["start"], 16), int(w["end"], 16)) for w in records_windows)
    for (s1, e1), (s2, e2) in zip(intervals, intervals[1:]):
        if s2 < e1:
            raise RuntimeError(f"internal overlap: 0x{s1:x}..0x{e1:x} and 0x{s2:x}..0x{e2:x}")

    bw = json.loads(BYTE_WINDOWS_JSON.read_text(encoding="utf-8"))
    for w in bw.get("windows", []):
        bs = int(w["start"], 16) if isinstance(w["start"], str) else int(w["start"])
        be = int(w["end"], 16) if isinstance(w["end"], str) else int(w["end"])
        for s, e in intervals:
            if s < be and bs < e:
                wid = str(w.get("id", w.get("unit", "")))
                if s == bs and e == be and "dependency" not in w and (wid.startswith("node115-fp-w") or wid.startswith("node115-e1-w3-")):
                    continue
                raise RuntimeError(
                    f"overlap with research/byte-windows.json: 0x{s:x}..0x{e:x} vs 0x{bs:x}..0x{be:x} ({wid})"
                )

    own_name = PACKET_DIR.name
    for jpath in sorted(WORK_ITEMS_DIR.glob("*/*.json")):
        pkt = jpath.parent.name
        if pkt == own_name or not any(tag in pkt for tag in SIBLING_PACKET_TAGS):
            continue
        sib_intervals: list[tuple[int, int]] = []
        _collect_json_intervals(json.loads(jpath.read_text(encoding="utf-8")), sib_intervals)
        for bs, be in sib_intervals:
            for s, e in intervals:
                if s < be and bs < e:
                    if pkt.startswith("RE-001-node115-first-party-wave") and pkt.endswith("-consolidation") and (s, e) == (bs, be):
                        continue
                    raise RuntimeError(
                        f"overlap with sibling packet {pkt}: 0x{s:x}..0x{e:x} vs 0x{bs:x}..0x{be:x}"
                    )


def build_records(rebuild: bool = False) -> tuple[dict, bytes]:
    binary = BINARY_PATH.read_bytes()
    actual_sha = hashlib.sha256(binary).hexdigest()
    if actual_sha != EXPECTED_BINARY_SHA256 or len(binary) != EXPECTED_BINARY_SIZE:
        raise RuntimeError("target binary sha256/size mismatch")
    fdes = load_fde_map()
    rela_map = load_rela_dyn_map(binary)
    pool, rustc_ver = compile_harness(rebuild=rebuild)

    windows: list[dict] = []
    bodies = bytearray()
    for comp, label, start, size, anchor_kind, anchor_val, sym_hint in TARGET_WINDOWS:
        end = start + size
        if fdes.get(start) != end:
            raise RuntimeError(f"FDE mismatch for {label} at 0x{start:x}..0x{end:x}")
        verify_anchor(binary, rela_map, start, size, anchor_kind, anchor_val)
        target_bytes = binary[TEXT_OFF + (start - TEXT_VA) : TEXT_OFF + (end - TEXT_VA)]

        best = None
        for sym, cbytes, rels in pool:
            if sym_hint not in sym or len(cbytes) != size:
                continue
            try:
                cmp_res = byte_progress.compare(cbytes, target_bytes, rels)
            except ValueError:
                continue
            if cmp_res["relocation_qualified"]:
                raw_eq = cmp_res["raw_equal_bytes"]
                if best is None or raw_eq > best[1]:
                    best = (sym, raw_eq, rels, cbytes)
        if best is None:
            raise RuntimeError(f"no 0-diff compiled match for {label} @0x{start:x} ({size} B)")
        sym, raw_eq, rels, cbytes = best
        body_offset = len(bodies)
        bodies.extend(cbytes)
        windows.append(
            {
                "id": f"node115-e1-w3-{comp}-{start:x}",
                "component": comp,
                "kind": "logic",
                "label": label,
                "start": hex(start),
                "end": hex(end),
                "size": size,
                "raw_equal_bytes": raw_eq,
                "body_offset": body_offset,
                "body_sha256": hashlib.sha256(cbytes).hexdigest(),
                "target_body_sha256": hashlib.sha256(target_bytes).hexdigest(),
                "relocations": rels,
                "relocation_offsets": [r["offset"] for r in rels],
                "non_reloc_diffs": 0,
                "compiled_symbol": sym,
                "anchor_kind": anchor_kind,
                "anchor": anchor_val,
            }
        )

    verify_non_overlap(windows)
    total_bytes = sum(w["size"] for w in windows)
    total_raw = sum(w["raw_equal_bytes"] for w in windows)
    by_comp: dict[str, dict[str, int]] = {}
    for w in windows:
        c = by_comp.setdefault(w["component"], {"windows": 0, "bytes": 0, "raw_equal_bytes": 0})
        c["windows"] += 1
        c["bytes"] += w["size"]
        c["raw_equal_bytes"] += w["raw_equal_bytes"]

    rec = {
        "schema_version": 1,
        "work_item": "RE-004-node115-stream-e1-fees-book-logic-wave3-byte-matches",
        "target_binary": {
            "path": "artifacts/node/115/hl-node",
            "size": EXPECTED_BINARY_SIZE,
            "sha256": EXPECTED_BINARY_SHA256,
        },
        "compiler": {
            "rustc_version": rustc_ver,
            "flags": [
                "--edition=2021",
                "-C",
                "opt-level=3",
                "-C",
                "overflow-checks=yes",
                "-C",
                "lto=thin",
            ],
            "locked_dependencies": [
                "tikv-jemallocator = \"=0.6.0\"",
                "serde = \"=1.0.229\"",
                "rmp-serde = \"=1.3.0\"",
            ],
        },
        "bodies_sha256": hashlib.sha256(bytes(bodies)).hexdigest(),
        "summary": {
            "windows": len(windows),
            "total_bytes": total_bytes,
            "raw_equal_bytes": total_raw,
            "relocation_qualified_windows": len(windows),
            "by_component": by_comp,
        },
        "windows": windows,
    }
    return rec, bytes(bodies)


def verify_records_against_live(recorded: dict, live: dict, bodies_on_disk: bytes, live_bodies: bytes) -> None:
    if recorded["target_binary"] != live["target_binary"]:
        raise AssertionError("target_binary mismatch")
    if recorded["bodies_sha256"] != live["bodies_sha256"] or bodies_on_disk != live_bodies:
        raise AssertionError("bodies.bin sha256/content mismatch")
    if recorded["summary"] != live["summary"]:
        raise AssertionError(f"summary mismatch: {recorded['summary']} != {live['summary']}")
    if len(recorded["windows"]) != len(live["windows"]):
        raise AssertionError("window count mismatch")
    for rw, lw in zip(recorded["windows"], live["windows"]):
        for key in (
            "id",
            "component",
            "kind",
            "label",
            "start",
            "end",
            "size",
            "raw_equal_bytes",
            "body_offset",
            "body_sha256",
            "target_body_sha256",
            "relocations",
            "relocation_offsets",
            "non_reloc_diffs",
            "anchor_kind",
            "anchor",
        ):
            if rw[key] != lw[key]:
                raise AssertionError(
                    f"window field {key} mismatch at {rw['start']}: {rw[key]} != {lw[key]}"
                )


def run_negative_controls(recorded: dict, live: dict, bodies: bytes) -> int:
    mutations = [
        ("bad_window_count", lambda r: r["summary"].update({"windows": 10})),
        ("bad_fde_size", lambda r: r["windows"][0].update({"size": 123, "end": "0x3c49e6b"})),
        ("bad_non_reloc_diff", lambda r: r["windows"][0].update({"non_reloc_diffs": 1})),
        ("bad_anchor", lambda r: r["windows"][0].update({"anchor": "corrupted anchor"})),
    ]
    rejected = 0
    for name, mutate in mutations:
        bad = copy.deepcopy(recorded)
        mutate(bad)
        try:
            verify_records_against_live(bad, live, bodies, bodies)
        except AssertionError:
            rejected += 1
        else:
            raise AssertionError(f"negative control {name} unexpectedly passed")
    return rejected


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--write", action="store_true")
    ap.add_argument("--self-test", action="store_true")
    ap.add_argument("--rebuild", action="store_true")
    args = ap.parse_args()

    live, live_bodies = build_records(rebuild=args.rebuild)
    if args.write:
        BODIES_PATH.write_bytes(live_bodies)
        RECORDS_PATH.write_text(json.dumps(live, indent=2) + "\n", encoding="utf-8")
        print(f"WROTE {RECORDS_PATH} & {BODIES_PATH}: {live['summary']}")
        return 0

    recorded = json.loads(RECORDS_PATH.read_text(encoding="utf-8"))
    bodies_on_disk = BODIES_PATH.read_bytes()
    verify_records_against_live(recorded, live, bodies_on_disk, live_bodies)
    neg = run_negative_controls(recorded, live, bodies_on_disk) if args.self_test else 0
    sm = live["summary"]
    bc = sm["by_component"]
    print(
        f"PASS: {sm['windows']}/{sm['windows']} relocation-qualified, "
        f"{sm['total_bytes']} B ({sm['raw_equal_bytes']} raw-equal, "
        f"assets={bc['assets']['windows']}w/{bc['assets']['bytes']}B, "
        f"orderbook={bc['orderbook']['windows']}w/{bc['orderbook']['bytes']}B), "
        f"{neg}/4 negative controls rejected"
    )
    return 0


if __name__ == "__main__":
    sys.exit(main())
