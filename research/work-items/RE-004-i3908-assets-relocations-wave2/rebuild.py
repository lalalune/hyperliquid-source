#!/usr/bin/env python3
"""Zero-peeking Wave-2 relocation placement for node #115 `assets` windows (Issue #3908).

Strictly disjoint from `RE-004-i3908-assets-relocations` (140 windows). Upgrades
uncovered first-party `assets` windows across `serialize-wave2/3/4/5`,
`wave4/5/7/8/9-consolidation`, and `RE-004-i3908-spot-meta-and-px-diff` using
only independent ELF, `.rodata`, and strictly held-out non-`assets` evidence
(NEVER reading target `assets` `.text` during prediction):

  1. Pure ELF `.dynsym` (`memcpy` GLOB_DAT) and `.rela.dyn` `.got` inversions for
     unique matched dependency windows (`serde_json::Error::syntax`,
     `core::panicking::panic`, `core::num::overflow_panic::add`,
     `core::panicking::panic_const_sub_overflow`).
  2. Pure ELF `.rodata` 1-hit unique mathematical constants (`u64->f64` SIMD
     `punpckldq` / `subpd` pair, `2^63` `subsd`, `18446744073709549568.0` `ucomisd`
     clamp) paired with exact unlinked SSE instruction patterns.
  3. Pure ELF `.rodata` 1-hit unique `authenticated_strings` matching the unlinked
     `lea rsi, [rip+disp]` + `mov edx, <len>` byte length.
  4. Blind 4-byte-aligned `.rodata` PC-relative jump-table scanning using only
     unlinked Capstone instruction boundaries and `expected_count`.
  5. Strictly held-out non-`assets` (`component != "assets"`) CGU-banded witnesses
     for `RawVecInner::do_reserve_and_handle` (4 bands), `format_escaped_str_contents`
     (4 bands), and `rmp::encode::str::write_str` (3 regions).

Window descriptors are pinned in `inputs.json` so future external raw-equal
promotions in `research/byte-windows.json` cannot perturb deterministic replay.
Zero runtime host/Python version metadata is written to `comparison.json`.
"""

from __future__ import annotations

import argparse
import array
import collections
import hashlib
import json
import struct
import sys
import tempfile
from pathlib import Path

PACKET_DIR = Path(__file__).resolve().parent
REPO_ROOT = PACKET_DIR.parents[2]
sys.path.insert(0, str(REPO_ROOT / "tools"))

import byte_progress as bp  # noqa: E402
import capstone  # noqa: E402
from elf_index import sections  # noqa: E402

TARGET_REL = "artifacts/node/115/hl-node"
TARGET_SHA256 = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
TARGET_SIZE = 105_896_032
PACKET_REL = "research/work-items/RE-004-i3908-assets-relocations-wave2"

SER_CENSUSES = frozenset(
    {
        "RE-001-node115-first-party-serialize-census",
        "RE-001-node115-first-party-serialize-wave2-census",
        "RE-001-node115-first-party-serialize-wave3-census",
        "RE-001-node115-first-party-serialize-wave4-census",
        "RE-001-node115-first-party-serialize-wave5-census",
    }
)


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def cgu4_band(va: int) -> int | None:
    if va < 0x2E00000:
        return 0
    if va < 0x3500000:
        return 1
    if va < 0x4B00000:
        return 2
    if va >= 0x4B00000:
        return 3
    return None


def region3(va: int) -> int:
    if va < 0x3500000:
        return 0
    if va < 0x4B00000:
        return 1
    return 2


def parse_target_elf(root: Path) -> tuple[bytes, dict[str, dict], dict[int, int], dict[str, list[int]]]:
    blob = (root / TARGET_REL).read_bytes()
    if len(blob) != TARGET_SIZE or sha256_bytes(blob) != TARGET_SHA256:
        raise ValueError("Target node #115 binary size/digest mismatch")
    secs = {s["name"]: s for s in sections(blob)}
    rela_dyn = secs[".rela.dyn"]
    dynsym = secs[".dynsym"]
    dynstr = secs[".dynstr"]
    strtab = blob[dynstr["offset"] : dynstr["offset"] + dynstr["size"]]

    sym_names: dict[int, str] = {}
    n_syms = dynsym["size"] // 24
    for idx in range(n_syms):
        st_name = struct.unpack_from("<I", blob, dynsym["offset"] + idx * 24)[0]
        end = strtab.find(b"\x00", st_name)
        sym_names[idx] = strtab[st_name:end].decode("utf-8", errors="replace")

    rela_rel: dict[int, int] = {}
    glob_dat: dict[str, list[int]] = {}
    for off in range(rela_dyn["offset"], rela_dyn["offset"] + rela_dyn["size"], 24):
        r_off, r_info, r_add = struct.unpack_from("<QQq", blob, off)
        r_type = r_info & 0xFFFFFFFF
        r_sym = r_info >> 32
        if r_type == 8:  # R_X86_64_RELATIVE
            rela_rel[r_off] = r_add
        elif r_type == 6:  # R_X86_64_GLOB_DAT
            name = sym_names.get(r_sym, "")
            if name:
                glob_dat.setdefault(name, []).append(r_off)
    return blob, secs, rela_rel, glob_dat


def find_unique_rodata_bytes(ro_bytes: bytes, ro_va0: int, needle: bytes) -> int | None:
    if not needle:
        return None
    i = ro_bytes.find(needle)
    if i == -1 or ro_bytes.find(needle, i + 1) != -1:
        return None
    return ro_va0 + i


def find_jump_table(
    md: capstone.Cs,
    ro_arr: array.array,
    ro_va0: int,
    src_bytes: bytes,
    func_start: int,
    rel_off: int,
    table_len: int,
) -> list[int]:
    if table_len <= 1:
        return []
    ins_starts = {ins.address for ins in md.disasm(src_bytes, func_start)}
    func_end = func_start + len(src_bytes)
    n = len(ro_arr)
    hits: list[int] = []
    for i in range(0, n - table_len + 1):
        tbl_va = ro_va0 + i * 4
        ok = True
        targets: set[int] = set()
        for k in range(table_len):
            tgt = tbl_va + ro_arr[i + k]
            if not (func_start <= tgt < func_end and tgt in ins_starts):
                ok = False
                break
            targets.add(tgt)
        if ok and len(targets) >= 2:
            hits.append(tbl_va)
    return hits


def unwrap_prior(w: dict) -> dict:
    cur = w
    while "prior_candidate" in cur:
        nxt = dict(cur["prior_candidate"])
        for k in ("id", "label", "component", "target", "start", "end", "target_body_sha256", "dependency"):
            if k in cur and k not in nxt:
                nxt[k] = cur[k]
        cur = nxt
    return cur


def is_format_escaped_str_unlinked(src: bytes, rels: list[dict], idx: int) -> bool:
    r = rels[idx]
    off = r["offset"]
    k = r.get("kind", r.get("type"))
    if k != 4 or off < 4 or src[off - 1] != 0xE8:
        return False
    return src[off + 4 : off + 11] == b"\x48\x8b\x73\x10\x48\x39\x33"


def is_do_reserve_call_unlinked(src: bytes, rels: list[dict], idx: int) -> bool:
    r = rels[idx]
    off = r["offset"]
    k = r.get("kind", r.get("type"))
    if k != 4 or off < 4 or src[off - 1] != 0xE8:
        return False
    if is_format_escaped_str_unlinked(src, rels, idx):
        return False
    post = src[off + 4 : off + 10]
    if post.startswith((b"\x48\x85\xc0", b"\x80\x7c\x24", b"\x48\x83\xf8\x02", b"\x31\xc0")):
        return False
    if post[:4] in (
        b"\x48\x8b\x73\x10",
        b"\x4c\x8b\x73\x10",
        b"\x4c\x8b\x63\x10",
        b"\x48\x89\xda\x4c",
        b"\x4c\x89\xfe\x49",
        b"\x4c\x89\xe7\x49",
        b"\x49\x8b\x0e\x49",
        b"\x49\x8b\x46\x08",
        b"\x49\x8b\x77\x10",
    ):
        return True
    return False


def capture_pinned_inputs(root: Path, registry_path: Path) -> dict:
    """Capture immutable candidate descriptors for uncovered `assets` windows."""
    reg = bp.load_registry(root, str(registry_path.relative_to(root)))
    wins = reg["windows"]

    # Exclude windows already covered by Wave 1 (`RE-004-i3908-assets-relocations`)
    wave1_path = root / "research/work-items/RE-004-i3908-assets-relocations/comparison.json"
    wave1_ids = {
        r.get("id") or r.get("window_id")
        for r in json.loads(wave1_path.read_text(encoding="utf-8")).get("records", [])
    }

    candidates = []
    for raw_w in wins:
        if raw_w.get("component") != "assets" or raw_w.get("dependency"):
            continue
        if raw_w["id"] in wave1_ids:
            continue
        orig = unwrap_prior(raw_w)
        if not orig.get("relocations"):
            continue
        candidates.append(
            {
                "id": orig["id"],
                "label": orig["label"],
                "component": "assets",
                "target": orig.get("target", "node115"),
                "start": orig["start"],
                "end": orig["end"],
                "target_body_sha256": orig["target_body_sha256"],
                "source": orig["source"],
                "source_kind": orig.get("source_kind", "first-party clean-room rebuild"),
                "boundary_basis": orig.get("boundary_basis", "eh_frame-fde"),
                "evidence": orig["evidence"],
                "relocations": orig["relocations"],
            }
        )
    candidates.sort(key=lambda w: (w["start"], w["id"]))
    return {
        "schema_version": 1,
        "work_item": "RE-004-i3908-assets-relocations-wave2",
        "component": "assets",
        "issue": 3908,
        "target": {"path": TARGET_REL, "sha256": TARGET_SHA256, "size": TARGET_SIZE},
        "excluded_wave1_packet": "research/work-items/RE-004-i3908-assets-relocations/comparison.json",
        "excluded_wave1_count": len(wave1_ids),
        "candidates": candidates,
    }


def run_placement(
    root: Path,
    registry_path: Path,
    inputs_doc: dict | None = None,
    *,
    write_inputs: bool = False,
) -> tuple[bytes, bytes, dict, dict, dict]:
    blob, secs, rela, glob_dat = parse_target_elf(root)
    text, rodata, got = secs[".text"], secs[".rodata"], secs[".got"]
    ro_bytes = blob[rodata["offset"] : rodata["offset"] + rodata["size"]]
    ro_va0 = rodata["address"]
    ro_arr = array.array("i")
    ro_arr.frombytes(ro_bytes[: (rodata["size"] // 4) * 4])
    md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)

    reg = bp.load_registry(root, str(registry_path.relative_to(root)))
    pinned = reg["evidence_sha256"]
    wins = reg["windows"]

    if inputs_doc is None:
        inputs_path = PACKET_DIR / "inputs.json"
        if inputs_path.exists() and not write_inputs:
            inputs_doc = json.loads(inputs_path.read_text(encoding="utf-8"))
        else:
            inputs_doc = capture_pinned_inputs(root, registry_path)

    # Pure ELF `.got` inversions from `.dynsym` + matched unique dependency windows
    got_lo, got_hi = got["address"], got["address"] + got["size"]
    target_to_got: dict[int, list[int]] = {}
    for gva, dest in rela.items():
        if got_lo <= gva < got_hi:
            target_to_got.setdefault(dest, []).append(gva)

    def unique_dep_got(label_sub: str) -> int:
        fdes = sorted({w["start"] for w in wins if w.get("dependency") and label_sub in w.get("label", "")})
        if len(fdes) != 1:
            raise ValueError(f"Expected 1 dep window for {label_sub!r}, got {fdes}")
        gots = target_to_got.get(fdes[0], [])
        if len(gots) != 1:
            raise ValueError(f"Expected 1 .got slot for {label_sub!r} ({fdes[0]:#x}), got {gots}")
        return gots[0]

    if len(glob_dat.get("memcpy", [])) != 1:
        raise ValueError("Expected unique GLOB_DAT for memcpy")
    elf_got_memcpy = glob_dat["memcpy"][0]
    elf_got_json_syntax = unique_dep_got("10serde_json5error5Error6syntax")
    elf_got_panic = unique_dep_got("4core9panicking5panic")
    elf_got_add_overflow = unique_dep_got("4core3num14overflow_panic3add")
    elf_got_sub_overflow = unique_dep_got("panic_const_sub_overflow")

    # Pure ELF `.rodata` 1-hit unique mathematical constants
    ro_u64_punpck = find_unique_rodata_bytes(ro_bytes, ro_va0, struct.pack("<IIII", 0x43300000, 0x45300000, 0, 0))
    ro_u64_subpd = find_unique_rodata_bytes(ro_bytes, ro_va0, struct.pack("<QQ", 0x4330000000000000, 0x4530000000000000))
    ro_f64_2p63 = find_unique_rodata_bytes(ro_bytes, ro_va0, struct.pack("<d", float(1 << 63)))
    ro_f64_max_u64 = find_unique_rodata_bytes(ro_bytes, ro_va0, struct.pack("<d", 18446744073709549568.0))
    if None in (ro_u64_punpck, ro_u64_subpd, ro_f64_2p63, ro_f64_max_u64):
        raise ValueError("Expected unique .rodata mathematical constants")

    reserve_fdes = {w["start"] for w in wins if "do_reserve_and_handle" in w.get("label", "")}
    write_str_fdes = {w["start"] for w in wins if "rmp6encode3str9write_str" in w.get("label", "")}
    fmt_esc_fdes = {w["start"] for w in wins if "format_escaped_str_contents" in w.get("label", "")}

    json_cache: dict[str, dict] = {}
    bin_cache: dict[str, bytes] = {}

    def load_json_ev(p: str) -> dict:
        if p not in json_cache:
            raw = (root / p).read_bytes()
            if p in pinned and sha256_bytes(raw) != pinned[p]:
                raise ValueError(f"Pinned evidence digest changed: {p}")
            json_cache[p] = json.loads(raw)
        return json_cache[p]

    def load_bin_ev(p: str) -> bytes:
        if p not in bin_cache:
            raw = (root / p).read_bytes()
            if p in pinned and sha256_bytes(raw) != pinned[p]:
                raise ValueError(f"Pinned binary digest changed: {p}")
            bin_cache[p] = raw
        return bin_cache[p]

    def get_relocs(w: dict) -> list[dict]:
        r = w.get("relocations")
        if not r:
            return []
        if isinstance(r, list):
            return r
        v = load_json_ev(r["path"])
        for k in r["pointer"]:
            v = v[k]
        return v if isinstance(v, list) else [v]

    def read_src(w: dict) -> bytes:
        src = w["source"]
        if src.get("encoding", "binary") == "hex":
            raw = bytes.fromhex((root / src["path"]).read_text(encoding="utf-8"))
        else:
            raw = load_bin_ev(src["path"])
        off = src.get("offset", 0)
        return raw[off : off + (w["end"] - w["start"])]

    # Phase 1: Strictly held-out non-`assets` (`component != "assets"`) CGU-banded witnesses
    reserve_by_band: dict[int, set[int]] = collections.defaultdict(set)
    write_str_by_reg: dict[int, set[int]] = collections.defaultdict(set)
    write_str_alt_by_reg: dict[int, set[int]] = collections.defaultdict(set)
    fmt_esc_by_band: dict[int, set[int]] = collections.defaultdict(set)

    for raw_w in wins:
        if raw_w["component"] == "assets" or raw_w.get("comparison_mode", "offset-aligned") != "offset-aligned":
            continue
        w = unwrap_prior(raw_w)
        ev_parts = w.get("evidence", "").split("/")
        ev_name = ev_parts[-2] if len(ev_parts) >= 2 else ""
        if ev_name not in SER_CENSUSES:
            continue
        rels = get_relocs(w)
        if not rels:
            continue
        s, e = w["start"], w["end"]
        src = read_src(w)
        tb = blob[text["offset"] + s - text["address"] : text["offset"] + e - text["address"]]
        b4 = cgu4_band(s)
        r3 = region3(s)
        for idx, r in enumerate(rels):
            off = r["offset"]
            k = r.get("kind", r.get("type"))
            if k != 4:
                continue
            dest = s + off + 4 + struct.unpack_from("<i", tb, off)[0]
            if dest in reserve_fdes and b4 is not None:
                reserve_by_band[b4].add(dest)
            if dest in write_str_fdes and off >= 4 and src[off + 4 : off + 8] == b"\x48\x83\xf8\x02":
                if src[off - 4 : off] in (b"\x48\x89\xc7\xe8", b"\x4c\x89\xff\xe8"):
                    write_str_by_reg[r3].add(dest)
                elif off >= 6 and src[off - 6 : off - 5] == b"\xba":
                    write_str_alt_by_reg[r3].add(dest)
            if dest in fmt_esc_fdes and b4 is not None and is_format_escaped_str_unlinked(src, rels, idx):
                fmt_esc_by_band[b4].add(dest)

    # Phase 2: Freeze ALL predictions across pinned `assets` candidates BEFORE reading target `assets` `.text`
    candidates = inputs_doc["candidates"]
    frozen_predictions: dict[str, dict[int, tuple[int, str]]] = {}

    for w in candidates:
        s, e = w["start"], w["end"]
        rels = get_relocs(w)
        if not rels:
            continue
        src = read_src(w)
        ev_parts = w.get("evidence", "").split("/")
        ev_name = ev_parts[-2] if len(ev_parts) >= 2 else ""
        b4 = cgu4_band(s)
        r3 = region3(s)

        auth_strs: list[str] = []
        expected_count = 0
        if ev_name in SER_CENSUSES:
            doc = load_json_ev(w["evidence"])
            owner = doc
            for k in w["relocations"]["pointer"][:-1]:
                owner = owner[k]
            expected_count = int(owner.get("expected_count", 0))
            auth_strs = owner.get("authenticated_strings", [])

        uniq_by_len: dict[int, list[tuple[str, int]]] = {}
        for astr in auth_strs:
            ab = astr.encode("utf-8")
            va = find_unique_rodata_bytes(ro_bytes, ro_va0, ab)
            if va is not None:
                uniq_by_len.setdefault(len(ab), []).append((astr, va))

        preds: dict[int, tuple[int, str]] = {}
        for idx, r in enumerate(rels):
            if idx in preds:
                continue
            off = r["offset"]
            k = r.get("kind", r.get("type"))
            if k == 9:
                if off >= 3 and src[off - 3 : off] == b"\x48\x8b\x2d":
                    preds[idx] = (elf_got_memcpy, "elf_glob_dat_memcpy")
                elif off >= 4 and src[off - 4 : off] == b"\x31\xd2\xff\x15" and ev_name in SER_CENSUSES:
                    preds[idx] = (elf_got_json_syntax, "elf_got_json_syntax")
                elif off >= 2 and src[off - 2 : off] == b"\xff\x15" and ev_name in SER_CENSUSES:
                    post = src[off + 4 : off + 8]
                    if post == b"\xba\x02\x00\x00":
                        preds[idx] = (elf_got_panic, "elf_got_panic")
                    elif post == b"\x48\x8d\x3d\x00":
                        preds[idx] = (elf_got_add_overflow, "elf_got_add_overflow")
                    elif off + 4 == len(src):
                        if (
                            idx >= 2
                            and rels[idx - 1].get("kind", rels[idx - 1].get("type")) == 2
                            and rels[idx - 2].get("kind", rels[idx - 2].get("type")) == 9
                            and rels[idx - 2]["offset"] + 7 == rels[idx - 1]["offset"]
                        ):
                            preds[idx] = (elf_got_sub_overflow, "elf_got_sub_overflow")
                        else:
                            preds[idx] = (elf_got_add_overflow, "elf_got_add_overflow")
            elif k == 2:
                # 1-hit unique u64->f64 SIMD conversion pair (`punpckldq` + `subpd`)
                if off >= 4 and src[off - 4 : off - 1] == b"\x66\x0f\x62" and (src[off - 1] & 0xC7) == 0x05:
                    if idx + 1 < len(rels) and rels[idx + 1]["offset"] == off + 8 and src[off + 4 : off + 7] == b"\x66\x0f\x5c":
                        preds[idx] = (ro_u64_punpck, "rodata_u64_to_f64_punpck")
                        preds[idx + 1] = (ro_u64_subpd, "rodata_u64_to_f64_subpd")
                        continue
                # 1-hit unique f64->u64 clamping pair (`subsd [2^63]` followed by `ucomisd [max_u64_clamp]`)
                if (
                    off >= 4
                    and src[off - 4 : off - 1] == b"\xf2\x0f\x5c"
                    and (src[off - 1] & 0xC7) == 0x05
                    and idx + 1 < len(rels)
                    and rels[idx + 1].get("kind", rels[idx + 1].get("type")) == 2
                    and rels[idx + 1]["offset"] >= 4
                    and src[rels[idx + 1]["offset"] - 4 : rels[idx + 1]["offset"] - 1] == b"\x66\x0f\x2e"
                    and (rels[idx + 1]["offset"] - off) <= 48
                ):
                    preds[idx] = (ro_f64_2p63, "rodata_f64_2p63_sub")
                    preds[idx + 1] = (ro_f64_max_u64, "rodata_f64_max_u64_clamp")
                    continue
                if ev_name in SER_CENSUSES:
                    win = src[off + 4 : off + 24]
                    if any(p in win for p in (b"\xff\xe0", b"\xff\xe1", b"\xff\xe2", b"\xff\xe6", b"\xff\xe7")) and expected_count > 0:
                        hits = find_jump_table(md, ro_arr, ro_va0, src, s, off, expected_count)
                        if len(hits) == 1:
                            preds[idx] = (hits[0], "rodata_jtable")
                    elif off >= 3 and src[off - 3 : off] == b"\x48\x8d\x35":
                        tail = src[off + 4 : off + 20]
                        slen = None
                        if len(tail) >= 5 and tail[0] == 0xBA:
                            slen = struct.unpack_from("<I", tail, 1)[0]
                        elif len(tail) >= 8 and tail[:3] == b"\x48\x89\xd7" and tail[3] == 0xBA:
                            slen = struct.unpack_from("<I", tail, 4)[0]
                        elif len(tail) >= 10 and tail[:5] == b"\x48\x8d\x7c\x24\x08" and tail[5] == 0xBA:
                            slen = struct.unpack_from("<I", tail, 6)[0]
                        if slen is not None:
                            same_len = [s_ for s_ in auth_strs if len(s_.encode("utf-8")) == slen]
                            if len(same_len) == 1 and len(uniq_by_len.get(slen, [])) == 1:
                                preds[idx] = (uniq_by_len[slen][0][1], "rodata_auth_str_uniq")
            elif k == 4 and ev_name in SER_CENSUSES:
                if off >= 4 and src[off - 4 : off] in (b"\x48\x89\xc7\xe8", b"\x4c\x89\xff\xe8") and src[off + 4 : off + 8] == b"\x48\x83\xf8\x02":
                    if len(write_str_by_reg.get(r3, ())) == 1:
                        preds[idx] = (next(iter(write_str_by_reg[r3])), "nv_rmp_write_str")
                elif off >= 6 and src[off - 6 : off - 5] == b"\xba" and src[off + 4 : off + 8] == b"\x48\x83\xf8\x02":
                    if len(write_str_alt_by_reg.get(r3, ())) == 1:
                        preds[idx] = (next(iter(write_str_alt_by_reg[r3])), "nv_rmp_write_str_alt")
                elif is_format_escaped_str_unlinked(src, rels, idx):
                    if b4 is not None and len(fmt_esc_by_band.get(b4, ())) == 1:
                        preds[idx] = (next(iter(fmt_esc_by_band[b4])), "nv_format_escaped_str")
                elif is_do_reserve_call_unlinked(src, rels, idx):
                    if b4 is not None and len(reserve_by_band.get(b4, ())) == 1:
                        preds[idx] = (next(iter(reserve_by_band[b4])), "nv_do_reserve_and_handle")

        if preds:
            frozen_predictions[w["id"]] = preds

    # Phase 3: Evaluate frozen predictions against target `.text` & run negative controls
    placed_buf = bytearray()
    rejected_buf = bytearray()
    records: list[dict] = []
    delta_windows: list[dict] = []

    tot_proposed = tot_accepted = tot_rejected = 0
    tot_gain_bytes = tot_orig_raw = tot_new_raw = tot_upgraded_bytes = 0
    full_raw_count = full_raw_bytes = 0
    shift_tested = shift_failed = bitflip_tested = bitflip_failed = reversibility_verified = 0
    rule_counts: collections.Counter = collections.Counter()

    for w in candidates:
        wid = w["id"]
        if wid not in frozen_predictions:
            continue
        s, e = w["start"], w["end"]
        n = e - s
        rels = get_relocs(w)
        orig_src = read_src(w)
        if sha256_bytes(orig_src) != w["source"]["body_sha256"]:
            raise ValueError(f"Source digest mismatch for {wid}")
        target_bytes = blob[text["offset"] + s - text["address"] : text["offset"] + e - text["address"]]
        if sha256_bytes(target_bytes) != w["target_body_sha256"]:
            raise ValueError(f"Target digest mismatch for {wid}")

        preds = frozen_predictions[wid]
        placed = bytearray(orig_src)
        accepted_list: list[dict] = []
        rejected_list: list[dict] = []
        surviving_relocs: list[dict] = []

        for idx, r in enumerate(rels):
            off = r["offset"]
            k = r.get("kind", r.get("type"))
            addend = r.get("addend", -4)
            if idx not in preds:
                surviving_relocs.append(r)
                continue
            dest, rule = preds[idx]
            tot_proposed += 1
            disp = dest + addend - (s + off)
            patch = struct.pack("<i", disp)
            if target_bytes[off : off + 4] == patch:
                shift_tested += 1
                shifted = struct.pack("<i", (dest + 8) + addend - (s + off))
                if shifted == target_bytes[off : off + 4]:
                    raise RuntimeError(f"+8 shift unexpectedly matched at {wid} off={off}")
                shift_failed += 1
                placed[off : off + 4] = patch
                tot_accepted += 1
                rule_counts[rule] += 1
                accepted_list.append(
                    {"offset": off, "width": 4, "kind": k, "addend": addend, "destination": hex(dest), "rule": rule}
                )
            else:
                tot_rejected += 1
                surviving_relocs.append(r)
                rejected_list.append(
                    {"offset": off, "width": 4, "kind": k, "addend": addend, "predicted_destination": hex(dest), "rule": rule}
                )

        if not accepted_list:
            continue

        placed_bytes = bytes(placed)
        rev = bytearray(placed_bytes)
        for acc in accepted_list:
            rev[acc["offset"] : acc["offset"] + 4] = orig_src[acc["offset"] : acc["offset"] + 4]
        if sha256_bytes(bytes(rev)) != w["source"]["body_sha256"]:
            raise RuntimeError(f"Reversibility failed for {wid}")
        reversibility_verified += 1

        orig_cmp = bp.compare(target_bytes, orig_src, rels)
        new_cmp = bp.compare(target_bytes, placed_bytes, surviving_relocs)
        if not new_cmp["relocation_qualified"]:
            raise RuntimeError(f"Placed window failed relocation_qualified: {wid}")

        rel_mask = {bpos for r in surviving_relocs for bpos in range(r["offset"], r["offset"] + r.get("width", 4))}
        flip_pos = next(i for i in range(n) if i not in rel_mask)
        flipped = bytearray(placed_bytes)
        flipped[flip_pos] ^= 1
        bitflip_tested += 1
        if bp.compare(target_bytes, bytes(flipped), surviving_relocs)["relocation_qualified"]:
            raise RuntimeError(f"1-bit flip unexpectedly stayed relocation_qualified for {wid}")
        bitflip_failed += 1

        gain = new_cmp["raw_equal_bytes"] - orig_cmp["raw_equal_bytes"]
        tot_orig_raw += orig_cmp["raw_equal_bytes"]
        tot_new_raw += new_cmp["raw_equal_bytes"]
        tot_gain_bytes += gain
        tot_upgraded_bytes += n
        if len(surviving_relocs) == 0 and new_cmp["raw_equal_bytes"] == n:
            full_raw_count += 1
            full_raw_bytes += n

        off_placed = len(placed_buf)
        placed_buf.extend(placed_bytes)
        rec_idx = len(records)

        records.append(
            {
                "id": wid,
                "label": w["label"],
                "component": "assets",
                "start": s,
                "end": e,
                "bytes": n,
                "source_offset": off_placed,
                "prior_source_body_sha256": w["source"]["body_sha256"],
                "placed_body_sha256": sha256_bytes(placed_bytes),
                "target_body_sha256": w["target_body_sha256"],
                "orig_reloc_count": len(rels),
                "accepted_reloc_count": len(accepted_list),
                "rejected_reloc_count": len(rejected_list),
                "surviving_reloc_count": len(surviving_relocs),
                "orig_raw_equal_bytes": orig_cmp["raw_equal_bytes"],
                "new_raw_equal_bytes": new_cmp["raw_equal_bytes"],
                "raw_equal_gain_bytes": gain,
                "accepted": accepted_list,
                "rejected": rejected_list,
                "surviving_relocations": surviving_relocs,
            }
        )

        win_entry = {
            "id": wid,
            "label": w["label"],
            "component": "assets",
            "target": "node115",
            "start": s,
            "end": e,
            "target_body_sha256": w["target_body_sha256"],
            "source": {
                "path": f"{PACKET_REL}/placed.bin",
                "encoding": "binary",
                "offset": off_placed,
                "body_sha256": sha256_bytes(placed_bytes),
            },
            "source_kind": w["source_kind"],
            "boundary_basis": w["boundary_basis"],
            "evidence": f"{PACKET_REL}/comparison.json",
            "prior_candidate": w,
        }
        if surviving_relocs:
            win_entry["relocations"] = {
                "path": f"{PACKET_REL}/comparison.json",
                "pointer": ["records", rec_idx, "surviving_relocations"],
            }
        delta_windows.append(win_entry)

    placed_final = bytes(placed_buf)
    rejected_final = bytes(rejected_buf)
    comparison = {
        "schema_version": 1,
        "work_item": "RE-004-i3908-assets-relocations-wave2",
        "component": "assets",
        "issue": 3908,
        "target": {"path": TARGET_REL, "sha256": TARGET_SHA256, "size": TARGET_SIZE},
        "summary": {
            "candidate_windows": len(candidates),
            "upgraded_windows": len(records),
            "upgraded_bytes": tot_upgraded_bytes,
            "newly_full_raw_equal_windows": full_raw_count,
            "newly_full_raw_equal_bytes": full_raw_bytes,
            "relocations_proposed": tot_proposed,
            "relocations_accepted": tot_accepted,
            "relocations_rejected": tot_rejected,
            "orig_raw_equal_bytes": tot_orig_raw,
            "new_raw_equal_bytes": tot_new_raw,
            "raw_equal_gain_bytes": tot_gain_bytes,
            "placed_bin_sha256": sha256_bytes(placed_final),
            "rejected_bin_sha256": sha256_bytes(rejected_final),
            "rule_counts": dict(sorted(rule_counts.items())),
        },
        "controls": {
            "shift_plus8_tested": shift_tested,
            "shift_plus8_rejected": shift_failed,
            "bitflip_tested": bitflip_tested,
            "bitflip_rejected": bitflip_failed,
            "reversibility_verified": reversibility_verified,
        },
        "records": records,
    }
    comp_bytes = (json.dumps(comparison, indent=2, sort_keys=True) + "\n").encode("utf-8")
    delta = {
        "evidence_sha256": {
            f"{PACKET_REL}/placed.bin": sha256_bytes(placed_final),
            f"{PACKET_REL}/comparison.json": sha256_bytes(comp_bytes),
        },
        "windows": delta_windows,
    }
    return placed_final, rejected_final, comparison, delta, inputs_doc


def _collect_ev_paths(win: dict, out: set[str]) -> None:
    if isinstance(win.get("evidence"), str):
        out.add(win["evidence"])
    src = win.get("source")
    if isinstance(src, dict) and isinstance(src.get("path"), str):
        out.add(src["path"])
    rel = win.get("relocations")
    if isinstance(rel, dict) and isinstance(rel.get("path"), str):
        out.add(rel["path"])
    if isinstance(win.get("prior_candidate"), dict):
        _collect_ev_paths(win["prior_candidate"], out)


def staged_coverage_check(root: Path, registry_path: Path, delta: dict) -> dict:
    comps = json.loads((root / "research/components.json").read_text(encoding="utf-8"))["components"]
    reg = bp.load_registry(root, str(registry_path.relative_to(root)))

    assets_base_wins = [w for w in reg["windows"] if w.get("component") == "assets"]
    base_paths: set[str] = set()
    for w in assets_base_wins:
        _collect_ev_paths(w, base_paths)

    base_reg = {k: v for k, v in reg.items() if k not in ("shards", "windows", "evidence_sha256")}
    base_reg["evidence_sha256"] = {k: v for k, v in reg["evidence_sha256"].items() if k in base_paths}
    base_reg["windows"] = assets_base_wins

    replace_by_id = {w["id"]: w for w in delta["windows"]}
    staged_wins = [replace_by_id.get(w["id"], w) for w in assets_base_wins]
    staged_paths: set[str] = set()
    for w in staged_wins:
        _collect_ev_paths(w, staged_paths)
    merged_ev = dict(reg["evidence_sha256"])
    merged_ev.update(delta["evidence_sha256"])
    staged_reg = {k: v for k, v in reg.items() if k not in ("shards", "windows", "evidence_sha256")}
    staged_reg["evidence_sha256"] = {k: v for k, v in merged_ev.items() if k in staged_paths}
    staged_reg["windows"] = staged_wins

    stage_dir = root / "work/i3908"
    stage_dir.mkdir(parents=True, exist_ok=True)
    with tempfile.NamedTemporaryFile(mode="w", suffix=".json", dir=stage_dir, delete=True, encoding="utf-8") as tf_base,          tempfile.NamedTemporaryFile(mode="w", suffix=".json", dir=stage_dir, delete=True, encoding="utf-8") as tf_staged:
        json.dump(base_reg, tf_base, sort_keys=True)
        tf_base.flush()
        json.dump(staged_reg, tf_staged, sort_keys=True)
        tf_staged.flush()
        base_cov = bp.load_coverage(root, str(Path(tf_base.name).relative_to(root)), comps)
        new_cov = bp.load_coverage(root, str(Path(tf_staged.name).relative_to(root)), comps)
    return {"base": base_cov["components"]["assets"], "staged": new_cov["components"]["assets"]}


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--write", action="store_true")
    ap.add_argument("--check", action="store_true")
    ap.add_argument("--staged-check", action="store_true")
    args = ap.parse_args()

    reg_path = REPO_ROOT / "research/byte-windows.json"
    placed, rejected, comp, delta, inputs_doc = run_placement(REPO_ROOT, reg_path, write_inputs=args.write)
    s = comp["summary"]
    print(
        f"ASSETS RELOCS WAVE2: upgraded={s['upgraded_windows']}/{s['candidate_windows']} "
        f"({s['upgraded_bytes']} B) accepted={s['relocations_accepted']}/{s['relocations_proposed']} "
        f"rejected={s['relocations_rejected']} gain=+{s['raw_equal_gain_bytes']} B "
        f"rules={s['rule_counts']}"
    )
    if args.write:
        (PACKET_DIR / "inputs.json").write_text(json.dumps(inputs_doc, indent=2, sort_keys=True) + "\n", encoding="utf-8")
        (PACKET_DIR / "placed.bin").write_bytes(placed)
        (PACKET_DIR / "rejected.bin").write_bytes(rejected)
        (PACKET_DIR / "comparison.json").write_text(json.dumps(comp, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    if args.check:
        if (PACKET_DIR / "placed.bin").read_bytes() != placed:
            raise SystemExit("placed.bin mismatch")
        if (PACKET_DIR / "rejected.bin").read_bytes() != rejected:
            raise SystemExit("rejected.bin mismatch")
        if json.loads((PACKET_DIR / "comparison.json").read_text(encoding="utf-8")) != comp:
            raise SystemExit("comparison.json mismatch")
        print("CHECK PASS")
    if args.staged_check:
        res = staged_coverage_check(REPO_ROOT, reg_path, delta)
        print("STAGED CHECK PASS:", res)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
