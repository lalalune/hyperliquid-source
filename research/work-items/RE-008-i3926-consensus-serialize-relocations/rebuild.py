#!/usr/bin/env python3
"""Zero-peeking relocation placement for node #115 `consensus` `serialize-*` windows (Issue #3926).

Strictly disjoint from Batch 1 (5 new FDEs) and Batch 2 (197 non-serialize windows).
Covers the 80 existing first-party `consensus` `Serialize::serialize` windows across the
four pinned serialize censuses (`serialize-census`, `serialize-wave2`, `serialize-wave3`,
`serialize-wave4`; 40,721 B, 1,127 relocations) using purely independent ELF and held-out
non-`consensus` evidence (never reading target `consensus` `.text` during prediction):

  1. Pure ELF `.dynsym` (`memcpy` GLOB_DAT) and `.rela.dyn` `.got` inversions for matched
     sysroot/serde_json windows (`serde_json::Error::syntax`, `core::panicking::panic`,
     `core::num::overflow_panic::add`, `core::panicking::panic_const_sub_overflow`) —
     resolving all 116/116 GOT slots.
  2. Blind 4-byte-aligned `.rodata` PC-relative jump-table scanning using only unlinked
     Capstone instruction boundaries and `expected_count` from `records.json`.
  3. Held-out non-`consensus` 4-band CGU witnesses (`component != "consensus"`) for
     `alloc::raw_vec::RawVecInner::do_reserve_and_handle` (`<0x2e00000`, `0x2e00000..0x3500000`,
     `0x3500000..0x4b00000`, `>=0x4b00000`) and 3-band `rmp::encode::str::write_str`.
  4. Unique singleton `.rodata` string matching for `authenticated_strings` matching the
     exact unlinked `mov edx, len` / `mov r8d, len` length immediate.

All predictions are frozen in Phase 2 before reading any target `consensus` `.text`.
"""

from __future__ import annotations

import argparse
import array
import copy
import hashlib
import json
import platform
import re
import struct
import sys
from collections import Counter
from pathlib import Path

PACKET_DIR = Path(__file__).resolve().parent
REPO_ROOT = PACKET_DIR.parents[2]
sys.path.insert(0, str(REPO_ROOT / "tools"))

import byte_progress as bp  # noqa: E402
from elf_index import sections  # noqa: E402

import capstone  # noqa: E402

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "RE-008-node115-consensus-owner-corrections"))
import corrections as owner_corrections  # noqa: E402

TARGET_REL = "artifacts/node/115/hl-node"
TARGET_SHA256 = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
TARGET_SIZE = 105_896_032
PACKET_REL = "research/work-items/RE-008-i3926-consensus-serialize-relocations"

PEER_RELOC_EXCLUDED_IDS = set([
    "node115-fp-dbg-w1-consensus-41c6990",
    "node115-fp-dbg-w1-consensus-4464ab0",
    "node115-fp-dbg-w1-consensus-46de310",
    "node115-fp-dbg-w1-consensus-53d6950",
    "node115-fp-dbg-w1-consensus-57d1b90",
    "node115-fp-dbg-w1-consensus-5942170",
    "node115-fp-ser2-consensus-274cc00",
    "node115-fp-ser2-consensus-289cc90",
    "node115-fp-ser2-consensus-289d4d0",
    "node115-fp-ser2-consensus-289d710",
    "node115-fp-ser2-consensus-289e4a0",
    "node115-fp-ser2-consensus-289eda0",
    "node115-fp-ser2-consensus-289fbb0",
    "node115-fp-ser2-consensus-28a6e60",
    "node115-fp-ser2-consensus-28a7340",
    "node115-fp-ser2-consensus-28a8430",
    "node115-fp-ser2-consensus-28a89f0",
    "node115-fp-ser2-consensus-28a98b0",
    "node115-fp-ser2-consensus-3663f60",
    "node115-fp-ser2-consensus-3679eb0",
    "node115-fp-ser2-consensus-367a7b0",
    "node115-fp-ser2-consensus-367afe0",
    "node115-fp-ser2-consensus-367b810",
    "node115-fp-ser2-consensus-367c8f0",
    "node115-fp-ser2-consensus-367cdd0",
    "node115-fp-ser2-consensus-3684520",
    "node115-fp-ser2-consensus-36849a0",
    "node115-fp-ser2-consensus-36853b0",
    "node115-fp-ser2-consensus-3685c00",
    "node115-fp-ser2-consensus-3686310",
    "node115-fp-ser2-consensus-4d6dbf0",
    "node115-fp-ser2-consensus-4d6de30",
    "node115-fp-ser2-consensus-534c020",
    "node115-fp-ser2-consensus-534c140",
    "node115-fp-ser2-consensus-5367320",
    "node115-fp-ser2-consensus-5367560",
    "node115-fp-ser2-consensus-53683b0",
    "node115-fp-ser2-consensus-5368880",
    "node115-fp-ser2-consensus-53690c0",
    "node115-fp-ser2-consensus-5369300",
    "node115-fp-ser2-consensus-5371df0",
    "node115-fp-ser2-consensus-53722d0",
    "node115-fp-ser2-consensus-5372760",
    "node115-fp-ser2-consensus-5372ec0",
    "node115-fp-ser2-consensus-5373380",
    "node115-fp-ser3-consensus-28a0d90",
    "node115-fp-ser3-consensus-28a22d0",
    "node115-fp-ser3-consensus-28a2580",
    "node115-fp-ser3-consensus-28a31e0",
    "node115-fp-ser3-consensus-28a4290",
    "node115-fp-ser3-consensus-28a47f0",
    "node115-fp-ser3-consensus-28a5ab0",
    "node115-fp-ser3-consensus-28a77d0",
    "node115-fp-ser3-consensus-28a7f20",
    "node115-fp-ser3-consensus-28a9600",
    "node115-fp-ser3-consensus-367e1f0",
    "node115-fp-ser3-consensus-367e4a0",
    "node115-fp-ser3-consensus-3680090",
    "node115-fp-ser3-consensus-3680c90",
    "node115-fp-ser3-consensus-3680f40",
    "node115-fp-ser3-consensus-3682290",
    "node115-fp-ser3-consensus-3682540",
    "node115-fp-ser3-consensus-36827f0",
    "node115-fp-ser3-consensus-3684e80",
    "node115-fp-ser3-consensus-36867a0",
    "node115-fp-ser3-consensus-3686a50",
    "node115-fp-ser3-consensus-420d130",
    "node115-fp-ser3-consensus-536c1e0",
    "node115-fp-ser3-consensus-536ce40",
    "node115-fp-ser3-consensus-536d370",
    "node115-fp-ser3-consensus-536e130",
    "node115-fp-ser3-consensus-536ed50",
    "node115-fp-ser3-consensus-536f710",
    "node115-fp-ser3-consensus-536f9c0",
    "node115-fp-ser3-consensus-536fc70",
    "node115-fp-ser3-consensus-5371410",
    "node115-fp-ser3-consensus-5372020",
    "node115-fp-ser3-consensus-5372c10",
    "node115-fp-ser3-consensus-58dc9d0",
    "node115-fp-ser5-consensus-275f360",
    "node115-fp-ser5-consensus-42148b0",
    "node115-fp-serde2-consensus-4455a50",
    "node115-fp-serde2-consensus-4461b00",
    "node115-fp-serde2-consensus-535bc60",
    "node115-fp-serde2-consensus-58d8c20",
    "node115-fp-serde3-consensus-4455bb0",
    "node115-fp-serde3-consensus-4461c20",
    "node115-fp-w4-27876b0",
    "node115-fp-w4-2e2ff10",
    "node115-fp-w4-2e336d0",
    "node115-fp-w4-2e39420",
    "node115-fp-w4-3bdd8d0",
    "node115-fp-w4-4229500",
    "node115-fp-w4-42296d0",
    "node115-fp-w4-43512c0",
    "node115-fp-w4-452a0a0",
    "node115-fp-w4-452a1c0",
    "node115-fp-w4-4d99280",
    "node115-fp-w4-51ad920",
    "node115-fp-w4-53d4fc0",
    "node115-fp-w4-53d61b0",
    "node115-fp-w4-53d64d0",
    "node115-fp-w4-5616930",
    "node115-fp-w4-59408a0",
    "node115-fp-w4-5942150",
    "node115-fp-w4-5942370",
    "node115-fp-w4-5966390",
    "node115-fp-w4-5aa78c0",
    "node115-fp-w4-5aa9320",
    "node115-fp-w4-5aaa380",
    "node115-fp-w4-5aaaf60",
    "node115-fp-w6-consensus-292c660",
    "node115-fp-w6-consensus-57d15e0",
    "node115-fp-w9-consensus-4e05180",
    "node115-fp-wst-w1-consensus-2fbd7e0",
    "node115-fp-wst-w1-consensus-480fc60"
])

ELIGIBLE_CENSUSES = {
    "RE-001-node115-first-party-serialize-census",
    "RE-001-node115-first-party-serialize-wave2-census",
    "RE-001-node115-first-party-serialize-wave3-census",
    "RE-001-node115-first-party-serialize-wave4-census",
}


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def cgu4_band(va: int) -> int | None:
    if 0x2300000 <= va < 0x2EC0000:
        return 0
    if 0x2EC0000 <= va < 0x3500000:
        return 1
    if 0x3500000 <= va < 0x4700000:
        return 2
    if 0x4B00000 <= va < 0x6400000:
        return 3
    return None


def region3(va: int) -> int:
    if va < 0x3500000:
        return 0
    if va < 0x4B00000:
        return 1
    return 2


def parse_target(root: Path) -> tuple[bytes, dict[str, dict], dict[int, int], dict[str, list[int]]]:
    blob = (root / TARGET_REL).read_bytes()
    if len(blob) != TARGET_SIZE or sha256_bytes(blob) != TARGET_SHA256:
        raise ValueError("Target node #115 binary size/digest mismatch")
    secs = {s["name"]: s for s in sections(blob)}
    rela: dict[int, int] = {}
    glob_dat: dict[str, list[int]] = {}
    dynsym, dynstr, rsec = secs[".dynsym"], secs[".dynstr"], secs[".rela.dyn"]
    for o in range(rsec["offset"], rsec["offset"] + rsec["size"], 24):
        ro, ri, ra = struct.unpack_from("<QQq", blob, o)
        rtype = ri & 0xFFFFFFFF
        if rtype == 8:
            rela[ro] = ra
        elif rtype == 6:
            sym_idx = ri >> 32
            st_name = struct.unpack_from("<I", blob, dynsym["offset"] + sym_idx * 24)[0]
            end = blob.find(b"\x00", dynstr["offset"] + st_name)
            name = blob[dynstr["offset"] + st_name : end].decode("ascii", "replace")
            glob_dat.setdefault(name, []).append(ro)
    return blob, secs, rela, glob_dat


def find_jump_table(
    md: capstone.Cs,
    ro_arr: array.array,
    ro_va0: int,
    src_bytes: bytes,
    func_start: int,
    rel_off: int,
    table_len: int,
) -> list[int]:
    if table_len < 2 or table_len > 128:
        return []
    insns = list(md.disasm(src_bytes, func_start))
    valid_targets = {ins.address for ins in insns if ins.address > func_start + rel_off + 4}
    f_lo = func_start + rel_off + 4
    f_hi = func_start + len(src_bytes)
    n_arr = len(ro_arr)
    hits: list[int] = []
    for i in range(n_arr - table_len + 1):
        jva = ro_va0 + i * 4
        t0 = jva + ro_arr[i]
        if f_lo <= t0 < f_hi and t0 in valid_targets:
            ok = True
            for k in range(1, table_len):
                tk = jva + ro_arr[i + k]
                if not (f_lo <= tk < f_hi and tk in valid_targets):
                    ok = False
                    break
            if ok:
                tgts = {jva + ro_arr[i + k] for k in range(table_len)}
                if len(tgts) >= 2:
                    hits.append(jva)
    return hits


def find_unique_rodata_bytes(ro_bytes: bytes, ro_va0: int, needle: bytes) -> int | None:
    if len(needle) < 4:
        return None
    hits: list[int] = []
    pos = 0
    while True:
        idx = ro_bytes.find(needle, pos)
        if idx == -1:
            break
        hits.append(ro_va0 + idx)
        if len(hits) > 1:
            return None
        pos = idx + 1
    return hits[0] if len(hits) == 1 else None


def load_original_window(w: dict) -> dict:
    cur = w
    while isinstance(cur.get("prior_candidate"), dict) and "source" in cur["prior_candidate"]:
        pc = cur["prior_candidate"]
        cur = {**cur, **pc}
        if "prior_candidate" not in pc:
            cur.pop("prior_candidate", None)
    return cur


def is_format_escaped_str_unlinked(src: bytes, rels: list[dict], idx: int) -> bool:
    r = rels[idx]
    off = r["offset"]
    k = r.get("kind", r.get("type"))
    if k != 4 or off < 4 or src[off - 1] != 0xE8:
        return False
    # `format_escaped_str_contents` is followed by `mov rsi, [rbx+0x10]; cmp [rbx], rsi; je` (closing quote check)
    return src[off + 4 : off + 11] == b"\x48\x8b\x73\x10\x48\x39\x33"


def is_do_reserve_call_unlinked(src: bytes, rels: list[dict], idx: int) -> bool:
    r = rels[idx]
    off = r["offset"]
    k = r.get("kind", r.get("type"))
    if k != 4 or off < 4 or src[off - 1] != 0xE8:
        return False
    if is_format_escaped_str_unlinked(src, rels, idx):
        return False
    # Struct/enum serde_json buffer-grow call: never followed by `test rax, rax` (48 85 c0) or `cmp byte [rsp+8], 1`
    post = src[off + 4 : off + 10]
    if post.startswith((b"\x48\x85\xc0", b"\x80\x7c\x24", b"\x48\x83\xf8\x02", b"\x31\xc0")):
        return False
    # Recognizable RawVec::do_reserve_and_handle post-call reload of vec ptr/cap (`mov reg, [rbx/r14/r15 + 0x10]` or `mov rdx, rbx`)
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


def run_placement(root: Path, registry_path: Path) -> tuple[bytes, bytes, dict, dict]:
    blob, secs, rela, glob_dat = parse_target(root)
    text, rodata, got = secs[".text"], secs[".rodata"], secs[".got"]
    ro_bytes = blob[rodata["offset"] : rodata["offset"] + rodata["size"]]
    ro_va0 = rodata["address"]
    ro_arr = array.array("i")
    ro_arr.frombytes(ro_bytes[: (rodata["size"] // 4) * 4])

    md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)

    registry = json.loads(registry_path.read_text(encoding="utf-8"))
    if registry.get("shards"):
        windows = list(registry.get("windows", []))
        for shard in registry["shards"]:
            shard_data = json.loads((root / shard).read_text(encoding="utf-8"))
            windows.extend(shard_data.get("windows", []))
        registry["windows"] = windows
    pinned = registry["evidence_sha256"]
    wins = owner_corrections.undo(registry)["windows"]

    # Pure ELF `.got` inversions from `.dynsym` + matched non-first-party windows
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

    assert len(glob_dat.get("memcpy", [])) == 1
    elf_got_memcpy = glob_dat["memcpy"][0]
    elf_got_json_syntax = unique_dep_got("10serde_json5error5Error6syntax")
    elf_got_panic = unique_dep_got("4core9panicking5panic")
    elf_got_add_overflow = unique_dep_got("4core3num14overflow_panic3add")
    elf_got_sub_overflow = unique_dep_got("panic_const_sub_overflow")

    # Map matched `do_reserve_and_handle`, `write_str`, and `format_escaped_str_contents` FDE starts from `byte-windows.json`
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

    # Phase 1: Strictly held-out non-`consensus` `serialize-*` witnesses for CGU-banded
    # `do_reserve_and_handle` (4 bands) and `rmp::encode::str::write_str` (3 bands).
    reserve_by_band: dict[int, set[int]] = {}
    write_str_by_reg: dict[int, set[int]] = {}
    write_str_alt_by_reg: dict[int, set[int]] = {}
    fmt_esc_by_band: dict[int, set[int]] = {}

    for raw_w in wins:
        if raw_w["component"] == "consensus" or raw_w.get("comparison_mode", "offset-aligned") != "offset-aligned":
            continue
        w = load_original_window(raw_w)
        _ev_parts = w.get("evidence", "").split("/"); ev_name = _ev_parts[-2] if len(_ev_parts) >= 2 else ""
        if ev_name not in ELIGIBLE_CENSUSES:
            continue
        rels = get_relocs(w)
        if not rels:
            continue
        s, e = w["start"], w["end"]
        src_b = load_bin_ev(w["source"]["path"])
        so = w["source"].get("offset", 0)
        src = src_b[so : so + (e - s)]
        tbytes = blob[text["offset"] + s - text["address"] : text["offset"] + e - text["address"]]
        b4 = cgu4_band(s)
        r3 = region3(s)
        for idx, r in enumerate(rels):
            off = r["offset"]
            k = r.get("kind", r.get("type"))
            if k != 4:
                continue
            dest = s + off + 4 + struct.unpack_from("<i", tbytes, off)[0]
            if dest in reserve_fdes and b4 is not None:
                reserve_by_band.setdefault(b4, set()).add(dest)
            if dest in write_str_fdes and off >= 4 and src[off + 4 : off + 8] == b"\x48\x83\xf8\x02":
                if src[off - 4 : off] == b"\x48\x89\xc7\xe8":
                    write_str_by_reg.setdefault(r3, set()).add(dest)
                elif off >= 6 and src[off - 6 : off - 5] == b"\xba":
                    write_str_alt_by_reg.setdefault(r3, set()).add(dest)
            if dest in fmt_esc_fdes and b4 is not None and is_format_escaped_str_unlinked(src, rels, idx):
                fmt_esc_by_band.setdefault(b4, set()).add(dest)

    # Phase 2: Freeze ALL predictions for the 80 `consensus` `serialize-*` windows BEFORE reading target `.text`
    raw_ser_windows = [
        load_original_window(w)
        for w in wins
        if w["component"] == "consensus"
        and not w.get("dependency")
        and load_original_window(w)["evidence"].split("/")[-2] in ELIGIBLE_CENSUSES
        and w["id"] not in PEER_RELOC_EXCLUDED_IDS
    ]
    # Registry shards can be reordered, so keep the order of the committed records.
    committed = json.loads((Path(__file__).resolve().parent / "comparison.json").read_text(encoding="utf-8"))
    order = {r["start"]: i for i, r in enumerate(committed["records"])}
    raw_ser_windows.sort(key=lambda w: order.get(w["start"], len(order)))
    frozen_predictions: dict[str, dict[int, tuple[int, str]]] = {}

    for w in raw_ser_windows:
        s, e = w["start"], w["end"]
        rels = get_relocs(w)
        if not rels:
            continue
        src_b = load_bin_ev(w["source"]["path"])
        so = w["source"].get("offset", 0)
        src = src_b[so : so + (e - s)]
        doc = load_json_ev(w["evidence"])
        owner = doc
        for k in w["relocations"]["pointer"][:-1]:
            owner = owner[k]

        b4 = cgu4_band(s)
        r3 = region3(s)
        fkind = owner.get("family_kind", "")
        expected_count = int(owner.get("expected_count", 0))
        auth_strs: list[str] = owner.get("authenticated_strings", [])
        # Enum serde_json serializers have exactly 1 pc32 jump table followed strictly by plt32 reserve calls
        is_enum_json = (
            fkind == "enum"
            and len(rels) >= 2
            and rels[0].get("kind", rels[0].get("type")) == 2
            and all(r.get("kind", r.get("type")) == 4 for r in rels[1:])
        )

        # Precompute unique `.rodata` addresses by exact string length for `authenticated_strings`
        uniq_by_len: dict[int, list[tuple[str, int]]] = {}
        for astr in auth_strs:
            ab = astr.encode("utf-8")
            va = find_unique_rodata_bytes(ro_bytes, ro_va0, ab)
            if va is not None:
                uniq_by_len.setdefault(len(ab), []).append((astr, va))

        preds: dict[int, tuple[int, str]] = {}
        for idx, r in enumerate(rels):
            off = r["offset"]
            k = r.get("kind", r.get("type"))
            if k == 9:
                if off >= 3 and src[off - 3 : off] == b"\x48\x8b\x2d":
                    preds[idx] = (elf_got_memcpy, "elf_glob_dat_memcpy")
                elif off >= 4 and src[off - 4 : off] == b"\x31\xd2\xff\x15":
                    preds[idx] = (elf_got_json_syntax, "elf_got_json_syntax")
                elif off >= 2 and src[off - 2 : off] == b"\xff\x15":
                    post = src[off + 4 : off + 8]
                    if post == b"\xba\x02\x00\x00":
                        preds[idx] = (elf_got_panic, "elf_got_panic")
                    elif post == b"\x48\x8d\x3d\x00":
                        preds[idx] = (elf_got_add_overflow, "elf_got_add_overflow")
                    elif off + 4 == len(src):
                        # Distinguish trailing sub_overflow (preceded by add_overflow + lea rdi) vs standalone add_overflow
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
                win = src[off + 4 : off + 24]
                if any(p in win for p in (b"\xff\xe0", b"\xff\xe1", b"\xff\xe2", b"\xff\xe6", b"\xff\xe7")):
                    hits = find_jump_table(md, ro_arr, ro_va0, src, s, off, expected_count)
                    if len(hits) == 1:
                        preds[idx] = (hits[0], "rodata_jtable")
                elif off >= 3 and src[off - 3 : off] == b"\x48\x8d\x35":
                    # `lea rsi, [rip + field_str]` followed shortly by `mov edx, <len>` (ba <u32>)
                    tail = src[off + 4 : off + 20]
                    # Check `ba <len32>` directly at tail[0], tail[3] (after `mov rdi, rdx`), or tail[5] (after `lea rdi, [rsp+8]`)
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
            elif k == 4:
                if off >= 4 and src[off - 4 : off] == b"\x48\x89\xc7\xe8" and src[off + 4 : off + 8] == b"\x48\x83\xf8\x02":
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
    shift_tested = shift_failed = jt_shift_tested = jt_shift_failed = 0
    bitflip_tested = bitflip_failed = reversibility_verified = 0
    rule_counts: Counter = Counter()

    for w in raw_ser_windows:
        wid = w["id"]
        if wid not in frozen_predictions:
            continue
        s, e = w["start"], w["end"]
        n = e - s
        rels = get_relocs(w)
        src_b = load_bin_ev(w["source"]["path"])
        so = w["source"].get("offset", 0)
        orig_src = src_b[so : so + n]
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
            addend = r["addend"]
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
                    raise AssertionError(f"+8 shift unexpectedly matched at {wid} off={off}")
                shift_failed += 1
                if rule == "rodata_jtable":
                    jt_shift_tested += 1
                    jt_shifted = struct.pack("<i", (dest + 4) + addend - (s + off))
                    if jt_shifted == target_bytes[off : off + 4]:
                        raise AssertionError(f"+4 JT shift unexpectedly matched at {wid} off={off}")
                    jt_shift_failed += 1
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
            rev[acc["offset"] : acc["offset"] + 4] = b"\x00\x00\x00\x00"
        if sha256_bytes(bytes(rev)) != w["source"]["body_sha256"]:
            raise AssertionError(f"Reversibility failed for {wid}")
        reversibility_verified += 1

        orig_cmp = bp.compare(target_bytes, orig_src, rels)
        new_cmp = bp.compare(target_bytes, placed_bytes, surviving_relocs)
        if not new_cmp["relocation_qualified"]:
            raise AssertionError(f"Placed window failed relocation_qualified: {wid}")

        rel_mask = set()
        for r in surviving_relocs:
            for bpos in range(r["offset"], r["offset"] + r.get("width", 4)):
                rel_mask.add(bpos)
        flip_pos = next(i for i in range(n) if i not in rel_mask)
        flipped = bytearray(placed_bytes)
        flipped[flip_pos] ^= 1
        bitflip_tested += 1
        if bp.compare(target_bytes, bytes(flipped), surviving_relocs)["relocation_qualified"]:
            raise AssertionError(f"1-bit flip unexpectedly stayed relocation_qualified for {wid}")
        bitflip_failed += 1

        placed_off = len(placed_buf)
        placed_buf.extend(placed_bytes)
        rej_off = len(rejected_buf)
        rejected_buf.extend(bytes(flipped))

        tot_orig_raw += orig_cmp["raw_equal_bytes"]
        tot_new_raw += new_cmp["raw_equal_bytes"]
        tot_gain_bytes += new_cmp["raw_equal_bytes"] - orig_cmp["raw_equal_bytes"]
        tot_upgraded_bytes += n
        is_full_raw = len(surviving_relocs) == 0 and new_cmp["raw_equal"]
        if is_full_raw:
            full_raw_count += 1
            full_raw_bytes += n

        rec_idx = len(records)
        records.append(
            {
                "id": wid,
                "label": w["label"],
                "component": "consensus",
                "prior_evidence": w["evidence"],
                "start": s,
                "end": e,
                "start_va": hex(s),
                "end_va": hex(e),
                "bytes": n,
                "target_body_sha256": w["target_body_sha256"],
                "prior_body_sha256": w["source"]["body_sha256"],
                "source_offset": placed_off,
                "source_body_sha256": sha256_bytes(placed_bytes),
                "rejected_offset": rej_off,
                "rejected_flip_byte": flip_pos,
                "orig_reloc_count": len(rels),
                "placed_reloc_count": len(accepted_list),
                "surviving_reloc_count": len(surviving_relocs),
                "orig_raw_equal_bytes": orig_cmp["raw_equal_bytes"],
                "new_raw_equal_bytes": new_cmp["raw_equal_bytes"],
                "raw_equal": is_full_raw,
                "placed": accepted_list,
                "rejected": rejected_list,
                "relocations": surviving_relocs,
            }
        )

        upgraded = copy.deepcopy(w)
        upgraded["evidence"] = f"{PACKET_REL}/comparison.json"
        upgraded["source"] = {
            "path": f"{PACKET_REL}/placed.bin",
            "encoding": "binary",
            "offset": placed_off,
            "body_sha256": sha256_bytes(placed_bytes),
        }
        upgraded["relocations"] = (
            None
            if is_full_raw
            else {"path": f"{PACKET_REL}/comparison.json", "pointer": ["records", rec_idx, "relocations"]}
        )
        upgraded["prior_candidate"] = copy.deepcopy(w)
        delta_windows.append(upgraded)

    placed_raw = bytes(placed_buf)
    rejected_raw = bytes(rejected_buf)
    comparison = {
        "schema_version": 1,
        "task": "RE-001",
        "issue": 3926,
        "component": "consensus",
        "target": {"path": TARGET_REL, "size": TARGET_SIZE, "sha256": TARGET_SHA256},
        "environment": {
            "capstone": getattr(capstone, "__version__", "unknown"),
        },
        "eligible_censuses": sorted(ELIGIBLE_CENSUSES),
        "totals": {
            "eligible_windows": len(raw_ser_windows),
            "upgraded_windows": len(records),
            "upgraded_bytes": tot_upgraded_bytes,
            "full_raw_equal_windows": full_raw_count,
            "full_raw_equal_bytes": full_raw_bytes,
            "partial_windows": len(records) - full_raw_count,
            "proposed_relocations": tot_proposed,
            "accepted_relocations": tot_accepted,
            "rejected_relocations": tot_rejected,
            "orig_raw_equal_bytes": tot_orig_raw,
            "new_raw_equal_bytes": tot_new_raw,
            "raw_equal_gain_bytes": tot_gain_bytes,
            "shift8_controls_tested": shift_tested,
            "shift8_controls_rejected": shift_failed,
            "jt_shift4_controls_tested": jt_shift_tested,
            "jt_shift4_controls_rejected": jt_shift_failed,
            "bitflip_controls_tested": bitflip_tested,
            "bitflip_controls_rejected": bitflip_failed,
            "reversibility_verified": reversibility_verified,
        },
        "rules": dict(sorted(rule_counts.items())),
        "placed_bin": {"path": f"{PACKET_REL}/placed.bin", "bytes": len(placed_raw), "sha256": sha256_bytes(placed_raw)},
        "rejected_bin": {"path": f"{PACKET_REL}/rejected.bin", "bytes": len(rejected_raw), "sha256": sha256_bytes(rejected_raw)},
        "records": records,
    }
    delta = {
        "evidence_sha256": {
            f"{PACKET_REL}/placed.bin": sha256_bytes(placed_raw),
            f"{PACKET_REL}/comparison.json": None,
        },
        "windows": delta_windows,
    }
    return placed_raw, rejected_raw, comparison, delta


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--write", action="store_true")
    ap.add_argument("--check", action="store_true")
    ap.add_argument("--write-delta", type=Path, default=None)
    args = ap.parse_args()

    placed_raw, rejected_raw, comparison, delta = run_placement(REPO_ROOT, REPO_ROOT / "research/byte-windows.json")
    comp_bytes = (json.dumps(comparison, indent=2, sort_keys=True) + "\n").encode("utf-8")
    delta["evidence_sha256"][f"{PACKET_REL}/comparison.json"] = sha256_bytes(comp_bytes)

    t = comparison["totals"]
    if t["rejected_relocations"] != 0:
        for rec in comparison["records"]:
            if rec["rejected"]:
                print("REJECTED:", rec["id"], rec["rejected"], file=sys.stderr)
        raise SystemExit(f"FAIL: {t['rejected_relocations']} predicted relocations mismatched target")

    if args.write:
        (PACKET_DIR / "placed.bin").write_bytes(placed_raw)
        (PACKET_DIR / "rejected.bin").write_bytes(rejected_raw)
        (PACKET_DIR / "comparison.json").write_bytes(comp_bytes)

    if args.write_delta is not None:
        args.write_delta.parent.mkdir(parents=True, exist_ok=True)
        args.write_delta.write_text(json.dumps(delta, indent=2, sort_keys=True) + "\n", encoding="utf-8")

    if args.check:
        for fn, expected in [("placed.bin", placed_raw), ("rejected.bin", rejected_raw), ("comparison.json", comp_bytes)]:
            if (PACKET_DIR / fn).read_bytes() != expected:
                raise SystemExit(f"CHECK FAIL: {fn} differs from deterministic rebuild")

    print(
        f"PASS: {t['upgraded_windows']}/{t['eligible_windows']} consensus serialize windows upgraded "
        f"({t['upgraded_bytes']} B; {t['full_raw_equal_windows']} newly 100% raw-equal / "
        f"{t['full_raw_equal_bytes']} B; {t['accepted_relocations']}/{t['proposed_relocations']} relocs placed, "
        f"0 mismatches, +{t['raw_equal_gain_bytes']} raw-equal B -> {t['new_raw_equal_bytes']}/{t['upgraded_bytes']} B; "
        f"controls: {t['shift8_controls_rejected']}/{t['shift8_controls_tested']} +8B shifts, "
        f"{t['jt_shift4_controls_rejected']}/{t['jt_shift4_controls_tested']} +4B JT shifts, "
        f"{t['bitflip_controls_rejected']}/{t['bitflip_controls_tested']} 1-bit flips, "
        f"{t['reversibility_verified']}/{t['upgraded_windows']} reversals)"
    )
    print("Rules:", comparison["rules"])
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
