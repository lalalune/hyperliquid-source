#!/usr/bin/env python3
"""Static verifier and deterministic generator for RE-009-node115-abci-mapped-inventory.

Unifies all binary-backed `abci` inventories for Linux x86-64 node #115
(SHA-256 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301):
  1. RE-009-node115-abci-closure (4/4 l1/src/abci/*.rs files, 57/57 Location structs
     verified via .rela.dyn in .data.rel.ro, 41/41 Location-referencing FDEs = 89,230 B,
     8 instruction anchors, 4 .rodata literals, 2 .rodata f64 constants)
  2. RE-009-node115-abci-crate-map & RE-009-node115-rocksdb-profiles-and-apply-block-lifecycle
     (24 crate-map instruction anchors, 10 .rodata literals, plus named block-apply /
     abci_state / digest-quorum / step-observer writer FDEs)
  3. All registered node115 `abci` byte-windows (fp-abci.json + inline entries:
     serializers, writers, state/checkpoint/engine/tracker/hash-tree/rmp/Debug logic)
  4. All non-panicking `abci` FDEs cited across the 8 `abci` Rust implementation crates
     (src/node115-abci*, src/node115-digest-*, src/node115-raw-history-retention,
     src/node115-context-encoder)
  5. All strictly `abci`-bracketed uncompared `.eh_frame` residual FDEs, direct static
     E8 call-graph xrefs, and RIP-relative `.rodata`/`.data.rel.ro`/`.data`/`.bss`/`.got`
     data & vtable reference inventory.

Verifies every unified FDE directly against artifacts/node/115/hl-node .eh_frame,
checks all 57 .data.rel.ro Location records, all .rodata literals/f64 constants,
all instruction anchors, named global slots, and runs 6 negative corruption controls.
"""
from __future__ import annotations

import argparse
import collections
import copy
import csv
import hashlib
import importlib.util
import json
import re
import struct
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
RECORDS_PATH = HERE / "records.json"
INVENTORY_TSV_PATH = HERE / "inventory.tsv"
TARGET_REL = "artifacts/node/115/hl-node"
TARGET_SIZE = 105896032
TARGET_SHA256 = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"

ABCI_CLOSURE = ROOT / "research/work-items/RE-009-node115-abci-closure/records.json"
ABCI_CRATE_MAP = ROOT / "research/work-items/RE-009-node115-abci-crate-map/records.json"
ABCI_LIFECYCLE = ROOT / "research/work-items/RE-009-node115-rocksdb-profiles-and-apply-block-lifecycle/records.json"
COMPONENTS_JSON = ROOT / "research/components.json"
OWNERSHIP_PY = ROOT / "research/work-items/RE-001-node115-fde-component-ownership/ownership.py"

# Named non-panicking / lifecycle / writer ABCI FDEs outside panic-Location-only discovery
# (strictly unclaimed by other components or owned by abci).
NAMED_NONPANIC_ABCI: dict[int, str] = {
    0x15A20A0: "abci_state_load_hardfork_guard",
    0x54897E0: "exchange_end_block",
    0x4DE4A60: "abci_digest_quorum_update",
    0x2CC1120: "abci_checkpoint_replay_restore",
    0x32CAF70: "abci_state_restore_full",
    0x3266520: "abci_state_restore_compact",
    0x1568DE0: "abci_state_restore_loader",
    0x3BEC320: "abci_state_restore_verify",
    0x36C5B50: "lt_hash_mix_update",
    0x36C6100: "lt_hash_blake3_finalize",
    0x3C27A20: "lt_hash_serialize_helper_a",
    0x3C27BA0: "lt_hash_serialize_helper_b",
    0x14C3370: "abci_step_observer_writer_core",
    0x1547530: "abci_step_observer_dispatch",
    0x38C56F0: "engine_evm_checkpoint_maintenance_helper",
}

NAMED_GLOBAL_SLOTS: list[dict[str, str]] = [
    {"name": "abci_root_selector_bss", "va": "0x6500098", "section": ".bss"},
    {"name": "abci_ecdsa_recovery_got_slot", "va": "0x64e0ad8", "section": ".got"},
]

sys.path.insert(0, str(ROOT / "tools"))
import byte_progress


def _load_ownership():
    spec = importlib.util.spec_from_file_location("fde_ownership_115_abcimap", OWNERSHIP_PY)
    mod = importlib.util.module_from_spec(spec)
    sys.modules["fde_ownership_115_abcimap"] = mod
    spec.loader.exec_module(mod)
    return mod


def _parse_elf_sections_and_rela(raw_bytes: bytes) -> tuple[dict[str, tuple[int, int, int, int]], dict[int, int]]:
    e_shoff = struct.unpack_from("<Q", raw_bytes, 40)[0]
    e_shentsize, e_shnum, e_shstrndx = struct.unpack_from("<HHH", raw_bytes, 58)
    shstr_off = struct.unpack_from("<Q", raw_bytes, e_shoff + e_shstrndx * e_shentsize + 24)[0]
    sections: dict[str, tuple[int, int, int, int]] = {}
    for i in range(e_shnum):
        base = e_shoff + i * e_shentsize
        sh_name, _sh_type, _sh_flags, sh_addr, sh_offset, sh_size = struct.unpack_from("<IIQQQQ", raw_bytes, base)
        end_n = raw_bytes.index(b"\0", shstr_off + sh_name)
        name = raw_bytes[shstr_off + sh_name : end_n].decode("ascii", "ignore")
        if sh_addr:
            sections[name] = (sh_addr, sh_addr + sh_size, sh_offset, sh_size)
    relocs: dict[int, int] = {}
    if ".rela.dyn" in sections:
        _a, _b, r_off, r_sz = sections[".rela.dyn"]
        for off in range(r_off, r_off + r_sz, 24):
            r_offset, r_info, r_addend = struct.unpack_from("<QQq", raw_bytes, off)
            if (r_info & 0xFFFFFFFF) == 8:  # R_X86_64_RELATIVE
                relocs[r_offset] = r_addend
    return sections, relocs


def _scan_e8_calls(image, start: int, end: int, fde_starts: set[int]) -> list[int]:
    off = image.offset(start)
    code = image.data[off : off + (end - start)]
    callees: set[int] = set()
    i = 0
    n = len(code) - 5
    while i <= n:
        if code[i] == 0xE8:
            rel = struct.unpack_from("<i", code, i + 1)[0]
            tgt = start + i + 5 + rel
            if tgt in fde_starts:
                callees.add(tgt)
        i += 1
    return sorted(callees)


def _scan_rip_data_refs(image, start: int, end: int, data_ranges: list[tuple[int, int, str]]) -> dict[str, set[int]]:
    """Scan common x86-64 RIP-relative lea/mov/cmp/movsd instructions for data/vtable/bss xrefs."""
    off = image.offset(start)
    code = image.data[off : off + (end - start)]
    n = len(code)
    out: dict[str, set[int]] = {name: set() for _, _, name in data_ranges}
    i = 0
    limit = n - 7
    while i <= limit:
        b0 = code[i]
        # REX.W/R prefix (0x48..0x4F) + LEA(0x8D)/MOV(0x8B,0x89)/CMP(0x3B) + ModRM rip-rel (mod=00, rm=101 -> (m & 0xC7) == 0x05)
        if 0x48 <= b0 <= 0x4F and code[i + 1] in (0x8D, 0x8B, 0x89, 0x3B) and (code[i + 2] & 0xC7) == 0x05:
            disp = struct.unpack_from("<i", code, i + 3)[0]
            tgt = start + i + 7 + disp
            for lo, hi, sname in data_ranges:
                if lo <= tgt < hi:
                    out[sname].add(tgt)
                    break
            i += 7
            continue
        # 0x48..0x4F + 0x0F + 0x10/0x28/0xB6/0xB7 (movups/movaps/movzx) + rip-rel
        if i <= n - 8 and b0 in (0xF2, 0xF3, 0x66) and code[i + 1] == 0x0F and code[i + 2] in (0x10, 0x11, 0x28, 0x2E, 0x5E, 0x59) and (code[i + 3] & 0xC7) == 0x05:
            disp = struct.unpack_from("<i", code, i + 4)[0]
            tgt = start + i + 8 + disp
            for lo, hi, sname in data_ranges:
                if lo <= tgt < hi:
                    out[sname].add(tgt)
                    break
            i += 8
            continue
        i += 1
    return out


def _collect_sources(fde_map: dict[int, int]):
    ac = json.loads(ABCI_CLOSURE.read_text())
    cm = json.loads(ABCI_CRATE_MAP.read_text())
    lc = json.loads(ABCI_LIFECYCLE.read_text())

    closure_fdes: dict[int, dict] = {}
    for r in ac["abci_src_fdes"]:
        va = int(r["start"], 16)
        closure_fdes[va] = {
            "file": r["file"],
            "locations": r.get("locations", []),
            "role": r.get("role", "abci_closure_fde"),
        }

    reg = byte_progress.load_registry(ROOT)
    va_to_comp: dict[int, str] = {}
    reg_abci: dict[int, dict] = {}
    for w in reg["windows"]:
        if w.get("target") != "node115":
            continue
        va_to_comp[w["start"]] = w["component"]
        # The inventory is FDE-indexed: a registered window that starts inside an
        # FDE (a partial/suffix claim such as RE-009-node115-abci-low-root-timestamp)
        # does not register a whole FDE and is left to the FDE-level sources.
        if w["component"] == "abci" and w["start"] in fde_map:
            reg_abci[w["start"]] = {
                "id": w["id"],
                "end": w["end"],
                "label": w.get("label", ""),
                "evidence": w.get("evidence", ""),
            }

    crate_map_fdes: dict[int, str] = {}
    for f in cm["fdes"]:
        va = int(f["start"], 16)
        if va in fde_map and (va not in va_to_comp or va_to_comp[va] == "abci"):
            crate_map_fdes[va] = f["name"]

    lifecycle_abci_fdes: dict[int, str] = {}
    for f in lc["fdes"]:
        va = int(f["start"], 16)
        if ("abci" in f["name"] or f["name"] == "exchange_end_block") and va in fde_map and (va not in va_to_comp or va_to_comp[va] == "abci"):
            lifecycle_abci_fdes[va] = f["name"]

    comps = json.loads(COMPONENTS_JSON.read_text())
    abci_paths = next(c["implementation_paths"] for c in comps["components"] if c["id"] == "abci")
    src_cited: dict[int, set[str]] = collections.defaultdict(set)
    for p_rel in abci_paths:
        for f in sorted((ROOT / p_rel).rglob("*.rs")):
            if "/vendor/" in f.as_posix():
                continue
            rel_f = f.relative_to(ROOT).as_posix()
            for m in re.findall(r"0x([0-9a-fA-F]{6,7})\b", f.read_text(errors="ignore")):
                va = int(m, 16)
                if va in fde_map and (va not in va_to_comp or va_to_comp[va] == "abci"):
                    src_cited[va].add(rel_f)
    for va, role in NAMED_NONPANIC_ABCI.items():
        if va in fde_map and (va not in va_to_comp or va_to_comp[va] == "abci"):
            src_cited[va].add(f"named_nonpanic:{role}")

    # Strictly abci-bracketed uncompared FDEs (between consecutive abci-attributed FDEs with no other owner)
    sorted_fdes = sorted(fde_map.keys())
    known_abci = set(closure_fdes) | set(crate_map_fdes) | set(lifecycle_abci_fdes) | set(reg_abci) | set(src_cited)
    bracketed: set[int] = set()
    prev_owner = None
    run: list[int] = []
    for va in sorted_fdes:
        owner = "abci" if va in known_abci else va_to_comp.get(va)
        if owner is None:
            run.append(va)
        else:
            if prev_owner == "abci" and owner == "abci" and run:
                bracketed.update(run)
            run = []
            prev_owner = owner

    return ac, cm, closure_fdes, crate_map_fdes, lifecycle_abci_fdes, reg_abci, src_cited, bracketed, va_to_comp


def derive() -> tuple[dict, str]:
    own = _load_ownership()
    raw_bytes = (ROOT / TARGET_REL).read_bytes()
    if len(raw_bytes) != TARGET_SIZE:
        raise ValueError(f"target size mismatch: {len(raw_bytes)}")
    actual_sha = hashlib.sha256(raw_bytes).hexdigest()
    if actual_sha != TARGET_SHA256:
        raise ValueError(f"target sha256 mismatch: {actual_sha}")

    image = own.Image(raw_bytes)
    fde_map = dict(own.load_fdes(raw_bytes))
    fde_starts = set(fde_map)
    sections, relocs = _parse_elf_sections_and_rela(raw_bytes)

    ac, cm, closure_fdes, crate_map_fdes, lifecycle_abci_fdes, reg_abci, src_cited, bracketed, va_to_comp = _collect_sources(fde_map)

    # 1. Verify all 57 .data.rel.ro Location structs directly via .rela.dyn
    location_records = []
    for loc in cm["locations"]:
        slot = int(loc["slot"], 16)
        off = image.offset(slot)
        _raw_ptr, ln, line, col = struct.unpack_from("<QQII", raw_bytes, off)
        ptr = relocs.get(slot)
        if ptr is None:
            raise ValueError(f"missing .rela.dyn R_X86_64_RELATIVE for Location slot {loc['slot']}")
        p_off = image.offset(ptr)
        file_str = raw_bytes[p_off : p_off + ln].decode("ascii", "strict")
        if file_str != loc["file"] or line != loc["line"] or col != loc["col"]:
            raise ValueError(f"Location mismatch at {loc['slot']}: got {(file_str, line, col)}")
        location_records.append({
            "slot": loc["slot"],
            "file": file_str,
            "line": line,
            "col": col,
            "str_va": hex(ptr),
        })

    # 2. Verify merged .rodata literals (closure + crate-map)
    seen_lits: set[tuple[str, str]] = set()
    rodata_literals = []
    for lit in ac["rodata_literals"]:
        va = int(lit["va"], 16)
        want = lit["ascii"].encode("ascii")
        off = image.offset(va)
        if image.data[off : off + len(want)] != want:
            raise ValueError(f"rodata literal mismatch at {lit['va']}")
        key = (lit["va"].lower(), lit["ascii"])
        if key not in seen_lits:
            seen_lits.add(key)
            rodata_literals.append({"name": lit["name"], "va": lit["va"].lower(), "ascii": lit["ascii"]})
    for idx, lit in enumerate(cm["rodata_literals"]):
        va = int(lit["va"], 16)
        want = lit["text"].encode("ascii")
        off = image.offset(va)
        if image.data[off : off + len(want)] != want:
            raise ValueError(f"crate-map rodata literal mismatch at {lit['va']}")
        key = (lit["va"].lower(), lit["text"])
        if key not in seen_lits:
            seen_lits.add(key)
            rodata_literals.append({"name": f"crate_map_lit_{idx}", "va": lit["va"].lower(), "ascii": lit["text"]})

    # 3. Verify .rodata f64 constants
    rodata_constants = []
    for cst in ac["rodata_f64_constants"]:
        va = int(cst["va"], 16)
        want = bytes.fromhex(cst["hex"])
        off = image.offset(va)
        if image.data[off : off + len(want)] != want:
            raise ValueError(f"rodata constant mismatch at {cst['va']}")
        rodata_constants.append({"name": cst["name"], "va": cst["va"].lower(), "hex": cst["hex"]})

    # 4. Verify instruction anchors (closure + crate-map)
    instruction_anchors = []
    seen_anc: set[str] = set()
    for anc in ac["instruction_anchors"]:
        va = int(anc["va"], 16)
        want = bytes.fromhex(anc["hex"])
        off = image.offset(va)
        if image.data[off : off + len(want)] != want:
            raise ValueError(f"closure anchor mismatch at {anc['va']}")
        k = anc["va"].lower()
        if k not in seen_anc:
            seen_anc.add(k)
            instruction_anchors.append({"name": anc["name"], "va": k, "hex": anc["hex"]})
    for idx, anc in enumerate(cm["anchors"]):
        va = int(anc["va"], 16)
        want = bytes.fromhex(anc["bytes"])
        off = image.offset(va)
        if image.data[off : off + len(want)] != want:
            raise ValueError(f"crate-map anchor mismatch at {anc['va']}")
        k = anc["va"].lower()
        if k not in seen_anc:
            seen_anc.add(k)
            instruction_anchors.append({"name": f"{anc['fde']}_{idx}", "va": k, "hex": anc["bytes"]})

    # 5. Verify named global slots against ELF sections
    global_slots = []
    for g in NAMED_GLOBAL_SLOTS:
        va = int(g["va"], 16)
        lo, hi, _, _ = sections[g["section"]]
        if not (lo <= va < hi):
            raise ValueError(f"global {g['name']} at {g['va']} not in {g['section']}")
        global_slots.append(dict(g))

    union_vas = sorted(set(closure_fdes) | set(crate_map_fdes) | set(lifecycle_abci_fdes) | set(reg_abci) | set(src_cited) | bracketed)
    union_set = set(union_vas)

    data_ranges = [
        (sections[n][0], sections[n][1], n)
        for n in (".rodata", ".data.rel.ro", ".data", ".bss", ".got")
        if n in sections
    ]
    data_refs_by_sec: dict[str, set[int]] = {n: set() for _, _, n in data_ranges}

    rows_tsv = [
        "start_va\tend_va\tsize\tin_closure\tin_crate_map_or_lifecycle\tin_registry\tin_src_cited\tin_bracket\tcategories\tlabel"
    ]
    entries = []
    internal_edges = 0
    outbound_by_comp: collections.Counter[str] = collections.Counter()
    outbound_uncompared: set[int] = set()

    for va in union_vas:
        end = fde_map[va]
        size = end - va
        in_c = va in closure_fdes
        in_cl = (va in crate_map_fdes) or (va in lifecycle_abci_fdes)
        in_r = va in reg_abci
        in_s = va in src_cited
        in_b = va in bracketed
        if in_r and reg_abci[va]["end"] != end:
            raise ValueError(f"registered window end mismatch at {hex(va)}: {hex(reg_abci[va]['end'])} != {hex(end)}")

        cats = []
        if in_c:
            cats.append("closure:" + Path(closure_fdes[va]["file"]).name)
        if va in crate_map_fdes:
            cats.append("crate_map")
        if va in lifecycle_abci_fdes:
            cats.append("lifecycle")
        if in_r:
            cats.append("registered_window")
        if in_s:
            cats.append("src_cited_nonpanic")
        if in_b:
            cats.append("abci_bracketed_residual")

        if va in NAMED_NONPANIC_ABCI:
            label = f"named_nonpanic:{NAMED_NONPANIC_ABCI[va]}"
        elif va in lifecycle_abci_fdes:
            label = f"lifecycle:{lifecycle_abci_fdes[va]}"
        elif in_r:
            label = reg_abci[va]["label"]
        elif in_c:
            label = closure_fdes[va]["role"]
        elif va in crate_map_fdes:
            label = crate_map_fdes[va]
        elif in_s:
            label = "src_cited:" + ",".join(sorted(src_cited[va])[:2])
        else:
            label = "abci_bracketed_residual"
        label = label.replace("\t", " ").replace("\n", " ")

        rows_tsv.append(
            f"{hex(va)}\t{hex(end)}\t{size}\t{int(in_c)}\t{int(in_cl)}\t{int(in_r)}\t{int(in_s)}\t{int(in_b)}\t{','.join(cats)}\t{label}"
        )
        entries.append((va, end, size))

        for callee in _scan_e8_calls(image, va, end, fde_starts):
            if callee in union_set:
                internal_edges += 1
            elif callee in va_to_comp:
                outbound_by_comp[va_to_comp[callee]] += 1
            else:
                outbound_uncompared.add(callee)

        drefs = _scan_rip_data_refs(image, va, end, data_ranges)
        for sname, vas in drefs.items():
            data_refs_by_sec[sname].update(vas)

    tsv_text = "\n".join(rows_tsv) + "\n"

    # Count distinct .data.rel.ro targets that carry .rela.dyn pointers (vtables / panic Locations / static tables)
    datarelro_with_reloc = sum(1 for va in data_refs_by_sec.get(".data.rel.ro", set()) if va in relocs)

    named_nonpanic_checks = {
        f"{hex(va)}:{role}": (va in union_set)
        for va, role in sorted(NAMED_NONPANIC_ABCI.items())
    }

    records = {
        "schema_version": 1,
        "work_item": HERE.name,
        "component": "abci",
        "issue": 3923,
        "target_binary": {
            "path": TARGET_REL,
            "size": len(raw_bytes),
            "sha256": TARGET_SHA256,
            "coordinate_system": "ELF virtual address",
        },
        "observed_source_files": ac["observed_source_files"],
        "source_counts": {
            "observed_source_files": len(ac["observed_source_files"]),
            "location_records": len(location_records),
            "closure_fdes": len(closure_fdes),
            "crate_map_abci_fdes": len(crate_map_fdes),
            "lifecycle_abci_fdes": len(lifecycle_abci_fdes),
            "registered_abci_windows": len(reg_abci),
            "src_cited_abci_fdes": len(src_cited),
            "nonpanic_src_cited_fdes": len(set(src_cited) - set(closure_fdes)),
            "abci_bracketed_residual_fdes": len(bracketed),
            "unified_distinct_fdes": len(union_vas),
            "unified_total_bytes": sum(e[2] for e in entries),
        },
        "named_nonpanic_checks": named_nonpanic_checks,
        "data_and_vtable_inventory": {
            "location_records_verified": len(location_records),
            "rodata_literals_verified": len(rodata_literals),
            "rodata_f64_constants_verified": len(rodata_constants),
            "instruction_anchors_verified": len(instruction_anchors),
            "named_global_slots": global_slots,
            "rip_relative_distinct_targets_by_section": {
                sname: len(vas) for sname, vas in sorted(data_refs_by_sec.items())
            },
            "datarelro_targets_with_rela_dyn_entry": datarelro_with_reloc,
        },
        "location_records": location_records,
        "rodata_literals": rodata_literals,
        "rodata_constants": rodata_constants,
        "instruction_anchors": instruction_anchors,
        "call_graph_summary": {
            "internal_e8_edges": internal_edges,
            "outbound_e8_edges_by_registered_component": dict(sorted(outbound_by_comp.items())),
            "outbound_e8_distinct_uncompared_callees": len(outbound_uncompared),
            "cross_component_boundary_notes": {
                "0x5483850": "exchange_begin_block (registered under l1-shared)",
                "0x4d98f80": "node-runtime adjacent FDE (registered under node-runtime)",
                "0x160bee0": "root_selector .bss 0x6500098 reader (registered under foundation)",
                "0x5cadd50": "root_selector .bss 0x6500098 init/reader (registered under foundation)",
            },
            "note": (
                "Unifies the 41-FDE / 57-Location closure, crate-map & apply-block lifecycle FDEs, "
                "all registered abci byte-windows, all non-panicking abci FDEs cited in src/node115-abci* "
                "(and sibling abci crates), all strictly abci-bracketed residual FDEs, and .rodata/.data.rel.ro/"
                ".data/.bss/.got data references. total_function_windows for identity stays null pending "
                "uncompared outbound callee attribution."
            ),
        },
        "inventory_tsv_sha256": hashlib.sha256(tsv_text.encode()).hexdigest(),
    }
    return records, tsv_text


def validate_records(
    records: dict,
    tsv_text: str,
    fde_map: dict[int, int],
    image,
    raw_bytes: bytes,
    sections: dict[str, tuple[int, int, int, int]],
    relocs: dict[int, int],
    required_vas: set[int],
) -> None:
    if records.get("target_binary", {}).get("sha256") != TARGET_SHA256:
        raise ValueError("wrong target sha256")
    actual_tsv_sha = hashlib.sha256(tsv_text.encode()).hexdigest()
    if records.get("inventory_tsv_sha256") != actual_tsv_sha:
        raise ValueError("inventory_tsv_sha256 mismatch")

    rows = list(csv.DictReader(tsv_text.splitlines(), delimiter="\t"))
    seen: set[int] = set()
    total_bytes = 0
    for r in rows:
        va = int(r["start_va"], 16)
        end = int(r["end_va"], 16)
        sz = int(r["size"])
        if va in seen:
            raise ValueError(f"duplicate FDE {hex(va)}")
        if va not in fde_map:
            raise ValueError(f"unknown FDE {hex(va)}")
        if fde_map[va] != end or (end - va) != sz:
            raise ValueError(f"FDE extent mismatch at {hex(va)}: got {hex(end)} ({sz}), expected {hex(fde_map[va])}")
        seen.add(va)
        total_bytes += sz

    missing = required_vas - seen
    if missing:
        raise ValueError(f"missing {len(missing)} required FDEs, e.g. {hex(min(missing))}")

    sc = records["source_counts"]
    if sc["unified_distinct_fdes"] != len(seen) or sc["unified_total_bytes"] != total_bytes:
        raise ValueError("unified counts mismatch")

    # Verify all 57 .data.rel.ro Location records
    if len(records["location_records"]) != 57:
        raise ValueError(f"expected 57 location records, got {len(records['location_records'])}")
    for loc in records["location_records"]:
        slot = int(loc["slot"], 16)
        off = image.offset(slot)
        _raw_ptr, ln, line, col = struct.unpack_from("<QQII", raw_bytes, off)
        ptr = relocs.get(slot)
        if ptr is None or hex(ptr) != loc["str_va"]:
            raise ValueError(f"location reloc mismatch at {loc['slot']}")
        p_off = image.offset(ptr)
        file_str = raw_bytes[p_off : p_off + ln].decode("ascii", "strict")
        if file_str != loc["file"] or line != loc["line"] or col != loc["col"]:
            raise ValueError(f"location mismatch at {loc['slot']}")

    # Verify .rodata literals, constants, instruction anchors, and global slots
    for lit in records["rodata_literals"]:
        va = int(lit["va"], 16)
        want = lit["ascii"].encode("ascii")
        off = image.offset(va)
        if image.data[off : off + len(want)] != want:
            raise ValueError(f"rodata literal mismatch at {lit['va']}")
    for cst in records["rodata_constants"]:
        va = int(cst["va"], 16)
        want = bytes.fromhex(cst["hex"])
        off = image.offset(va)
        if image.data[off : off + len(want)] != want:
            raise ValueError(f"rodata constant mismatch at {cst['va']}")
    for anc in records["instruction_anchors"]:
        va = int(anc["va"], 16)
        want = bytes.fromhex(anc["hex"])
        off = image.offset(va)
        if image.data[off : off + len(want)] != want:
            raise ValueError(f"instruction anchor mismatch at {anc['va']}")
    for g in records["data_and_vtable_inventory"]["named_global_slots"]:
        va = int(g["va"], 16)
        lo, hi, _, _ = sections[g["section"]]
        if not (lo <= va < hi):
            raise ValueError(f"global slot {g['name']} out of {g['section']}")

    if not all(records["named_nonpanic_checks"].values()):
        raise ValueError("named_nonpanic_checks contains False")


def run_negative_controls(
    records: dict,
    tsv_text: str,
    fde_map: dict[int, int],
    image,
    raw_bytes: bytes,
    sections: dict[str, tuple[int, int, int, int]],
    relocs: dict[int, int],
    required_vas: set[int],
) -> list[str]:
    passed: list[str] = []
    lines = tsv_text.splitlines()

    # Control 1: tampered FDE end address in TSV
    cols = lines[1].split("\t")
    cols[1] = hex(int(cols[1], 16) + 1)
    bad_tsv = "\n".join([lines[0], "\t".join(cols)] + lines[2:]) + "\n"
    bad_rec = copy.deepcopy(records)
    bad_rec["inventory_tsv_sha256"] = hashlib.sha256(bad_tsv.encode()).hexdigest()
    try:
        validate_records(bad_rec, bad_tsv, fde_map, image, raw_bytes, sections, relocs, required_vas)
        raise AssertionError("control 1 accepted tampered FDE end")
    except ValueError:
        passed.append("tampered_fde_end")

    # Control 2: dropped registered abci window
    reg_idx = next(i for i in range(1, len(lines)) if lines[i].split("\t")[5] == "1")
    bad_tsv = "\n".join(lines[:reg_idx] + lines[reg_idx + 1 :]) + "\n"
    bad_rec = copy.deepcopy(records)
    bad_rec["source_counts"]["unified_distinct_fdes"] -= 1
    bad_rec["inventory_tsv_sha256"] = hashlib.sha256(bad_tsv.encode()).hexdigest()
    try:
        validate_records(bad_rec, bad_tsv, fde_map, image, raw_bytes, sections, relocs, required_vas)
        raise AssertionError("control 2 accepted dropped registered abci window")
    except ValueError:
        passed.append("dropped_registered_window")

    # Control 3: tampered .rodata f64 constant
    bad_rec = copy.deepcopy(records)
    h = bad_rec["rodata_constants"][0]["hex"]
    bad_rec["rodata_constants"][0]["hex"] = ("00" if not h.startswith("00") else "ff") + h[2:]
    try:
        validate_records(bad_rec, tsv_text, fde_map, image, raw_bytes, sections, relocs, required_vas)
        raise AssertionError("control 3 accepted tampered rodata constant")
    except ValueError:
        passed.append("tampered_rodata_constant")

    # Control 4: dropped named non-panicking abci_state function (0x15a20a0)
    bad_tsv = "\n".join([lines[0]] + [ln for ln in lines[1:] if not ln.startswith("0x15a20a0\t")]) + "\n"
    bad_rec = copy.deepcopy(records)
    bad_rec["source_counts"]["unified_distinct_fdes"] -= 1
    bad_rec["inventory_tsv_sha256"] = hashlib.sha256(bad_tsv.encode()).hexdigest()
    try:
        validate_records(bad_rec, bad_tsv, fde_map, image, raw_bytes, sections, relocs, required_vas)
        raise AssertionError("control 4 accepted dropped named non-panicking abci function")
    except ValueError:
        passed.append("dropped_named_nonpanic_abci_fn")

    # Control 5: wrong inventory.tsv sha256
    bad_rec = copy.deepcopy(records)
    bad_rec["inventory_tsv_sha256"] = "0" * 64
    try:
        validate_records(bad_rec, tsv_text, fde_map, image, raw_bytes, sections, relocs, required_vas)
        raise AssertionError("control 5 accepted wrong tsv sha256")
    except ValueError:
        passed.append("inventory_tsv_sha256_mismatch")

    # Control 6: tampered .data.rel.ro Location line number
    bad_rec = copy.deepcopy(records)
    bad_rec["location_records"][0]["line"] += 1
    try:
        validate_records(bad_rec, tsv_text, fde_map, image, raw_bytes, sections, relocs, required_vas)
        raise AssertionError("control 6 accepted tampered Location line")
    except ValueError:
        passed.append("tampered_datarelro_location")

    return passed


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--write", action="store_true")
    ap.add_argument("--self-test", action="store_true")
    args = ap.parse_args()

    live_rec, live_tsv = derive()
    if args.write:
        RECORDS_PATH.write_text(json.dumps(live_rec, indent=2) + "\n")
        INVENTORY_TSV_PATH.write_text(live_tsv)

    committed_rec = json.loads(RECORDS_PATH.read_text())
    committed_tsv = INVENTORY_TSV_PATH.read_text()

    own = _load_ownership()
    raw_bytes = (ROOT / TARGET_REL).read_bytes()
    image = own.Image(raw_bytes)
    fde_map = dict(own.load_fdes(raw_bytes))
    sections, relocs = _parse_elf_sections_and_rela(raw_bytes)
    _, _, closure_fdes, crate_map_fdes, lifecycle_abci_fdes, reg_abci, _, _, _ = _collect_sources(fde_map)
    committed_vas = {int(r["start_va"], 16) for r in csv.DictReader(committed_tsv.splitlines(), delimiter="\t")}
    required = (
        set(closure_fdes)
        | set(crate_map_fdes)
        | set(lifecycle_abci_fdes)
        | set(NAMED_NONPANIC_ABCI)
        | (set(reg_abci) & committed_vas)
    )

    validate_records(committed_rec, committed_tsv, fde_map, image, raw_bytes, sections, relocs, required)
    if args.self_test or not args.write:
        if committed_rec["source_counts"]["closure_fdes"] != live_rec["source_counts"]["closure_fdes"]:
            raise ValueError("closure_fdes count drift")
        controls = run_negative_controls(
            committed_rec, committed_tsv, fde_map, image, raw_bytes, sections, relocs, required
        )
        sc = committed_rec["source_counts"]
        dv = committed_rec["data_and_vtable_inventory"]
        print(
            f"PASS: unified={sc['unified_distinct_fdes']} FDEs ({sc['unified_total_bytes']:,} B), "
            f"closure={sc['closure_fdes']}, locations={sc['location_records']}, "
            f"registered={sc['registered_abci_windows']}, "
            f"src_cited={sc['src_cited_abci_fdes']} (nonpanic={sc['nonpanic_src_cited_fdes']}), "
            f"bracketed={sc['abci_bracketed_residual_fdes']}, "
            f"datarelro_reloc_targets={dv['datarelro_targets_with_rela_dyn_entry']}, "
            f"controls={len(controls)}/6 rejected"
        )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
