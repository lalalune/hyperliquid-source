#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""Offline verifier and deterministic builder for RE-004 node #115 USDC EVM-contract setter twins.

Covers three complete 1,439-byte functions in Linux x86-64 node #115 (4,317 B total):
  - 0x55c86c0..0x55c8c5f (Exch layout: totals at +0x14d8, usdc_evm_locked at +0x4dd8)
  - 0x55c8120..0x55c86bf (ExchCompact layout: totals at +0x968, usdc_evm_locked at +0x4268)
  - 0x2c552f0..0x2c5588f (ExchCompact layout: totals at +0x968, usdc_evm_locked at +0x4268)

The node binary is read strictly as data and never executed.
"""
import argparse
import hashlib
import io
import json
import os
import re
import struct
import subprocess
import sys
import tempfile
from pathlib import Path

from elftools.elf.elffile import ELFFile

PACKET = Path(__file__).resolve().parent
ROOT = PACKET.parents[2]
HARNESS = PACKET / "harness"
NODE_REL = "artifacts/node/115/hl-node"
NODE_SHA256 = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"

sys.path.insert(0, str(ROOT / "tools"))
import byte_progress
import fde_extents
import unwind_compare_115

MODELS_SPEC = (
    {
        "id": "node115-fp-orderbook-p03-usdc-evm-contract-55c86c0",
        "key": "full",
        "address": 0x55C86C0,
        "end": 0x55C8C5F,
        "body_offset": 0,
        "component": "assets",
        "symbol_regex": r"^_ZN2l19spot_meta4Exch21set_usdc_evm_contract17h[0-9a-f]{16}E(\.llvm\.\d+)?$",
        "label": (
            "Assets: set or unset the USDC EVM contract of spot token 0 on full Exchange layout "
            "(totals +0x14d8, locked +0x4dd8; zero-address unset with hold check, in-use scan over "
            "0x158-byte tokens, system-address total moved through three apply_delta calls, locked i64::MAX) "
            "(0x55c86c0, l1/src/spot_meta.rs)"
        ),
    },
    {
        "id": "node115-re004-usdc-evm-contract-55c8120",
        "key": "compact",
        "address": 0x55C8120,
        "end": 0x55C86BF,
        "body_offset": 1439,
        "component": "assets",
        "symbol_regex": r"^_ZN2l19spot_meta11ExchCompact29set_usdc_evm_contract_compact17h[0-9a-f]{16}E(\.llvm\.\d+)?$",
        "label": (
            "Assets: set or unset the USDC EVM contract of spot token 0 on compact Exchange layout "
            "(totals +0x968, locked +0x4268; exact twin of 0x55c86c0) "
            "(0x55c8120, l1/src/spot_meta.rs)"
        ),
    },
    {
        "id": "node115-re004-usdc-evm-contract-2c552f0",
        "key": "compact",
        "address": 0x2C552F0,
        "end": 0x2C5588F,
        "body_offset": 1439,
        "component": "assets",
        "symbol_regex": r"^_ZN2l19spot_meta11ExchCompact29set_usdc_evm_contract_compact17h[0-9a-f]{16}E(\.llvm\.\d+)?$",
        "label": (
            "Assets: set or unset the USDC EVM contract of spot token 0 on compact Exchange layout "
            "(totals +0x968, locked +0x4268; exact twin of 0x55c8120 / 0x55c86c0) "
            "(0x2c552f0, l1/src/spot_meta.rs)"
        ),
    },
)

EXPECTED_RODATA_STRINGS = {
    0x1E7: b"Address is already used as EVM contract",
    0x20E: b"must unset usdc evm contract first",
    0x22B: b"unable to unset usdc evm contract",
}

EXPECTED_PANIC_LOCATIONS = {
    0x0B1: ("l1/src/spot_meta.rs", 119, 33),
    0x595: ("l1/src/spot_meta.rs", 125, 37),
    0x573: ("library/std/src/sync/once.rs", 219, 20),
}

EXPECTED_SPLAT_OFFSET = 0x02E
EXPECTED_SPLAT_BYTES = bytes([0x22] * 16)
EXPECTED_VTABLE_OFFSET = 0x56C


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def load_node():
    node_path = ROOT / NODE_REL
    data = node_path.read_bytes()
    digest = sha256_bytes(data)
    if digest != NODE_SHA256:
        raise ValueError(f"node #115 SHA-256 mismatch: {digest} != {NODE_SHA256}")
    elf = ELFFile(io.BytesIO(data))
    text = elf.get_section_by_name(".text")
    rela_dyn = elf.get_section_by_name(".rela.dyn")
    dyn_rel = {
        r["r_offset"]: r["r_addend"]
        for r in rela_dyn.iter_relocations()
        if r["r_info_type"] == 8
    }
    sections = []
    for sec in elf.iter_sections():
        if sec["sh_addr"] and sec["sh_size"]:
            sections.append((sec["sh_addr"], sec["sh_addr"] + sec["sh_size"], sec["sh_offset"], sec.name))
    _, fdes = fde_extents.eh_frame_records(data)
    fde_map = {rec["start"]: rec["end"] for rec in fdes}
    return data, text, dyn_rel, sections, fde_map


def va_to_off(sections, va):
    for a, b, off, name in sections:
        if a <= va < b:
            return off + (va - a), name
    return None, None


def verify_source_hygiene():
    lock_txt = (HARNESS / "Cargo.lock").read_text()
    if "registry+" in lock_txt:
        raise ValueError("harness/Cargo.lock must not reference any external registry")
    for rel in ("l1/src/lib.rs", "bin/src/main.rs"):
        txt = (HARNESS / rel).read_text()
        if "#![forbid(unsafe_code)]" not in txt:
            raise ValueError(f"Missing #![forbid(unsafe_code)] in harness/{rel}")
    for rs in sorted(HARNESS.rglob("*.rs")):
        txt = rs.read_text()
        if "asm!(" in txt or "global_asm!(" in txt or "naked_asm!(" in txt:
            raise ValueError(f"Inline assembly forbidden in {rs}")


def run_single_build(work_dir: Path):
    cargo_home = work_dir / "cargo_home"
    cargo_home.mkdir(parents=True, exist_ok=True)
    target_dir = work_dir / "target"
    env = {
        "PATH": os.environ["PATH"],
        "HOME": os.environ["HOME"],
        "RUSTUP_HOME": os.environ.get("RUSTUP_HOME", str(Path.home() / ".rustup")),
        "CARGO_HOME": str(cargo_home),
        "CARGO_INCREMENTAL": "0",
        "CARGO_BUILD_JOBS": os.environ.get("CARGO_BUILD_JOBS", "2"),
        "RUSTFLAGS": "-C linker=true -C save-temps",
    }
    cmd = [
        "cargo", "+1.95.0", "rustc", "-p", "hl_usdc_evm_bin", "--release",
        "--target", "x86_64-unknown-linux-gnu", "--offline", "--locked",
        "--manifest-path", str(HARNESS / "Cargo.toml"),
        "--target-dir", str(target_dir),
        "--", "--emit=obj",
    ]
    res = subprocess.run(cmd, env=env, capture_output=True, text=True)
    if res.returncode != 0:
        raise RuntimeError(f"offline rustc build failed (rc={res.returncode}):\n{res.stderr}")
    deps = target_dir / "x86_64-unknown-linux-gnu/release/deps"
    extracted = {}
    all_objs = sorted(deps.glob("hl_usdc_evm_bin-*.rcgu.o"))
    for obj_path in all_objs:
        raw = obj_path.read_bytes()
        elf = ELFFile(io.BytesIO(raw))
        symtab = elf.get_section_by_name(".symtab")
        if not symtab:
            continue
        for sym in symtab.iter_symbols():
            if not sym["st_size"]:
                continue
            for spec in MODELS_SPEC:
                if re.match(spec["symbol_regex"], sym.name):
                    key = spec["key"]
                    if key in extracted:
                        continue
                    sec = elf.get_section(sym["st_shndx"])
                    start_off = sym["st_value"]
                    size = sym["st_size"]
                    body = sec.data()[start_off:start_off + size]
                    rel_sec = elf.get_section_by_name(".rela" + sec.name)
                    rels = []
                    if rel_sec:
                        for rel in sorted(rel_sec.iter_relocations(), key=lambda r: r["r_offset"]):
                            off = rel["r_offset"] - start_off
                            if 0 <= off < size:
                                rsym = symtab.get_symbol(rel["r_info_sym"])
                                rname = rsym.name
                                rsec_name = None
                                rdata = None
                                if not rname and rsym["st_shndx"] not in ("SHN_UNDEF", "SHN_ABS"):
                                    rsec = elf.get_section(rsym["st_shndx"])
                                    rsec_name = rsec.name
                                    rname = rsec_name
                                    rdata = rsec.data()
                                elif rname.startswith(".LCPI") and rsym["st_shndx"] not in ("SHN_UNDEF", "SHN_ABS"):
                                    rsec = elf.get_section(rsym["st_shndx"])
                                    rsec_name = rsec.name
                                    rdata = rsec.data()[rsym["st_value"]:]
                                rels.append({
                                    "offset": off,
                                    "kind": rel["r_info_type"],
                                    "addend": rel["r_addend"],
                                    "symbol": rname,
                                    "section": rsec_name,
                                    "section_bytes": rdata,
                                })
                    extracted[key] = {
                        "obj_path": obj_path,
                        "obj_bytes": raw,
                        "symbol": sym.name,
                        "body": body,
                        "rels": rels,
                    }
    if set(extracted.keys()) != {"full", "compact"}:
        raise RuntimeError(f"Expected full and compact symbols, got {sorted(extracted.keys())}")
    return extracted, all_objs


def check_compiled_referents(extracted, all_objs, node, text, sections):
    """Audit compiled .rodata/.data.rel.ro referents and check callee bodies honestly."""
    for key, info in extracted.items():
        elf = ELFFile(io.BytesIO(info["obj_bytes"]))
        symtab = elf.get_section_by_name(".symtab")
        rel_by_off = {r["offset"]: r for r in info["rels"]}
        # 1. Verify [0x22; 16] splat constant
        splat_rel = rel_by_off[EXPECTED_SPLAT_OFFSET]
        if splat_rel["section_bytes"] is None or splat_rel["section_bytes"][:16] != EXPECTED_SPLAT_BYTES:
            raise ValueError(f"{key}: compiled splat constant at +0x{EXPECTED_SPLAT_OFFSET:x} != [0x22; 16]")
        # 2. Verify all three error strings verbatim
        for off, want in EXPECTED_RODATA_STRINGS.items():
            r = rel_by_off[off]
            if r["section_bytes"] is None or r["section_bytes"][:len(want)] != want:
                raise ValueError(f"{key}: compiled string at +0x{off:x} mismatch: {r['section_bytes']!r}")
        # 3. Verify all three panic Locations (exact suffix, line, column!)
        for off, (want_suffix, want_line, want_col) in EXPECTED_PANIC_LOCATIONS.items():
            r = rel_by_off[off]
            sec_name = r["section"]
            rsec = elf.get_section_by_name(sec_name)
            _, ln, line, col = struct.unpack_from("<QQII", rsec.data(), 0)
            if (line, col) != (want_line, want_col):
                raise ValueError(f"{key}: Location at +0x{off:x} got {line}:{col}, want {want_line}:{want_col}")
            # Resolve the relocation at offset 0 of the Location struct to verify file path string
            lrela = elf.get_section_by_name(".rela" + sec_name)
            loc_str = None
            if lrela:
                for lr in lrela.iter_relocations():
                    if lr["r_offset"] == 0:
                        lsym = symtab.get_symbol(lr["r_info_sym"])
                        psec = elf.get_section(lsym["st_shndx"])
                        loc_str = psec.data()[lr["r_addend"]:lr["r_addend"] + ln].decode("utf-8")
            if loc_str is None or not loc_str.endswith(want_suffix):
                raise ValueError(f"{key}: Location path at +0x{off:x} got {loc_str!r}, want suffix {want_suffix!r}")

    # 4. Honest callee-body classification against #115
    callee_targets = {
        "RawTable::find": ("4find", 0x4EFF000, 316),
        "IndexMap::hash": ("4hash", 0x4EF4560, 363),
        "IndexMap::get": ("3get", 0x4716CC0, 205),
        "Entry::or_default": ("10or_default", 0x582C250, 164),
        "l1::spot_meta::apply_delta": ("11apply_delta", 0x3BFA910, 761),
        "l1::spot_meta::hold_fits_total": ("15hold_fits_total", 0x3BF4FA0, 378),
        "l1::spot_meta::ring_search": ("11ring_search", 0x45584B0, 289),
    }
    report = {}
    for label, (needle, tva, tlen) in callee_targets.items():
        best = None
        for obj_path in all_objs:
            elf = ELFFile(io.BytesIO(obj_path.read_bytes()))
            st = elf.get_section_by_name(".symtab")
            if not st:
                continue
            for s in st.iter_symbols():
                if not s["st_size"] or needle not in s.name:
                    continue
                if label.startswith("l1::") and "spot_meta" not in s.name:
                    continue
                if label.startswith("RawTable") and "RawTable" not in s.name:
                    continue
                if label.startswith("IndexMap") and "IndexMap" not in s.name:
                    continue
                if label.startswith("Entry") and "Entry" not in s.name:
                    continue
                sec = elf.get_section(s["st_shndx"])
                data = sec.data()[s["st_value"]:s["st_value"] + s["st_size"]]
                rsec = elf.get_section_by_name(".rela" + sec.name)
                rbytes = set()
                if rsec:
                    for rl in rsec.iter_relocations():
                        ro = rl["r_offset"] - s["st_value"]
                        if 0 <= ro < len(data):
                            for k in range(4):
                                rbytes.add(ro + k)
                nat = node[text["sh_offset"] + (tva - text["sh_addr"]):][:tlen]
                nr_diffs = (
                    sum(1 for k in range(len(data)) if k not in rbytes and data[k] != nat[k])
                    if len(data) == tlen
                    else -1
                )
                cand = {
                    "node_address": hex(tva),
                    "node_bytes": tlen,
                    "built_bytes": len(data),
                    "non_reloc_diffs": nr_diffs,
                    "basis": "equal-body" if nr_diffs == 0 else (
                        "stand-in" if label.startswith("l1::") else "different-body"
                    ),
                    "symbol": s.name,
                }
                if best is None or (cand["basis"] == "equal-body" and best["basis"] != "equal-body"):
                    best = cand
        report[label] = best
    report["core::option::unwrap_failed"] = {
        "node_address": "0x1680c10",
        "got_slot": "0x64df830",
        "basis": "sysroot",
    }
    report["std::sys::sync::once::futex::Once::call"] = {
        "node_address": "0x5c87d50",
        "got_slot": "0x64df9f0",
        "basis": "sysroot",
    }
    return report


def resolve_target_fields(model_spec, rels, node, text, dyn_rel, sections):
    """Resolve and validate every compiled relocation field against node #115."""
    va = model_spec["address"]
    fields = []
    for r in rels:
        off = r["offset"]
        kind = r["kind"]
        addend = r["addend"]
        f_off = text["sh_offset"] + (va - text["sh_addr"]) + off
        disp = struct.unpack_from("<i", node, f_off)[0]
        dest = va + off + 4 + disp
        entry = {
            "offset": off,
            "kind": kind,
            "addend": addend,
            "symbol": r["symbol"],
        }
        if kind == 9:  # R_X86_64_GOTPCREL
            if dest not in dyn_rel:
                raise ValueError(f"{hex(va)}+0x{off:x}: GOT slot {hex(dest)} missing from .rela.dyn")
            entry["slot"] = hex(dest)
            entry["target"] = hex(dyn_rel[dest])
        else:
            entry["target"] = hex(dest)
            # Validate rodata / data.rel.ro referents directly against node #115
            if off == EXPECTED_SPLAT_OFFSET:
                doff, dsec = va_to_off(sections, dest)
                if dsec != ".rodata" or node[doff:doff + 16] != EXPECTED_SPLAT_BYTES:
                    raise ValueError(f"{hex(va)}+0x{off:x}: splat referent mismatch at {hex(dest)}")
                entry["referent_kind"] = "rodata-constant"
            elif off in EXPECTED_RODATA_STRINGS:
                want = EXPECTED_RODATA_STRINGS[off]
                doff, dsec = va_to_off(sections, dest)
                if dsec != ".rodata" or node[doff:doff + len(want)] != want:
                    raise ValueError(f"{hex(va)}+0x{off:x}: string referent mismatch at {hex(dest)}")
                entry["referent_kind"] = "rodata-string"
                entry["text"] = want.decode("utf-8")
            elif off in EXPECTED_PANIC_LOCATIONS:
                want_suffix, want_line, want_col = EXPECTED_PANIC_LOCATIONS[off]
                doff, dsec = va_to_off(sections, dest)
                if dsec != ".data.rel.ro" or dest not in dyn_rel:
                    raise ValueError(f"{hex(va)}+0x{off:x}: Location {hex(dest)} missing .data.rel.ro/RELATIVE")
                _, ln, line, col = struct.unpack_from("<QQII", node, doff)
                pva = dyn_rel[dest]
                poff, psec = va_to_off(sections, pva)
                path_str = node[poff:poff + ln].decode("utf-8")
                if (line, col) != (want_line, want_col) or not path_str.endswith(want_suffix):
                    raise ValueError(
                        f"{hex(va)}+0x{off:x}: Location mismatch {path_str}:{line}:{col}"
                    )
                entry["referent_kind"] = "panic-location"
                entry["location"] = f"{path_str}:{line}:{col}"
            elif off == EXPECTED_VTABLE_OFFSET:
                doff, dsec = va_to_off(sections, dest)
                if dsec != ".data.rel.ro":
                    raise ValueError(f"{hex(va)}+0x{off:x}: vtable not in .data.rel.ro")
                _, sz, al = struct.unpack_from("<QQQ", node, doff)
                if (sz, al) != (8, 8):
                    raise ValueError(f"{hex(va)}+0x{off:x}: unexpected vtable size/align {(sz, al)}")
                entry["referent_kind"] = "vtable"
        fields.append(entry)
    return fields


def check_unwind(obj_path: Path, symbol: str, va: int):
    cmd = [sys.executable, str(ROOT / "tools/unwind_compare_115.py"), str(obj_path), symbol, hex(va)]
    res = subprocess.run(cmd, capture_output=True, text=True)
    if res.returncode != 0:
        raise ValueError(f"unwind_compare_115 failed for {hex(va)}: {res.stdout} {res.stderr}")
    lines = [ln.strip() for ln in res.stdout.splitlines() if ln.strip()]
    if "result equal" not in lines:
        raise ValueError(f"unwind_compare_115 not equal for {hex(va)}: {lines}")
    return {
        "verdict": "equal",
        "checks": [ln for ln in lines if ln.endswith("equal") or ln.startswith("code outside")],
    }


def verify_records_replay(records, bodies, node, text, dyn_rel, sections, fde_map):
    if records.get("target_sha256") != NODE_SHA256:
        raise ValueError("records.json target_sha256 mismatch")
    if len(records.get("models", [])) != len(MODELS_SPEC):
        raise ValueError("records.json model count mismatch")
    for spec, model in zip(MODELS_SPEC, records["models"]):
        va = int(model["address"], 16)
        end = int(model["end"], 16)
        if (va, end) != (spec["address"], spec["end"]):
            raise ValueError(f"Extent mismatch for {spec['id']}: {(hex(va), hex(end))}")
        if fde_map.get(va) != end:
            raise ValueError(f"#115 FDE mismatch at {hex(va)}: {fde_map.get(va)} != {end}")
        size = end - va
        nat = node[text["sh_offset"] + (va - text["sh_addr"]):][:size]
        if sha256_bytes(nat) != model["target_body_sha256"]:
            raise ValueError(f"target_body_sha256 mismatch at {hex(va)}")
        boff = model["source_offset"]
        body = bodies[boff:boff + size]
        if len(body) != size or sha256_bytes(body) != model["source_body_sha256"]:
            raise ValueError(f"source_body_sha256 mismatch at {hex(va)}")
        # Re-resolve every relocation target directly against #115
        rels_input = [
            {"offset": f["offset"], "kind": f["kind"], "addend": f["addend"], "symbol": f["symbol"]}
            for f in model["fields"]
        ]
        re_resolved = resolve_target_fields(spec, rels_input, node, text, dyn_rel, sections)
        for want_f, got_f in zip(model["fields"], re_resolved):
            if want_f["target"] != got_f["target"] or want_f.get("slot") != got_f.get("slot"):
                raise ValueError(f"Relocation target drift at {hex(va)}+0x{want_f['offset']:x}")
        cmp_res = byte_progress.compare(body, nat, model["fields"])
        if not cmp_res["relocation_qualified"] or cmp_res["non_relocation_difference_offsets"]:
            raise ValueError(f"Non-relocation mismatch at {hex(va)}: {cmp_res}")
        if cmp_res["bytes"] != 1439 or cmp_res["non_relocation_bytes"] != 1327 or cmp_res["equal_non_relocation_bytes"] != 1327:
            raise ValueError(f"Unexpected counts at {hex(va)}: {cmp_res}")
        if cmp_res["raw_equal_bytes"] != model["raw_equal"]:
            raise ValueError(f"raw_equal drift at {hex(va)}: {cmp_res['raw_equal_bytes']} != {model['raw_equal']}")
        print(
            f"[ok] {hex(va)}..{hex(end)} ({size} B): "
            f"raw_equal={cmp_res['raw_equal_bytes']}/{size}, "
            f"non_reloc={cmp_res['equal_non_relocation_bytes']}/{cmp_res['non_relocation_bytes']}, "
            f"relocs={len(model['fields'])}, unwind={model['unwind']['verdict']}"
        )


def verify_manifest():
    manifest = PACKET / "MANIFEST.sha256"
    if not manifest.is_file():
        return
    listed = {}
    for line in manifest.read_text().splitlines():
        if not line.strip():
            continue
        digest, rel = line.split("  ", 1)
        p = PACKET / rel
        if not p.is_file():
            raise ValueError(f"MANIFEST.sha256 missing file: {rel}")
        got = sha256_bytes(p.read_bytes())
        if got != digest:
            raise ValueError(f"MANIFEST.sha256 digest mismatch for {rel}: {got} != {digest}")
        listed[rel] = digest
    actual = {
        p.relative_to(PACKET).as_posix()
        for p in PACKET.rglob("*")
        if p.is_file() and p.name != "MANIFEST.sha256" and "__pycache__" not in p.parts
    }
    missing = sorted(actual - set(listed))
    if missing:
        raise ValueError(f"Unlisted files not in MANIFEST.sha256: {missing}")
    print(f"[ok] MANIFEST.sha256: {len(listed)}/{len(actual)} packet files hashed and verified")


def run_controls(records, bodies, node, text, dyn_rel, sections, rebuilt_objs=None):
    # 1. Exhaustive single-byte bit-flip across EVERY non-reloc byte of all 3 windows (1,327 * 3 = 3,981)
    total_flips = 0
    for model in records["models"]:
        va = int(model["address"], 16)
        size = model["bytes"]
        nat = node[text["sh_offset"] + (va - text["sh_addr"]):][:size]
        body = bodies[model["source_offset"]:model["source_offset"] + size]
        masked = {f["offset"] + k for f in model["fields"] for k in range(4)}
        for idx in range(size):
            if idx in masked:
                continue
            bad = bytearray(body)
            bad[idx] ^= 1
            res = byte_progress.compare(bytes(bad), nat, model["fields"])
            if res["relocation_qualified"] or res["non_relocation_difference_offsets"] != [idx]:
                raise AssertionError(f"Byte-flip control missed at {hex(va)}+{idx}")
            total_flips += 1
    print(f"[control] exhaustive non-reloc bit-flips rejected: {total_flips}/{total_flips}")

    # 2. Extent truncation / extension controls
    m0 = records["models"][0]
    va0 = int(m0["address"], 16)
    nat0 = node[text["sh_offset"] + (va0 - text["sh_addr"]):][:m0["bytes"]]
    b0 = bodies[m0["source_offset"]:m0["source_offset"] + m0["bytes"]]
    for bad_body in (b0[:-1], b0 + b"\x90"):
        try:
            byte_progress.compare(bad_body, nat0, m0["fields"])
        except ValueError:
            pass
        else:
            raise AssertionError("Extent mismatch control was not rejected")
    print("[control] extent truncation (-1 B) and extension (+1 B) rejected")

    # 3. Relocation perturbation controls (dropped field, shifted offset, wrong GOT slot)
    dropped = byte_progress.compare(b0, nat0, m0["fields"][1:])
    if dropped["relocation_qualified"]:
        raise AssertionError("Dropped relocation control was not rejected")
    shifted_fields = [dict(f) for f in m0["fields"]]
    shifted_fields[0]["offset"] += 1
    shifted = byte_progress.compare(b0, nat0, shifted_fields)
    if shifted["relocation_qualified"]:
        raise AssertionError("Shifted relocation offset control was not rejected")
    bad_spec = dict(MODELS_SPEC[0])
    bad_rel = [{"offset": 0x0B7, "kind": 9, "addend": -4, "symbol": "fake"}]
    bad_node = bytearray(node)
    bad_f_off = text["sh_offset"] + (va0 - text["sh_addr"]) + 0x0B7
    bad_node[bad_f_off] ^= 1
    try:
        resolve_target_fields(bad_spec, bad_rel, bytes(bad_node), text, dyn_rel, sections)
    except ValueError:
        pass
    else:
        raise AssertionError("Corrupted GOT displacement control was not rejected")
    print("[control] relocation drop, offset shift, and GOT target corruption rejected")

    # 4. Cross-layout mismatch control (full vs 0x55c8120, compact vs 0x55c86c0)
    m1 = records["models"][1]
    va1 = int(m1["address"], 16)
    nat1 = node[text["sh_offset"] + (va1 - text["sh_addr"]):][:m1["bytes"]]
    b1 = bodies[m1["source_offset"]:m1["source_offset"] + m1["bytes"]]
    cross_a = byte_progress.compare(b0, nat1, m1["fields"])
    cross_b = byte_progress.compare(b1, nat0, m0["fields"])
    if cross_a["relocation_qualified"] or cross_b["relocation_qualified"]:
        raise AssertionError("Cross-layout control was not rejected")
    if len(cross_a["non_relocation_difference_offsets"]) != 30 or len(cross_b["non_relocation_difference_offsets"]) != 30:
        raise AssertionError(
            f"Unexpected cross-layout diff count: {len(cross_a['non_relocation_difference_offsets'])}, "
            f"{len(cross_b['non_relocation_difference_offsets'])}"
        )
    print("[control] cross-layout mismatch (Exch vs 0x55c8120 & ExchCompact vs 0x55c86c0) rejected (30 offset bytes)")

    # 5. Unwind FDE CFA corruption control (when rebuilt objects are available)
    if rebuilt_objs is not None:
        info = rebuilt_objs["full"]
        raw = bytearray(info["obj_bytes"])
        elf = ELFFile(io.BytesIO(raw))
        st = elf.get_section_by_name(".symtab")
        sym_obj = next(s for s in st.iter_symbols() if s.name == info["symbol"])
        eh = elf.get_section_by_name(".eh_frame")
        rela_eh = elf.get_section_by_name(".rela.eh_frame")
        eh_rel_shndx = {
            r["r_offset"]: st.get_symbol(r["r_info_sym"])["st_shndx"]
            for r in rela_eh.iter_relocations()
        }
        eh_data = eh.data()
        pos, mut_off = 0, None
        while pos + 4 <= len(eh_data):
            ln = struct.unpack_from("<I", eh_data, pos)[0]
            if ln == 0:
                break
            cie_id = struct.unpack_from("<I", eh_data, pos + 4)[0]
            if cie_id != 0 and eh_rel_shndx.get(pos + 8) == sym_obj["st_shndx"]:
                mut_off = eh["sh_offset"] + pos + 20
                break
            pos += 4 + ln
        if mut_off is None:
            raise AssertionError("Could not locate compiled FDE for unwind corruption control")
        raw[mut_off] ^= 0x0F
        with tempfile.NamedTemporaryFile(suffix=".o") as tf:
            tf.write(raw)
            tf.flush()
            res = subprocess.run(
                [sys.executable, str(ROOT / "tools/unwind_compare_115.py"), tf.name, info["symbol"], hex(va0)],
                capture_output=True, text=True,
            )
            if res.returncode == 0 and "result equal" in res.stdout:
                raise AssertionError("Corrupted .eh_frame FDE control was not rejected")
        print("[control] corrupted .eh_frame FDE CFA byte rejected by unwind_compare_115.py")


def main():
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--rebuild", action="store_true", help="Run two clean offline builds and prove determinism")
    ap.add_argument("--write", action="store_true", help="Write bodies.bin and records.json (requires --rebuild)")
    ap.add_argument("--controls", action="store_true", help="Run exhaustive byte-flip and structural negative controls")
    args = ap.parse_args()
    if args.write and not args.rebuild:
        ap.error("--write requires --rebuild")

    verify_source_hygiene()
    node, text, dyn_rel, sections, fde_map = load_node()
    rebuilt_objs = None

    if args.rebuild:
        with tempfile.TemporaryDirectory(prefix="re004_usdc_b1_") as d1, \
             tempfile.TemporaryDirectory(prefix="re004_usdc_b2_") as d2:
            b1, objs1 = run_single_build(Path(d1))
            b2, _ = run_single_build(Path(d2))
            for key in ("full", "compact"):
                if b1[key]["body"] != b2[key]["body"]:
                    raise RuntimeError(f"Non-deterministic build output for {key}")
                r1 = [(r["offset"], r["kind"], r["addend"], r["symbol"]) for r in b1[key]["rels"]]
                r2 = [(r["offset"], r["kind"], r["addend"], r["symbol"]) for r in b2[key]["rels"]]
                if r1 != r2:
                    raise RuntimeError(f"Non-deterministic relocations for {key}")
            print(
                f"[ok] 2-build offline determinism (empty CARGO_HOME, --offline --locked): "
                f"full={sha256_bytes(b1['full']['body'])[:16]}... "
                f"compact={sha256_bytes(b1['compact']['body'])[:16]}..."
            )
            referents = check_compiled_referents(b1, objs1, node, text, sections)
            print("[ok] compiled .rodata constants/strings and panic Locations (l1/src/spot_meta.rs:119:33, :125:37) verified")

            bodies_new = b1["full"]["body"] + b1["compact"]["body"]
            models_out = []
            for spec in MODELS_SPEC:
                info = b1[spec["key"]]
                va, end = spec["address"], spec["end"]
                size = end - va
                nat = node[text["sh_offset"] + (va - text["sh_addr"]):][:size]
                fields = resolve_target_fields(spec, info["rels"], node, text, dyn_rel, sections)
                cmp_res = byte_progress.compare(info["body"], nat, fields)
                if not cmp_res["relocation_qualified"]:
                    raise RuntimeError(f"Rebuild failed relocation-qualified match at {hex(va)}: {cmp_res}")
                unwind = check_unwind(info["obj_path"], info["symbol"], va)
                models_out.append({
                    "id": spec["id"],
                    "address": hex(va),
                    "end": hex(end),
                    "component": spec["component"],
                    "label": spec["label"],
                    "symbol": spec["symbol_regex"],
                    "compiled_symbol": info["symbol"],
                    "bytes": size,
                    "raw_equal": cmp_res["raw_equal_bytes"],
                    "relocation_bytes": cmp_res["relocation_bytes"],
                    "non_relocation_bytes": cmp_res["non_relocation_bytes"],
                    "equal_non_relocation_bytes": cmp_res["equal_non_relocation_bytes"],
                    "source_offset": spec["body_offset"],
                    "source_length": size,
                    "source_body_sha256": sha256_bytes(info["body"]),
                    "target_body_sha256": sha256_bytes(nat),
                    "unwind": unwind,
                    "fields": fields,
                })
            records_new = {
                "target": "node115",
                "target_path": NODE_REL,
                "target_sha256": NODE_SHA256,
                "compiler": "rustc 1.95.0 (x86_64-unknown-linux-gnu)",
                "profile": {
                    "opt_level": 3,
                    "overflow_checks": True,
                    "lto": "thin",
                    "l1_codegen_units": 256,
                    "rustflags": "-C linker=true -C save-temps",
                },
                "bodies_sha256": sha256_bytes(bodies_new),
                "models": models_out,
                "referents": referents,
            }
            if args.write:
                (PACKET / "bodies.bin").write_bytes(bodies_new)
                (PACKET / "records.json").write_text(json.dumps(records_new, indent=2) + "\n")
                print(f"[write] bodies.bin ({len(bodies_new)} B) and records.json written")
            else:
                if (PACKET / "bodies.bin").read_bytes() != bodies_new:
                    raise ValueError("Rebuilt bodies.bin differs from committed bodies.bin")
                committed_records = json.loads((PACKET / "records.json").read_text())
                if committed_records != records_new:
                    raise ValueError("Rebuilt records.json differs from committed records.json")
                print("[ok] rebuilt bodies.bin and records.json match committed artifacts identically")
            rebuilt_objs = b1
            if args.controls:
                verify_records_replay(records_new, bodies_new, node, text, dyn_rel, sections, fde_map)
                run_controls(records_new, bodies_new, node, text, dyn_rel, sections, rebuilt_objs=rebuilt_objs)
                if not args.write:
                    verify_manifest()
                return

    bodies = (PACKET / "bodies.bin").read_bytes()
    records = json.loads((PACKET / "records.json").read_text())
    verify_records_replay(records, bodies, node, text, dyn_rel, sections, fde_map)
    if args.controls:
        run_controls(records, bodies, node, text, dyn_rel, sections, rebuilt_objs=None)
    if not args.write:
        verify_manifest()


if __name__ == "__main__":
    main()
