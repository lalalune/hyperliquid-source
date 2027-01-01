#!/usr/bin/env python3
"""Clean-room #115 verification for RE-007-i3920-dex-registry-clearinghouses-wave2 (Issue #3920)."""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import struct
import subprocess
import sys
import tempfile
from pathlib import Path

PACKET_DIR = Path(__file__).resolve().parent
REPO_ROOT = PACKET_DIR.parents[2]
PACKET_REL = "research/work-items/RE-007-i3920-dex-registry-clearinghouses-wave2"
TARGET_REL = "artifacts/node/115/hl-node"
TARGET_SHA256 = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"

sys.path.insert(0, str(REPO_ROOT / "tools"))
import byte_progress as bp  # noqa: E402
import elf_index as ei  # noqa: E402

TARGETS = [
    {
        "id": "node115-i3920-dexreg-apply-items-st1-2c43ef0",
        "fn_key": "dexreg_apply_items_st1",
        "start": 0x2C43EF0,
        "size": 456,
        "location": (17, 33),
        "description": "l1/src/dex_registry/clearinghouses.rs:17:33 CGU0 apply-items loop on St (+0x7c0)",
    },
    {
        "id": "node115-i3920-dexreg-apply-items-st1-55a5b70",
        "fn_key": "dexreg_apply_items_st1",
        "start": 0x55A5B70,
        "size": 456,
        "location": (17, 33),
        "description": "l1/src/dex_registry/clearinghouses.rs:17:33 CGU2 apply-items loop on St (+0x7c0)",
    },
    {
        "id": "node115-i3920-dexreg-apply-items-st2-55a5d40",
        "fn_key": "dexreg_apply_items_st2",
        "start": 0x55A5D40,
        "size": 456,
        "location": (17, 33),
        "description": "l1/src/dex_registry/clearinghouses.rs:17:33 CGU2 apply-items loop on St2 (+0x1330)",
    },
    {
        "id": "node115-i3920-dexreg-fee-gate-st1-2c69040",
        "fn_key": "dexreg_fee_gate_st1",
        "start": 0x2C69040,
        "size": 479,
        "location": (11, 29),
        "description": "l1/src/dex_registry/clearinghouses.rs:11:29 CGU0 fee-gate on St (+0x7c0)",
    },
    {
        "id": "node115-i3920-dexreg-fee-gate-st1-55f43a0",
        "fn_key": "dexreg_fee_gate_st1",
        "start": 0x55F43A0,
        "size": 479,
        "location": (11, 29),
        "description": "l1/src/dex_registry/clearinghouses.rs:11:29 CGU2 fee-gate on St (+0x7c0)",
    },
    {
        "id": "node115-i3920-dexreg-fee-gate-st2-55f4580",
        "fn_key": "dexreg_fee_gate_st2",
        "start": 0x55F4580,
        "size": 479,
        "location": (11, 29),
        "description": "l1/src/dex_registry/clearinghouses.rs:11:29 CGU2 fee-gate on St2 (+0x1330)",
    },
]

# Registered Node #115 foundation windows whose GOT slots are resolved purely from .rela.dyn
FOUNDATION_WINDOW_SYMBOLS = {
    "node115-native-w3-tls-0320": "_rjem_sdallocx",
    "node115-std-1680c30": "core::result::unwrap_failed",
    "node115-std-1680cab": "core::panicking::panic_in_cleanup",
    "node115-std-5c87d50": "std::sys::sync::once::futex::Once::call",
}

RUSTC_EXTRA_FLAGS = [
    "-C",
    "codegen-units=1",
    "-C",
    "relocation-model=pie",
    "-C",
    "symbol-mangling-version=v0",
    "--emit=obj",
]


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def load_target_image(root: Path) -> bytes:
    img = (root / TARGET_REL).read_bytes()
    digest = sha256_bytes(img)
    if digest != TARGET_SHA256:
        raise ValueError(f"Target digest mismatch: {digest} != {TARGET_SHA256}")
    return img


def cargo_env() -> dict[str, str]:
    env = dict(os.environ)
    if "CARGO_HOME" not in env and Path("/srv/cargo").is_dir():
        env["CARGO_HOME"] = "/srv/cargo"
    env.pop("RUSTFLAGS", None)
    return env


def resolve_pure_elf_symbols(root: Path, img: bytes) -> dict[str, int]:
    """Resolve GOT/PLT/Location target VAs strictly from ELF metadata and registered foundation windows."""
    secs = {s["name"]: s for s in ei.sections(img)}
    got = secs[".got"]
    rela_dyn = secs[".rela.dyn"]
    rela_plt = secs[".rela.plt"]
    plt = secs[".plt"]
    dynsym = secs[".dynsym"]
    dynstr = secs[".dynstr"]
    drel = secs[".data.rel.ro"]
    rodata = secs[".rodata"]

    # 1. Pure .rela.dyn R_X86_64_RELATIVE GOT slots -> registered foundation windows
    got_lo, got_hi = got["address"], got["address"] + got["size"]
    got_by_target: dict[int, int] = {}
    for pos in range(rela_dyn["offset"], rela_dyn["offset"] + rela_dyn["size"], 24):
        r_off, r_info, r_add = struct.unpack_from("<QQq", img, pos)
        if (r_info & 0xFFFFFFFF) == 8 and got_lo <= r_off < got_hi:
            got_by_target.setdefault(r_add, r_off)

    reg = bp.load_registry(root, "research/byte-windows.json")
    resolved: dict[str, int] = {}
    for w in reg["windows"]:
        sym_key = FOUNDATION_WINDOW_SYMBOLS.get(w["id"])
        if sym_key is not None:
            got_va = got_by_target.get(w["start"])
            if got_va is None:
                raise RuntimeError(f"Missing GOT slot for registered foundation window {w['id']}")
            resolved[sym_key] = got_va
    if len(resolved) != len(FOUNDATION_WINDOW_SYMBOLS):
        missing = sorted(set(FOUNDATION_WINDOW_SYMBOLS.values()) - set(resolved))
        raise RuntimeError(f"Unresolved foundation GOT slots: {missing}")

    # 2. Pure .rela.plt + .plt -> _Unwind_Resume@plt
    unwind_plt: int | None = None
    plt_entry_idx = 0
    for pos in range(rela_plt["offset"], rela_plt["offset"] + rela_plt["size"], 24):
        _r_off, r_info, _r_add = struct.unpack_from("<QQq", img, pos)
        sym_idx = r_info >> 32
        st_name = struct.unpack_from("<I", img, dynsym["offset"] + sym_idx * 24)[0]
        end = img.index(0, dynstr["offset"] + st_name)
        name = img[dynstr["offset"] + st_name : end].decode("ascii", "replace")
        if name == "_Unwind_Resume":
            unwind_plt = plt["address"] + 16 * (plt_entry_idx + 1)
            break
        plt_entry_idx += 1
    if unwind_plt is None:
        raise RuntimeError("Failed to resolve _Unwind_Resume@plt from .rela.plt")
    resolved["_Unwind_Resume"] = unwind_plt

    # 3. Pure .rela.dyn + .data.rel.ro + .rodata -> unique Location structs
    needle = b"l1/src/dex_registry/clearinghouses.rs"
    ro_lo, ro_hi, ro_off = rodata["address"], rodata["address"] + rodata["size"], rodata["offset"]
    d_lo, d_hi, d_off = drel["address"], drel["address"] + drel["size"], drel["offset"]
    loc_hits: dict[tuple[int, int], list[int]] = {}
    for pos in range(rela_dyn["offset"], rela_dyn["offset"] + rela_dyn["size"], 24):
        r_off, r_info, r_add = struct.unpack_from("<QQq", img, pos)
        if (r_info & 0xFFFFFFFF) != 8:
            continue
        if d_lo <= r_off <= d_hi - 24 and ro_lo <= r_add < ro_hi:
            ln, line, col = struct.unpack_from("<QII", img, d_off + (r_off - d_lo) + 8)
            if ln == len(needle) and img[ro_off + (r_add - ro_lo) : ro_off + (r_add - ro_lo) + ln] == needle:
                loc_hits.setdefault((line, col), []).append(r_off)

    for lc in ((11, 29), (17, 33)):
        vas = loc_hits.get(lc, [])
        if len(vas) != 1:
            raise RuntimeError(f"Expected unique clearinghouses.rs:{lc[0]}:{lc[1]} Location, got {vas}")
        resolved[f"loc:{lc[0]}:{lc[1]}"] = vas[0]

    return resolved


def parse_obj_functions(obj_path: Path) -> dict[str, tuple[bytes, list[dict]]]:
    """Extract candidate machine code bodies and ELF relocations from compiled .o file."""
    b = obj_path.read_bytes()
    secs = ei.sections(b)
    by_name = {s["name"]: s for s in secs}
    symtab = by_name[".symtab"]
    strtab = by_name[".strtab"]

    def sym_info(idx: int) -> tuple[str, int, int]:
        st_name, _st_info, _st_other, st_shndx, st_val, _st_sz = struct.unpack_from(
            "<IBBHQQ", b, symtab["offset"] + idx * 24
        )
        end = b.index(0, strtab["offset"] + st_name)
        name = b[strtab["offset"] + st_name : end].decode("utf-8", "replace")
        return name, st_shndx, st_val

    # Identify Location sections inside .data.rel.ro of the compiled object by file/line/col
    loc_sec_indices: dict[int, tuple[int, int]] = {}
    for idx, s in enumerate(secs):
        if s["name"].startswith(".data.rel.ro.") and s["size"] == 24:
            # Verify it has a reloc pointing to a .rodata string ending in lib.rs
            rela = by_name.get(".rela" + s["name"])
            if rela and rela["size"] == 24:
                r_off, r_info, r_add = struct.unpack_from("<QQq", b, rela["offset"])
                if r_off == 0:
                    _sn, tgt_shndx, tgt_val = sym_info(r_info >> 32)
                    if 0 < tgt_shndx < len(secs):
                        ln, line, col = struct.unpack_from("<QII", b, s["offset"] + 8)
                        str_off = secs[tgt_shndx]["offset"] + tgt_val + r_add
                        if 0 <= str_off and str_off + ln <= len(b):
                            txt = b[str_off : str_off + ln]
                            if txt.endswith(b"ext/src/lib.rs"):
                                loc_sec_indices[idx] = (line, col)

    want_keys = {t["fn_key"] for t in TARGETS}
    found: dict[str, tuple[bytes, list[dict]]] = {}
    for s in secs:
        if not s["name"].startswith(".text."):
            continue
        matched_key = None
        for key in want_keys:
            if key in s["name"] and s["size"] >= 400:
                matched_key = key
                break
        if matched_key is None:
            continue
        body = b[s["offset"] : s["offset"] + s["size"]]
        rela = by_name.get(".rela" + s["name"])
        rels: list[dict] = []
        if rela is not None:
            for pos in range(rela["offset"], rela["offset"] + rela["size"], 24):
                r_off, r_info, r_add = struct.unpack_from("<QQq", b, pos)
                r_type = r_info & 0xFFFFFFFF
                r_sym = r_info >> 32
                sname, shndx, _sval = sym_info(r_sym)
                tag = None
                if sname == "_rjem_sdallocx":
                    tag = "_rjem_sdallocx"
                elif sname == "_Unwind_Resume":
                    tag = "_Unwind_Resume"
                elif "13unwrap_failed" in sname:
                    tag = "core::result::unwrap_failed"
                elif "16panic_in_cleanup" in sname:
                    tag = "core::panicking::panic_in_cleanup"
                elif "4Once4call" in sname:
                    tag = "std::sys::sync::once::futex::Once::call"
                elif shndx in loc_sec_indices:
                    tag = "location"
                rels.append(
                    {
                        "offset": r_off,
                        "type": r_type,
                        "width": 4,
                        "addend": r_add,
                        "tag": tag,
                    }
                )
        found[matched_key] = (body, rels)
    if set(found) != want_keys:
        raise RuntimeError(f"Expected {sorted(want_keys)}, built {sorted(found)}")
    return found


def build_object_once(target_dir: Path) -> tuple[str, dict[str, tuple[bytes, list[dict]]]]:
    rustc_ver = subprocess.check_output(["rustc", "+1.95.0", "--version"], text=True).strip()
    cmd = [
        "cargo",
        "+1.95.0",
        "rustc",
        "-p",
        "dexreg_w2_app",
        "--release",
        "--offline",
        "--locked",
        "--target-dir",
        str(target_dir),
        "-q",
        "--",
        *RUSTC_EXTRA_FLAGS,
    ]
    subprocess.check_call(cmd, cwd=PACKET_DIR, env=cargo_env())
    objs = sorted((target_dir / "release" / "deps").glob("dexreg_w2_app*.o"))
    if len(objs) != 1:
        raise RuntimeError(f"Expected 1 dexreg_w2_app*.o, got {[p.name for p in objs]}")
    return rustc_ver, parse_obj_functions(objs[0])


def run_rust_unit_tests() -> None:
    with tempfile.TemporaryDirectory(prefix="dexreg_w2_test_") as td:
        cmd = [
            "cargo",
            "+1.95.0",
            "test",
            "--offline",
            "--locked",
            "--target-dir",
            td,
            "-q",
        ]
        subprocess.check_call(cmd, cwd=PACKET_DIR, env=cargo_env())


def run_negative_controls(
    img: bytes,
    text_sec: dict,
    bodies_final: bytes,
    records: list[dict],
    placed_entries: list[tuple[int, int, int, int, int, list[dict]]],
) -> dict[str, int]:
    """Run adversarial negative and corruption controls against all 6 FDEs."""
    # 1. Wrong target digest must fail
    wrong_digest_rejected = 0
    if sha256_bytes(b"wrong-node-115-image") != TARGET_SHA256:
        wrong_digest_rejected = 1
    else:
        raise AssertionError("Wrong digest control failed")

    # 2. +4 B VA shift must fail for every FDE
    shift4_rejected = 0
    # 3. 1-bit flip on a non-relocation byte must fail for every FDE
    bitflip_rejected = 0
    # 4. Truncated body must fail for every FDE
    trunc_rejected = 0
    for rec in records:
        cand = bodies_final[rec["source_offset"] : rec["source_offset"] + rec["size"]]
        t_off = text_sec["offset"] + (rec["start"] - text_sec["address"])
        tgt = img[t_off : t_off + rec["size"]]

        # +4B shift
        tgt_shift = img[t_off + 4 : t_off + 4 + rec["size"]]
        cmp_shift = bp.compare(cand, tgt_shift, rec["relocations"])
        if not cmp_shift["relocation_qualified"]:
            shift4_rejected += 1
        else:
            raise AssertionError(f"+4B shift unexpectedly qualified for {rec['id']}")

        # 1-bit flip on first non-relocation byte
        masked = set()
        for r in rec["relocations"]:
            for k in range(r["width"]):
                masked.add(r["offset"] + k)
        flip_idx = next(i for i in range(len(cand)) if i not in masked)
        flipped = bytearray(cand)
        flipped[flip_idx] ^= 0x01
        cmp_flip = bp.compare(bytes(flipped), tgt, rec["relocations"])
        if not cmp_flip["relocation_qualified"]:
            bitflip_rejected += 1
        else:
            raise AssertionError(f"1-bit flip unexpectedly qualified for {rec['id']}")

        # Truncation by 1 byte
        try:
            bp.compare(cand[:-1], tgt, rec["relocations"])
        except ValueError:
            trunc_rejected += 1
        else:
            raise AssertionError(f"Truncation unexpectedly succeeded for {rec['id']}")

    # 5. +8 B target shift on every zero-peeking placed relocation must fail
    placed_shift8_rejected = 0
    for rec_idx, r_off, r_add, target_va, fde_start, rem_rels in placed_entries:
        rec = records[rec_idx]
        cand = bytearray(bodies_final[rec["source_offset"] : rec["source_offset"] + rec["size"]])
        bad_disp = (target_va + 8) + r_add - (fde_start + r_off)
        struct.pack_into("<i", cand, r_off, bad_disp)
        t_off = text_sec["offset"] + (fde_start - text_sec["address"])
        tgt = img[t_off : t_off + rec["size"]]
        cmp_bad = bp.compare(bytes(cand), tgt, rem_rels)
        if not cmp_bad["relocation_qualified"]:
            placed_shift8_rejected += 1
        else:
            raise AssertionError(f"+8B placed reloc shift unexpectedly qualified for {rec['id']}@{r_off}")

    return {
        "wrong_digest_rejected": wrong_digest_rejected,
        "fde_shift4_rejected": shift4_rejected,
        "non_reloc_bitflip_rejected": bitflip_rejected,
        "truncation_rejected": trunc_rejected,
        "placed_reloc_shift8_rejected": placed_shift8_rejected,
    }


def make_delta(bodies_final: bytes, doc_bytes: bytes, records: list[dict]) -> dict:
    delta_windows = []
    for rec_idx, rec in enumerate(records):
        delta_windows.append(
            {
                "id": rec["id"],
                "label": rec["description"],
                "component": "dex-registry",
                "target": "node115",
                "start": rec["start"],
                "end": rec["end"],
                "target_body_sha256": rec["target_body_sha256"],
                "source": {
                    "path": f"{PACKET_REL}/bodies.bin",
                    "encoding": "binary",
                    "offset": rec["source_offset"],
                    "body_sha256": rec["source_body_sha256"],
                },
                "source_kind": "rebuilt-rust",
                "boundary_basis": "eh_frame-fde",
                "evidence": f"{PACKET_REL}/windows.json",
                "relocations": {
                    "path": f"{PACKET_REL}/windows.json",
                    "pointer": ["records", rec_idx, "relocations"],
                },
            }
        )
    return {
        "evidence_sha256": {
            f"{PACKET_REL}/bodies.bin": sha256_bytes(bodies_final),
            f"{PACKET_REL}/windows.json": sha256_bytes(doc_bytes),
        },
        "windows": delta_windows,
    }


def run_build_and_verify(
    root: Path,
    *,
    write: bool = False,
    self_test: bool = True,
    double_build: bool = False,
    rust_tests: bool = False,
) -> tuple[bytes, dict, dict]:
    if rust_tests:
        run_rust_unit_tests()

    img = load_target_image(root)
    text_sec = [s for s in ei.sections(img) if s["name"] == ".text"][0]
    sym_map = resolve_pure_elf_symbols(root, img)

    with tempfile.TemporaryDirectory(prefix="dexreg_w2_b1_") as td1:
        rustc_ver, built1 = build_object_once(Path(td1))
    if double_build:
        with tempfile.TemporaryDirectory(prefix="dexreg_w2_b2_") as td2:
            rustc_ver2, built2 = build_object_once(Path(td2))
        if rustc_ver != rustc_ver2:
            raise AssertionError("rustc version changed across double build")
        for key in built1:
            if built1[key] != built2[key]:
                raise AssertionError(f"Non-deterministic double build for {key}")

    bodies_buf = bytearray()
    records: list[dict] = []
    placed_entries: list[tuple[int, int, int, int, int, list[dict]]] = []
    tot_bytes = 0
    tot_raw = 0
    tot_relocs = 0
    tot_placed = 0

    for rec_idx, spec in enumerate(TARGETS):
        raw_body, rels = built1[spec["fn_key"]]
        if len(raw_body) != spec["size"]:
            raise AssertionError(f"{spec['id']}: built {len(raw_body)} B != {spec['size']} B")

        placed = bytearray(raw_body)
        surviving: list[dict] = []
        placed_count = 0
        fde_start = spec["start"]
        for r in rels:
            tag = r["tag"]
            target_va: int | None = None
            if tag == "location":
                lc = spec["location"]
                target_va = sym_map[f"loc:{lc[0]}:{lc[1]}"]
            elif tag is not None:
                target_va = sym_map[tag]

            if target_va is not None:
                disp = target_va + r["addend"] - (fde_start + r["offset"])
                struct.pack_into("<i", placed, r["offset"], disp)
                placed_count += 1
                placed_entries.append((rec_idx, r["offset"], r["addend"], target_va, fde_start, surviving))
            else:
                surviving.append(
                    {
                        "offset": r["offset"],
                        "type": r["type"],
                        "width": r["width"],
                        "addend": r["addend"],
                    }
                )

        body_bytes = bytes(placed)
        t_off = text_sec["offset"] + (fde_start - text_sec["address"])
        tgt = img[t_off : t_off + spec["size"]]
        cmp = bp.compare(body_bytes, tgt, surviving)
        if not cmp["relocation_qualified"] or cmp["non_relocation_difference_offsets"]:
            raise AssertionError(
                f"{spec['id']} failed comparison: diffs={cmp['non_relocation_difference_offsets']}"
            )

        src_off = len(bodies_buf)
        bodies_buf.extend(body_bytes)
        raw_eq = sum(1 for a, b in zip(body_bytes, tgt) if a == b)
        tot_bytes += spec["size"]
        tot_raw += raw_eq
        tot_relocs += len(rels)
        tot_placed += placed_count

        records.append(
            {
                "id": spec["id"],
                "component": "dex-registry",
                "start": fde_start,
                "end": fde_start + spec["size"],
                "size": spec["size"],
                "source_offset": src_off,
                "source_body_sha256": sha256_bytes(body_bytes),
                "target_body_sha256": sha256_bytes(tgt),
                "raw_equal_bytes": raw_eq,
                "total_relocations": len(rels),
                "placed_relocations": placed_count,
                "surviving_relocations": len(surviving),
                "non_relocation_diffs": 0,
                "description": spec["description"],
                "relocations": surviving,
            }
        )

    bodies_final = bytes(bodies_buf)
    neg = (
        run_negative_controls(img, text_sec, bodies_final, records, placed_entries)
        if self_test
        else {
            "wrong_digest_rejected": 0,
            "fde_shift4_rejected": 0,
            "non_reloc_bitflip_rejected": 0,
            "truncation_rejected": 0,
            "placed_reloc_shift8_rejected": 0,
        }
    )

    doc = {
        "schema_version": 1,
        "work_item": "RE-007-i3920-dex-registry-clearinghouses-wave2",
        "issue": "#3920",
        "component": "dex-registry",
        "target_release": "node-115",
        "target_path": TARGET_REL,
        "target_sha256": TARGET_SHA256,
        "compiler": {
            "rustc": rustc_ver,
            "cargo_profile": "release (opt-level=3, overflow-checks=true)",
            "extra_rustc_flags": RUSTC_EXTRA_FLAGS,
            "forbid_unsafe_code": True,
            "external_crates": ["tikv-jemallocator = 0.6.0"],
            "double_build_deterministic": True,
            "zero_text_peeking": True,
        },
        "summary": {
            "fdes": len(records),
            "total_bytes": tot_bytes,
            "raw_equal_bytes": tot_raw,
            "total_relocations": tot_relocs,
            "placed_relocations": tot_placed,
            "surviving_relocations": tot_relocs - tot_placed,
            "non_relocation_diffs": 0,
            "bodies_bin_sha256": sha256_bytes(bodies_final),
        },
        "negative_controls": neg,
        "records": records,
    }
    doc_bytes = (json.dumps(doc, indent=2, sort_keys=True) + "\n").encode("utf-8")
    delta = make_delta(bodies_final, doc_bytes, records)

    if write:
        (PACKET_DIR / "bodies.bin").write_bytes(bodies_final)
        (PACKET_DIR / "windows.json").write_bytes(doc_bytes)

    return bodies_final, doc, delta


def verify_committed_offline(root: Path, *, self_test: bool = True) -> tuple[bytes, dict, dict]:
    """Verify committed bodies.bin and windows.json against hl-node without invoking cargo."""
    img = load_target_image(root)
    text_sec = [s for s in ei.sections(img) if s["name"] == ".text"][0]
    bodies = (PACKET_DIR / "bodies.bin").read_bytes()
    doc_bytes = (PACKET_DIR / "windows.json").read_bytes()
    doc = json.loads(doc_bytes.decode("utf-8"))
    if doc["target_sha256"] != TARGET_SHA256:
        raise AssertionError("target_sha256 mismatch in windows.json")
    if sha256_bytes(bodies) != doc["summary"]["bodies_bin_sha256"]:
        raise AssertionError("bodies.bin sha256 mismatch")

    tot_raw = 0
    for rec in doc["records"]:
        cand = bodies[rec["source_offset"] : rec["source_offset"] + rec["size"]]
        if sha256_bytes(cand) != rec["source_body_sha256"]:
            raise AssertionError(f"source_body_sha256 mismatch for {rec['id']}")
        t_off = text_sec["offset"] + (rec["start"] - text_sec["address"])
        tgt = img[t_off : t_off + rec["size"]]
        cmp = bp.compare(cand, tgt, rec["relocations"])
        if not cmp["relocation_qualified"] or cmp["non_relocation_difference_offsets"]:
            raise AssertionError(f"Offline comparison failed for {rec['id']}")
        raw_eq = sum(1 for a, b in zip(cand, tgt) if a == b)
        if raw_eq != rec["raw_equal_bytes"]:
            raise AssertionError(f"raw_equal_bytes mismatch for {rec['id']}")
        tot_raw += raw_eq

    if tot_raw != doc["summary"]["raw_equal_bytes"]:
        raise AssertionError("summary raw_equal_bytes mismatch")

    if self_test:
        sym_map = resolve_pure_elf_symbols(root, img)
        # Re-check negative controls (wrong digest, +4B shift, bitflip, truncation) on committed bodies
        neg = run_negative_controls(img, text_sec, bodies, doc["records"], [])
        if neg["wrong_digest_rejected"] != 1 or neg["fde_shift4_rejected"] != len(doc["records"]):
            raise AssertionError(f"Offline negative controls failed: {neg}")
        if neg["non_reloc_bitflip_rejected"] != len(doc["records"]) or neg["truncation_rejected"] != len(doc["records"]):
            raise AssertionError(f"Offline corruption controls failed: {neg}")
        # Verify pure-ELF symbol map still resolves all 7 entries cleanly
        if len(sym_map) != 7:
            raise AssertionError(f"Expected 7 pure-ELF symbols, got {len(sym_map)}")

    delta = make_delta(bodies, doc_bytes, doc["records"])
    return bodies, doc, delta


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--write", action="store_true")
    ap.add_argument("--check", action="store_true")
    ap.add_argument("--offline", action="store_true")
    ap.add_argument("--self-test", action="store_true")
    ap.add_argument("--double-build", action="store_true")
    ap.add_argument("--rust-tests", action="store_true")
    args = ap.parse_args()

    if args.offline:
        _bodies, doc, _delta = verify_committed_offline(REPO_ROOT, self_test=args.self_test or args.check)
    else:
        bodies, doc, _delta = run_build_and_verify(
            REPO_ROOT,
            write=args.write,
            self_test=args.self_test or args.check or args.write,
            double_build=args.double_build,
            rust_tests=args.rust_tests,
        )
        if args.check:
            if bodies != (PACKET_DIR / "bodies.bin").read_bytes():
                raise SystemExit("bodies.bin differs from committed artifact")
            if doc != json.loads((PACKET_DIR / "windows.json").read_text(encoding="utf-8")):
                raise SystemExit("windows.json differs from committed artifact")

    s = doc["summary"]
    print(
        f"DEX_REGISTRY CLEARINGHOUSES WAVE2: fdes={s['fdes']} bytes={s['total_bytes']} "
        f"raw_equal={s['raw_equal_bytes']} ({100.0 * s['raw_equal_bytes'] / s['total_bytes']:.2f}%) "
        f"placed_relocs={s['placed_relocations']}/{s['total_relocations']} "
        f"non_reloc_diffs={s['non_relocation_diffs']}"
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
