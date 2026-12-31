#!/usr/bin/env python3
"""RE-006 #3915: clean-room reconstruction & zero-peeking verification of
node #115 orderbook FDE 0x242cd80..0x242ce68 (232 B, drop_in_place::<Decision>)."""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import shutil
import struct
import subprocess
import sys
import tempfile
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.path.insert(0, str(ROOT / "tools"))

import byte_progress  # noqa: E402
from fde_extents import eh_frame_records  # noqa: E402

TARGET_REL = "artifacts/node/115/hl-node"
TARGET_SHA256 = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
FDE_START = 0x242CD80
FDE_END = 0x242CE68
FDE_SIZE = FDE_END - FDE_START  # 232
CALLER_FDE_START = 0x23F0A80
CALLER_FDE_END = 0x23F5453
CALLER_SITE = 0x23F51D8
SDALLOCX_WINDOW_ID = "node115-native-w3-tls-0320"
SDALLOCX_VA = 0x635DE30

# ELF x86-64 relocation types
R_X86_64_RELATIVE = 8
R_X86_64_GOTPCREL_TYPES = {9, 41, 42}  # GOTPCREL, GOTPCRELX, REX_GOTPCRELX


def _strict_object_pairs_222_0134(pairs):
    obj = {}
    for key, value in pairs:
        if key in obj:
            raise ValueError(f"duplicate JSON key in records.json: {key}")
        obj[key] = value
    return obj


def sha256_hex(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def require(cond: bool, msg: str) -> None:
    if not cond:
        raise ValueError(msg)


def parse_elf_sections(data: bytes) -> list[dict]:
    require(data[:4] == b"\x7fELF" and data[4] == 2 and data[5] == 1, "not ELF64 LE")
    (e_shoff,) = struct.unpack_from("<Q", data, 40)
    e_shentsize, e_shnum, e_shstrndx = struct.unpack_from("<HHH", data, 58)
    raw_secs = [
        struct.unpack_from("<IIQQQQIIQQ", data, e_shoff + i * e_shentsize)
        for i in range(e_shnum)
    ]
    shstr_off = raw_secs[e_shstrndx][4]
    out = []
    for idx, (
        sh_name, sh_type, sh_flags, sh_addr, sh_off, sh_size,
        sh_link, sh_info, sh_align, sh_entsize,
    ) in enumerate(raw_secs):
        end = data.index(b"\0", shstr_off + sh_name)
        out.append({
            "index": idx,
            "name": data[shstr_off + sh_name : end].decode("utf-8", "replace"),
            "type": sh_type,
            "flags": sh_flags,
            "addr": sh_addr,
            "offset": sh_off,
            "size": sh_size,
            "link": sh_link,
            "info": sh_info,
            "entsize": sh_entsize,
        })
    return out


def read_text_slice(raw: bytes, secs: list[dict], start_va: int, end_va: int) -> bytes:
    text = next(s for s in secs if s["name"] == ".text")
    rel = start_va - text["addr"]
    require(0 <= rel and rel + (end_va - start_va) <= text["size"], "VA out of .text")
    off = text["offset"] + rel
    return raw[off : off + (end_va - start_va)]


def resolve_got_slot_zero_peeking(raw: bytes, secs: list[dict], target_fn_va: int) -> int:
    """Resolve the unique .got slot whose .rela.dyn R_X86_64_RELATIVE points to target_fn_va.

    Does not inspect target .text bytes.
    """
    got = next(s for s in secs if s["name"] == ".got")
    rela_dyn = next(s for s in secs if s["name"] == ".rela.dyn")
    got_lo, got_hi = got["addr"], got["addr"] + got["size"]
    hits = []
    for pos in range(rela_dyn["offset"], rela_dyn["offset"] + rela_dyn["size"], rela_dyn["entsize"]):
        r_offset, r_info, r_addend = struct.unpack_from("<QQq", raw, pos)
        r_type = r_info & 0xFFFFFFFF
        if r_type == R_X86_64_RELATIVE and r_addend == target_fn_va and got_lo <= r_offset < got_hi:
            hits.append(r_offset)
    require(len(hits) == 1, f"expected unique .got slot for {target_fn_va:#x}, found {hits}")
    return hits[0]


def verify_caller_site(raw: bytes, secs: list[dict]) -> dict:
    """Verify 0x23f51d8 inside FDE 0x23f0a80..0x23f5453 is `lea rdi,[rsp+0x940]; call 0x242cd80`."""
    lea_bytes = read_text_slice(raw, secs, CALLER_SITE - 8, CALLER_SITE)
    call_bytes = read_text_slice(raw, secs, CALLER_SITE, CALLER_SITE + 5)
    require(lea_bytes == bytes.fromhex("488dbc2440090000"), f"unexpected lea at {CALLER_SITE-8:#x}: {lea_bytes.hex()}")
    require(call_bytes[0] == 0xE8, f"expected E8 call at {CALLER_SITE:#x}")
    (disp,) = struct.unpack_from("<i", call_bytes, 1)
    dst = CALLER_SITE + 5 + disp
    require(dst == FDE_START, f"call at {CALLER_SITE:#x} targets {dst:#x}, expected {FDE_START:#x}")
    return {
        "caller_fde_start": hex(CALLER_FDE_START),
        "caller_fde_end": hex(CALLER_FDE_END),
        "call_site": hex(CALLER_SITE),
        "lea_hex": lea_bytes.hex(),
        "call_hex": call_bytes.hex(),
        "callee": hex(dst),
    }


def extract_unplaced_from_objs(obj_dir: Path) -> tuple[str, bytes, list[dict]]:
    """Find the unplaced post-LTO STT_FUNC section and SHT_RELA relocs for drop_in_place::<Decision>."""
    candidates = []
    for obj in sorted(obj_dir.glob("*.rcgu.o")):
        if ".no-opt." in obj.name:
            continue
        data = obj.read_bytes()
        if data[:4] != b"\x7fELF":
            continue
        secs = parse_elf_sections(data)
        symtab = next((s for s in secs if s["type"] == 2), None)
        if symtab is None:
            continue
        strtab = secs[symtab["link"]]
        syms = []
        for idx, pos in enumerate(range(symtab["offset"], symtab["offset"] + symtab["size"], symtab["entsize"])):
            st_name, st_info, st_other, st_shndx, st_val, st_size = struct.unpack_from("<IBBHQQ", data, pos)
            end = data.index(b"\0", strtab["offset"] + st_name)
            name = data[strtab["offset"] + st_name : end].decode("utf-8", "replace")
            syms.append((idx, name, st_info & 0xF, st_shndx, st_val, st_size))

        for _, name, st_type, st_shndx, st_val, st_size in syms:
            if (
                st_type == 2
                and "drop_in_place" in name
                and "Decision" in name
                and "Box" not in name
                and "Option" not in name
                and ".llvm." not in name
                and st_shndx < len(secs)
            ):
                sec = secs[st_shndx]
                body = data[sec["offset"] + st_val : sec["offset"] + st_val + st_size]
                # Collect SHT_RELA entries targeting this section
                relocs = []
                for rs in secs:
                    if rs["type"] == 4 and rs["info"] == st_shndx:
                        for rpos in range(rs["offset"], rs["offset"] + rs["size"], rs["entsize"]):
                            r_off, r_info, r_addend = struct.unpack_from("<QQq", data, rpos)
                            r_sym = r_info >> 32
                            r_type = r_info & 0xFFFFFFFF
                            if st_val <= r_off < st_val + st_size:
                                relocs.append({
                                    "offset": r_off - st_val,
                                    "kind": r_type,
                                    "width": 4,
                                    "addend": r_addend,
                                    "symbol": syms[r_sym][1],
                                })
                relocs.sort(key=lambda r: r["offset"])
                candidates.append((name, body, relocs))
    require(len(candidates) == 1, f"expected 1 drop_in_place::<Decision> symbol, found {len(candidates)}: {[c[0] for c in candidates]}")
    return candidates[0]


def build_once(extra_rustflags: str = "") -> tuple[str, bytes, list[dict], str]:
    with tempfile.TemporaryDirectory(prefix="re006_242cd80_") as td:
        td_path = Path(td)
        target_dir = td_path / "target"
        cargo_home = td_path / "cargo_home"
        cargo_home.mkdir()
        env = os.environ.copy()
        env["CARGO_TARGET_DIR"] = str(target_dir)
        env["CARGO_HOME"] = str(cargo_home)
        env["CARGO_INCREMENTAL"] = "0"
        rf = "-C save-temps"
        if extra_rustflags:
            rf = f"{rf} {extra_rustflags}"
        env["RUSTFLAGS"] = rf
        rustc_ver = subprocess.check_output(["rustc", "+1.95.0", "--version"], text=True).strip()
        cmd = [
            "cargo", "+1.95.0", "build", "--release", "--offline", "--locked",
            "--manifest-path", str(HERE / "Cargo.toml"),
        ]
        res = subprocess.run(cmd, env=env, capture_output=True, text=True)
        require(res.returncode == 0, f"cargo build failed:\n{res.stderr}")
        sym, body, relocs = extract_unplaced_from_objs(target_dir / "release" / "deps")
        return sym, body, relocs, rustc_ver


def place_relocations(unplaced: bytes, relocs: list[dict], got_slot_va: int) -> tuple[bytes, list[dict]]:
    buf = bytearray(unplaced)
    enriched = []
    for rel in relocs:
        require(rel["symbol"] == "_rjem_sdallocx", f"unexpected reloc symbol {rel['symbol']!r}")
        require(rel["kind"] in R_X86_64_GOTPCREL_TYPES, f"unexpected reloc kind {rel['kind']}")
        require(rel["width"] == 4, f"unexpected reloc width {rel['width']}")
        off = rel["offset"]
        require(buf[off : off + 4] == b"\x00\x00\x00\x00", f"non-zero unplaced field at +{off:#x}")
        disp = got_slot_va - (FDE_START + off) + rel["addend"]
        buf[off : off + 4] = struct.pack("<i", disp)
        enriched.append({
            "offset": off,
            "kind": rel["kind"],
            "width": 4,
            "addend": rel["addend"],
            "role": "_rjem_sdallocx",
            "symbol": "_rjem_sdallocx",
            "placed": True,
            "placed_target": hex(got_slot_va),
            "resolution": f"unique .got slot -> {SDALLOCX_WINDOW_ID} ({SDALLOCX_VA:#x})",
        })
    return bytes(buf), enriched


def check_comparison(unplaced: bytes, placed: bytes, target: bytes, relocs: list[dict]) -> dict:
    require(len(unplaced) == len(target) == FDE_SIZE, f"length mismatch: {len(unplaced)} vs {len(target)}")
    require(len(placed) == FDE_SIZE, f"placed length mismatch: {len(placed)}")
    # Unplaced check via byte_progress.compare
    unplaced_cmp = byte_progress.compare(target, unplaced, relocs)
    require(unplaced_cmp["relocation_qualified"], "unplaced body failed relocation_qualified")
    require(
        unplaced_cmp["equal_non_relocation_bytes"] == unplaced_cmp["non_relocation_bytes"],
        f"non-reloc mismatch: {unplaced_cmp}",
    )
    # Placed check via byte_progress.compare (0 surviving relocations -> 100% raw-equal!)
    placed_cmp = byte_progress.compare(target, placed, [])
    require(placed_cmp["raw_equal"], f"placed body is not 100% raw-equal: {placed_cmp}")
    require(placed == target, "placed.bin != target FDE bytes")
    return {
        "unplaced_raw_equal_bytes": unplaced_cmp["raw_equal_bytes"],
        "placed_raw_equal_bytes": placed_cmp["raw_equal_bytes"],
        "non_reloc_bytes": unplaced_cmp["non_relocation_bytes"],
        "equal_non_reloc_bytes": unplaced_cmp["equal_non_relocation_bytes"],
        "non_reloc_diffs": unplaced_cmp["non_relocation_bytes"] - unplaced_cmp["equal_non_relocation_bytes"],
    }


def run_negative_controls(
    unplaced: bytes,
    placed: bytes,
    target: bytes,
    relocs: list[dict],
    got_slot_va: int,
    raw: bytes,
    secs: list[dict],
) -> list[str]:
    rejected = []

    def must_fail(name: str, fn) -> None:
        try:
            fn()
        except Exception as exc:
            rejected.append(f"{name}: {exc}")
        else:
            raise AssertionError(f"negative control {name!r} unexpectedly succeeded!")

    # 1. Flip an opcode byte in unplaced body
    bad = bytearray(unplaced)
    bad[0] ^= 0xFF
    must_fail("flip_opcode_byte", lambda: check_comparison(bytes(bad), placed, target, relocs))

    # 2. Flip a displacement byte in placed body
    bad2 = bytearray(placed)
    bad2[0x33] ^= 0x01
    must_fail("flip_placed_reloc_byte", lambda: check_comparison(unplaced, bytes(bad2), target, relocs))

    # 3. Flip a target byte outside relocations
    bad_tgt = bytearray(target)
    bad_tgt[0x10] ^= 0x01
    must_fail("flip_target_byte", lambda: check_comparison(unplaced, placed, bytes(bad_tgt), relocs))

    # 4. Truncate unplaced body
    must_fail("truncate_body", lambda: check_comparison(unplaced[:-1], placed, target, relocs))

    # 5. Pad unplaced body
    must_fail("pad_body", lambda: check_comparison(unplaced + b"\x90", placed, target, relocs))

    # 6. Drop one relocation from table
    must_fail("missing_relocation", lambda: check_comparison(unplaced, placed, target, relocs[:-1]))

    # 7. Shift one relocation offset by +1
    shifted = [dict(r) for r in relocs]
    shifted[0]["offset"] += 1
    must_fail("shifted_relocation", lambda: check_comparison(unplaced, placed, target, shifted))

    # 8. Place with wrong GOT slot (+8)
    wrong_placed, _ = place_relocations(unplaced, relocs, got_slot_va + 8)
    must_fail("wrong_got_slot", lambda: check_comparison(unplaced, wrong_placed, target, relocs))

    # 9. Non-zero bytes inside unplaced relocation slot
    dirty = bytearray(unplaced)
    dirty[relocs[0]["offset"]] = 0xAA
    must_fail("dirty_unplaced_slot", lambda: place_relocations(bytes(dirty), relocs, got_slot_va))

    # 10. Wrong relocation symbol
    bad_sym = [dict(r) for r in relocs]
    bad_sym[0]["symbol"] = "_rjem_malloc"
    must_fail("wrong_reloc_symbol", lambda: place_relocations(unplaced, bad_sym, got_slot_va))

    # 11. Corrupt caller site instruction
    text = next(s for s in secs if s["name"] == ".text")
    bad_raw = bytearray(raw)
    bad_raw[text["offset"] + (CALLER_SITE - text["addr"]) + 1] ^= 0x01
    must_fail("corrupt_caller_site", lambda: verify_caller_site(bytes(bad_raw), secs))

    return rejected


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--rebuild", action="store_true", help="Run fresh double-build + source control + cargo test")
    parser.add_argument("--write", action="store_true", help="Write bodies.bin, placed.bin, records.json (implies --rebuild)")
    args = parser.parse_args()
    if args.write:
        args.rebuild = True

    target_path = ROOT / TARGET_REL
    raw = target_path.read_bytes()
    require(sha256_hex(raw) == TARGET_SHA256, "node #115 SHA-256 mismatch")

    secs = parse_elf_sections(raw)
    _, fdes = eh_frame_records(raw)
    fde = next((r for r in fdes if r["start"] == FDE_START), None)
    require(fde is not None, f"FDE {FDE_START:#x} not found in .eh_frame")
    require(fde["end"] == FDE_END and fde["lsda"] is None, f"unexpected FDE: {fde}")
    caller_fde = next((r for r in fdes if r["start"] == CALLER_FDE_START), None)
    require(caller_fde is not None and caller_fde["end"] == CALLER_FDE_END, f"unexpected caller FDE: {caller_fde}")

    target_body = read_text_slice(raw, secs, FDE_START, FDE_END)
    caller_info = verify_caller_site(raw, secs)

    # Zero-peeking GOT resolution via byte_progress registry + .rela.dyn
    reg = byte_progress.load_registry(ROOT)
    sd_win = next((w for w in reg["windows"] if w["id"] == SDALLOCX_WINDOW_ID), None)
    require(sd_win is not None and sd_win["start"] == SDALLOCX_VA, f"missing registered window {SDALLOCX_WINDOW_ID}")
    got_slot_va = resolve_got_slot_zero_peeking(raw, secs, sd_win["start"])

    source_control_msg = None
    if args.rebuild:
        sym1, body1, rels1, rustc_ver = build_once()
        sym2, body2, rels2, _ = build_once()
        require(sym1 == sym2 and body1 == body2 and rels1 == rels2, "non-deterministic double-build")
        unplaced = body1
        placed, enriched = place_relocations(unplaced, rels1, got_slot_va)
        stats = check_comparison(unplaced, placed, target_body, enriched)

        # Source negative control: narrow Leg (0x120 B instead of 0x128 B) must fail to match #115
        _, ctl_body, ctl_rels, _ = build_once("--cfg ctl_narrow_leg")
        ctl_placed, ctl_enriched = place_relocations(ctl_body, ctl_rels, got_slot_va)
        require(ctl_placed != target_body, "source negative control ctl_narrow_leg unexpectedly matched!")
        ctl_diffs = sum(a != b for a, b in zip(ctl_placed, target_body)) + abs(len(ctl_placed) - len(target_body))
        source_control_msg = (
            f"ctl_narrow_leg rejected: len={len(ctl_body)} B vs {FDE_SIZE} B, "
            f"placed byte diffs={ctl_diffs}"
        )

        # Run crate unit tests offline
        with tempfile.TemporaryDirectory(prefix="re006_242cd80_test_") as td:
            env = os.environ.copy()
            env["CARGO_TARGET_DIR"] = str(Path(td) / "target")
            env["CARGO_HOME"] = str(Path(td) / "cargo_home")
            Path(env["CARGO_HOME"]).mkdir()
            tres = subprocess.run(
                ["cargo", "+1.95.0", "test", "--offline", "--locked", "--manifest-path", str(HERE / "Cargo.toml")],
                env=env, capture_output=True, text=True,
            )
            require(tres.returncode == 0, f"cargo test failed:\n{tres.stdout}\n{tres.stderr}")
    else:
        records_doc = json.loads((HERE / "records.json").read_text(), object_pairs_hook=_strict_object_pairs_222_0134)
        unplaced = (HERE / "bodies.bin").read_bytes()
        placed_disk = (HERE / "placed.bin").read_bytes()
        raw_rels = [
            {"offset": r["offset"], "kind": r["kind"], "width": r["width"], "addend": r["addend"], "symbol": r["symbol"]}
            for r in records_doc["window"]["relocations"]
        ]
        placed, enriched = place_relocations(unplaced, raw_rels, got_slot_va)
        require(placed == placed_disk, "re-placed bytes differ from committed placed.bin")
        stats = check_comparison(unplaced, placed, target_body, enriched)
        sym1 = records_doc["window"]["compiled_symbol"]
        rustc_ver = records_doc["toolchain"]["rustc"]
        source_control_msg = records_doc["negative_controls"]["source_control"]

    rejected = run_negative_controls(unplaced, placed, target_body, enriched, got_slot_va, raw, secs)

    doc = {
        "schema_version": 1,
        "work_item": "RE-006-i3915-decision-drop-242cd80",
        "issue": "#3915",
        "component": "orderbook",
        "target": {
            "path": TARGET_REL,
            "sha256": TARGET_SHA256,
        },
        "toolchain": {
            "rustc": rustc_ver,
            "edition": "2021",
            "profile": "release (opt-level=3, lto=thin, codegen-units=16, overflow-checks=true)",
            "allocator": "tikv-jemallocator =0.6.0",
        },
        "window": {
            "id": "node115-fp-orderbook-decision-drop-242cd80",
            "start": FDE_START,
            "end": FDE_END,
            "size": FDE_SIZE,
            "compiled_symbol": sym1,
            "source_body_sha256": sha256_hex(unplaced),
            "placed_body_sha256": sha256_hex(placed),
            "target_body_sha256": sha256_hex(target_body),
            "unplaced_raw_equal_bytes": stats["unplaced_raw_equal_bytes"],
            "placed_raw_equal_bytes": stats["placed_raw_equal_bytes"],
            "non_reloc_diffs": stats["non_reloc_diffs"],
            "relocations_total": len(enriched),
            "relocations_placed": len(enriched),
            "relocations_unplaced": 0,
            "fde_offset": fde["fde"],
            "lsda_va": fde["lsda"],
            "relocations": enriched,
            "surviving_relocations": [],
        },
        "caller": caller_info,
        "negative_controls": {
            "source_control": source_control_msg,
            "mutation_controls_rejected": len(rejected),
            "details": rejected,
        },
    }

    if args.write:
        (HERE / "bodies.bin").write_bytes(unplaced)
        (HERE / "placed.bin").write_bytes(placed)
        (HERE / "records.json").write_text(json.dumps(doc, indent=2) + "\n")
    elif not args.rebuild:
        committed = json.loads((HERE / "records.json").read_text())
        require(committed["window"]["source_body_sha256"] == sha256_hex(unplaced), "records.json source_body_sha256 mismatch")
        require(committed["window"]["placed_body_sha256"] == sha256_hex(placed), "records.json placed_body_sha256 mismatch")
        require(committed["window"]["target_body_sha256"] == sha256_hex(target_body), "records.json target_body_sha256 mismatch")

    print(
        f"PASS {doc['window']['id']} [{FDE_START:#x},{FDE_END:#x}) {FDE_SIZE} B: "
        f"unplaced {stats['unplaced_raw_equal_bytes']}/{FDE_SIZE} B (0 non-reloc diffs), "
        f"placed {stats['placed_raw_equal_bytes']}/{FDE_SIZE} B (100.00% raw-equal, "
        f"{len(enriched)}/{len(enriched)} zero-peeking relocs), "
        f"caller {CALLER_SITE:#x} OK, {len(rejected)} mutation controls rejected"
        + (f", {source_control_msg}" if source_control_msg else "")
    )


if __name__ == "__main__":
    main()
