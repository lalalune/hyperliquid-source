#!/usr/bin/env python3
"""RE-007 #3916: clean-room reconstruction & zero-peeking verification of
node #115 risk FDE 0x54400d0..0x5440244 (372 B, L1Iter::find_map)."""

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

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.path.insert(0, str(ROOT / "tools"))

import byte_progress  # noqa: E402
from fde_extents import eh_frame_records  # noqa: E402

TARGET_REL = "artifacts/node/115/hl-node"
TARGET_SHA256 = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
FDE_START = 0x54400D0
FDE_END = 0x5440244
FDE_SIZE = FDE_END - FDE_START  # 372
CALLER_FDE_START = 0x5B87D90
CALLER_FDE_END = 0x5B88156
CALLER_SITES = (0x5B87DB3, 0x5B88003)

POS_ROW_WINDOW_ID = "node115-info-api-i3921-514d080"
POS_ROW_VA = 0x514D080
BTREE_NEXT_WINDOW_ID = "node115-w20-sysroot-mono-513ffe0"
BTREE_NEXT_VA = 0x513FFE0

# ELF x86-64 relocation types
R_X86_64_PLT32 = 4
R_X86_64_GLOB_DAT = 6
R_X86_64_GOTPCREL_TYPES = {9, 41, 42}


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


def resolve_glob_dat_zero_peeking(raw: bytes, secs: list[dict], sym_name: str) -> int:
    """Resolve the unique .got slot whose .rela.dyn R_X86_64_GLOB_DAT binds sym_name.

    Does not inspect target .text bytes.
    """
    rela_dyn = next(s for s in secs if s["name"] == ".rela.dyn")
    dynsym = secs[rela_dyn["link"]]
    dynstr = secs[dynsym["link"]]
    hits = []
    for pos in range(rela_dyn["offset"], rela_dyn["offset"] + rela_dyn["size"], rela_dyn["entsize"]):
        r_offset, r_info, _r_addend = struct.unpack_from("<QQq", raw, pos)
        r_type = r_info & 0xFFFFFFFF
        r_sym = r_info >> 32
        if r_type != R_X86_64_GLOB_DAT:
            continue
        sym_pos = dynsym["offset"] + r_sym * dynsym["entsize"]
        (st_name,) = struct.unpack_from("<I", raw, sym_pos)
        end = raw.index(b"\0", dynstr["offset"] + st_name)
        name = raw[dynstr["offset"] + st_name : end].decode("utf-8", "replace")
        if name == sym_name:
            hits.append(r_offset)
    require(len(hits) == 1, f"expected unique GLOB_DAT slot for {sym_name!r}, found {hits}")
    return hits[0]


def verify_caller_sites(raw: bytes, secs: list[dict]) -> dict:
    verified = []
    for site in CALLER_SITES:
        call_bytes = read_text_slice(raw, secs, site, site + 5)
        require(call_bytes[0] == 0xE8, f"expected E8 call at {site:#x}")
        (disp,) = struct.unpack_from("<i", call_bytes, 1)
        dst = site + 5 + disp
        require(dst == FDE_START, f"call at {site:#x} targets {dst:#x}, expected {FDE_START:#x}")
        verified.append({"site": hex(site), "call_hex": call_bytes.hex(), "callee": hex(dst)})
    return {
        "caller_fde_start": hex(CALLER_FDE_START),
        "caller_fde_end": hex(CALLER_FDE_END),
        "sites": verified,
    }


def extract_unplaced_from_objs(obj_dir: Path) -> tuple[str, bytes, list[dict]]:
    """Find the unplaced post-LTO STT_FUNC section and SHT_RELA relocs for Iterator::find_map."""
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
                and "8find_map" in name
                and "core4iter6traits8iterator8Iterator" in name
                and st_shndx < len(secs)
            ):
                sec = secs[st_shndx]
                body = data[sec["offset"] + st_val : sec["offset"] + st_val + st_size]
                relocs = []
                for rs in secs:
                    if rs["type"] == 4 and rs["info"] == st_shndx:
                        for rpos in range(rs["offset"], rs["offset"] + rs["size"], rs["entsize"]):
                            r_off, r_info, r_addend = struct.unpack_from("<QQq", data, rpos)
                            r_sym = r_info >> 32
                            r_type = r_info & 0xFFFFFFFF
                            if st_val <= r_off < st_val + st_size:
                                _, rsym_name, rsym_type, rsym_shndx, _, _ = syms[r_sym]
                                if not rsym_name and rsym_type == 3 and rsym_shndx < len(secs):
                                    rsym_name = secs[rsym_shndx]["name"].removeprefix(".text.")
                                relocs.append({
                                    "offset": r_off - st_val,
                                    "kind": r_type,
                                    "width": 4,
                                    "addend": r_addend,
                                    "symbol": rsym_name,
                                })
                relocs.sort(key=lambda r: r["offset"])
                candidates.append((name, body, relocs))
    require(len(candidates) == 1, f"expected 1 Iterator::find_map symbol, found {len(candidates)}: {[c[0] for c in candidates]}")
    return candidates[0]


def build_once(extra_rustflags: str = "") -> tuple[str, bytes, list[dict], str]:
    with tempfile.TemporaryDirectory(prefix="re007_54400d0_") as td:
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


def classify_and_place(
    unplaced: bytes,
    relocs: list[dict],
    pos_row_va: int,
    btree_next_va: int,
    memcpy_got_va: int,
) -> tuple[bytes, list[dict]]:
    buf = bytearray(unplaced)
    enriched = []
    for rel in relocs:
        sym = rel["symbol"]
        kind = rel["kind"]
        off = rel["offset"]
        require(rel["width"] == 4, f"unexpected reloc width {rel['width']}")
        require(buf[off : off + 4] == b"\x00\x00\x00\x00", f"non-zero unplaced field at +{off:#x}")
        if "position_row" in sym and kind == R_X86_64_PLT32:
            target_va = pos_row_va
            role = "position_row"
            resolution = f"registered window {POS_ROW_WINDOW_ID} ({pos_row_va:#x})"
        elif "btree" in sym and "4next" in sym and kind == R_X86_64_PLT32:
            target_va = btree_next_va
            role = "btree_map::Iter::next"
            resolution = f"registered window {BTREE_NEXT_WINDOW_ID} ({btree_next_va:#x})"
        elif sym == "memcpy" and kind in R_X86_64_GOTPCREL_TYPES:
            target_va = memcpy_got_va
            role = "memcpy@GLOB_DAT"
            resolution = f"unique .rela.dyn GLOB_DAT slot ({memcpy_got_va:#x})"
        else:
            raise ValueError(f"unexpected relocation: {rel}")

        disp = target_va - (FDE_START + off) + rel["addend"]
        buf[off : off + 4] = struct.pack("<i", disp)
        enriched.append({
            "offset": off,
            "kind": kind,
            "width": 4,
            "addend": rel["addend"],
            "role": role,
            "symbol": sym,
            "placed": True,
            "placed_target": hex(target_va),
            "resolution": resolution,
        })
    require(len(enriched) == 3, f"expected 3 relocations, got {len(enriched)}")
    return bytes(buf), enriched


def check_comparison(unplaced: bytes, placed: bytes, target: bytes, relocs: list[dict]) -> dict:
    require(len(unplaced) == len(target) == FDE_SIZE, f"length mismatch: {len(unplaced)} vs {len(target)}")
    require(len(placed) == FDE_SIZE, f"placed length mismatch: {len(placed)}")
    unplaced_cmp = byte_progress.compare(target, unplaced, relocs)
    require(unplaced_cmp["relocation_qualified"], "unplaced body failed relocation_qualified")
    require(
        unplaced_cmp["equal_non_relocation_bytes"] == unplaced_cmp["non_relocation_bytes"],
        f"non-reloc mismatch: {unplaced_cmp}",
    )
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
    pos_row_va: int,
    btree_next_va: int,
    memcpy_got_va: int,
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

    bad = bytearray(unplaced)
    bad[0] ^= 0xFF
    must_fail("flip_opcode_byte", lambda: check_comparison(bytes(bad), placed, target, relocs))

    bad2 = bytearray(placed)
    bad2[0x70] ^= 0x01
    must_fail("flip_placed_reloc_byte", lambda: check_comparison(unplaced, bytes(bad2), target, relocs))

    bad_tgt = bytearray(target)
    bad_tgt[0x10] ^= 0x01
    must_fail("flip_target_byte", lambda: check_comparison(unplaced, placed, bytes(bad_tgt), relocs))

    must_fail("truncate_body", lambda: check_comparison(unplaced[:-1], placed, target, relocs))
    must_fail("pad_body", lambda: check_comparison(unplaced + b"\x90", placed, target, relocs))
    must_fail("missing_relocation", lambda: check_comparison(unplaced, placed, target, relocs[:-1]))

    shifted = [dict(r) for r in relocs]
    shifted[0]["offset"] += 1
    must_fail("shifted_relocation", lambda: check_comparison(unplaced, placed, target, shifted))

    wrong_placed, _ = classify_and_place(unplaced, relocs, pos_row_va + 4, btree_next_va, memcpy_got_va)
    must_fail("wrong_callee_va", lambda: check_comparison(unplaced, wrong_placed, target, relocs))

    wrong_got, _ = classify_and_place(unplaced, relocs, pos_row_va, btree_next_va, memcpy_got_va + 8)
    must_fail("wrong_memcpy_got", lambda: check_comparison(unplaced, wrong_got, target, relocs))

    dirty = bytearray(unplaced)
    dirty[relocs[0]["offset"]] = 0xAA
    must_fail("dirty_unplaced_slot", lambda: classify_and_place(bytes(dirty), relocs, pos_row_va, btree_next_va, memcpy_got_va))

    bad_sym = [dict(r) for r in relocs]
    bad_sym[2]["symbol"] = "memmove"
    must_fail("wrong_reloc_symbol", lambda: classify_and_place(unplaced, bad_sym, pos_row_va, btree_next_va, memcpy_got_va))

    text = next(s for s in secs if s["name"] == ".text")
    bad_raw = bytearray(raw)
    bad_raw[text["offset"] + (CALLER_SITES[0] - text["addr"]) + 1] ^= 0x01
    must_fail("corrupt_caller_site", lambda: verify_caller_sites(bytes(bad_raw), secs))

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
    require(fde is not None and fde["end"] == FDE_END and fde["lsda"] is None, f"unexpected FDE: {fde}")
    caller_fde = next((r for r in fdes if r["start"] == CALLER_FDE_START), None)
    require(caller_fde is not None and caller_fde["end"] == CALLER_FDE_END, f"unexpected caller FDE: {caller_fde}")

    target_body = read_text_slice(raw, secs, FDE_START, FDE_END)
    caller_info = verify_caller_sites(raw, secs)

    # Zero-peeking resolution via byte_progress registry + .rela.dyn GLOB_DAT
    reg = byte_progress.load_registry(ROOT)
    pos_win = next((w for w in reg["windows"] if w["id"] == POS_ROW_WINDOW_ID), None)
    bt_win = next((w for w in reg["windows"] if w["id"] == BTREE_NEXT_WINDOW_ID), None)
    require(pos_win is not None and pos_win["start"] == POS_ROW_VA, f"missing {POS_ROW_WINDOW_ID}")
    require(bt_win is not None and bt_win["start"] == BTREE_NEXT_VA, f"missing {BTREE_NEXT_WINDOW_ID}")
    memcpy_got_va = resolve_glob_dat_zero_peeking(raw, secs, "memcpy")

    source_control_msg = None
    if args.rebuild:
        sym1, body1, rels1, rustc_ver = build_once()
        sym2, body2, rels2, _ = build_once()
        require(sym1 == sym2 and body1 == body2 and rels1 == rels2, "non-deterministic double-build")
        unplaced = body1
        placed, enriched = classify_and_place(unplaced, rels1, pos_win["start"], bt_win["start"], memcpy_got_va)
        stats = check_comparison(unplaced, placed, target_body, enriched)

        # Source negative control: omitting the `pos.szi == 0` skip must diverge from #115
        _, ctl_body, ctl_rels, _ = build_once("--cfg ctl_include_zero_szi")
        ctl_placed, _ = classify_and_place(ctl_body, ctl_rels, pos_win["start"], bt_win["start"], memcpy_got_va)
        require(ctl_placed != target_body, "source negative control ctl_include_zero_szi unexpectedly matched!")
        ctl_diffs = sum(a != b for a, b in zip(ctl_placed, target_body)) + abs(len(ctl_placed) - len(target_body))
        source_control_msg = (
            f"ctl_include_zero_szi rejected: len={len(ctl_body)} B vs {FDE_SIZE} B, "
            f"placed byte diffs={ctl_diffs}"
        )

        # Run crate unit tests offline
        with tempfile.TemporaryDirectory(prefix="re007_54400d0_test_") as td:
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
        placed, enriched = classify_and_place(unplaced, raw_rels, pos_win["start"], bt_win["start"], memcpy_got_va)
        require(placed == placed_disk, "re-placed bytes differ from committed placed.bin")
        stats = check_comparison(unplaced, placed, target_body, enriched)
        sym1 = records_doc["window"]["compiled_symbol"]
        rustc_ver = records_doc["toolchain"]["rustc"]
        source_control_msg = records_doc["negative_controls"]["source_control"]

    rejected = run_negative_controls(
        unplaced, placed, target_body, enriched,
        pos_win["start"], bt_win["start"], memcpy_got_va, raw, secs,
    )

    doc = {
        "schema_version": 1,
        "work_item": "RE-007-i3916-risk-position-find-map-54400d0",
        "issue": "#3916",
        "component": "risk",
        "target": {
            "path": TARGET_REL,
            "sha256": TARGET_SHA256,
        },
        "toolchain": {
            "rustc": rustc_ver,
            "edition": "2021",
            "profile": "release (opt-level=3, lto=thin, codegen-units=16, overflow-checks=true)",
            "external_crates": 0,
        },
        "window": {
            "id": "node115-fp-risk-position-find-map-54400d0",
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
        f"callers {[hex(x) for x in CALLER_SITES]} OK, {len(rejected)} mutation controls rejected"
        + (f", {source_control_msg}" if source_control_msg else "")
    )


if __name__ == "__main__":
    main()
