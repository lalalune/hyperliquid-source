#!/usr/bin/env python3
"""Deterministic clean-room rustc 1.95.0 rebuild, pure-ELF relocation placement, and verifier for RE-010-i3919-exchange-from-iter-and-clone-wave2."""
from __future__ import annotations

import argparse
import hashlib
import json
import os
import struct
import subprocess
import sys
import tempfile
from collections import defaultdict
from pathlib import Path

ROOT = Path(__file__).resolve().parents[3]
PACKET_DIR = Path(__file__).resolve().parent
TARGET_BIN = ROOT / "artifacts/node/115/hl-node"
TARGET_SHA256 = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
FDE_INDEX = ROOT / "work/index/node-115-fde.tsv"

sys.path.insert(0, str(ROOT / "tools"))
import byte_progress  # noqa: E402
from elf_index import sections  # noqa: E402

PACKET_ID = "RE-010-i3919-exchange-from-iter-and-clone-wave2"
COMPONENT = "exchange"
ISSUE = 3919
BUILD_MODE = "bin_thin"
CRATE_UNDERSCORE = "node115_exchange_from_iter_clone_w2"
SOURCE_FILE = "main.rs"
SPECS = [
    {
        "id": "node115-i3919-w2-exchange-2cdc020",
        "symbol_sub": "S54$u20$as$u20$core..clone..Clone$GT$5clone",
        "start": 47038496,
        "size": 272,
        "label": "<S54 as Clone>::clone (exchange #3919, 0x2cdc020)"
    },
    {
        "id": "node115-i3919-w2-exchange-27857a0",
        "symbol_sub": "FromIterator",
        "start": 41441184,
        "size": 280,
        "label": "<Result<Vec<u64>, BigErr> as FromIterator>::from_iter CGU 1 (exchange #3919, 0x27857a0)"
    },
    {
        "id": "node115-i3919-w2-exchange-50f8f90",
        "symbol_sub": "FromIterator",
        "start": 84905872,
        "size": 280,
        "label": "<Result<Vec<u64>, BigErr> as FromIterator>::from_iter CGU 2 (exchange #3919, 0x50f8f90)"
    },
    {
        "id": "node115-i3919-w2-exchange-50fb3c0",
        "symbol_sub": "FromIterator",
        "start": 84915136,
        "size": 280,
        "label": "<Result<Vec<u64>, BigErr> as FromIterator>::from_iter CGU 3 (exchange #3919, 0x50fb3c0)"
    },
    {
        "id": "node115-i3919-w2-exchange-27858c0",
        "symbol_sub": "FromIterator",
        "start": 41441472,
        "size": 326,
        "label": "<Result<Vec<(String, String)>, BigErr> as FromIterator>::from_iter CGU 1 (exchange #3919, 0x27858c0)"
    },
    {
        "id": "node115-i3919-w2-exchange-50f9330",
        "symbol_sub": "FromIterator",
        "start": 84906800,
        "size": 326,
        "label": "<Result<Vec<(String, String)>, BigErr> as FromIterator>::from_iter CGU 2 (exchange #3919, 0x50f9330)"
    },
    {
        "id": "node115-i3919-w2-exchange-50f9cc0",
        "symbol_sub": "FromIterator",
        "start": 84909248,
        "size": 326,
        "label": "<Result<Vec<(String, String)>, BigErr> as FromIterator>::from_iter CGU 3 (exchange #3919, 0x50f9cc0)"
    },
    {
        "id": "node115-i3919-w2-exchange-2784cd0",
        "symbol_sub": "FromIterator",
        "start": 41438416,
        "size": 372,
        "label": "<Result<Vec<Drop56>, BigErr> as FromIterator>::from_iter CGU 1 (exchange #3919, 0x2784cd0)"
    },
    {
        "id": "node115-i3919-w2-exchange-50f91b0",
        "symbol_sub": "FromIterator",
        "start": 84906416,
        "size": 372,
        "label": "<Result<Vec<Drop56>, BigErr> as FromIterator>::from_iter CGU 2 (exchange #3919, 0x50f91b0)"
    }
]

DEP_GOT_WINDOWS = {
    "_rjem_sdallocx": "node115-native-w3-tls-0320",
    "_rjem_malloc": "node115-native-w3-tls-0315",
    "handle_error": "node115-std-141e264",
    "panic_in_cleanup": "node115-std-1680cab",
}


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def parse_elf_tables(raw: bytes, reg: dict) -> tuple[dict, dict[str, int], dict[str, int]]:
    if sha256_bytes(raw) != TARGET_SHA256:
        raise RuntimeError("Target node #115 SHA-256 mismatch")
    secs = {s["name"]: s for s in sections(raw)}

    ds = secs[".dynsym"]
    dstr = secs[".dynstr"]
    dynstr = raw[dstr["offset"] : dstr["offset"] + dstr["size"]]
    dynsym: list[str] = []
    for o in range(ds["offset"], ds["offset"] + ds["size"], 24):
        st_name = struct.unpack_from("<I", raw, o)[0]
        end = dynstr.index(b"\x00", st_name)
        dynsym.append(dynstr[st_name:end].decode("utf-8", "replace"))

    rd = secs[".rela.dyn"]
    got_by_target: dict[int, list[int]] = defaultdict(list)
    got_dynsym: dict[str, int] = {}
    for o in range(rd["offset"], rd["offset"] + rd["size"], 24):
        r_off, r_info, r_add = struct.unpack_from("<QQq", raw, o)
        rt = r_info & 0xFFFFFFFF
        rs = r_info >> 32
        if rt == 8:
            got_by_target[r_add].append(r_off)
        elif rt == 6 and rs < len(dynsym):
            got_dynsym[dynsym[rs]] = r_off

    rp = secs[".rela.plt"]
    plt = secs[".plt"]
    plt_dynsym: dict[str, int] = {}
    for idx, o in enumerate(range(rp["offset"], rp["offset"] + rp["size"], 24)):
        _, r_info, _ = struct.unpack_from("<QQq", raw, o)
        rs = r_info >> 32
        if rs < len(dynsym):
            plt_dynsym[dynsym[rs]] = plt["address"] + 16 * (idx + 1)

    by_id = {w["id"]: w for w in reg["windows"]}
    resolved_got: dict[str, int] = {}
    for key, wid in DEP_GOT_WINDOWS.items():
        w = by_id.get(wid)
        if w is None or w.get("component") == COMPONENT:
            raise RuntimeError(f"Missing non-{COMPONENT} dependency window {wid}")
        slots = got_by_target.get(w["start"], [])
        if len(slots) != 1:
            raise RuntimeError(f"Expected 1 .rela.dyn RELATIVE GOT slot for {wid}, got {slots}")
        resolved_got[key] = slots[0]
    if "memcpy" in got_dynsym:
        resolved_got["memcpy"] = got_dynsym["memcpy"]
    return secs, resolved_got, plt_dynsym


def parse_obj_functions(obj_bytes: bytes) -> dict[str, tuple[bytes, list[dict]]]:
    e_shoff = struct.unpack_from("<Q", obj_bytes, 40)[0]
    e_shentsize, e_shnum, e_shstrndx = struct.unpack_from("<HHH", obj_bytes, 58)
    shstr_off = struct.unpack_from("<Q", obj_bytes, e_shoff + e_shstrndx * e_shentsize + 24)[0]

    shdrs = []
    for i in range(e_shnum):
        o = e_shoff + i * e_shentsize
        sh_name, sh_type, sh_flags, sh_addr, sh_offset, sh_size, sh_link, sh_info, _, sh_entsize = (
            struct.unpack_from("<IIQQQQIIQQ", obj_bytes, o)
        )
        end = obj_bytes.index(b"\x00", shstr_off + sh_name)
        name = obj_bytes[shstr_off + sh_name : end].decode("utf-8", "replace")
        shdrs.append({
            "idx": i, "name": name, "type": sh_type, "offset": sh_offset,
            "size": sh_size, "link": sh_link, "info": sh_info, "entsize": sh_entsize,
        })

    sym_names: list[str] = []
    symtab = next(s for s in shdrs if s["type"] == 2)
    strtab = shdrs[symtab["link"]]
    strbytes = obj_bytes[strtab["offset"] : strtab["offset"] + strtab["size"]]
    for o in range(symtab["offset"], symtab["offset"] + symtab["size"], 24):
        st_name, st_info, _, st_shndx, _, _ = struct.unpack_from("<IBBHQQ", obj_bytes, o)
        if st_name:
            end = strbytes.index(b"\x00", st_name)
            sym_names.append(strbytes[st_name:end].decode("utf-8", "replace"))
        elif (st_info & 0xF) == 3 and st_shndx < len(shdrs):
            sym_names.append(shdrs[st_shndx]["name"])
        else:
            sym_names.append("")

    relas_by_sec: dict[int, list[dict]] = defaultdict(list)
    for s in shdrs:
        if s["type"] == 4:
            target_idx = s["info"]
            for o in range(s["offset"], s["offset"] + s["size"], 24):
                r_off, r_info, r_add = struct.unpack_from("<QQq", obj_bytes, o)
                rt = r_info & 0xFFFFFFFF
                rs = r_info >> 32
                relas_by_sec[target_idx].append({
                    "offset": r_off,
                    "width": 4,
                    "kind": rt,
                    "addend": r_add,
                    "symbol": sym_names[rs] if rs < len(sym_names) else "",
                })

    out: dict[str, tuple[bytes, list[dict]]] = {}
    for s in shdrs:
        if s["name"].startswith(".text.") and s["size"] > 0:
            body = obj_bytes[s["offset"] : s["offset"] + s["size"]]
            rels = sorted(relas_by_sec.get(s["idx"], []), key=lambda r: r["offset"])
            out[s["name"]] = (body, rels)
    return out


def cargo_env(target_dir: Path) -> dict[str, str]:
    env = dict(os.environ)
    if "CARGO_HOME" not in env and Path("/srv/cargo").is_dir():
        env["CARGO_HOME"] = "/srv/cargo"
    env["CARGO_TARGET_DIR"] = str(target_dir)
    return env


def build_once(tmp_dir: Path) -> dict[str, tuple[bytes, list[dict]]]:
    tdir = tmp_dir / "target"
    env = cargo_env(tdir)
    if BUILD_MODE == "lib":
        cmd = [
            "cargo", "+1.95.0", "rustc", "--release", "--offline", "--locked",
            "--manifest-path", str(PACKET_DIR / "Cargo.toml"),
            "--lib", "--", "--emit=obj",
        ]
        subprocess.run(cmd, env=env, check=True, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
        objs = sorted((tdir / "release/deps").glob(f"{CRATE_UNDERSCORE}-*.o"), key=lambda p: p.stat().st_mtime)
        if not objs:
            raise RuntimeError("No .o produced by cargo rustc --lib")
        return parse_obj_functions(objs[-1].read_bytes())
    else:
        cmd = [
            "cargo", "+1.95.0", "rustc", "--release", "--offline", "--locked",
            "--manifest-path", str(PACKET_DIR / "Cargo.toml"),
            "--bin", "node115-exchange-from-iter-clone-w2", "--", "-C", "save-temps",
        ]
        subprocess.run(cmd, env=env, check=True, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
        objs = sorted(
            (tdir / "release/deps").glob(f"*.{CRATE_UNDERSCORE}.*-cgu.0.rcgu.o"),
            key=lambda p: p.stat().st_mtime,
        )
        if not objs:
            raise RuntimeError("No post-ThinLTO .rcgu.o produced by cargo rustc --bin")
        return parse_obj_functions(objs[-1].read_bytes())


def resolve_reloc_va(rel: dict, resolved_got: dict[str, int], plt_dynsym: dict[str, int]) -> tuple[int, str] | None:
    sym = rel.get("symbol", "")
    kind = rel["kind"]
    if kind == 9:
        if sym == "_rjem_sdallocx":
            return resolved_got["_rjem_sdallocx"], "elf_rela_dyn_rjem_sdallocx_got"
        if sym == "_rjem_malloc":
            return resolved_got["_rjem_malloc"], "elf_rela_dyn_rjem_malloc_got"
        if sym == "memcpy":
            return resolved_got["memcpy"], "elf_dynsym_memcpy_got"
        if "handle_error" in sym and "raw_vec" in sym:
            return resolved_got["handle_error"], "elf_rela_dyn_handle_error_got"
        if "panic_in_cleanup" in sym:
            return resolved_got["panic_in_cleanup"], "elf_rela_dyn_panic_in_cleanup_got"
    elif kind == 4:
        if sym == "_Unwind_Resume" and "_Unwind_Resume" in plt_dynsym:
            return plt_dynsym["_Unwind_Resume"], "elf_rela_plt_unwind_resume"
    return None


def check_fde_and_overlaps(reg: dict) -> None:
    if FDE_INDEX.is_file():
        fdes: dict[int, int] = {}
        with FDE_INDEX.open() as f:
            f.readline()
            for line in f:
                cols = line.strip().split("\t")
                if len(cols) >= 3:
                    fdes[int(cols[0], 16)] = int(cols[2])
        for spec in SPECS:
            if fdes.get(spec["start"]) != spec["size"]:
                raise RuntimeError(f"FDE extent mismatch for {hex(spec['start'])}")
    spans = sorted((s["start"], s["start"] + s["size"], s["id"]) for s in SPECS)
    for a, b in zip(spans, spans[1:]):
        if a[1] > b[0]:
            raise RuntimeError(f"Internal overlap between {a[2]} and {b[2]}")
    for spec in SPECS:
        s, e = spec["start"], spec["start"] + spec["size"]
        for w in reg["windows"]:
            ws, we = w.get("start"), w.get("end")
            if isinstance(ws, int) and isinstance(we, int) and max(s, ws) < min(e, we) and (s, e) != (ws, we):
                raise RuntimeError(f"Partial overlap for {spec['id']} with {w.get('id')}")


def evaluate_all(
    raw: bytes,
    secs: dict,
    resolved_got: dict[str, int],
    plt_dynsym: dict[str, int],
    unlinked_map: dict[str, tuple[bytes, list[dict]]],
) -> tuple[bytes, bytes, dict]:
    text = secs[".text"]
    tva, toff = text["address"], text["offset"]

    unlinked_blob = bytearray()
    placed_blob = bytearray()
    records = []

    tot_bytes = raw_eq_windows = raw_eq_bytes = tot_nonreloc_diffs = 0
    tot_relocs = relocs_placed = relocs_remaining = 0
    shift8_failed = bitflip_failed = va_shift1_failed = reversibility_ok = 0

    for spec in SPECS:
        s, sz = spec["start"], spec["size"]
        tbody = raw[toff + (s - tva) : toff + (s - tva) + sz]
        ubody, urels = unlinked_map[spec["id"]]
        if len(ubody) != sz:
            raise RuntimeError(f"Extent mismatch for {spec['id']}: {len(ubody)} != {sz}")

        clean_urels = [
            {"offset": r["offset"], "width": r["width"], "kind": r["kind"], "addend": r["addend"]}
            for r in urels
        ]
        ucmp = byte_progress.compare(tbody, ubody, clean_urels)
        if not ucmp["relocation_qualified"] or ucmp["non_relocation_difference_offsets"]:
            raise RuntimeError(f"Unlinked comparison failed for {spec['id']}: {ucmp}")

        pbody = bytearray(ubody)
        fields = []
        remaining_rels = []
        for r in urels:
            tot_relocs += 1
            res = resolve_reloc_va(r, resolved_got, plt_dynsym)
            if res is None:
                remaining_rels.append({
                    "offset": r["offset"], "width": r["width"], "kind": r["kind"], "addend": r["addend"]
                })
                relocs_remaining += 1
                continue
            dest_va, oracle = res
            off = r["offset"]
            add = r["addend"]
            disp = dest_va + add - (s + off)
            encoded = struct.pack("<i", disp)
            if encoded != tbody[off : off + 4]:
                raise RuntimeError(f"Pure-ELF relocation mismatch in {spec['id']} at +{off} ({oracle})")
            pbody[off : off + 4] = encoded
            fields.append({
                "offset": off, "width": 4, "kind": r["kind"], "addend": add,
                "destination": dest_va, "oracle": oracle,
            })
            relocs_placed += 1

            bad = bytearray(pbody)
            struct.pack_into("<i", bad, off, (dest_va + 8) + add - (s + off))
            if not byte_progress.compare(tbody, bytes(bad), remaining_rels)["relocation_qualified"]:
                shift8_failed += 1
            else:
                raise RuntimeError(f"+8B shift control was not rejected in {spec['id']} at +{off}")

        pbytes = bytes(pbody)
        pcmp = byte_progress.compare(tbody, pbytes, remaining_rels)
        if not pcmp["relocation_qualified"] or pcmp["non_relocation_difference_offsets"]:
            raise RuntimeError(f"Placed comparison failed for {spec['id']}: {pcmp}")

        rem_masked = {k for r in remaining_rels for k in range(r["offset"], r["offset"] + r["width"])}
        flip_idx = next(i for i in range(sz) if i not in rem_masked)
        mut = bytearray(pbytes)
        mut[flip_idx] ^= 0x01
        if not byte_progress.compare(tbody, bytes(mut), remaining_rels)["relocation_qualified"]:
            bitflip_failed += 1
        else:
            raise RuntimeError(f"1-bit flip control not rejected for {spec['id']}")

        tbody_shift = raw[toff + (s + 1 - tva) : toff + (s + 1 - tva) + sz]
        if not byte_progress.compare(tbody_shift, pbytes, remaining_rels)["relocation_qualified"]:
            va_shift1_failed += 1
        else:
            raise RuntimeError(f"+1B VA shift control not rejected for {spec['id']}")

        rev = bytearray(pbytes)
        for f in fields:
            off = f["offset"]
            rev[off : off + 4] = ubody[off : off + 4]
        if bytes(rev) == ubody:
            reversibility_ok += 1
        else:
            raise RuntimeError(f"Reversibility failed for {spec['id']}")

        uoff = len(unlinked_blob)
        poff = len(placed_blob)
        unlinked_blob.extend(ubody)
        placed_blob.extend(pbytes)

        tot_bytes += sz
        is_raw_eq = (len(remaining_rels) == 0 and pbytes == tbody)
        if is_raw_eq:
            raw_eq_windows += 1
        raw_eq_bytes += pcmp["raw_equal_bytes"]
        tot_nonreloc_diffs += len(pcmp["non_relocation_difference_offsets"])

        records.append({
            "id": spec["id"],
            "label": spec["label"],
            "component": COMPONENT,
            "target": "node115",
            "target_sha256": TARGET_SHA256,
            "start": s,
            "end": s + sz,
            "size": sz,
            "target_body_sha256": sha256_bytes(tbody),
            "unlinked_offset": uoff,
            "unlinked_body_sha256": sha256_bytes(ubody),
            "placed_offset": poff,
            "placed_body_sha256": sha256_bytes(pbytes),
            "source_offset": poff,
            "source_body_sha256": sha256_bytes(pbytes),
            "relocations": remaining_rels,
            "unlinked_relocations": urels,
            "fields": fields,
            "remaining_relocations": remaining_rels,
            "raw_equal": is_raw_eq,
            "raw_equal_bytes": pcmp["raw_equal_bytes"],
            "non_relocation_diffs": len(pcmp["non_relocation_difference_offsets"]),
            "relocation_qualified": pcmp["relocation_qualified"],
        })

    doc = {
        "schema_version": 1,
        "work_item": PACKET_ID,
        "component": COMPONENT,
        "issue": ISSUE,
        "target": {
            "path": "artifacts/node/115/hl-node",
            "sha256": TARGET_SHA256,
        },
        "build": {
            "toolchain": "rustc 1.95.0",
            "mode": BUILD_MODE,
            "flags": ["-C", "opt-level=3", "-C", "overflow-checks=true", "-C", "codegen-units=1",
                      "-C", f"lto={'thin' if BUILD_MODE == 'bin_thin' else 'false'}"],
            "forbid_unsafe_code": True,
        },
        "elf_oracles": {
            "got": {k: hex(v) for k, v in sorted(resolved_got.items())},
            "plt_unwind_resume": hex(plt_dynsym.get("_Unwind_Resume", 0)),
        },
        "summary": {
            "windows": len(records),
            "total_bytes": tot_bytes,
            "raw_equal_windows_after": raw_eq_windows,
            "raw_equal_bytes_after": raw_eq_bytes,
            "non_relocation_diffs_total": tot_nonreloc_diffs,
            "total_relocations": tot_relocs,
            "relocations_placed": relocs_placed,
            "relocations_remaining": relocs_remaining,
            "shift8_controls_failed": shift8_failed,
            "bitflip_controls_failed": bitflip_failed,
            "va_shift1_controls_failed": va_shift1_failed,
            "reversibility_verified": reversibility_ok,
        },
        "records": records,
    }
    return bytes(unlinked_blob), bytes(placed_blob), doc


def map_built_to_specs(built: dict[str, tuple[bytes, list[dict]]]) -> dict[str, tuple[bytes, list[dict]]]:
    out = {}
    for spec in SPECS:
        matches = [
            (sn, val) for sn, val in built.items()
            if spec["symbol_sub"] in sn and len(val[0]) == spec["size"]
            and "box_" not in sn and "type_id" not in sn
        ]
        if len(matches) != 1:
            raise RuntimeError(
                f"Expected 1 section matching {spec['symbol_sub']!r} ({spec['size']}B), "
                f"got {[(sn, len(v[0])) for sn, v in matches]}"
            )
        out[spec["id"]] = matches[0][1]
    return out


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--write", action="store_true", help="Compile live and write committed artifacts")
    ap.add_argument("--double-build", action="store_true", help="Compile twice in fresh temp dirs and assert byte equality")
    ap.add_argument("--check", action="store_true", help="Verify committed artifacts, ELF oracles, and negative controls")
    args = ap.parse_args()

    reg = byte_progress.load_registry(ROOT)
    check_fde_and_overlaps(reg)
    raw = TARGET_BIN.read_bytes()
    secs, resolved_got, plt_dynsym = parse_elf_tables(raw, reg)

    if args.write or args.double_build:
        with tempfile.TemporaryDirectory(prefix=f"{PACKET_ID}-a-") as td1:
            b1 = map_built_to_specs(build_once(Path(td1)))
        if args.double_build:
            with tempfile.TemporaryDirectory(prefix=f"{PACKET_ID}-b-") as td2:
                b2 = map_built_to_specs(build_once(Path(td2)))
            for k in b1:
                if b1[k] != b2[k]:
                    raise RuntimeError(f"Non-deterministic double build for {k}")
        unlinked_bin, placed_bin, doc = evaluate_all(raw, secs, resolved_got, plt_dynsym, b1)
        if args.write:
            (PACKET_DIR / "unlinked.bin").write_bytes(unlinked_bin)
            (PACKET_DIR / "placed.bin").write_bytes(placed_bin)
            (PACKET_DIR / "comparison.json").write_text(json.dumps(doc, indent=2) + "\n", encoding="utf-8")
        print(json.dumps({"status": "BUILD_PASS", "summary": doc["summary"]}, indent=2))
        return 0

    committed_doc = json.loads((PACKET_DIR / "comparison.json").read_text(encoding="utf-8"))
    committed_unlinked = (PACKET_DIR / "unlinked.bin").read_bytes()
    committed_placed = (PACKET_DIR / "placed.bin").read_bytes()

    unlinked_map = {}
    for rec in committed_doc["records"]:
        uoff, sz = rec["unlinked_offset"], rec["size"]
        unlinked_map[rec["id"]] = (committed_unlinked[uoff : uoff + sz], rec["unlinked_relocations"])

    rebuilt_unlinked, rebuilt_placed, rebuilt_doc = evaluate_all(raw, secs, resolved_got, plt_dynsym, unlinked_map)
    if rebuilt_unlinked != committed_unlinked:
        raise RuntimeError("unlinked.bin mismatch")
    if rebuilt_placed != committed_placed:
        raise RuntimeError("placed.bin mismatch")
    if json.dumps(rebuilt_doc, indent=2) + "\n" != (PACKET_DIR / "comparison.json").read_text(encoding="utf-8"):
        raise RuntimeError("comparison.json mismatch")

    print(json.dumps({"status": "CHECK_PASS", "summary": rebuilt_doc["summary"]}, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
