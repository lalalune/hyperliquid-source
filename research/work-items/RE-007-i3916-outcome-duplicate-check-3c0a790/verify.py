#!/usr/bin/env python3
"""RE-007 #3916: clean-room reconstruction & 14/15 zero-peeking placement verification
of Node #115 `risk` FDE 0x3c0a790..0x3c0ab23 (915 B, OutcomeTracker::check_new_standalone_outcome)."""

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
from fde_extents import fde_extents  # noqa: E402

TARGET_REL = "artifacts/node/115/hl-node"
TARGET_SHA256 = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
TOOLCHAIN = "rustc 1.95.0 (59807616e 2026-04-14)"

FDE_ID = "node115-fp-i3916-outcome-duplicate-check-3c0a790"
FDE_LABEL = "risk OutcomeTracker::check_new_standalone_outcome (0x3c0a790, 915 B)"
FDE_START = 0x3C0A790
FDE_END = 0x3C0AB23
FDE_SIZE = FDE_END - FDE_START  # 915
MSG_BYTES = b"duplicate standalone outcome"

# Strictly non-risk registered foundation window anchors (zero target risk .text reads).
ANCHOR_BTREE_FROM_ITER = ("node115-coll-w12-451ede0", "foundation")
ANCHOR_BTREE_ITER_NEXT = ("node115-rsc-37c4aa0", "foundation")
ANCHOR_INDEXMAP_HASH = ("node115-w3-thinlto-vendored-crates-47172c0", "foundation")
ANCHOR_GET_IDX_STANDALONE = ("node115-w4-thinlto-vendored-crates-3ed2180", "foundation")
ANCHOR_GET_IDX_OUTCOMES = ("node115-w20-vendored-deps-3ed2280", "foundation")
ANCHOR_DYING_NEXT = ("node115-w20-sysroot-mono-390d330", "foundation")
ANCHOR_BTREE_DROP = ("node115-coll-w12-392e0b0", "foundation")
ANCHOR_PANIC_BOUNDS = ("node115-std-1680cbf", "foundation")
ANCHOR_PANIC_CLEANUP = ("node115-std-1680cab", "foundation")

R_X86_64_PC32 = 2
R_X86_64_PLT32 = 4
R_X86_64_GLOB_DAT = 6
R_X86_64_RELATIVE = 8
R_X86_64_GOTPCREL_TYPES = {9, 41, 42}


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


def resolve_plt_zero_peeking(raw: bytes, secs: list[dict], sym_name: str) -> int:
    rela_plt = next(s for s in secs if s["name"] == ".rela.plt")
    plt = next(s for s in secs if s["name"] == ".plt")
    dynsym = next(s for s in secs if s["name"] == ".dynsym")
    dynstr = next(s for s in secs if s["name"] == ".dynstr")
    hits = []
    for idx, pos in enumerate(
        range(rela_plt["offset"], rela_plt["offset"] + rela_plt["size"], rela_plt["entsize"])
    ):
        _r_offset, r_info, _r_addend = struct.unpack_from("<QQq", raw, pos)
        sym_i = r_info >> 32
        (st_name,) = struct.unpack_from("<I", raw, dynsym["offset"] + sym_i * dynsym["entsize"])
        end = raw.index(b"\0", dynstr["offset"] + st_name)
        name = raw[dynstr["offset"] + st_name : end].decode("utf-8", "replace")
        if name == sym_name:
            hits.append(plt["addr"] + 16 * (idx + 1))
    require(len(hits) == 1, f"expected unique .plt entry for {sym_name}, found {hits}")
    return hits[0]


def resolve_glob_dat_got_zero_peeking(raw: bytes, secs: list[dict], sym_name: str) -> int:
    rela_dyn = next(s for s in secs if s["name"] == ".rela.dyn")
    dynsym = next(s for s in secs if s["name"] == ".dynsym")
    dynstr = next(s for s in secs if s["name"] == ".dynstr")
    hits = []
    for pos in range(rela_dyn["offset"], rela_dyn["offset"] + rela_dyn["size"], rela_dyn["entsize"]):
        r_offset, r_info, _r_addend = struct.unpack_from("<QQq", raw, pos)
        if (r_info & 0xFFFFFFFF) == R_X86_64_GLOB_DAT:
            sym_i = r_info >> 32
            (st_name,) = struct.unpack_from("<I", raw, dynsym["offset"] + sym_i * dynsym["entsize"])
            end = raw.index(b"\0", dynstr["offset"] + st_name)
            name = raw[dynstr["offset"] + st_name : end].decode("utf-8", "replace")
            if name == sym_name:
                hits.append(r_offset)
    require(len(hits) == 1, f"expected unique GLOB_DAT for {sym_name}, found {hits}")
    return hits[0]


def resolve_got_relative_zero_peeking(raw: bytes, secs: list[dict], target_va: int) -> int:
    rela_dyn = next(s for s in secs if s["name"] == ".rela.dyn")
    got = next(s for s in secs if s["name"] == ".got")
    got_lo, got_hi = got["addr"], got["addr"] + got["size"]
    hits = []
    for pos in range(rela_dyn["offset"], rela_dyn["offset"] + rela_dyn["size"], rela_dyn["entsize"]):
        r_offset, r_info, r_addend = struct.unpack_from("<QQq", raw, pos)
        if (r_info & 0xFFFFFFFF) == R_X86_64_RELATIVE and got_lo <= r_offset < got_hi:
            if r_addend == target_va:
                hits.append(r_offset)
    require(
        len(hits) == 1,
        f"expected unique .got R_X86_64_RELATIVE slot for {target_va:#x}, found {[hex(h) for h in hits]}",
    )
    return hits[0]


def resolve_unique_rodata(raw: bytes, secs: list[dict], needle: bytes) -> int:
    rodata = next(s for s in secs if s["name"] == ".rodata")
    blob = raw[rodata["offset"] : rodata["offset"] + rodata["size"]]
    hits = []
    i = 0
    while True:
        j = blob.find(needle, i)
        if j == -1:
            break
        hits.append(rodata["addr"] + j)
        i = j + 1
    require(len(hits) == 1, f"expected unique .rodata match for {needle!r}, found {hits}")
    return hits[0]


def resolve_anchor(reg_by_id: dict[str, dict], anchor_id: str, expected_component: str) -> int:
    win = reg_by_id.get(anchor_id)
    require(win is not None, f"missing registered anchor {anchor_id}")
    require(
        win.get("component") == expected_component and win.get("component") != "risk",
        f"anchor {anchor_id} component mismatch: {win.get('component')}",
    )
    start = int(win["start"])
    end = int(win["end"])
    require(not (start < FDE_END and end > FDE_START), f"anchor {anchor_id} overlaps target FDE")
    return start


def parse_obj_functions(obj: bytes) -> list[tuple[str, bytes, list[dict]]]:
    if obj[:4] != b"\x7fELF":
        return []
    (e_shoff,) = struct.unpack_from("<Q", obj, 40)
    e_shentsize, e_shnum, _ = struct.unpack_from("<HHH", obj, 58)
    e_shnum = e_shnum or struct.unpack_from("<IIQQQQIIQQ", obj, e_shoff)[5]
    shs = [struct.unpack_from("<IIQQQQIIQQ", obj, e_shoff + i * e_shentsize) for i in range(e_shnum)]
    symtab = next(s for s in shs if s[1] == 2)
    strtab = shs[symtab[6]][4]
    xs = next((s for s in shs if s[1] == 18), None)
    rela_by_sec = {s[7]: s for s in shs if s[1] == 4}

    out = []
    for i in range(symtab[5] // 24):
        st_name, st_info, _, st_shndx, st_value, st_size = struct.unpack_from(
            "<IBBHQQ", obj, symtab[4] + i * 24
        )
        if (st_info & 0xF) != 2 or not st_size:
            continue
        if st_shndx == 0xFFFF and xs is not None:
            (st_shndx,) = struct.unpack_from("<I", obj, xs[4] + 4 * i)
        if not (0 < st_shndx < e_shnum and st_value == 0 and st_size == shs[st_shndx][5]):
            continue
        name = obj[strtab + st_name : obj.index(b"\0", strtab + st_name)].decode("utf-8", "replace")
        sec = shs[st_shndx]
        body = obj[sec[4] : sec[4] + sec[5]]
        rels = []
        rsec = rela_by_sec.get(st_shndx)
        if rsec is not None:
            for pos in range(rsec[4], rsec[4] + rsec[5], 24):
                r_off, r_info, r_add = struct.unpack_from("<QQq", obj, pos)
                kind = r_info & 0xFFFFFFFF
                sym_i = r_info >> 32
                (rs_name_off,) = struct.unpack_from("<I", obj, symtab[4] + sym_i * 24)
                rsym = obj[strtab + rs_name_off : obj.index(b"\0", strtab + rs_name_off)].decode(
                    "utf-8", "replace"
                )
                rels.append({
                    "offset": int(r_off),
                    "width": 4,
                    "kind": int(kind),
                    "addend": int(r_add),
                    "symbol": rsym,
                })
        rels.sort(key=lambda r: r["offset"])
        out.append((name, body, rels))
    return out


def clean_cargo_env(target_dir: Path, cargo_home: Path) -> dict[str, str]:
    env = {k: v for k, v in os.environ.items() if not k.startswith("CARGO_PROFILE")}
    env["CARGO_TARGET_DIR"] = str(target_dir)
    env["CARGO_HOME"] = str(cargo_home)
    return env


def run_rust_tests(manifest_path: Path) -> None:
    with tempfile.TemporaryDirectory(prefix="re007-odc-test-") as td:
        tmp = Path(td)
        env = clean_cargo_env(tmp / "target", tmp / "cargo-home")
        r = subprocess.run(
            [
                "cargo", "+1.95.0", "test",
                "--manifest-path", str(manifest_path),
                "--offline", "--locked",
            ],
            env=env,
            capture_output=True,
            text=True,
        )
        require(r.returncode == 0, f"cargo test failed:\n{r.stdout}\n{r.stderr}")
        require("4 passed; 0 failed" in r.stdout, f"expected 4 passing Rust tests:\n{r.stdout}")


def compile_check_fn(manifest_path: Path, target_dir: Path, cargo_home: Path) -> tuple[str, bytes, list[dict]]:
    env = clean_cargo_env(target_dir, cargo_home)
    env["RUSTFLAGS"] = "-C save-temps"
    r = subprocess.run(
        [
            "cargo", "+1.95.0", "build", "--release",
            "--manifest-path", str(manifest_path),
            "--offline", "--locked",
        ],
        env=env,
        capture_output=True,
        text=True,
    )
    require(r.returncode == 0, f"cargo release build failed:\n{r.stderr[-3000:]}")
    deps = target_dir / "release" / "deps"
    hits = []
    for o_path in sorted(deps.glob("outcome_dup_check-*.rcgu.o")):
        for sym, body, rels in parse_obj_functions(o_path.read_bytes()):
            if "check_new_standalone_outcome" in sym:
                hits.append((sym, body, rels))
    require(len(hits) == 1, f"expected unique check_new_standalone_outcome, found {len(hits)}")
    return hits[0]


def place_zero_peeking(
    unlinked: bytes,
    rels: list[dict],
    target_vas: dict[str, int],
) -> tuple[bytes, list[dict], list[dict]]:
    buf = bytearray(unlinked)
    placed_log: list[dict] = []
    surviving: list[dict] = []
    get_idx_seen = 0

    for r in rels:
        sym = r["symbol"]
        kind = r["kind"]
        off = r["offset"]
        add = r["addend"]

        role: str | None = None
        if kind == R_X86_64_PLT32:
            if "BTreeSet" in sym and "from_iter" in sym:
                role = "btree_from_iter"
            elif "btree" in sym and "Iter" in sym and "next" in sym and "dying_next" not in sym:
                role = "btree_iter_next"
            elif "IndexMap" in sym and "hash" in sym:
                role = "indexmap_hash"
            elif "IndexMapCore" in sym and "get_index_of" in sym:
                role = "get_index_of_standalone" if get_idx_seen == 0 else "get_index_of_outcomes"
                get_idx_seen += 1
            elif "dying_next" in sym:
                role = "dying_next"
            elif "BTreeMap" in sym and "drop" in sym:
                role = "btree_drop"
            elif sym == "_Unwind_Resume":
                role = "_Unwind_Resume"
        elif kind in R_X86_64_GOTPCREL_TYPES:
            if sym == "bcmp":
                role = "bcmp"
            elif "panic_bounds_check" in sym:
                role = "panic_bounds_check"
            elif "panic_in_cleanup" in sym:
                role = "panic_in_cleanup"
        elif kind == R_X86_64_PC32:
            if sym == "" or sym.startswith(".rodata"):
                role = "msg_duplicate_standalone_outcome"
            elif sym.startswith("anon."):
                # CGU-local panic Location struct: honestly retained as surviving relocation.
                surviving.append({"offset": off, "width": 4, "kind": kind, "addend": add})
                continue

        require(role is not None, f"unclassified relocation off={off:#x} kind={kind} sym={sym!r}")
        dst_va = target_vas[role]
        disp = dst_va + add - (FDE_START + off)
        require(-0x80000000 <= disp <= 0x7FFFFFFF, f"disp32 overflow for {role}: {disp}")
        struct.pack_into("<i", buf, off, disp)
        placed_log.append({
            "offset": off,
            "width": 4,
            "kind": kind,
            "addend": add,
            "role": role,
            "target_va": dst_va,
        })

    require(get_idx_seen == 2, f"expected 2 get_index_of calls, saw {get_idx_seen}")
    return bytes(buf), placed_log, surviving


def run_source_negative_control(target_bytes: bytes, seed_target_dir: Path) -> None:
    """Mutate Outcome.head from [u64; 6] (0x90 B) to [u64; 4] (0x80 B); verify build diverges."""
    with tempfile.TemporaryDirectory(prefix="re007-odc-neg-") as td:
        tmp = Path(td)
        hcopy = tmp / "harness"
        shutil.copytree(HERE / "harness", hcopy)
        ct = (hcopy / "Cargo.toml").read_text()
        ct = ct.replace("../../../../src/", str((ROOT / "src").resolve()) + "/")
        (hcopy / "Cargo.toml").write_text(ct)

        main_rs = hcopy / "src" / "main.rs"
        src = main_rs.read_text()
        mutated = src.replace("pub head: [u64; 6],", "pub head: [u64; 4],")
        require(mutated != src, "source negative mutation was a no-op")
        main_rs.write_text(mutated)

        neg_target = tmp / "target"
        shutil.copytree(seed_target_dir, neg_target)
        for old_o in (neg_target / "release" / "deps").glob("outcome_dup_check-*.rcgu.o*"):
            old_o.unlink()

        _sym, neg_body, neg_rels = compile_check_fn(
            hcopy / "Cargo.toml", neg_target, tmp / "cargo-home"
        )
        if len(neg_body) == len(target_bytes):
            res = byte_progress.compare(
                neg_body,
                target_bytes,
                [{"offset": r["offset"], "width": 4, "kind": r["kind"], "addend": r["addend"]} for r in neg_rels],
            )
            require(not res["relocation_qualified"], "mutated source unexpectedly matched target")


def run_byte_and_reloc_negative_controls(
    unlinked: bytes,
    rels: list[dict],
    target_vas: dict[str, int],
    placed: bytes,
    surviving: list[dict],
    target_bytes: bytes,
) -> None:
    surv_mask = {k for r in surviving for k in range(r["offset"], r["offset"] + r["width"])}
    for idx in (0, len(placed) // 2):
        require(idx not in surv_mask, "control byte inside surviving mask")
        corrupted = bytearray(placed)
        corrupted[idx] ^= 0x01
        res = byte_progress.compare(bytes(corrupted), target_bytes, surviving)
        require(not res["relocation_qualified"], f"1-bit corruption at offset {idx} unexpectedly passed")

    bad_vas = dict(target_vas)
    bad_vas["btree_drop"] = target_vas["btree_drop"] + 4
    bad_placed, _, bad_surv = place_zero_peeking(unlinked, rels, bad_vas)
    res = byte_progress.compare(bad_placed, target_bytes, bad_surv)
    require(not res["relocation_qualified"], "perturbed relocation target unexpectedly passed")


def verify_or_generate(generate: bool, check_manifest: bool) -> dict:
    ver = subprocess.run(
        ["rustc", "+1.95.0", "--version"], capture_output=True, text=True, check=True
    ).stdout.strip()
    require(ver == TOOLCHAIN, f"unexpected rustc version: {ver!r}")

    raw = (ROOT / TARGET_REL).read_bytes()
    require(sha256_hex(raw) == TARGET_SHA256, "Node #115 target SHA-256 mismatch")
    secs = parse_elf_sections(raw)

    fde_map = {r["start"]: r["end"] for r in fde_extents(raw)[1] if r["section"] == ".text"}
    require(fde_map.get(FDE_START) == FDE_END, f"FDE extent mismatch for {FDE_START:#x}")

    reg = byte_progress.load_registry(ROOT)
    reg_by_id = {w["id"]: w for w in reg["windows"]}
    for w in reg["windows"]:
        if w["id"] == FDE_ID:
            continue
        if int(w["start"]) < FDE_END and int(w["end"]) > FDE_START:
            raise ValueError(f"overlap with registered window {w['id']}")

    # Phase 1 (strictly zero-peeking on target risk .text): resolve 14/15 relocations purely
    # from non-risk registered foundation windows + ELF .rela.dyn / .rela.plt / .rodata.
    target_vas = {
        "btree_from_iter": resolve_anchor(reg_by_id, *ANCHOR_BTREE_FROM_ITER),
        "btree_iter_next": resolve_anchor(reg_by_id, *ANCHOR_BTREE_ITER_NEXT),
        "indexmap_hash": resolve_anchor(reg_by_id, *ANCHOR_INDEXMAP_HASH),
        "get_index_of_standalone": resolve_anchor(reg_by_id, *ANCHOR_GET_IDX_STANDALONE),
        "get_index_of_outcomes": resolve_anchor(reg_by_id, *ANCHOR_GET_IDX_OUTCOMES),
        "bcmp": resolve_glob_dat_got_zero_peeking(raw, secs, "bcmp"),
        "msg_duplicate_standalone_outcome": resolve_unique_rodata(raw, secs, MSG_BYTES),
        "dying_next": resolve_anchor(reg_by_id, *ANCHOR_DYING_NEXT),
        "panic_bounds_check": resolve_got_relative_zero_peeking(
            raw, secs, resolve_anchor(reg_by_id, *ANCHOR_PANIC_BOUNDS)
        ),
        "btree_drop": resolve_anchor(reg_by_id, *ANCHOR_BTREE_DROP),
        "_Unwind_Resume": resolve_plt_zero_peeking(raw, secs, "_Unwind_Resume"),
        "panic_in_cleanup": resolve_got_relative_zero_peeking(
            raw, secs, resolve_anchor(reg_by_id, *ANCHOR_PANIC_CLEANUP)
        ),
    }

    manifest_path = HERE / "harness" / "Cargo.toml"
    run_rust_tests(manifest_path)

    # Deterministic double-build from empty CARGO_HOME & clean target dirs.
    with tempfile.TemporaryDirectory(prefix="re007-odc-a-") as ta, tempfile.TemporaryDirectory(
        prefix="re007-odc-b-"
    ) as tb:
        sym_a, unlinked_a, rels_a = compile_check_fn(
            manifest_path, Path(ta) / "target", Path(ta) / "cargo-home"
        )
        sym_b, unlinked_b, rels_b = compile_check_fn(
            manifest_path, Path(tb) / "target", Path(tb) / "cargo-home"
        )
        require(unlinked_a == unlinked_b, "non-deterministic unlinked body across double build")
        require(
            [(r["offset"], r["kind"], r["addend"]) for r in rels_a]
            == [(r["offset"], r["kind"], r["addend"]) for r in rels_b],
            "non-deterministic relocations across double build",
        )
        require(len(unlinked_a) == FDE_SIZE, f"expected {FDE_SIZE} B, got {len(unlinked_a)} B")
        require(len(rels_a) == 15, f"expected 15 relocations, got {len(rels_a)}")

        # Phase 2 (strictly blind placement — target .text has NOT been read yet).
        placed, placed_log, surviving = place_zero_peeking(unlinked_a, rels_a, target_vas)
        require(len(placed_log) == 14 and len(surviving) == 1, "expected 14 placed, 1 surviving")

        # Phase 3 (evaluation against target .text).
        target_bytes = read_text_slice(raw, secs, FDE_START, FDE_END)
        cmp_placed = byte_progress.compare(placed, target_bytes, surviving)
        require(
            cmp_placed["relocation_qualified"]
            and cmp_placed["raw_equal_bytes"] == FDE_SIZE - 4
            and cmp_placed["relocation_bytes"] == 4,
            f"placed body mismatch: {cmp_placed}",
        )

        # Fail-closed negative controls.
        run_source_negative_control(target_bytes, Path(ta) / "target")
        run_byte_and_reloc_negative_controls(
            unlinked_a, rels_a, target_vas, placed, surviving, target_bytes
        )

    placed_sha = sha256_hex(placed)
    target_sha = sha256_hex(target_bytes)
    unlinked_sha = sha256_hex(unlinked_a)
    rel_dir = HERE.relative_to(ROOT).as_posix()

    record = {
        "id": FDE_ID,
        "label": FDE_LABEL,
        "component": "risk",
        "target": "node115",
        "start": FDE_START,
        "end": FDE_END,
        "bytes": FDE_SIZE,
        "source_offset": 0,
        "raw_equal_bytes": cmp_placed["raw_equal_bytes"],
        "relocation_bytes": cmp_placed["relocation_bytes"],
        "compiled_symbol": sym_a,
        "unlinked_body_sha256": unlinked_sha,
        "source_body_sha256": placed_sha,
        "target_body_sha256": target_sha,
        "source": {
            "path": f"{rel_dir}/bodies.bin",
            "encoding": "binary",
            "offset": 0,
            "length": FDE_SIZE,
            "body_sha256": placed_sha,
        },
        "source_kind": "first-party rebuild",
        "boundary_basis": (
            "Complete .eh_frame .text FDE matched to an independently authored MIT "
            "#![forbid(unsafe_code)] rustc 1.95.0 risk reconstruction with "
            "14/15 zero-peeking relocation placement (RE-007 #3916)"
        ),
        "evidence": f"{rel_dir}/README.md",
        "relocations": surviving,
        "placed_relocations": placed_log,
    }

    doc = {
        "schema_version": 1,
        "work_item": HERE.name,
        "issue": "#3916",
        "component": "risk",
        "target": {"path": TARGET_REL, "sha256": TARGET_SHA256},
        "toolchain": TOOLCHAIN,
        "target_text_reads_during_prediction": 0,
        "summary": {
            "windows": 1,
            "bytes": FDE_SIZE,
            "raw_equal_bytes": cmp_placed["raw_equal_bytes"],
            "relocation_bytes": cmp_placed["relocation_bytes"],
            "surviving_relocations": len(surviving),
            "placed_relocations": len(placed_log),
            "bodies_bin_sha256": placed_sha,
        },
        "records": [record],
    }

    if generate:
        (HERE / "bodies.bin").write_bytes(placed)
        (HERE / "records.json").write_text(json.dumps(doc, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    else:
        committed_bodies = (HERE / "bodies.bin").read_bytes()
        require(committed_bodies == placed, "bodies.bin does not match deterministic rebuild")
        committed_doc = json.loads((HERE / "records.json").read_text(encoding="utf-8"))
        require(
            committed_doc["summary"] == doc["summary"]
            and committed_doc["records"][0]["source_offset"] == 0
            and committed_doc["records"][0]["source_body_sha256"] == placed_sha
            and committed_doc["records"][0]["target_body_sha256"] == target_sha
            and committed_doc["records"][0]["start"] == FDE_START
            and committed_doc["records"][0]["end"] == FDE_END
            and committed_doc["records"][0]["relocations"] == surviving,
            "records.json mismatch against live deterministic verification",
        )
        if check_manifest:
            manifest = HERE / "MANIFEST.sha256"
            require(manifest.is_file(), "missing MANIFEST.sha256")
            for line in manifest.read_text(encoding="utf-8").splitlines():
                if not line.strip():
                    continue
                digest, rel = line.split("  ", 1)
                require(sha256_hex((HERE / rel).read_bytes()) == digest, f"MANIFEST mismatch for {rel}")

    return doc["summary"]


def main() -> None:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--generate", action="store_true", help="regenerate bodies.bin and records.json")
    ap.add_argument("--check", action="store_true", help="verify committed artifacts (default)")
    ap.add_argument("--no-manifest", action="store_true", help="skip MANIFEST.sha256 check")
    args = ap.parse_args()
    summary = verify_or_generate(generate=args.generate, check_manifest=not args.no_manifest)
    print(json.dumps({"ok": True, "work_item": HERE.name, **summary}, sort_keys=True))


if __name__ == "__main__":
    main()
