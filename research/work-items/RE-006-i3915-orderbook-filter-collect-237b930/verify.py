#!/usr/bin/env python3
"""RE-006 #3915: clean-room reconstruction & 100% zero-peeking placement verification
of Node #115 `orderbook` FDE 0x237b930..0x237bbad (637 B):
`<Vec<u64> as SpecFromIterNested<u64, Filter<Copied<vec_deque::Iter<'_, u64>>, F>>>::from_iter`."""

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

FDE_ID = "node115-fp-i3915-orderbook-filter-collect-237b930"
FDE_LABEL = "orderbook Vec<u64> SpecFromIterNested Filter<Copied<vec_deque::Iter<u64>>>::from_iter (0x237b930, 637 B)"
FDE_START = 0x237B930
FDE_END = 0x237BBAD
FDE_SIZE = FDE_END - FDE_START  # 637
CALLER_FDE_START = 0x23F0A80
CALLER_FDE_END = 0x23F5453
CALLER_SITE = 0x23F4335

# Strictly non-orderbook registered window anchors for zero-peeking relocation placement.
ANCHOR_CALL_MUT = ("node115-fp-i3908-b12-assets-2427190", "assets")
ANCHOR_RESERVE = ("node115-coll-w12-231e050", "foundation")
ANCHOR_MALLOC = ("node115-native-w3-tls-0315", "foundation")
ANCHOR_HANDLE_ERR = ("node115-std-141e264", "foundation")
ANCHOR_SDALLOCX = ("node115-native-w3-tls-0320", "foundation")

R_X86_64_PLT32 = 4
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


def resolve_anchor(reg_by_id: dict[str, dict], anchor_id: str, expected_component: str) -> int:
    win = reg_by_id.get(anchor_id)
    require(win is not None, f"missing registered anchor {anchor_id}")
    require(
        win.get("component") == expected_component and win.get("component") != "orderbook",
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
    with tempfile.TemporaryDirectory(prefix="re006-fc-test-") as td:
        tmp = Path(td)
        env = clean_cargo_env(tmp / "target", tmp / "cargo-home")
        r = subprocess.run(
            [
                "cargo", "+1.95.0", "test",
                "--manifest-path", str(manifest_path),
                "-p", "hl_re006_filter_collect_lib", "--lib",
                "--offline", "--locked",
            ],
            env=env,
            capture_output=True,
            text=True,
        )
        require(r.returncode == 0, f"cargo test failed:\n{r.stdout}\n{r.stderr}")
        require("3 passed; 0 failed" in r.stdout, f"expected 3 passing Rust tests:\n{r.stdout}")


def compile_spec_from_iter(manifest_path: Path, target_dir: Path, cargo_home: Path) -> tuple[str, bytes, list[dict]]:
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
    for o_path in sorted(deps.glob("*hl_re006_filter_collect_lib-*.rcgu.o.rcgu.o")):
        for sym, body, rels in parse_obj_functions(o_path.read_bytes()):
            if "SpecFromIterNested" in sym and "from_iter" in sym:
                hits.append((sym, body, rels))
    require(len(hits) == 1, f"expected unique SpecFromIterNested::from_iter, found {len(hits)}")
    return hits[0]


def classify_reloc_symbol(sym: str, kind: int) -> str:
    if kind == R_X86_64_PLT32:
        if "FnMut" in sym and "call_mut" in sym:
            return "call_mut"
        if "do_reserve_and_handle" in sym:
            return "do_reserve_and_handle"
        if sym == "_Unwind_Resume":
            return "_Unwind_Resume"
    elif kind in R_X86_64_GOTPCREL_TYPES:
        if sym == "_rjem_malloc":
            return "_rjem_malloc"
        if "handle_error" in sym:
            return "handle_error"
        if sym == "_rjem_sdallocx":
            return "_rjem_sdallocx"
    raise ValueError(f"unexpected relocation symbol={sym!r} kind={kind}")


def place_zero_peeking(
    unlinked: bytes,
    rels: list[dict],
    target_vas: dict[str, int],
) -> tuple[bytes, list[dict]]:
    buf = bytearray(unlinked)
    placed_log = []
    for r in rels:
        role = classify_reloc_symbol(r["symbol"], r["kind"])
        dst_va = target_vas[role]
        off = r["offset"]
        add = r["addend"]
        disp = dst_va + add - (FDE_START + off)
        require(-0x80000000 <= disp <= 0x7FFFFFFF, f"disp32 overflow for {role}: {disp}")
        struct.pack_into("<i", buf, off, disp)
        placed_log.append({
            "offset": off,
            "width": 4,
            "kind": r["kind"],
            "addend": add,
            "role": role,
            "target_va": dst_va,
        })
    return bytes(buf), placed_log


def run_source_negative_control(target_bytes: bytes, seed_target_dir: Path | None = None) -> None:
    """Mutate OrderFilterCtx from 48 B ([u64; 6]) to 32 B ([u64; 4]); verify build diverges."""
    with tempfile.TemporaryDirectory(prefix="re006-fc-neg-") as td:
        tmp = Path(td)
        hcopy = tmp / "harness"
        shutil.copytree(HERE / "harness", hcopy)
        # Rewrite relative patch paths in Cargo.toml to absolute paths to repo vendor dirs
        # (inside temp dir only; never written to repo).
        ct = (hcopy / "Cargo.toml").read_text()
        ct = ct.replace("../../../../src/", str((ROOT / "src").resolve()) + "/")
        (hcopy / "Cargo.toml").write_text(ct)

        lib_rs = hcopy / "libcrate" / "src" / "lib.rs"
        src = lib_rs.read_text()
        mutated = src.replace("pub words: [u64; 6],", "pub words: [u64; 4],").replace(
            "for i in 0..6 {", "for i in 0..4 {"
        ).replace(
            "ctx.words[3] = mix_word(ctx.words[1], ctx.words[4]);\n            ctx.words[5] = mix_word(ctx.words[3], *oid);\n            ctx.words[5] & 1 == 0",
            "ctx.words[3] = mix_word(ctx.words[1], *oid);\n            ctx.words[3] & 1 == 0",
        )
        require(mutated != src, "source negative mutation was a no-op")
        lib_rs.write_text(mutated)

        neg_target = tmp / "target"
        if seed_target_dir is not None and seed_target_dir.is_dir():
            shutil.copytree(seed_target_dir, neg_target)
            for old_o in (neg_target / "release" / "deps").glob("*hl_re006_filter_collect_lib-*.rcgu.o*"):
                old_o.unlink()

        _sym, neg_body, neg_rels = compile_spec_from_iter(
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
    target_bytes: bytes,
) -> None:
    for idx in (0, len(placed) // 2):
        corrupted = bytearray(placed)
        corrupted[idx] ^= 0x01
        res = byte_progress.compare(bytes(corrupted), target_bytes, [])
        require(
            not res["relocation_qualified"] and res["raw_equal_bytes"] < len(target_bytes),
            f"1-bit corruption at offset {idx} unexpectedly passed",
        )

    bad_vas = dict(target_vas)
    bad_vas["do_reserve_and_handle"] = target_vas["do_reserve_and_handle"] + 4
    bad_placed, _ = place_zero_peeking(unlinked, rels, bad_vas)
    res = byte_progress.compare(bad_placed, target_bytes, [])
    require(
        not res["relocation_qualified"] and res["raw_equal_bytes"] < len(target_bytes),
        "perturbed relocation target unexpectedly passed",
    )


def verify_or_generate(generate: bool, check_manifest: bool) -> dict:
    ver = subprocess.run(
        ["rustc", "+1.95.0", "--version"], capture_output=True, text=True, check=True
    ).stdout.strip()
    require(ver == TOOLCHAIN, f"unexpected rustc version: {ver!r}")

    target_path = ROOT / TARGET_REL
    raw = target_path.read_bytes()
    require(sha256_hex(raw) == TARGET_SHA256, "Node #115 target SHA-256 mismatch")
    secs = parse_elf_sections(raw)

    # Verify exact .eh_frame FDE extent & caller FDE extent.
    fde_map = {r["start"]: r["end"] for r in fde_extents(raw)[1] if r["section"] == ".text"}
    require(fde_map.get(FDE_START) == FDE_END, f"FDE extent mismatch for {FDE_START:#x}")
    require(
        fde_map.get(CALLER_FDE_START) == CALLER_FDE_END,
        f"caller FDE extent mismatch for {CALLER_FDE_START:#x}",
    )

    # Load registry and enforce zero overlap with any other registered window.
    reg = byte_progress.load_registry(ROOT)
    reg_by_id = {w["id"]: w for w in reg["windows"]}
    for w in reg["windows"]:
        if w["id"] == FDE_ID:
            continue
        if int(w["start"]) < FDE_END and int(w["end"]) > FDE_START:
            raise ValueError(f"overlap with registered window {w['id']}")

    # Phase 1 (strictly zero-peeking on target orderbook .text): resolve all 6 relocation targets
    # purely from non-orderbook registered windows + ELF .rela.dyn / .rela.plt metadata.
    target_vas = {
        "call_mut": resolve_anchor(reg_by_id, *ANCHOR_CALL_MUT),
        "do_reserve_and_handle": resolve_anchor(reg_by_id, *ANCHOR_RESERVE),
        "_Unwind_Resume": resolve_plt_zero_peeking(raw, secs, "_Unwind_Resume"),
        "_rjem_malloc": resolve_got_relative_zero_peeking(
            raw, secs, resolve_anchor(reg_by_id, *ANCHOR_MALLOC)
        ),
        "handle_error": resolve_got_relative_zero_peeking(
            raw, secs, resolve_anchor(reg_by_id, *ANCHOR_HANDLE_ERR)
        ),
        "_rjem_sdallocx": resolve_got_relative_zero_peeking(
            raw, secs, resolve_anchor(reg_by_id, *ANCHOR_SDALLOCX)
        ),
    }

    manifest_path = HERE / "harness" / "Cargo.toml"
    run_rust_tests(manifest_path)

    # Deterministic double-build with empty CARGO_HOME and fresh CARGO_TARGET_DIRs.
    with tempfile.TemporaryDirectory(prefix="re006-fc-build-a-") as ta, tempfile.TemporaryDirectory(
        prefix="re006-fc-build-b-"
    ) as tb:
        sym_a, unlinked_a, rels_a = compile_spec_from_iter(
            manifest_path, Path(ta) / "target", Path(ta) / "cargo-home"
        )
        sym_b, unlinked_b, rels_b = compile_spec_from_iter(
            manifest_path, Path(tb) / "target", Path(tb) / "cargo-home"
        )
        require(unlinked_a == unlinked_b, "non-deterministic unlinked body across double build")
        require(rels_a == rels_b, "non-deterministic relocations across double build")
        require(len(unlinked_a) == FDE_SIZE, f"expected {FDE_SIZE} B, got {len(unlinked_a)} B")
        require(len(rels_a) == 9, f"expected 9 relocations, got {len(rels_a)}")

        # Phase 2 (strictly blind placement — target .text has NOT been read yet).
        placed, placed_log = place_zero_peeking(unlinked_a, rels_a, target_vas)

        # Phase 3 (evaluation against target .text).
        target_bytes = read_text_slice(raw, secs, FDE_START, FDE_END)
        # Also confirm direct call instruction at caller site 0x23f4335 -> 0x237b930.
        caller_ins = read_text_slice(raw, secs, CALLER_SITE, CALLER_SITE + 5)
        require(
            caller_ins[0] == 0xE8
            and CALLER_SITE + 5 + struct.unpack_from("<i", caller_ins, 1)[0] == FDE_START,
            f"caller site {CALLER_SITE:#x} does not call {FDE_START:#x}",
        )

        cmp_unlinked = byte_progress.compare(
            unlinked_a,
            target_bytes,
            [{"offset": r["offset"], "width": 4, "kind": r["kind"], "addend": r["addend"]} for r in rels_a],
        )
        require(cmp_unlinked["relocation_qualified"], "unlinked body failed relocation-qualified compare")

        cmp_placed = byte_progress.compare(placed, target_bytes, [])
        require(
            cmp_placed["relocation_qualified"]
            and cmp_placed["raw_equal_bytes"] == FDE_SIZE
            and cmp_placed["relocation_bytes"] == 0
            and placed == target_bytes,
            f"placed body is not 100% bit-for-bit raw-equal: {cmp_placed}",
        )

        # Fail-closed negative controls.
        run_source_negative_control(target_bytes, seed_target_dir=Path(ta) / "target")
        run_byte_and_reloc_negative_controls(unlinked_a, rels_a, target_vas, placed, target_bytes)

    placed_sha = sha256_hex(placed)
    target_sha = sha256_hex(target_bytes)
    unlinked_sha = sha256_hex(unlinked_a)
    rel_dir = HERE.relative_to(ROOT).as_posix()

    record = {
        "id": FDE_ID,
        "label": FDE_LABEL,
        "component": "orderbook",
        "target": "node115",
        "start": FDE_START,
        "end": FDE_END,
        "bytes": FDE_SIZE,
        "raw_equal_bytes": FDE_SIZE,
        "relocation_bytes": 0,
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
            "#![forbid(unsafe_code)] rustc 1.95.0 orderbook reconstruction with "
            "100% zero-peeking relocation placement (RE-006 #3915)"
        ),
        "evidence": f"{rel_dir}/README.md",
        "relocations": [],
        "placed_relocations": placed_log,
        "caller_xref": {
            "caller_fde_start": CALLER_FDE_START,
            "caller_fde_end": CALLER_FDE_END,
            "call_site": CALLER_SITE,
        },
    }

    doc = {
        "schema_version": 1,
        "work_item": HERE.name,
        "issue": "#3915",
        "component": "orderbook",
        "target": {"path": TARGET_REL, "sha256": TARGET_SHA256},
        "toolchain": TOOLCHAIN,
        "target_text_reads_during_prediction": 0,
        "summary": {
            "windows": 1,
            "bytes": FDE_SIZE,
            "raw_equal_bytes": FDE_SIZE,
            "relocation_bytes": 0,
            "surviving_relocations": 0,
            "placed_relocations": len(placed_log),
            "bodies_bin_sha256": placed_sha,
        },
        "zero_peeking_oracles": {
            "call_mut": {"anchor": ANCHOR_CALL_MUT[0], "component": ANCHOR_CALL_MUT[1], "va": target_vas["call_mut"]},
            "do_reserve_and_handle": {"anchor": ANCHOR_RESERVE[0], "component": ANCHOR_RESERVE[1], "va": target_vas["do_reserve_and_handle"]},
            "_Unwind_Resume": {"source": ".rela.plt/.plt", "va": target_vas["_Unwind_Resume"]},
            "_rjem_malloc": {"anchor": ANCHOR_MALLOC[0], "got_reloc": "R_X86_64_RELATIVE", "va": target_vas["_rjem_malloc"]},
            "handle_error": {"anchor": ANCHOR_HANDLE_ERR[0], "got_reloc": "R_X86_64_RELATIVE", "va": target_vas["handle_error"]},
            "_rjem_sdallocx": {"anchor": ANCHOR_SDALLOCX[0], "got_reloc": "R_X86_64_RELATIVE", "va": target_vas["_rjem_sdallocx"]},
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
            and committed_doc["records"][0]["source_body_sha256"] == placed_sha
            and committed_doc["records"][0]["target_body_sha256"] == target_sha
            and committed_doc["records"][0]["start"] == FDE_START
            and committed_doc["records"][0]["end"] == FDE_END
            and committed_doc["records"][0]["relocations"] == [],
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
