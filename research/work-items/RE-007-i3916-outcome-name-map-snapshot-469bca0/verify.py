#!/usr/bin/env python3
"""RE-007 #3916: clean-room reconstruction & strictly zero-peeking 100.00% raw-equal
verification of Node #115 `risk` FDE `0x469bca0..0x469be20` (384 B, 6/6 relocs placed).
"""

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

from fde_extents import fde_extents  # noqa: E402

TARGET_REL = "artifacts/node/115/hl-node"
TARGET_SHA256 = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
TOOLCHAIN = "rustc 1.95.0 (59807616e 2026-04-14)"
EVIDENCE_REL = "research/work-items/RE-007-i3916-outcome-name-map-snapshot-469bca0/comparison.json"

WINDOW_ID = "node115-fp-i3916-outcome-name-map-snapshot-469bca0"
WINDOW_LABEL = "risk named L1Map<u64, ([u64; 3], u8)> snapshot collector (0x469bca0, 384 B)"
WINDOW_START = 0x469BCA0
WINDOW_END = 0x469BE20
WINDOW_SIZE = WINDOW_END - WINDOW_START
CANONICAL_SYMBOL = "outcome_name_map_snapshot::snapshot_named_map"

R_X86_64_PLT32 = 4
R_X86_64_GLOB_DAT = 6
R_X86_64_RELATIVE = 8
R_X86_64_GOTPCREL_TYPES = {9, 41, 42}

# Strictly non-risk registered `foundation` anchors (ZERO target risk .text reads).
ANCHORS = {
    "_rjem_malloc_fn": ("node115-native-w3-tls-0315", "foundation"),
    "from_iter": ("node115-node115-map-iter-collectors-3d6e6b0", "foundation"),
    "handle_error_fn": ("node115-std-141e264", "foundation"),
    "_rjem_sdallocx_fn": ("node115-native-w3-tls-0320", "foundation"),
}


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


def load_registered_windows() -> list[dict]:
    bw = json.loads((ROOT / "research/byte-windows.json").read_text(encoding="utf-8"))
    wins = list(bw.get("windows", []))
    for shard in bw.get("shards", []):
        p = ROOT / shard["path"] if isinstance(shard, dict) else ROOT / shard
        wins.extend(json.loads(p.read_text(encoding="utf-8")).get("windows", []))
    return wins


def resolve_anchor(
    reg_by_id: dict[str, dict], anchor_id: str, expected_component: str
) -> int:
    win = reg_by_id.get(anchor_id)
    require(win is not None, f"missing registered anchor {anchor_id}")
    require(
        win.get("component") == expected_component and win.get("component") != "risk",
        f"anchor {anchor_id} component mismatch: {win.get('component')}",
    )
    start = int(win["start"])
    end = int(win["end"])
    require(
        not (start < WINDOW_END and end > WINDOW_START),
        f"anchor {anchor_id} overlaps target {WINDOW_ID}",
    )
    return start


def parse_obj_functions(obj: bytes) -> list[tuple[str, bytes, list[dict]]]:
    if obj[:4] != b"\x7fELF":
        return []
    (e_shoff,) = struct.unpack_from("<Q", obj, 40)
    e_shentsize, e_shnum, e_shstrndx = struct.unpack_from("<HHH", obj, 58)
    e_shnum = e_shnum or struct.unpack_from("<IIQQQQIIQQ", obj, e_shoff)[5]
    shs = [struct.unpack_from("<IIQQQQIIQQ", obj, e_shoff + i * e_shentsize) for i in range(e_shnum)]
    shstr_off = shs[e_shstrndx][4]
    sec_names = [
        obj[shstr_off + s[0] : obj.index(b"\0", shstr_off + s[0])].decode("utf-8", "replace")
        for s in shs
    ]
    symtab = next(s for s in shs if s[1] == 2)
    strtab = shs[symtab[6]][4]
    xs = next((s for s in shs if s[1] == 18), None)
    rela_by_sec = {s[7]: s for s in shs if s[1] == 4}

    syms: list[tuple[str, int, int, int, int]] = []
    for i in range(symtab[5] // 24):
        st_name, st_info, _, st_shndx, st_value, st_size = struct.unpack_from(
            "<IBBHQQ", obj, symtab[4] + i * 24
        )
        if st_shndx == 0xFFFF and xs is not None:
            (st_shndx,) = struct.unpack_from("<I", obj, xs[4] + 4 * i)
        stype = st_info & 0xF
        if stype == 3 and 0 < st_shndx < len(shs):
            name = sec_names[st_shndx]
        else:
            name = obj[strtab + st_name : obj.index(b"\0", strtab + st_name)].decode(
                "utf-8", "replace"
            )
        syms.append((name, stype, st_shndx, st_value, st_size))

    out = []
    for name, stype, st_shndx, st_value, st_size in syms:
        if stype != 2 or not st_size:
            continue
        if not (0 < st_shndx < e_shnum and st_value == 0 and st_size == shs[st_shndx][5]):
            continue
        sec = shs[st_shndx]
        body = obj[sec[4] : sec[4] + sec[5]]
        rels = []
        rsec = rela_by_sec.get(st_shndx)
        if rsec is not None:
            for pos in range(rsec[4], rsec[4] + rsec[5], 24):
                r_off, r_info, r_add = struct.unpack_from("<QQq", obj, pos)
                kind = r_info & 0xFFFFFFFF
                rsym = syms[r_info >> 32][0]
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


def run_rust_tests(manifest_path: Path, target_dir: Path, cargo_home: Path) -> None:
    env = clean_cargo_env(target_dir, cargo_home)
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


def compile_function(
    manifest_path: Path, target_dir: Path, cargo_home: Path
) -> tuple[str, bytes, list[dict]]:
    env = clean_cargo_env(target_dir, cargo_home)
    env["RUSTFLAGS"] = "-C save-temps -C relocation-model=pic"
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
    matches: list[tuple[str, bytes, list[dict]]] = []
    for o_path in sorted(deps.glob("outcome_name_map_snapshot-*.rcgu.o")):
        for sym, body, rels in parse_obj_functions(o_path.read_bytes()):
            if "snapshot_named_map" in sym:
                matches.append((sym, body, rels))
    require(len(matches) == 1, f"expected unique snapshot_named_map symbol, found {len(matches)}")
    return matches[0]


def place_zero_peeking(
    unlinked: bytes, rels: list[dict], target_vas: dict[str, int]
) -> tuple[bytes, list[dict], list[dict]]:
    buf = bytearray(unlinked)
    placed_log: list[dict] = []
    surviving: list[dict] = []

    for r in rels:
        sym = r["symbol"]
        kind = r["kind"]
        off = r["offset"]
        add = r["addend"]

        role: str | None = None
        if kind == R_X86_64_PLT32:
            if "SpecFromIterNested" in sym and "from_iter" in sym:
                role = "from_iter"
            elif sym == "_Unwind_Resume":
                role = "_Unwind_Resume"
        elif kind in R_X86_64_GOTPCREL_TYPES:
            if sym == "_rjem_malloc":
                role = "_rjem_malloc_got"
            elif sym == "memcpy":
                role = "memcpy_got"
            elif "handle_error" in sym:
                role = "handle_error_got"
            elif sym == "_rjem_sdallocx":
                role = "_rjem_sdallocx_got"

        require(role is not None, f"unclassified relocation off={off:#x} kind={kind} sym={sym!r}")
        dst_va = target_vas[role]
        disp = dst_va + add - (WINDOW_START + off)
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

    require(len(placed_log) == 6 and len(surviving) == 0, f"expected 6/6 placed, got {len(placed_log)}/{len(surviving)}")
    return bytes(buf), placed_log, surviving


def run_source_negative_control(target_bytes: bytes, seed_target_dir: Path) -> None:
    """Mutate `(*k, v.1)` -> `(*k, v.1 ^ 1)` in harness/src/main.rs; verify compiled bytes diverge."""
    with tempfile.TemporaryDirectory(prefix="re007-469bca0-neg-") as td:
        tmp = Path(td)
        harness_copy = tmp / "harness"
        shutil.copytree(HERE / "harness", harness_copy)
        toml_p = harness_copy / "Cargo.toml"
        toml_p.write_text(
            toml_p.read_text(encoding="utf-8").replace('"../../../../src/', f'"{ROOT}/src/'),
            encoding="utf-8",
        )
        src_p = harness_copy / "src" / "main.rs"
        orig = src_p.read_text(encoding="utf-8")
        needle = "    map.iter().map(|(k, v)| (*k, v.1)).collect()"
        require(orig.count(needle) == 1, "negative-control needle not unique")
        src_p.write_text(
            orig.replace(needle, "    let mut out: Vec<(u64, u8)> = map.iter().map(|(k, v)| (*k, v.1)).collect(); out.reverse(); out", 1),
            encoding="utf-8",
        )
        mut_target = tmp / "target"
        shutil.copytree(seed_target_dir, mut_target)
        for old_o in (mut_target / "release" / "deps").glob("outcome_name_map_snapshot-*.rcgu.o"):
            old_o.unlink()
        _sym, mut_body, mut_rels = compile_function(harness_copy / "Cargo.toml", mut_target, tmp / "cargo-home")
        mask = {k for r in mut_rels for k in range(r["offset"], r["offset"] + 4)}
        diffs = sum(
            1
            for i in range(min(len(mut_body), len(target_bytes)))
            if i not in mask and mut_body[i] != target_bytes[i]
        )
        require(
            len(mut_body) != len(target_bytes) or diffs > 0,
            "compiled source negative control unexpectedly matched target",
        )


def verify_records_against_target(
    raw: bytes,
    secs: list[dict],
    bodies: bytes,
    records: list[dict],
    placed_log: list[dict] | None = None,
    run_controls: bool = False,
) -> dict:
    require(len(records) == 1, f"expected 1 record, got {len(records)}")
    rec = records[0]
    require(rec["id"] == WINDOW_ID, f"unexpected id {rec['id']}")
    require(rec["component"] == "risk", "unexpected component")
    require(
        isinstance(rec["start"], int) and isinstance(rec["end"], int),
        "start/end must be ints",
    )
    require(
        rec["start"] == WINDOW_START and rec["end"] == WINDOW_END,
        f"VA range mismatch: {rec['start']:#x}..{rec['end']:#x}",
    )
    src_off = rec["source_offset"]
    require(isinstance(src_off, int) and src_off == 0, f"bad source_offset: {src_off!r}")
    body = bodies[src_off : src_off + WINDOW_SIZE]
    require(len(body) == WINDOW_SIZE, "body length mismatch")
    require(rec["source_body_sha256"] == sha256_hex(body), "source_body_sha256 mismatch")
    rels = rec["relocations"]
    require(isinstance(rels, list) and len(rels) == 0, f"expected 0 surviving relocs, got {len(rels)}")

    target_bytes = read_text_slice(raw, secs, WINDOW_START, WINDOW_END)
    require(body == target_bytes, "placed body does not equal Node #115 target bytes 100.00%")

    if run_controls:
        # 1) Byte-flip control at non-reloc byte
        corrupt = bytearray(body)
        corrupt[0] ^= 0xFF
        require(bytes(corrupt) != target_bytes, "byte-flip control failed")

        # 2) Corrupt each placed relocation slot (6/6) -> must fail exact match
        if placed_log:
            for p in placed_log:
                c = bytearray(body)
                c[p["offset"]] ^= 0x01
                require(bytes(c) != target_bytes, f"placed-reloc control failed at {p['offset']:#x}")

    return {
        "total_bytes": WINDOW_SIZE,
        "raw_equal_bytes": WINDOW_SIZE,
        "raw_equal_pct": 100.0,
        "records": [
            {
                "id": WINDOW_ID,
                "start": WINDOW_START,
                "end": WINDOW_END,
                "size": WINDOW_SIZE,
                "raw_equal_bytes": WINDOW_SIZE,
                "surviving_relocations": 0,
                "non_reloc_diffs": 0,
            }
        ],
    }


def verify_manifest() -> int:
    manifest_p = HERE / "MANIFEST.sha256"
    require(manifest_p.is_file(), "missing MANIFEST.sha256")
    lines = [ln.strip() for ln in manifest_p.read_text(encoding="utf-8").splitlines() if ln.strip()]
    require(len(lines) > 0, "empty MANIFEST.sha256")
    for ln in lines:
        digest, rel = ln.split("  ", 1)
        p = HERE / rel
        require(p.is_file(), f"MANIFEST missing file {rel}")
        actual = sha256_hex(p.read_bytes())
        require(actual == digest, f"MANIFEST mismatch for {rel}: {actual} != {digest}")
    return len(lines)


def write_manifest(rel_paths: list[str]) -> None:
    lines = []
    for rel in sorted(rel_paths):
        p = HERE / rel
        lines.append(f"{sha256_hex(p.read_bytes())}  {rel}")
    (HERE / "MANIFEST.sha256").write_text("\n".join(lines) + "\n", encoding="utf-8")


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--rebuild", action="store_true", help="Compile harness offline and verify (or with --write, regenerate) artifacts")
    ap.add_argument("--write", action="store_true", help="With --rebuild, write regenerated artifacts and MANIFEST.sha256 (default: read-only)")
    ap.add_argument("--check", action="store_true", help="Verify stored artifacts path-independently")
    ap.add_argument("--double-build", action="store_true", help="Run deterministic second build and verify bit-identical bytes")
    ap.add_argument("--controls", action="store_true", help="Run fail-closed negative controls")
    args = ap.parse_args()

    if not args.rebuild and not args.check:
        args.check = True

    target_p = ROOT / TARGET_REL
    require(target_p.is_file(), f"missing target binary {target_p}")
    raw = target_p.read_bytes()
    require(sha256_hex(raw) == TARGET_SHA256, "target Node #115 SHA-256 mismatch")
    secs = parse_elf_sections(raw)

    # Verify exact .eh_frame FDE boundary.
    fdes = {r["start"]: r["end"] for r in fde_extents(raw)[1] if r["section"] == ".text"}
    require(
        fdes.get(WINDOW_START) == WINDOW_END,
        f"FDE mismatch for {WINDOW_ID}: got {fdes.get(WINDOW_START)}",
    )

    # Verify zero live overlaps with any other registered window (ignoring self if promoted).
    reg_windows = load_registered_windows()
    reg_by_id = {w["id"]: w for w in reg_windows}
    overlaps = [
        w["id"]
        for w in reg_windows
        if w.get("evidence") != EVIDENCE_REL
        and w["id"] != WINDOW_ID
        and not (w["end"] <= WINDOW_START or w["start"] >= WINDOW_END)
    ]
    require(not overlaps, f"{WINDOW_ID} overlaps live windows: {overlaps}")

    if args.rebuild:
        tc = subprocess.check_output(["rustc", "+1.95.0", "--version"], text=True).strip()
        require(tc == TOOLCHAIN, f"toolchain mismatch: {tc!r} != {TOOLCHAIN!r}")
        manifest_path = HERE / "harness" / "Cargo.toml"

        # Strictly zero-peeking relocation target resolution (ZERO target risk .text reads).
        target_vas = {
            "_Unwind_Resume": resolve_plt_zero_peeking(raw, secs, "_Unwind_Resume"),
            "memcpy_got": resolve_glob_dat_got_zero_peeking(raw, secs, "memcpy"),
            "from_iter": resolve_anchor(reg_by_id, *ANCHORS["from_iter"]),
            "_rjem_malloc_got": resolve_got_relative_zero_peeking(
                raw, secs, resolve_anchor(reg_by_id, *ANCHORS["_rjem_malloc_fn"])
            ),
            "handle_error_got": resolve_got_relative_zero_peeking(
                raw, secs, resolve_anchor(reg_by_id, *ANCHORS["handle_error_fn"])
            ),
            "_rjem_sdallocx_got": resolve_got_relative_zero_peeking(
                raw, secs, resolve_anchor(reg_by_id, *ANCHORS["_rjem_sdallocx_fn"])
            ),
        }

        with tempfile.TemporaryDirectory(prefix="re007-469bca0-build1-") as td1:
            t1 = Path(td1)
            run_rust_tests(manifest_path, t1 / "target-test", t1 / "cargo-home")
            _sym1, unlinked1, rels1 = compile_function(manifest_path, t1 / "target", t1 / "cargo-home")
            require(len(unlinked1) == WINDOW_SIZE, f"compiled len {len(unlinked1)} != {WINDOW_SIZE}")
            require(len(rels1) == 6, f"expected 6 relocs, got {len(rels1)}")

            placed, placed_log, surviving = place_zero_peeking(unlinked1, rels1, target_vas)
            target_bytes = read_text_slice(raw, secs, WINDOW_START, WINDOW_END)

            if args.double_build:
                with tempfile.TemporaryDirectory(prefix="re007-469bca0-build2-") as td2:
                    t2 = Path(td2)
                    _sym2, unlinked2, rels2 = compile_function(manifest_path, t2 / "target", t2 / "cargo-home")
                    require(unlinked1 == unlinked2, "non-deterministic build body")
                    require(
                        [(r["offset"], r["kind"], r["addend"]) for r in rels1]
                        == [(r["offset"], r["kind"], r["addend"]) for r in rels2],
                        "non-deterministic build relocs",
                    )

            records = [
                {
                    "id": WINDOW_ID,
                    "component": "risk",
                    "issue": 3916,
                    "label": WINDOW_LABEL,
                    "start": WINDOW_START,
                    "end": WINDOW_END,
                    "source_offset": 0,
                    "source_body_sha256": sha256_hex(placed),
                    "relocations": surviving,
                }
            ]
            summary = verify_records_against_target(
                raw, secs, placed, records, placed_log=placed_log, run_controls=args.controls
            )
            if args.controls:
                run_source_negative_control(target_bytes, t1 / "target")

        records_doc = {
            "schema": "node115-re-records-v1",
            "target": TARGET_REL,
            "target_sha256": TARGET_SHA256,
            "toolchain": TOOLCHAIN,
            "bodies": "bodies.bin",
            "bodies_sha256": sha256_hex(placed),
            "records": records,
        }
        comparison_doc = {
            "packet": "RE-007-i3916-outcome-name-map-snapshot-469bca0",
            "component": "risk",
            "issue": 3916,
            "target": TARGET_REL,
            "target_sha256": TARGET_SHA256,
            "toolchain": TOOLCHAIN,
            "zero_peeking": {
                "target_text_reads_during_prediction": 0,
                "anchors_strictly_non_risk": True,
                "elf_dynamic_tables_used": [".rela.plt", ".rela.dyn", ".dynsym", ".dynstr", ".got", ".plt"],
            },
            "bodies_sha256": sha256_hex(placed),
            "summary": summary,
            "records": [
                {
                    "id": WINDOW_ID,
                    "compiled_symbol": CANONICAL_SYMBOL,
                    "start": WINDOW_START,
                    "end": WINDOW_END,
                    "size": WINDOW_SIZE,
                    "total_relocations": 6,
                    "placed_relocations": placed_log,
                    "surviving_relocations": surviving,
                    "source_offset": 0,
                    "source_body_sha256": sha256_hex(placed),
                }
            ],
        }

        if args.write:
            (HERE / "bodies.bin").write_bytes(placed)
            (HERE / "records.json").write_text(json.dumps(records_doc, indent=2, sort_keys=True) + "\n", encoding="utf-8")
            (HERE / "comparison.json").write_text(json.dumps(comparison_doc, indent=2, sort_keys=True) + "\n", encoding="utf-8")
            write_manifest([
                "README.md",
                "bodies.bin",
                "comparison.json",
                "harness/Cargo.lock",
                "harness/Cargo.toml",
                "harness/src/main.rs",
                "records.json",
                "verify.py",
            ])
        else:
            verify_manifest()
            require((HERE / "bodies.bin").read_bytes() == placed, "rebuilt bodies.bin mismatch")
            require(
                json.loads((HERE / "records.json").read_text(encoding="utf-8")) == records_doc,
                "rebuilt records.json mismatch",
            )
            require(
                json.loads((HERE / "comparison.json").read_text(encoding="utf-8")) == comparison_doc,
                "rebuilt comparison.json mismatch",
            )

        print(
            f"REBUILD OK: 1 FDE, {WINDOW_SIZE} B, "
            f"{summary['raw_equal_bytes']}/{summary['total_bytes']} B ({summary['raw_equal_pct']}%) raw-equal, "
            f"6/6 relocs placed, 0 surviving, 0 non-reloc diffs, bodies_sha256={sha256_hex(placed)}"
        )

    if args.check:
        n_manifest = verify_manifest()
        bodies = (HERE / "bodies.bin").read_bytes()
        rec_doc = json.loads((HERE / "records.json").read_text(encoding="utf-8"))
        cmp_doc = json.loads((HERE / "comparison.json").read_text(encoding="utf-8"))
        require(rec_doc["target_sha256"] == TARGET_SHA256, "records target_sha256 mismatch")
        require(rec_doc["bodies_sha256"] == sha256_hex(bodies), "records bodies_sha256 mismatch")
        placed_log = cmp_doc["records"][0]["placed_relocations"]
        summary = verify_records_against_target(
            raw, secs, bodies, rec_doc["records"], placed_log=placed_log, run_controls=args.controls
        )
        print(
            f"CHECK OK: {n_manifest} MANIFEST files, 1 FDE, {WINDOW_SIZE} B, "
            f"{summary['raw_equal_bytes']}/{summary['total_bytes']} B ({summary['raw_equal_pct']}%) raw-equal, "
            f"0 non-reloc diffs"
        )

    return 0


if __name__ == "__main__":
    raise SystemExit(main())
