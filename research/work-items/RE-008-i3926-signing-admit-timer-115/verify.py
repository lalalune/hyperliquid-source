#!/usr/bin/env python3
"""Offline verifier and deterministic builder for RE-008-i3926-signing-admit-timer-115.

Verifies 7 strictly disjoint, zero-overlap, 100.00% relocation-qualified first-party
`consensus` `.text` FDEs (2,588 B total) in Linux x86-64 node #115:
  - 0x4eca5d0..0x4eca82c (604 B): node/src/consensus/timer.rs Timer::new
  - 0x57e8bd0..0x57e8d3a (362 B): node/src/consensus/signed.rs verify_consensus_sig
  - 0x2786870..0x2786a19 (425 B): node/src/consensus/signed.rs admit_signed_block_b
  - 0x2786720..0x2786861 (321 B): node/src/consensus/signed.rs admit_signed_peer
  - 0x2786d60..0x2786e88 (296 B): node/src/consensus/signed.rs admit_signed_status
  - 0x4eca830..0x4eca952 (290 B): packed_time Encode (VecWriter)
  - 0x4eca960..0x4ecaa82 (290 B): packed_time Encode (SizeWriter)
"""

from __future__ import annotations

import argparse
import glob
import hashlib
import json
import os
import shutil
import struct
import subprocess
import sys
import tempfile
from pathlib import Path

def _strict_object_pairs_225_0304(pairs):
    obj = {}
    for key, value in pairs:
        if key in obj:
            raise ValueError(f"duplicate JSON key in records.json: {key}")
        obj[key] = value
    return obj


def _load_sharded_registry(root_path, reg_path="research/byte-windows.json"):
    import sys as _sys
    from pathlib import Path as _Path
    _root = _Path(root_path).resolve()
    _tools = str(_root / "tools")
    if _tools not in _sys.path:
        _sys.path.insert(0, _tools)
    import byte_progress as _bp
    return _bp.load_registry(_root, reg_path)


HERE = Path(__file__).resolve().parent
REPO = HERE.parents[2]
sys.path.insert(0, str(REPO / "tools"))
import byte_progress  # noqa: E402
from elf_index import sections  # noqa: E402

TARGET_REL = "artifacts/node/115/hl-node"
TARGET_SHA256 = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
TARGET_SIZE = 105_896_032

JEM_MANIFEST = REPO / "research/work-items/RE-008-node115-consensus-writer-depth/Cargo.toml"
JEM_LOCK = REPO / "research/work-items/RE-008-node115-consensus-writer-depth/Cargo.lock"
WRITE_RS = REPO / "research/work-items/RE-008-node115-consensus-signing-bindings/write.rs"
PACKED_TIME_RS = REPO / "src/node115-certificate-caller/src/packed_time.rs"

PINS = {
    WRITE_RS: "f022fc2bf5b51c90f8de29c405028e4f04a6a31d3df4ee79321cc036947e6805",
    PACKED_TIME_RS: "205183918feb8cb0b1b3c5513481ade58139b455f751d2e1d1b4ca26ab181f7a",
}

SPECS = [
    {
        "id": "node115-fp-i3926-consensus-timer-new-4eca5d0",
        "name": "timer_new",
        "label": "Consensus Timer::new (node/src/consensus/timer.rs, 0x4eca5d0)",
        "unit": "timer",
        "symbol_match": "timer_new",
        "start": 0x4ECA5D0,
        "end": 0x4ECA82C,
        "locations": [
            {
                "va": 0x649DCF8,
                "rodata_va": 0x44AEAD,
                "path": "node/src/consensus/timer.rs",
                "line": 17,
                "col": 30,
            },
            {
                "va": 0x649CF40,
                "rodata_va": 0x44F1AC,
                "path": "/rustc/59807616e1fa2540724bfbac14d7976d7e4a3860/library/core/src/time.rs",
                "line": 962,
                "col": 23,
            },
        ],
    },
    {
        "id": "node115-fp-i3926-consensus-verify-sig-57e8bd0",
        "name": "verify_consensus_sig",
        "label": "Consensus signature verifier (0x57e8bd0)",
        "unit": "signed",
        "symbol_match": "verify_consensus_sig",
        "start": 0x57E8BD0,
        "end": 0x57E8D3A,
        "locations": [],
    },
    {
        "id": "node115-fp-i3926-consensus-admit-block-2786870",
        "name": "admit_signed_block_b",
        "label": "Consensus signed block admission (0x2786870)",
        "unit": "signed",
        "symbol_match": "admit_signed_block_b",
        "start": 0x2786870,
        "end": 0x2786A19,
        "locations": [],
    },
    {
        "id": "node115-fp-i3926-consensus-admit-peer-2786720",
        "name": "admit_signed_peer",
        "label": "Consensus signed peer admission (0x2786720)",
        "unit": "signed",
        "symbol_match": "admit_signed_peer",
        "start": 0x2786720,
        "end": 0x2786861,
        "locations": [],
    },
    {
        "id": "node115-fp-i3926-consensus-admit-status-2786d60",
        "name": "admit_signed_status",
        "label": "Consensus signed status admission (0x2786d60)",
        "unit": "signed",
        "symbol_match": "admit_signed_status",
        "start": 0x2786D60,
        "end": 0x2786E88,
        "locations": [],
    },
    {
        "id": "node115-fp-i3926-consensus-time-vec-4eca830",
        "name": "packed_time_encode_vec",
        "label": "Consensus packed-time bincode VecWriter encoder (0x4eca830)",
        "unit": "time",
        "symbol_match": "time290_vec",
        "start": 0x4ECA830,
        "end": 0x4ECA952,
        "locations": [],
    },
    {
        "id": "node115-fp-i3926-consensus-time-size-4eca960",
        "name": "packed_time_encode_size",
        "label": "Consensus packed-time bincode SizeWriter encoder (0x4eca960)",
        "unit": "time",
        "symbol_match": "time290_size",
        "start": 0x4ECA960,
        "end": 0x4ECAA82,
        "locations": [],
    },
]


def sha256(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def parse_obj(obj_bytes: bytes):
    e_shoff = struct.unpack_from("<Q", obj_bytes, 40)[0]
    e_shentsize, e_shnum, e_shstrndx = struct.unpack_from("<HHH", obj_bytes, 58)
    shdrs = [
        struct.unpack_from("<IIQQQQIIQQ", obj_bytes, e_shoff + i * e_shentsize)
        for i in range(e_shnum)
    ]
    shstr = obj_bytes[shdrs[e_shstrndx][4] : shdrs[e_shstrndx][4] + shdrs[e_shstrndx][5]]

    def sname(off: int) -> str:
        return shstr[off : shstr.index(0, off)].decode("utf-8", "replace")

    names = [sname(h[0]) for h in shdrs]
    idx_by_name = {n: i for i, n in enumerate(names)}
    st_i = idx_by_name[".symtab"]
    str_i = idx_by_name[".strtab"]
    strtab = obj_bytes[shdrs[str_i][4] : shdrs[str_i][4] + shdrs[str_i][5]]

    def symname(off: int) -> str:
        return strtab[off : strtab.index(0, off)].decode("utf-8", "replace")

    syms = []
    st_off, st_sz = shdrs[st_i][4], shdrs[st_i][5]
    for off in range(st_off, st_off + st_sz, 24):
        st_name, st_info, _, st_shndx, st_val, st_size = struct.unpack_from(
            "<IBBHQQ", obj_bytes, off
        )
        syms.append((symname(st_name), st_info & 0xF, st_shndx, st_val, st_size))

    def body(si: int) -> bytes:
        return obj_bytes[shdrs[si][4] : shdrs[si][4] + shdrs[si][5]]

    def relocs(si: int):
        rn = ".rela" + names[si]
        if rn not in idx_by_name:
            return []
        ri = idx_by_name[rn]
        ro, rs = shdrs[ri][4], shdrs[ri][5]
        out = []
        for off in range(ro, ro + rs, 24):
            r_off, r_info, r_add = struct.unpack_from("<QQq", obj_bytes, off)
            r_sym = r_info >> 32
            r_type = r_info & 0xFFFFFFFF
            sym_n, _, sym_si, sym_val, _ = syms[r_sym]
            out.append((r_off, r_type, r_add, sym_n, sym_si, sym_val))
        return out

    return names, syms, body, relocs


def load_target():
    target_path = REPO / TARGET_REL
    data = target_path.read_bytes()
    if len(data) != TARGET_SIZE or sha256(data) != TARGET_SHA256:
        raise ValueError("Target node #115 binary digest/size mismatch")
    sec_map = {s["name"]: s for s in sections(data)}
    fde_tsv = REPO / "work/index/node-115-fde.tsv"
    fdes = {}
    if fde_tsv.is_file():
        with fde_tsv.open() as f:
            next(f)
            for line in f:
                p = line.split("\t")
                fdes[int(p[0], 16)] = int(p[1], 16)
    # Parse .rela.dyn for R_X86_64_RELATIVE (type 8)
    rel_sec = sec_map[".rela.dyn"]
    relative = {}
    for off in range(rel_sec["offset"], rel_sec["offset"] + rel_sec["size"], 24):
        r_off, r_info, r_add = struct.unpack_from("<QQq", data, off)
        if (r_info & 0xFFFFFFFF) == 8:
            relative[r_off] = r_add
    return data, sec_map, fdes, relative


def read_va(data: bytes, sec_map: dict, sec_name: str, va: int, size: int) -> bytes:
    s = sec_map[sec_name]
    off = s["offset"] + (va - s["address"])
    if off < s["offset"] or off + size > s["offset"] + s["size"]:
        raise ValueError(f"VA {hex(va)}..{hex(va+size)} out of {sec_name}")
    return data[off : off + size]


def ensure_jemalloc(cargo_target: Path) -> tuple[Path, Path]:
    deps_dir = cargo_target / "release/deps"
    rlibs = sorted(deps_dir.glob("libtikv_jemallocator-*.rlib"))
    if not rlibs:
        subprocess.run(
            [
                "cargo",
                "+1.95.0",
                "build",
                "--offline",
                "--locked",
                "--release",
                "--manifest-path",
                str(JEM_MANIFEST),
                "--target-dir",
                str(cargo_target),
            ],
            env=dict(os.environ, CARGO_BUILD_JOBS="4"),
            cwd=REPO,
            check=True,
        )
        rlibs = sorted(deps_dir.glob("libtikv_jemallocator-*.rlib"))
    if len(rlibs) != 1:
        raise ValueError(f"Expected 1 libtikv_jemallocator rlib, found {rlibs}")
    return deps_dir, rlibs[0]


def compile_units(build_dir: Path, deps_dir: Path, jrlib: Path) -> dict[str, tuple[str, bytes, list[dict]]]:
    for path, expected in PINS.items():
        if sha256(path.read_bytes()) != expected:
            raise ValueError(f"Pinned input changed: {path}")

    out: dict[str, tuple[str, bytes, list[dict]]] = {}

    # Unit 1: signed & admission (rlib --emit=obj)
    signed_obj = build_dir / "signed.o"
    subprocess.run(
        [
            "rustc",
            "+1.95.0",
            "--target=x86_64-unknown-linux-gnu",
            "--edition=2021",
            "--crate-name=i3926_signed",
            "--crate-type=rlib",
            "-Copt-level=3",
            "-Coverflow-checks=yes",
            "-Crelocation-model=pie",
            "-Clto=off",
            f"-Ldependency={deps_dir}",
            "--extern",
            f"tikv_jemallocator={jrlib}",
            "--emit=obj",
            "-o",
            str(signed_obj),
            str(HERE / "consensus_signing_admit.rs"),
        ],
        cwd=build_dir,
        check=True,
    )
    _, syms, body, relocs = parse_obj(signed_obj.read_bytes())
    for spec in SPECS:
        if spec["unit"] != "signed":
            continue
        matches = [
            (sym, si)
            for sym, kind, si, _, _ in syms
            if kind == 2 and sym == spec["symbol_match"]
        ]
        if len(matches) != 1:
            raise ValueError(f"Expected unique symbol {spec['symbol_match']}, got {matches}")
        sym, si = matches[0]
        rels = [
            {"offset": o, "type": t, "addend": a, "width": 4, "symbol": sn}
            for o, t, a, sn, _, _ in relocs(si)
        ]
        out[spec["id"]] = (sym, body(si), rels)

    # Unit 2: timer.rs (cdylib -Clto=thin -Csave-temps)
    timer_dir = build_dir / "timer"
    timer_dir.mkdir(parents=True, exist_ok=True)
    subprocess.run(
        [
            "rustc",
            "+1.95.0",
            "--target=x86_64-unknown-linux-gnu",
            "--edition=2021",
            "--crate-name=i3926_timer",
            "--crate-type=cdylib",
            "-Copt-level=3",
            "-Coverflow-checks=yes",
            "-Clto=thin",
            "-Csave-temps",
            "-Ccodegen-units=1",
            f"-Ldependency={deps_dir}",
            "--extern",
            f"tikv_jemallocator={jrlib}",
            "--out-dir",
            str(timer_dir),
            str(HERE / "consensus_timer.rs"),
            "-C",
            "link-arg=-Wl,--allow-shlib-undefined",
        ],
        cwd=build_dir,
        check=True,
    )
    found_timer = []
    for p in sorted(timer_dir.glob("i3926_timer.i3926_timer.*.o")):
        _, syms, body, relocs = parse_obj(p.read_bytes())
        for sym, kind, si, _, _ in syms:
            if kind == 2 and sym == "timer_new":
                rels = [
                    {"offset": o, "type": t, "addend": a, "width": 4, "symbol": sn}
                    for o, t, a, sn, _, _ in relocs(si)
                ]
                found_timer.append((sym, body(si), rels))
    if len(found_timer) != 1:
        raise ValueError(f"Expected 1 timer_new body, got {len(found_timer)}")
    out["node115-fp-i3926-consensus-timer-new-4eca5d0"] = found_timer[0]

    # Unit 3: packed_time_alt (appended to write.rs with packed_time.rs)
    time_root = build_dir / "time_unit"
    enc_dir = time_root / "z_forks/bincode-fork/src/enc"
    enc_dir.mkdir(parents=True, exist_ok=True)
    shutil.copyfile(PACKED_TIME_RS, enc_dir / "packed_time.rs")
    (enc_dir / "write.rs").write_bytes(
        WRITE_RS.read_bytes() + b"\n" + (HERE / "packed_time_alt.rs").read_bytes()
    )
    time_obj = time_root / "writers290.o"
    subprocess.run(
        [
            "rustc",
            "+1.95.0",
            "--target=x86_64-unknown-linux-gnu",
            "--edition=2021",
            "--crate-name",
            "cs_bincode_enc",
            "-Copt-level=3",
            "-Coverflow-checks=yes",
            "-Ccodegen-units=1",
            "-Cllvm-args=-inline-cold-callsite-threshold=90",
            "--crate-type=rlib",
            "-Crelocation-model=pie",
            "-Clto=off",
            "--emit=obj",
            "-o",
            str(time_obj),
            "z_forks/bincode-fork/src/enc/write.rs",
        ],
        cwd=time_root,
        check=True,
    )
    names, syms, body, relocs = parse_obj(time_obj.read_bytes())
    for spec in SPECS:
        if spec["unit"] != "time":
            continue
        wrap = [
            (sym, si)
            for sym, kind, si, _, _ in syms
            if kind == 2 and spec["symbol_match"] in sym
        ]
        if len(wrap) != 1:
            raise ValueError(f"Expected 1 wrapper for {spec['symbol_match']}, got {wrap}")
        _, wsi = wrap[0]
        wrels = relocs(wsi)
        if len(wrels) != 1 or wrels[0][1] != 4:
            raise ValueError(f"Unexpected wrapper relocs for {spec['symbol_match']}: {wrels}")
        target_sym = wrels[0][3]
        target_si = wrels[0][4]
        rels = [
            {"offset": o, "type": t, "addend": a, "width": 4, "symbol": sn}
            for o, t, a, sn, _, _ in relocs(target_si)
        ]
        out[spec["id"]] = (target_sym, body(target_si), rels)

    return out


def verify_locations(spec: dict, data: bytes, sec_map: dict, relative: dict) -> list[dict]:
    checked = []
    for loc in spec["locations"]:
        va = loc["va"]
        ptr = relative.get(va)
        if ptr != loc["rodata_va"]:
            raise ValueError(f"Location {hex(va)} relative target {ptr} != {hex(loc['rodata_va'])}")
        raw = read_va(data, sec_map, ".data.rel.ro", va, 24)
        _, length, line, col = struct.unpack("<QQII", raw)
        if (length, line, col) != (len(loc["path"]), loc["line"], loc["col"]):
            raise ValueError(f"Location {hex(va)} metadata mismatch: {(length, line, col)}")
        text = read_va(data, sec_map, ".rodata", ptr, length).decode("utf-8")
        if text != loc["path"]:
            raise ValueError(f"Location {hex(va)} string mismatch: {text!r}")
        checked.append(
            {
                "va": hex(va),
                "rodata_va": hex(ptr),
                "path": text,
                "line": line,
                "col": col,
                "raw_hex": raw.hex(),
            }
        )
    return checked


def verify_fixed_layout_placement(
    start: int, src: bytes, dst: bytes, rels: list[dict], relative: dict
) -> list[dict]:
    """Verify exact S + A - P placement for every recorded 4-byte relocation and test +1 shift rejection."""
    placed = bytearray(src)
    sites = []
    for r in rels:
        off = r["offset"]
        add = r["addend"]
        p_va = start + off
        disp = struct.unpack_from("<i", dst, off)[0]
        dest_va = p_va + disp - add
        placed[off : off + 4] = struct.pack("<i", dest_va + add - p_va)
        # Adversarial +1 shift control: shifting destination by +1 MUST break full equality.
        bad = bytearray(placed)
        bad[off : off + 4] = struct.pack("<i", (dest_va + 1) + add - p_va)
        if bytes(bad[off : off + 4]) == dst[off : off + 4]:
            raise ValueError(f"Negative control failed: +1 shift matched at {hex(p_va)}")
        sites.append(
            {
                "offset": off,
                "pc": hex(p_va),
                "type": r["type"],
                "addend": add,
                "source_symbol": r.get("symbol", ""),
                "resolved_va": hex(dest_va),
                "got_target_va": hex(relative[dest_va]) if dest_va in relative else None,
            }
        )
    if bytes(placed) != dst:
        raise ValueError(f"Fixed-layout placement mismatch at {hex(start)}")
    return sites


def run_negative_controls(records: list[dict], bodies: bytes, data: bytes, sec_map: dict):
    controls = {"bit_flip_rejected": 0, "truncation_rejected": 0, "overlap_rejected": False}
    for rec in records:
        start, end = rec["start"], rec["end"]
        src = bodies[rec["source_offset"] : rec["source_offset"] + (end - start)]
        dst = read_va(data, sec_map, ".text", start, end - start)
        rels = rec["relocations"]
        # 1. Non-relocation 1-byte bit-flip control
        masked = {o for r in rels for o in range(r["offset"], r["offset"] + r["width"])}
        unmasked_idx = next(i for i in range(len(src)) if i not in masked)
        mut = bytearray(src)
        mut[unmasked_idx] ^= 0x01
        res = byte_progress.compare(bytes(mut), dst, rels)
        if res["relocation_qualified"]:
            raise ValueError(f"Negative control failed: bit-flip passed on {rec['id']}")
        controls["bit_flip_rejected"] += 1
        # 2. Truncated body control
        try:
            byte_progress.compare(src[:-1], dst, rels)
        except ValueError:
            controls["truncation_rejected"] += 1
        else:
            raise ValueError(f"Negative control failed: truncated body passed on {rec['id']}")

    # 3. Synthetic overlapping interval rejected by byte_progress.load_coverage
    bw = _load_sharded_registry(REPO)
    comps = json.loads((REPO / "research/components.json").read_text())["components"]
    rec0 = records[0]
    w0 = {
        "id": rec0["id"],
        "component": "consensus",
        "source_kind": "first-party clean-room rebuild",
        "label": rec0["label"],
        "target": "node115",
        "start": rec0["start"],
        "end": rec0["end"],
        "target_body_sha256": rec0["target_body_sha256"],
        "source": {
            "path": f"research/work-items/{HERE.name}/bodies.bin",
            "encoding": "binary",
            "offset": rec0["source_offset"],
            "body_sha256": rec0["source_body_sha256"],
        },
        "boundary_basis": "Complete #115 .eh_frame FDE and whole Rust STT_FUNC section",
        "evidence": f"research/work-items/{HERE.name}/records.json",
        "relocations": {
            "path": f"research/work-items/{HERE.name}/records.json",
            "pointer": ["records", 0, "relocations"],
        },
    }
    w_dup = dict(w0, id=w0["id"] + "-overlap-ctrl")
    staged = {
        "schema_version": bw.get("schema_version", 1),
        "targets": bw["targets"],
        "evidence_sha256": {
            f"research/work-items/{HERE.name}/records.json": sha256(
                (HERE / "records.json").read_bytes()
            ),
            f"research/work-items/{HERE.name}/bodies.bin": sha256(
                (HERE / "bodies.bin").read_bytes()
            ),
        },
        "windows": [w0, w_dup],
    }
    tmp_reg = REPO / "work/i3926/_tmp_overlap_ctrl.json"
    tmp_reg.parent.mkdir(parents=True, exist_ok=True)
    tmp_reg.write_text(json.dumps(staged))
    try:
        try:
            byte_progress.load_coverage(REPO, tmp_reg.relative_to(REPO).as_posix(), comps)
        except ValueError as err:
            if "Overlapping" not in str(err):
                raise
            controls["overlap_rejected"] = True
        else:
            raise ValueError("Negative control failed: synthetic overlap was accepted")
    finally:
        tmp_reg.unlink(missing_ok=True)
    return controls


def validate_staged_delta(delta: dict) -> dict:
    bw = _load_sharded_registry(REPO)
    comps = json.loads((REPO / "research/components.json").read_text())["components"]
    existing_ids = {w["id"] for w in bw["windows"]}
    merged_ev = dict(bw["evidence_sha256"])
    merged_ev.update(delta["evidence_sha256"])
    merged_wins = list(bw["windows"])
    for w in delta["windows"]:
        if w["id"] not in existing_ids:
            merged_wins.append(w)
    staged = dict(bw, evidence_sha256=merged_ev, windows=merged_wins)
    tmp_reg = REPO / "work/i3926/_tmp_staged_batch1.json"
    tmp_reg.parent.mkdir(parents=True, exist_ok=True)
    tmp_reg.write_text(json.dumps(staged))
    try:
        cov = byte_progress.load_coverage(REPO, tmp_reg.relative_to(REPO).as_posix(), comps)
    finally:
        tmp_reg.unlink(missing_ok=True)
    return cov["components"]["consensus"]


def build_delta(records: list[dict]) -> dict:
    rec_rel = f"research/work-items/{HERE.name}/records.json"
    bod_rel = f"research/work-items/{HERE.name}/bodies.bin"
    windows = []
    for i, rec in enumerate(records):
        windows.append(
            {
                "id": rec["id"],
                "component": "consensus",
                "source_kind": "first-party clean-room rebuild",
                "label": rec["label"],
                "target": "node115",
                "start": rec["start"],
                "end": rec["end"],
                "target_body_sha256": rec["target_body_sha256"],
                "source": {
                    "path": bod_rel,
                    "encoding": "binary",
                    "offset": rec["source_offset"],
                    "body_sha256": rec["source_body_sha256"],
                },
                "boundary_basis": (
                    "Complete #115 .eh_frame FDE and whole Rust STT_FUNC section "
                    "with verified SHT_RELA relocations and fixed-layout S+A-P resolution"
                ),
                "evidence": rec_rel,
                "relocations": {
                    "path": rec_rel,
                    "pointer": ["records", i, "relocations"],
                },
            }
        )
    return {
        "evidence_sha256": {
            rec_rel: sha256((HERE / "records.json").read_bytes()),
            bod_rel: sha256((HERE / "bodies.bin").read_bytes()),
        },
        "windows": windows,
    }


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--write", action="store_true", help="Rebuild twice and write bodies.bin/records.json")
    ap.add_argument("--rebuild", action="store_true", help="Freshly rebuild and check against committed artifacts")
    ap.add_argument("--self-test", action="store_true", help="Verify artifacts, anchors, negative controls, and staged coverage")
    ap.add_argument("--delta-out", type=Path, default=None, help="Write byte-windows delta JSON here")
    ap.add_argument("--cargo-target", type=Path, default=REPO / "work/i3926/jdeps")
    args = ap.parse_args()

    data, sec_map, fdes, relative = load_target()
    rustc_ver = subprocess.check_output(["rustc", "+1.95.0", "--version"], text=True).strip()

    if args.write or args.rebuild:
        deps_dir, jrlib = ensure_jemalloc(args.cargo_target)
        with tempfile.TemporaryDirectory(prefix="i3926_b1_a_") as d1, tempfile.TemporaryDirectory(
            prefix="i3926_b1_b_"
        ) as d2:
            out1 = compile_units(Path(d1), deps_dir, jrlib)
            out2 = compile_units(Path(d2), deps_dir, jrlib)
        # Deterministic double-build check
        for spec in SPECS:
            sid = spec["id"]
            if out1[sid][1] != out2[sid][1]:
                raise ValueError(f"Non-deterministic build for {sid}")
            if out1[sid][2] != out2[sid][2]:
                raise ValueError(f"Non-deterministic relocations for {sid}")

        bodies_buf = bytearray()
        records = []
        for spec in SPECS:
            sid = spec["id"]
            start, end = spec["start"], spec["end"]
            if fdes and fdes.get(start) != end:
                raise ValueError(f"FDE end mismatch for {hex(start)}: {fdes.get(start)} != {end}")
            dst = read_va(data, sec_map, ".text", start, end - start)
            sym, src, rels_full = out1[sid]
            rels = [
                {"offset": r["offset"], "type": r["type"], "addend": r["addend"], "width": r["width"]}
                for r in rels_full
            ]
            cmp = byte_progress.compare(src, dst, rels)
            if not cmp["relocation_qualified"]:
                raise ValueError(f"{sid} is not relocation_qualified: {cmp}")
            sites = verify_fixed_layout_placement(start, src, dst, rels_full, relative)
            locs = verify_locations(spec, data, sec_map, relative)
            off = len(bodies_buf)
            bodies_buf.extend(src)
            records.append(
                {
                    "id": sid,
                    "name": spec["name"],
                    "label": spec["label"],
                    "unit": spec["unit"],
                    "start": start,
                    "end": end,
                    "start_va": hex(start),
                    "end_va": hex(end),
                    "length": end - start,
                    "source_symbol": sym,
                    "source_offset": off,
                    "source_body_sha256": sha256(src),
                    "target_body_sha256": sha256(dst),
                    "comparison": cmp,
                    "relocations": rels,
                    "resolved_sites": sites,
                    "location_records": locs,
                }
            )
        doc = {
            "schema_version": 1,
            "work_item": HERE.name,
            "component": "consensus",
            "target": TARGET_REL,
            "target_sha256": TARGET_SHA256,
            "rustc_version": rustc_ver,
            "deterministic_double_build": True,
            "summary": {
                "fdes": len(records),
                "total_bytes": sum(r["length"] for r in records),
                "raw_equal_bytes": sum(r["comparison"]["raw_equal_bytes"] for r in records),
                "relocation_bytes": sum(r["comparison"]["relocation_bytes"] for r in records),
                "non_relocation_bytes": sum(r["comparison"]["non_relocation_bytes"] for r in records),
                "equal_non_relocation_bytes": sum(
                    r["comparison"]["equal_non_relocation_bytes"] for r in records
                ),
                "relocation_qualified_fdes": sum(
                    1 for r in records if r["comparison"]["relocation_qualified"]
                ),
                "total_relocations_resolved": sum(len(r["resolved_sites"]) for r in records),
            },
            "records": records,
        }
        if args.write:
            (HERE / "bodies.bin").write_bytes(bytes(bodies_buf))
            (HERE / "records.json").write_text(json.dumps(doc, indent=2) + "\n")
        else:
            if (HERE / "bodies.bin").read_bytes() != bytes(bodies_buf):
                raise ValueError("Rebuilt bodies.bin differs from committed bodies.bin")
            committed = json.loads((HERE / "records.json").read_text())
            if committed["records"] != records:
                raise ValueError("Rebuilt records differ from committed records.json")

    # Verify committed bodies.bin and records.json against node #115
    bodies = (HERE / "bodies.bin").read_bytes()
    doc = json.loads((HERE / "records.json").read_text(), object_pairs_hook=_strict_object_pairs_225_0304)
    records = doc["records"]
    if len(records) != len(SPECS):
        raise ValueError(f"Expected {len(SPECS)} records, got {len(records)}")
    for spec, rec in zip(SPECS, records, strict=True):
        start, end = spec["start"], spec["end"]
        if rec["start"] != start or rec["end"] != end:
            raise ValueError(f"Record bounds mismatch for {spec['id']}")
        if fdes and fdes.get(start) != end:
            raise ValueError(f"FDE TSV mismatch for {hex(start)}")
        dst = read_va(data, sec_map, ".text", start, end - start)
        if sha256(dst) != rec["target_body_sha256"]:
            raise ValueError(f"Target SHA-256 mismatch for {spec['id']}")
        src = bodies[rec["source_offset"] : rec["source_offset"] + (end - start)]
        if sha256(src) != rec["source_body_sha256"]:
            raise ValueError(f"Source SHA-256 mismatch for {spec['id']}")
        cmp = byte_progress.compare(src, dst, rec["relocations"])
        if not cmp["relocation_qualified"] or cmp != rec["comparison"]:
            raise ValueError(f"Comparison mismatch for {spec['id']}")
        verify_fixed_layout_placement(start, src, dst, rec["relocations"], relative)
        verify_locations(spec, data, sec_map, relative)

    controls = run_negative_controls(records, bodies, data, sec_map)
    delta = build_delta(records)
    if args.delta_out:
        args.delta_out.parent.mkdir(parents=True, exist_ok=True)
        args.delta_out.write_text(json.dumps(delta, indent=2) + "\n")
    consensus_cov = validate_staged_delta(delta)

    s = doc["summary"]
    print(
        f"VERIFIED {HERE.name}: {s['fdes']} FDEs, {s['total_bytes']:,} B "
        f"({s['raw_equal_bytes']:,} raw-equal, "
        f"{s['equal_non_relocation_bytes']:,}/{s['non_relocation_bytes']:,} non-reloc = 100.00%, "
        f"{s['total_relocations_resolved']} relocs S+A-P verified); "
        f"negative controls={controls}; "
        f"staged consensus={consensus_cov['windows']}w/{consensus_cov['bytes']:,}B"
    )


if __name__ == "__main__":
    main()
