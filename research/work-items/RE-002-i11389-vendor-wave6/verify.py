#!/usr/bin/env python3
"""Offline verifier and generator for RE-002-i11389-vendor-wave6 (4 FDEs, 2,308 B).

Targets Linux x86-64 Hyperliquid node #115:
  SHA-256 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301

Rebuilds four uncovered vendored-crate .eh_frame FDEs from repo-vendored
permissive crates (`serde_core 1.0.229`, `serde_json 1.0.154`, `rmp-serde 1.3.0`,
`itoa 1.0.11`, `tikv-jemallocator 0.6.0`) using rustc 1.95.0 with
`--offline --locked` and an isolated empty `CARGO_HOME`, verifies deterministic
double-build, validates `byte_progress.compare` with 0 non-relocation byte diffs
against Node #115, runs Rust unit tests, executes 4 source negative controls
(one per target FDE), and executes 4 byte-mutation controls.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

PKT = Path(__file__).resolve().parent
ROOT = PKT.parents[2]
HARNESS = PKT / "harness"
NODE115_SHA256 = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"

BUILD_PROFILES = {
    "b_pair": {
        "subdir": "pair",
        "rustflags": "-C codegen-units=4 -C target-cpu=x86-64 -C save-temps",
        "clean_crates": ["b_pair", "l_pair"],
    },
    "b_sj": {
        "subdir": "sj",
        "rustflags": "-C codegen-units=2 -C target-cpu=x86-64 -C save-temps",
        "clean_crates": ["b_sj", "l_sj"],
    },
    "b_vec": {
        "subdir": "vec",
        "rustflags": "-C codegen-units=16 -C target-cpu=x86-64 -C save-temps",
        "clean_crates": ["b_vec", "l_vec"],
    },
}

TARGETS = [
    {
        "id": "node115-i11389-w6-serde-core-tuple-visitor-47f2a30",
        "label": "serde_core 1.0.229 TupleVisitor<BoleToken, TwoVar32>::visit_seq<SeqDeserializer<Copied<Iter<u8>>>> (0x47f2a30, 419 B)",
        "component": "foundation",
        "dependency": "vendored-crates",
        "crate": "serde_core-1.0.229",
        "source_kind": "published-crate rebuild",
        "pkg": "b_pair",
        "sym_substr": "TupleVisitor",
        "sym_substr2": "visit_seq",
        "start": 0x47F2A30,
        "end": 0x47F2A30 + 419,
    },
    {
        "id": "node115-i11389-w6-serde-json-serialize-entry-opt-cow-raw-173e740",
        "label": "serde_json 1.0.154 <Compound<&mut Vec<u8>, CompactFormatter> as SerializeMap>::serialize_entry<&str, &Option<Cow<RawValue>>> (0x173e740, 413 B)",
        "component": "foundation",
        "dependency": "vendored-crates",
        "crate": "serde_json-1.0.154",
        "source_kind": "published-crate rebuild",
        "pkg": "b_sj",
        "sym_substr": "serialize_entry",
        "sym_substr2": "",
        "start": 0x173E740,
        "end": 0x173E740 + 413,
    },
    {
        "id": "node115-i11389-w6-serde-core-vec-visitor-pair352-267b330",
        "label": "serde_core 1.0.229 VecVisitor<(u128, TxEnv336)>::visit_seq<SeqDeserializer<Copied<Iter<u8>>>> (0x267b330, 738 B)",
        "component": "foundation",
        "dependency": "vendored-crates",
        "crate": "serde_core-1.0.229",
        "source_kind": "published-crate rebuild",
        "pkg": "b_vec",
        "sym_substr": "VecVisitor",
        "sym_substr2": "visit_seq",
        "start": 0x267B330,
        "end": 0x267B330 + 738,
    },
    {
        "id": "node115-i11389-w6-serde-core-vec-visitor-pair352-38b2070",
        "label": "serde_core 1.0.229 VecVisitor<(u128, TxEnv336)>::visit_seq<SeqDeserializer<Copied<Iter<u8>>>> twin (0x38b2070, 738 B)",
        "component": "foundation",
        "dependency": "vendored-crates",
        "crate": "serde_core-1.0.229",
        "source_kind": "published-crate rebuild",
        "pkg": "b_vec",
        "sym_substr": "VecVisitor",
        "sym_substr2": "visit_seq",
        "start": 0x38B2070,
        "end": 0x38B2070 + 738,
    },
]

NEGATIVE_CONTROLS = [
    {
        "name": "pair_twovar32_shrink_to_24b",
        "target_id": "node115-i11389-w6-serde-core-tuple-visitor-47f2a30",
        "pkg": "b_pair",
        "rel_file": "l_pair/src/lib.rs",
        "old": "        A(u64, u64, u64),\n        B(u64, u64, u64),",
        "new": "        A(u64, u64),\n        B(u64, u64),",
    },
    {
        "name": "sj_optcow_omit_none_branch",
        "target_id": "node115-i11389-w6-serde-json-serialize-entry-opt-cow-raw-173e740",
        "pkg": "b_sj",
        "rel_file": "l_sj/src/lib.rs",
        "old": "            None => s.serialize_none(),",
        "new": "            None => s.serialize_bool(false),",
    },
    {
        "name": "vec_pair352_align_16_to_8",
        "target_id": "node115-i11389-w6-serde-core-vec-visitor-pair352-267b330",
        "pkg": "b_vec",
        "rel_file": "l_vec/src/lib.rs",
        "old": "pub al: u128",
        "new": "pub al: [u64; 2]",
        "replace_all": True,
        "extra_edits": [
            ("l_vec/src/lib.rs", "pub type Pair352 = (u128, TxEnv336);", "pub type Pair352 = ([u64; 2], TxEnv336);"),
            ("b_vec/src/main.rs", "const _: () = assert!(std::mem::align_of::<Pair352>() == 16);", "const _: () = assert!(std::mem::align_of::<Pair352>() == 8);"),
            ("b_vec/src/main.rs", "const _: () = assert!(std::mem::size_of::<Pair352>() == 0x160);", "const _: () = assert!(std::mem::size_of::<Pair352>() == 0x158);"),
            ("b_vec/src/main.rs", "al: 0,", "al: [0; 2],"),
            ("b_vec/src/main.rs", "force_grow_352(&mut v1, (0, TxEnv336::V0(mk_p0())));", "force_grow_352(&mut v1, ([0; 2], TxEnv336::V0(mk_p0())));"),
        ],
    },
    {
        "name": "vec_txenv336_pad_29_to_30",
        "target_id": "node115-i11389-w6-serde-core-vec-visitor-pair352-38b2070",
        "pkg": "b_vec",
        "rel_file": "l_vec/src/lib.rs",
        "old": "pad: [u64; 29]",
        "new": "pad: [u64; 30]",
        "replace_all": True,
        "extra_edits": [
            ("b_vec/src/main.rs", "const _: () = assert!(std::mem::size_of::<Pair352>() == 0x160);", "const _: () = assert!(std::mem::size_of::<Pair352>() == 0x170);"),
            ("b_vec/src/main.rs", "pad: [0; 29],", "pad: [0; 30],"),
        ],
    },
]

RELOC_KIND_BY_TYPE = {
    "R_X86_64_64": 1,
    "R_X86_64_PC32": 2,
    "R_X86_64_PLT32": 4,
    "R_X86_64_GOTPCREL": 9,
    "R_X86_64_GOTPCRELX": 41,
    "R_X86_64_REX_GOTPCRELX": 42,
}


def sha256_bytes(b: bytes) -> str:
    return hashlib.sha256(b).hexdigest()


def sha256_file(p: Path) -> str:
    h = hashlib.sha256()
    with p.open("rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def find_node115() -> Path:
    env = os.environ.get("HL_NODE_115")
    cand = Path(env) if env else ROOT / "artifacts" / "node" / "115" / "hl-node"
    if not cand.is_file():
        raise FileNotFoundError(f"Node #115 ELF not found at {cand}")
    digest = sha256_file(cand)
    if digest != NODE115_SHA256:
        raise RuntimeError(f"Node #115 SHA-256 mismatch: {digest} != {NODE115_SHA256}")
    return cand


def read_text_section(node: Path) -> tuple[int, int, bytes]:
    out = subprocess.check_output(["readelf", "-SW", str(node)], text=True)
    for line in out.splitlines():
        if " .text " in line:
            parts = line.split()
            i = parts.index(".text")
            va = int(parts[i + 2], 16)
            off = int(parts[i + 3], 16)
            sz = int(parts[i + 4], 16)
            with node.open("rb") as f:
                f.seek(off)
                data = f.read(sz)
            return va, off, data
    raise RuntimeError("Could not locate .text section in Node #115 ELF")


def cargo_rustc_cmd() -> tuple[list[str], str]:
    for prefix in [["cargo", "+1.95.0"], ["cargo"]]:
        r = subprocess.run(prefix + ["--version"], capture_output=True, text=True)
        if r.returncode == 0:
            rv = subprocess.check_output(
                (["rustc", "+1.95.0", "--version"] if len(prefix) == 2 else ["rustc", "--version"]),
                text=True,
            ).strip()
            if "1.95.0" in rv:
                return prefix, rv
    raise RuntimeError("rustc 1.95.0 not found")


def extract_symbol_from_objs(
    deps_dir: Path, pkg: str, sym_substr: str, sym_substr2: str, want_size: int
) -> tuple[str, bytes, list[dict]]:
    matches = []
    for obj in sorted(deps_dir.glob(f"{pkg}-*.rcgu.o")):
        sym_out = subprocess.check_output(["readelf", "-sW", str(obj)], text=True)
        dem_out = subprocess.check_output(["readelf", "-sW", "--demangle", str(obj)], text=True)
        raw_lines = sym_out.splitlines()
        dem_lines = dem_out.splitlines()
        secs: dict[int, tuple[str, int, int]] | None = None
        rel_out: str | None = None
        ob: bytes | None = None
        for rl, dl in zip(raw_lines, dem_lines):
            if " FUNC " not in dl or sym_substr not in dl:
                continue
            if sym_substr2 and sym_substr2 not in dl:
                continue
            rp = rl.split(None, 7)
            if len(rp) < 8:
                continue
            sz = int(rp[2], 0)
            if sz != want_size:
                continue
            shndx = int(rp[6])
            mangled = rp[7]
            if secs is None:
                secs = {}
                for sl in subprocess.check_output(["readelf", "-SW", str(obj)], text=True).splitlines():
                    m = re.search(r"\[\s*(\d+)\]\s+(\S+)\s+\S+\s+[0-9a-f]+\s+([0-9a-f]+)\s+([0-9a-f]+)", sl)
                    if m:
                        secs[int(m.group(1))] = (m.group(2), int(m.group(3), 16), int(m.group(4), 16))
                rel_out = subprocess.check_output(["readelf", "-rW", str(obj)], text=True)
                ob = obj.read_bytes()
            sname, soff, _ = secs[shndx]
            body = ob[soff : soff + sz]
            relocs = []
            in_r = False
            for rel_line in rel_out.splitlines():
                if rel_line.startswith("Relocation section "):
                    in_r = f"'.rela{sname}'" in rel_line
                elif in_r and re.match(r"^[0-9a-f]{16}\s", rel_line):
                    parts = rel_line.split()
                    roff = int(parts[0], 16)
                    rtype = parts[2]
                    width = 8 if rtype == "R_X86_64_64" else 4
                    kind = RELOC_KIND_BY_TYPE[rtype]
                    addend = 0
                    if len(parts) >= 7 and parts[-2] in ("+", "-"):
                        addend = int(parts[-1], 16) * (1 if parts[-2] == "+" else -1)
                    relocs.append({"offset": roff, "width": width, "kind": kind, "addend": addend, "type": rtype})
            relocs.sort(key=lambda x: x["offset"])
            matches.append((mangled, body, relocs))
    if len(matches) != 1:
        raise RuntimeError(f"Expected 1 match for {pkg}/{sym_substr} size={want_size}, found {len(matches)}")
    return matches[0]


def load_byte_progress():
    if str(ROOT / "tools") not in sys.path:
        sys.path.insert(0, str(ROOT / "tools"))
    import byte_progress

    return byte_progress


def compare_window(target: bytes, source: bytes, relocs: list[dict]) -> tuple[int, int, bool]:
    if any(r["offset"] + r["width"] > len(target) for r in relocs):
        raise ValueError('relocation past end of window')
    bp = load_byte_progress()
    res = bp.compare(source, target, relocs)
    return (
        int(res["raw_equal_bytes"]),
        len(res["non_relocation_difference_offsets"]),
        bool(res["relocation_qualified"]),
    )


def build_pkg(
    cargo_prefix: list[str],
    src_dir: Path,
    base_target_dir: Path,
    pkg: str,
    empty_cargo_home: Path,
) -> Path:
    prof = BUILD_PROFILES[pkg]
    tdir = base_target_dir / prof["subdir"]
    env = dict(os.environ)
    env["RUSTFLAGS"] = prof["rustflags"]
    env["CARGO_HOME"] = str(empty_cargo_home)
    cmd = cargo_prefix + [
        "build",
        "--offline",
        "--locked",
        "--release",
        "-p",
        pkg,
        "--manifest-path",
        str(src_dir / "Cargo.toml"),
        "--target-dir",
        str(tdir),
    ]
    r = subprocess.run(cmd, env=env, capture_output=True, text=True)
    if r.returncode != 0:
        raise RuntimeError(f"cargo build -p {pkg} failed:\n{r.stderr}")
    return tdir


def run_rust_tests(
    cargo_prefix: list[str], src_dir: Path, target_dir: Path, empty_cargo_home: Path
) -> list[str]:
    env = dict(os.environ)
    env["CARGO_HOME"] = str(empty_cargo_home)
    env.pop("RUSTFLAGS", None)
    results = []
    for pkg in ["l_pair", "l_sj", "l_vec"]:
        cmd = cargo_prefix + [
            "test",
            "--lib",
            "--offline",
            "--locked",
            "-p",
            pkg,
            "--manifest-path",
            str(src_dir / "Cargo.toml"),
            "--target-dir",
            str(target_dir),
        ]
        r = subprocess.run(cmd, env=env, capture_output=True, text=True)
        if r.returncode != 0:
            raise RuntimeError(f"cargo test -p {pkg} failed:\n{r.stdout}\n{r.stderr}")
        for line in r.stdout.splitlines():
            if line.startswith("test result:"):
                results.append(f"{pkg}: {line}")
    return results


def run_negative_controls(
    cargo_prefix: list[str],
    text_va: int,
    text_bytes: bytes,
    base_target_dir: Path,
    empty_cargo_home: Path,
) -> list[dict]:
    tgt_by_id = {t["id"]: t for t in TARGETS}
    out = []
    with tempfile.TemporaryDirectory(prefix="re002_w6_neg_") as tmp:
        ws = Path(tmp) / "ws"
        shutil.copytree(HARNESS, ws)
        # Re-anchor relative [patch.crates-io] paths so the temp workspace still resolves repo-vendored crates
        cargo_toml = ws / "Cargo.toml"
        patched = cargo_toml.read_text().replace(
            'path = "../../../../src/', f'path = "{(ROOT / "src").as_posix()}/'
        )
        cargo_toml.write_text(patched)
        for nc in NEGATIVE_CONTROLS:
            backups: list[tuple[Path, str]] = []
            f = ws / nc["rel_file"]
            orig = f.read_text()
            backups.append((f, orig))
            assert nc["old"] in orig, f"pattern missing in {nc['rel_file']}"
            if nc.get("replace_all"):
                f.write_text(orig.replace(nc["old"], nc["new"]))
            else:
                f.write_text(orig.replace(nc["old"], nc["new"], 1))
            for rel_e, e_old, e_new in nc.get("extra_edits", []):
                ef = ws / rel_e
                eo = ef.read_text()
                backups.append((ef, eo))
                assert e_old in eo, f"extra pattern missing in {rel_e}"
                ef.write_text(eo.replace(e_old, e_new, 1))

            prof = BUILD_PROFILES[nc["pkg"]]
            sub_base = base_target_dir / prof["subdir"]
            troot = Path(tmp) / f"t_{nc['name']}"
            tdir = troot / prof["subdir"]
            shutil.copytree(sub_base, tdir)
            for cname in prof["clean_crates"]:
                for old_o in (tdir / "release" / "deps").glob(f"{cname}-*"):
                    if old_o.is_file():
                        old_o.unlink()
                for old_fp in (tdir / "release" / ".fingerprint").glob(f"{cname}-*"):
                    shutil.rmtree(old_fp, ignore_errors=True)
            try:
                build_pkg(cargo_prefix, ws, troot, nc["pkg"], empty_cargo_home)
                t = tgt_by_id[nc["target_id"]]
                want_len = t["end"] - t["start"]
                tgt_slice = text_bytes[t["start"] - text_va : t["end"] - text_va]
                try:
                    _, body, relocs = extract_symbol_from_objs(
                        tdir / "release" / "deps", nc["pkg"], t["sym_substr"], t["sym_substr2"], want_len
                    )
                    _, diffs, qual = compare_window(tgt_slice, body, relocs)
                    rejected = (diffs > 0) or (not qual)
                    reason = f"{diffs} non-reloc byte diffs"
                    min_diffs = diffs
                except RuntimeError:
                    rejected = True
                    reason = "symbol extent changed (no same-length match)"
                    min_diffs = 1
            finally:
                for bf, bo in reversed(backups):
                    bf.write_text(bo)
            if not rejected:
                raise RuntimeError(f"Negative control {nc['name']} was NOT rejected!")
            out.append({
                "name": nc["name"],
                "target_id": nc["target_id"],
                "min_non_reloc_diffs": min_diffs,
                "reason": reason,
                "rejected": True,
            })
    return out


def check_byte_flip_controls(records: list[dict], bodies: bytes, text_va: int, text_bytes: bytes) -> None:
    for r in records:
        tgt_slice = text_bytes[r["start"] - text_va : r["end"] - text_va]
        src = bytearray(bodies[r["source_offset"] : r["source_offset"] + r["source_length"]])
        rel_mask = {k for rel in r["relocations"] for k in range(rel["offset"], rel["offset"] + rel["width"])}
        flip_idx = next(i for i in range(len(src)) if i not in rel_mask)
        src[flip_idx] ^= 0x01
        _, diffs, qual = compare_window(tgt_slice, bytes(src), r["relocations"])
        if diffs != 1 or qual:
            raise RuntimeError(f"Byte-flip control failed for {r['id']}: diffs={diffs}, qual={qual}")


def check_live_overlaps() -> None:
    bp = load_byte_progress()
    reg = bp.load_registry(ROOT)
    for w in reg["windows"]:
        ws = int(w["start"], 0) if isinstance(w["start"], str) else w["start"]
        we = int(w["end"], 0) if isinstance(w["end"], str) else w["end"]
        wid = w.get("id", "")
        for t in TARGETS:
            if wid == t["id"]:
                continue
            if not (we <= t["start"] or ws >= t["end"]):
                raise RuntimeError(f"Overlap between {t['id']} and existing registry window {wid}")


def check_manifest() -> None:
    manifest = PKT / "MANIFEST.sha256"
    if not manifest.is_file():
        raise FileNotFoundError(f"Missing {manifest}")
    for line in manifest.read_text().splitlines():
        if not line.strip():
            continue
        digest, rel = line.strip().split("  ", 1)
        p = PKT / rel
        if not p.is_file():
            raise FileNotFoundError(f"Manifest entry missing: {rel}")
        actual = sha256_file(p)
        if actual != digest:
            raise RuntimeError(f"Manifest digest mismatch on {rel}: {actual} != {digest}")


def write_manifest() -> None:
    entries = []
    for p in sorted(PKT.rglob("*")):
        if not p.is_file():
            continue
        rel = p.relative_to(PKT).as_posix()
        if rel == "MANIFEST.sha256" or "__pycache__" in rel or rel.endswith(".pyc"):
            continue
        entries.append(f"{sha256_file(p)}  {rel}")
    (PKT / "MANIFEST.sha256").write_text("\n".join(entries) + "\n")


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--write", action="store_true", help="Regenerate bodies.bin, records.json, offline.log, MANIFEST.sha256")
    ap.add_argument("--skip-controls", action="store_true", help="Skip negative controls (faster check)")
    args = ap.parse_args()

    node = find_node115()
    text_va, _, text_bytes = read_text_section(node)
    cargo_prefix, rustc_ver = cargo_rustc_cmd()
    check_live_overlaps()

    with tempfile.TemporaryDirectory(prefix="re002_w6_build_") as tmp:
        empty_home = Path(tmp) / "empty_cargo_home"
        empty_home.mkdir()
        t1 = Path(tmp) / "build1"
        t2 = Path(tmp) / "build2"
        pkgs = ["b_pair", "b_sj", "b_vec"]
        t1_dirs = {p: build_pkg(cargo_prefix, HARNESS, t1, p, empty_home) for p in pkgs}
        t2_dirs = {p: build_pkg(cargo_prefix, HARNESS, t2, p, empty_home) for p in pkgs}

        unit_tests = run_rust_tests(cargo_prefix, HARNESS, Path(tmp) / "tests", empty_home)

        bodies = bytearray()
        records = []
        total_raw_eq = 0
        total_relocs = 0

        for t in TARGETS:
            length = t["end"] - t["start"]
            tgt_slice = text_bytes[t["start"] - text_va : t["end"] - text_va]
            m1, b1, r1 = extract_symbol_from_objs(
                t1_dirs[t["pkg"]] / "release" / "deps", t["pkg"], t["sym_substr"], t["sym_substr2"], length
            )
            m2, b2, r2 = extract_symbol_from_objs(
                t2_dirs[t["pkg"]] / "release" / "deps", t["pkg"], t["sym_substr"], t["sym_substr2"], length
            )
            if b1 != b2 or r1 != r2 or m1 != m2:
                raise RuntimeError(f"Non-deterministic build for {t['id']}")
            raw_eq, diffs, qual = compare_window(tgt_slice, b1, r1)
            if diffs != 0 or not qual:
                raise RuntimeError(f"{t['id']} failed compare: diffs={diffs}, qual={qual}")
            off = len(bodies)
            bodies.extend(b1)
            total_raw_eq += raw_eq
            total_relocs += len(r1)
            records.append({
                "id": t["id"],
                "label": t["label"],
                "component": t["component"],
                "dependency": t["dependency"],
                "crate": t["crate"],
                "source_kind": t["source_kind"],
                "start": t["start"],
                "end": t["end"],
                "target_body_sha256": sha256_bytes(tgt_slice),
                "source_body_sha256": sha256_bytes(b1),
                "source_offset": off,
                "source_length": length,
                "raw_equal_bytes": raw_eq,
                "non_relocation_diffs": 0,
                "relocation_qualified": True,
                "harness_symbol": m1,
                "relocations": r1,
            })

        check_byte_flip_controls(records, bytes(bodies), text_va, text_bytes)
        neg_controls = (
            []
            if args.skip_controls
            else run_negative_controls(cargo_prefix, text_va, text_bytes, t1, empty_home)
        )

    if args.write:
        (PKT / "bodies.bin").write_bytes(bytes(bodies))
        payload = {
            "target_sha256": NODE115_SHA256,
            "rustc": rustc_ver,
            "empty_cargo_home_verified": True,
            "profiles": {
                k: {
                    "flags": [
                        "--offline",
                        "--locked",
                        "--release",
                        *v["rustflags"].split(),
                        "-Coverflow-checks=yes",
                        "-Clto=thin",
                    ]
                }
                for k, v in BUILD_PROFILES.items()
            },
            "total_bytes": len(bodies),
            "total_raw_equal_bytes": total_raw_eq,
            "total_relocations": total_relocs,
            "deterministic_double_build": True,
            "byte_flip_controls_rejected": len(records),
            "negative_controls": neg_controls,
            "rust_unit_tests": unit_tests,
            "records": records,
        }
        (PKT / "records.json").write_text(json.dumps(payload, indent=2) + "\n")
        log_lines = [
            f"target_sha256: {NODE115_SHA256}",
            f"rustc: {rustc_ver}",
            "empty_cargo_home: true",
            f"total_fdes: {len(records)}",
            f"total_bytes: {len(bodies)}",
            f"total_raw_equal_bytes: {total_raw_eq}",
            f"total_relocations: {total_relocs}",
            "deterministic_double_build: true",
            f"byte_flip_controls_rejected: {len(records)}/{len(records)}",
            "live_registry_overlaps: 0",
        ]
        for r in records:
            log_lines.append(
                f"  {r['start']:#x}..{r['end']:#x} ({r['source_length']} B) raw_eq={r['raw_equal_bytes']} relocs={len(r['relocations'])} diffs=0 {r['id']}"
            )
        for nc in neg_controls:
            log_lines.append(f"  neg_control {nc['name']}: rejected={nc['rejected']} ({nc['reason']})")
        for ut in unit_tests:
            log_lines.append(f"  rust_test {ut}")
        (PKT / "offline.log").write_text("\n".join(log_lines) + "\n")
        write_manifest()
        print(f"WROTE {PKT.name}: {len(records)} FDEs, {len(bodies)} B, {total_raw_eq} raw-eq, {total_relocs} relocs, 0 diffs")
        return 0

    check_manifest()
    saved_bodies = (PKT / "bodies.bin").read_bytes()
    saved_records = json.loads((PKT / "records.json").read_text())
    if saved_bodies != bytes(bodies):
        raise RuntimeError("Rebuilt bodies.bin differs from committed bodies.bin")

    def _norm(recs: list[dict]) -> list[dict]:
        return [{**r, "harness_symbol": r["harness_symbol"].split("17h", 1)[0]} for r in recs]

    if _norm(saved_records["records"]) != _norm(records):
        raise RuntimeError("Rebuilt records differ from committed records.json")
    print(f"PASS {PKT.name}: {len(records)} FDEs, {len(bodies)} B, {total_raw_eq} raw-eq, {total_relocs} relocs, 0 diffs")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
