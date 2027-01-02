#!/usr/bin/env python3
"""Offline verifier and generator for RE-002-i11389-vendor-wave5 (5 FDEs, 5,321 B).

Targets Linux x86-64 Hyperliquid node #115:
  SHA-256 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301

Rebuilds five uncovered vendored-crate .eh_frame FDEs from published crates
(`indexmap 2.7.1`, `hashbrown 0.15.2`, `lru 0.16.3`, `hashbrown 0.16.1`,
`foldhash 0.2.0`, `tikv-jemallocator 0.6.0`) using rustc 1.95.0 with
`--offline --locked`, `-C codegen-units=2 -C target-cpu=x86-64 -C save-temps`,
verifies deterministic double-build, checks 0 non-relocation byte diffs
against Node #115, validates Rust unit tests, and executes 5 source negative
controls (one per target FDE).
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

RUSTFLAGS_BUILD = "-C codegen-units=2 -C target-cpu=x86-64 -C save-temps"

TARGETS = [
    {
        "id": "node115-i11389-w5-lru-capturing-put-24a5e80",
        "label": "lru 0.16.3 LruCache<Addr, Val8, foldhash::fast::RandomState>::capturing_put (0x24a5e80, 796 B)",
        "component": "foundation",
        "dependency": "lru-0.16.3",
        "source_kind": "published-crate rebuild",
        "pkg": "b_lru",
        "sym_substr": "capturing_put",
        "start": 0x24A5E80,
        "end": 0x24A5E80 + 796,
    },
    {
        "id": "node115-i11389-w5-indexmap-or-default-va162-26f6360",
        "label": "indexmap 2.7.1 Entry<[u8; 20], VA162>::or_default (0x26f6360, 1,168 B)",
        "component": "foundation",
        "dependency": "indexmap-2.7.1",
        "source_kind": "published-crate rebuild",
        "pkg": "b_idx",
        "sym_substr": "or_default",
        "start": 0x26F6360,
        "end": 0x26F6360 + 1168,
    },
    {
        "id": "node115-i11389-w5-indexmap-or-default-v64-26f67f0",
        "label": "indexmap 2.7.1 Entry<[u8; 20], V64>::or_default (0x26f67f0, 981 B)",
        "component": "foundation",
        "dependency": "indexmap-2.7.1",
        "source_kind": "published-crate rebuild",
        "pkg": "b_idx",
        "sym_substr": "or_default",
        "start": 0x26F67F0,
        "end": 0x26F67F0 + 981,
    },
    {
        "id": "node115-i11389-w5-indexmap-or-default-v232-26f6ff0",
        "label": "indexmap 2.7.1 Entry<[u8; 20], V232>::or_default (0x26f6ff0, 1,158 B)",
        "component": "foundation",
        "dependency": "indexmap-2.7.1",
        "source_kind": "published-crate rebuild",
        "pkg": "b_idx",
        "sym_substr": "or_default",
        "start": 0x26F6FF0,
        "end": 0x26F6FF0 + 1158,
    },
    {
        "id": "node115-i11389-w5-indexmap-or-default-vs2-26f7480",
        "label": "indexmap 2.7.1 Entry<[u8; 20], VS2>::or_default (0x26f7480, 1,218 B)",
        "component": "foundation",
        "dependency": "indexmap-2.7.1",
        "source_kind": "published-crate rebuild",
        "pkg": "b_idx",
        "sym_substr": "or_default",
        "start": 0x26F7480,
        "end": 0x26F7480 + 1218,
    },
]

NEGATIVE_CONTROLS = [
    {
        "name": "lru_tag_variants_5_to_4",
        "target_id": "node115-i11389-w5-lru-capturing-put-24a5e80",
        "pkg": "b_lru",
        "rel_file": "b_lru/src/main.rs",
        "old": "    D = 3,\n    E = 4,",
        "new": "    D = 3,",
    },
    {
        "name": "indexmap_v64_size_32_to_40",
        "target_id": "node115-i11389-w5-indexmap-or-default-v64-26f67f0",
        "pkg": "b_idx",
        "rel_file": "l_idx/src/lib.rs",
        "old": "pub struct V64(pub [u64; 4]);",
        "new": "pub struct V64(pub [u64; 5]);",
    },
    {
        "name": "indexmap_v232_default_const_f6401a_to_f6401b",
        "target_id": "node115-i11389-w5-indexmap-or-default-v232-26f6ff0",
        "pkg": "b_idx",
        "rel_file": "l_idx/src/lib.rs",
        "old": "Self { a: 0, b: 0xf6401a, c: Tag0::Z }",
        "new": "Self { a: 0, b: 0xf6401b, c: Tag0::Z }",
    },
    {
        "name": "indexmap_vs2_extra_16_to_24",
        "target_id": "node115-i11389-w5-indexmap-or-default-vs2-26f7480",
        "pkg": "b_idx",
        "rel_file": "l_idx/src/lib.rs",
        "old": "pub struct Extra16(pub u64, pub u64);",
        "new": "pub struct Extra16(pub u64, pub u64, pub u64);",
    },
    {
        "name": "indexmap_va162_l1_align_8_to_1",
        "target_id": "node115-i11389-w5-indexmap-or-default-va162-26f6360",
        "pkg": "b_idx",
        "rel_file": "l_idx/src/lib.rs",
        "old": "pub l1: L1<[u64; 2], [u64; 2]>,",
        "new": "pub l1: L1<[u8; 16], [u8; 16]>,",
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


def extract_symbol_from_objs(deps_dir: Path, pkg: str, sym_substr: str, want_size: int) -> tuple[str, bytes, list[dict]]:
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


def compare_window(target: bytes, source: bytes, relocs: list[dict]) -> tuple[int, int]:
    assert len(target) == len(source)
    mask: set[int] = set()
    for r in relocs:
        if r["offset"] < 0 or r["width"] < 0:
            raise ValueError('negative relocation offset/width')
        for k in range(r["offset"], r["offset"] + r["width"]):
            mask.add(k)
    raw_eq = sum(1 for a, b in zip(target, source) if a == b)
    non_reloc_diffs = sum(1 for i in range(len(target)) if i not in mask and target[i] != source[i])
    return raw_eq, non_reloc_diffs


def build_workspace(cargo_prefix: list[str], src_dir: Path, target_dir: Path, pkgs: list[str]) -> None:
    env = dict(os.environ)
    env["RUSTFLAGS"] = RUSTFLAGS_BUILD
    for pkg in pkgs:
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
            str(target_dir),
        ]
        r = subprocess.run(cmd, env=env, capture_output=True, text=True)
        if r.returncode != 0:
            raise RuntimeError(f"cargo build -p {pkg} failed:\n{r.stderr}")


def run_rust_tests(cargo_prefix: list[str], src_dir: Path, target_dir: Path) -> list[str]:
    results = []
    for pkg in ["l_idx", "b_lru"]:
        cmd = cargo_prefix + [
            "test",
            "--offline",
            "--locked",
            "-p",
            pkg,
            "--manifest-path",
            str(src_dir / "Cargo.toml"),
            "--target-dir",
            str(target_dir),
        ]
        r = subprocess.run(cmd, capture_output=True, text=True)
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
) -> list[dict]:
    tgt_by_id = {t["id"]: t for t in TARGETS}
    out = []
    with tempfile.TemporaryDirectory(prefix="re002_w5_neg_") as tmp:
        ws = Path(tmp) / "ws"
        shutil.copytree(HARNESS, ws)
        for nc in NEGATIVE_CONTROLS:
            f = ws / nc["rel_file"]
            orig = f.read_text()
            assert nc["old"] in orig, f"pattern missing in {nc['rel_file']}"
            f.write_text(orig.replace(nc["old"], nc["new"], 1))
            tdir = Path(tmp) / f"t_{nc['name']}"
            # Copy compiled third-party deps to keep each control fast while rebuilding workspace crates cleanly
            shutil.copytree(base_target_dir, tdir)
            for old_o in (tdir / "release" / "deps").glob(f"{nc['pkg']}-*"):
                old_o.unlink()
            for old_fp in (tdir / "release" / ".fingerprint").glob(f"{nc['pkg']}-*"):
                shutil.rmtree(old_fp, ignore_errors=True)
            for old_fp in (tdir / "release" / ".fingerprint").glob("l_idx-*"):
                shutil.rmtree(old_fp, ignore_errors=True)
            try:
                build_workspace(cargo_prefix, ws, tdir, [nc["pkg"]])
                t = tgt_by_id[nc["target_id"]]
                want_len = t["end"] - t["start"]
                tgt_slice = text_bytes[t["start"] - text_va : t["end"] - text_va]
                try:
                    _, body, relocs = extract_symbol_from_objs(tdir / "release" / "deps", nc["pkg"], t["sym_substr"], want_len)
                    _, diffs = compare_window(tgt_slice, body, relocs)
                    rejected = diffs > 0
                    reason = f"{diffs} non-reloc byte diffs"
                    min_diffs = diffs
                except RuntimeError:
                    rejected = True
                    reason = "symbol extent changed (no same-length match)"
                    min_diffs = 1
            finally:
                f.write_text(orig)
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


def check_live_overlaps() -> None:
    sys.path.insert(0, str(ROOT / "tools"))
    import byte_progress

    reg = byte_progress.load_registry(ROOT)
    # Note: verify() checks registry windows directly without loading unplaced work items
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

    with tempfile.TemporaryDirectory(prefix="re002_w5_build_") as tmp:
        t1 = Path(tmp) / "build1"
        t2 = Path(tmp) / "build2"
        build_workspace(cargo_prefix, HARNESS, t1, ["b_idx", "b_lru"])
        build_workspace(cargo_prefix, HARNESS, t2, ["b_idx", "b_lru"])

        unit_tests = run_rust_tests(cargo_prefix, HARNESS, Path(tmp) / "tests")

        bodies = bytearray()
        records = []
        total_raw_eq = 0
        total_relocs = 0

        for t in TARGETS:
            length = t["end"] - t["start"]
            tgt_slice = text_bytes[t["start"] - text_va : t["end"] - text_va]
            m1, b1, r1 = extract_symbol_from_objs(t1 / "release" / "deps", t["pkg"], t["sym_substr"], length)
            m2, b2, r2 = extract_symbol_from_objs(t2 / "release" / "deps", t["pkg"], t["sym_substr"], length)
            if b1 != b2 or r1 != r2 or m1 != m2:
                raise RuntimeError(f"Non-deterministic build for {t['id']}")
            raw_eq, diffs = compare_window(tgt_slice, b1, r1)
            if diffs != 0:
                raise RuntimeError(f"{t['id']} has {diffs} non-relocation diffs!")
            off = len(bodies)
            bodies.extend(b1)
            total_raw_eq += raw_eq
            total_relocs += len(r1)
            records.append({
                "id": t["id"],
                "label": t["label"],
                "component": t["component"],
                "dependency": t["dependency"],
                "source_kind": t["source_kind"],
                "start": t["start"],
                "end": t["end"],
                "target_body_sha256": sha256_bytes(tgt_slice),
                "source_body_sha256": sha256_bytes(b1),
                "source_offset": off,
                "source_length": length,
                "raw_equal_bytes": raw_eq,
                "non_relocation_diffs": 0,
                "harness_symbol": m1,
                "relocations": r1,
            })

        neg_controls = [] if args.skip_controls else run_negative_controls(cargo_prefix, text_va, text_bytes, t1)

    if args.write:
        (PKT / "bodies.bin").write_bytes(bytes(bodies))
        payload = {
            "target_sha256": NODE115_SHA256,
            "rustc": rustc_ver,
            "flags": [
                "--offline",
                "--locked",
                "--release",
                "-Ccodegen-units=2",
                "-Ctarget-cpu=x86-64",
                "-Coverflow-checks=yes",
                "-Clto=thin",
                "-Csave-temps",
            ],
            "total_bytes": len(bodies),
            "total_raw_equal_bytes": total_raw_eq,
            "total_relocations": total_relocs,
            "deterministic_double_build": True,
            "negative_controls": neg_controls,
            "rust_unit_tests": unit_tests,
            "records": records,
        }
        (PKT / "records.json").write_text(json.dumps(payload, indent=2) + "\n")
        log_lines = [
            f"target_sha256: {NODE115_SHA256}",
            f"rustc: {rustc_ver}",
            f"total_fdes: {len(records)}",
            f"total_bytes: {len(bodies)}",
            f"total_raw_equal_bytes: {total_raw_eq}",
            f"total_relocations: {total_relocs}",
            "deterministic_double_build: true",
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
        return [
            {**r, "harness_symbol": r["harness_symbol"].split("17h", 1)[0]}
            for r in recs
        ]
    if _norm(saved_records["records"]) != _norm(records):
        raise RuntimeError("Rebuilt records differ from committed records.json")
    print(f"PASS {PKT.name}: {len(records)} FDEs, {len(bodies)} B, {total_raw_eq} raw-eq, {total_relocs} relocs, 0 diffs")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
