#!/usr/bin/env python3
"""Offline verification and rebuild harness for RE-001-i3906-foundation-address-from-str.

Reconstructs node #115 `Address::from_str` (0x150d640..0x150d941, 769 B, component `foundation`)
using only repository-vendored crates and clean-room MIT Rust (`#![forbid(unsafe_code)]`).
"""

from __future__ import annotations

import argparse
import glob
import hashlib
import json
import os
import pathlib
import shutil
import struct
import subprocess
import sys
import tempfile

HERE = pathlib.Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.path.insert(0, str(ROOT / "tools"))
import byte_progress  # noqa: E402

TARGET_REL = "artifacts/node/115/hl-node"
TARGET_SIZE = 105_896_032
TARGET_SHA256 = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"

CASE = {
    "id": "node115-fp-i3906-foundation-address-from-str-150d640",
    "component": "foundation",
    "label": "Foundation base Address::from_str (strip 0x, zero-padding check, LimitedDisplay errors, H160 hex parse)",
    "start": 0x150D640,
    "end": 0x150D941,
}


def require(cond: bool, msg: str) -> None:
    if not cond:
        raise RuntimeError(msg)


def sha256_bytes(blob: bytes) -> str:
    return hashlib.sha256(blob).hexdigest()


def parse_elf(blob: bytes):
    require(blob[:4] == b"\x7fELF" and blob[4] == 2 and blob[5] == 1, "not ELF64 LE")
    e_shoff = struct.unpack_from("<Q", blob, 40)[0]
    e_shentsize, e_shnum, e_shstrndx = struct.unpack_from("<HHH", blob, 58)
    secs = []
    for i in range(e_shnum):
        off = e_shoff + i * e_shentsize
        secs.append(struct.unpack_from("<IIQQQQIIQQ", blob, off))
    shstr_off = secs[e_shstrndx][4]

    def get_str(tbl: int, idx: int) -> str:
        end = blob.index(b"\x00", tbl + idx)
        return blob[tbl + idx : end].decode("utf-8", "replace")

    named = {get_str(shstr_off, s[0]): (i, s) for i, s in enumerate(secs)}
    return secs, named, get_str


def load_target_text() -> tuple[int, bytes]:
    blob = (ROOT / TARGET_REL).read_bytes()
    require(
        len(blob) == TARGET_SIZE and sha256_bytes(blob) == TARGET_SHA256,
        "target node #115 digest or size mismatch",
    )
    _, named, _ = parse_elf(blob)
    _, text_sec = named[".text"]
    return text_sec[3], blob[text_sec[4] : text_sec[4] + text_sec[5]]


def find_cargo_195() -> list[str]:
    for cand in (["cargo", "+1.95.0"], ["cargo"]):
        proc = subprocess.run([*cand, "--version"], capture_output=True, text=True, check=False)
        if proc.returncode == 0 and "1.95.0" in proc.stdout:
            return cand
    raise RuntimeError("cargo/rustc 1.95.0 not found")


def clean_env(cargo_home: pathlib.Path) -> dict[str, str]:
    env = dict(os.environ)
    env["CARGO_HOME"] = str(cargo_home)
    env["PYTHONDONTWRITEBYTECODE"] = "1"
    env.pop("RUSTFLAGS", None)
    env.pop("CARGO_ENCODED_RUSTFLAGS", None)
    return env


def build_and_extract(harness_dir: pathlib.Path, locked: bool = True) -> dict:
    cargo = find_cargo_195()
    with tempfile.TemporaryDirectory(prefix="addr150d640-build-") as td:
        tdp = pathlib.Path(td)
        target_dir = tdp / "target"
        cargo_home = tdp / "cargo-home"
        cargo_home.mkdir()
        cmd = [
            *cargo,
            "rustc",
            "--release",
            "--offline",
            *(["--locked"] if locked else []),
            "--manifest-path",
            str(harness_dir / "Cargo.toml"),
            "--target-dir",
            str(target_dir),
            "--bin",
            "address_from_str_probe",
            "--",
            "-Csave-temps",
            "-Clinker=true",
        ]
        proc = subprocess.run(
            cmd,
            cwd=ROOT,
            env=clean_env(cargo_home),
            capture_output=True,
            text=True,
            check=False,
        )
        require(proc.returncode == 0, f"cargo rustc failed:\n{proc.stdout}\n{proc.stderr}")

        objs = sorted(glob.glob(str(target_dir / "release/deps/*addr_lib*.rcgu.o")))
        require(len(objs) > 0, "no compiled addr_lib .rcgu.o objects produced")
        matches = []
        for obj in objs:
            blob = pathlib.Path(obj).read_bytes()
            if blob[:4] != b"\x7fELF":
                continue
            secs, named, get_str = parse_elf(blob)
            if ".symtab" not in named:
                continue
            _, symsec = named[".symtab"]
            str_off = secs[symsec[6]][4]
            rela_by_target = {s[7]: s for s in secs if s[1] == 4 and s[9] > 0}
            for pos in range(symsec[4], symsec[4] + symsec[5], symsec[9]):
                st_name, st_info, _, st_shndx, st_val, st_size = struct.unpack_from("<IBBHQQ", blob, pos)
                if (st_info & 0xF) != 2 or st_size == 0 or st_shndx >= len(secs):
                    continue
                nm = get_str(str_off, st_name)
                if "addr_lib" in nm and "Address" in nm and "from_str" in nm:
                    sec = secs[st_shndx]
                    body = blob[sec[4] + st_val : sec[4] + st_val + st_size]
                    relocs = []
                    rsec = rela_by_target.get(st_shndx)
                    if rsec is not None:
                        for rpos in range(rsec[4], rsec[4] + rsec[5], rsec[9]):
                            r_off, r_info, r_add = struct.unpack_from("<QQq", blob, rpos)
                            if st_val <= r_off < st_val + st_size:
                                relocs.append(
                                    {
                                        "offset": int(r_off - st_val),
                                        "kind": int(r_info & 0xFFFFFFFF),
                                        "width": 4,
                                        "addend": int(r_add),
                                    }
                                )
                    relocs.sort(key=lambda r: r["offset"])
                    matches.append({"symbol": nm, "body": body, "relocations": relocs})
        require(len(matches) == 1, f"expected 1 Address::from_str symbol, found {len(matches)}")
        return matches[0]


def run_rust_tests() -> str:
    cargo = find_cargo_195()
    with tempfile.TemporaryDirectory(prefix="addr150d640-test-") as td:
        tdp = pathlib.Path(td)
        target_dir = tdp / "target"
        cargo_home = tdp / "cargo-home"
        cargo_home.mkdir()
        cmd = [
            *cargo,
            "test",
            "--offline",
            "--locked",
            "--manifest-path",
            str(HERE / "harness/Cargo.toml"),
            "--target-dir",
            str(target_dir),
            "-p",
            "addr_lib",
            "--lib",
        ]
        proc = subprocess.run(
            cmd,
            cwd=ROOT,
            env=clean_env(cargo_home),
            capture_output=True,
            text=True,
            check=False,
        )
        require(proc.returncode == 0, f"cargo test failed:\n{proc.stdout}\n{proc.stderr}")
        require("5 passed; 0 failed" in proc.stdout, f"unexpected test output:\n{proc.stdout}")
        return "5 passed; 0 failed"


def build_record(extracted: dict, text_va: int, text: bytes) -> tuple[bytes, dict]:
    va = CASE["start"]
    end = CASE["end"]
    want_len = end - va
    tbody = text[va - text_va : end - text_va]
    body = extracted["body"]
    relocs = extracted["relocations"]
    require(len(body) == want_len, f"compiled length {len(body)} != target {want_len}")
    cmp = byte_progress.compare(body, tbody, relocs)
    require(
        cmp["relocation_qualified"] and len(cmp["non_relocation_difference_offsets"]) == 0,
        f"non-relocation diffs: {cmp['non_relocation_difference_offsets'][:16]}",
    )
    body_sha = sha256_bytes(body)
    rec = {
        "id": CASE["id"],
        "component": CASE["component"],
        "label": CASE["label"],
        "target": "node115",
        "start": va,
        "end": end,
        "target_start": hex(va),
        "target_end": hex(end),
        "bytes": want_len,
        "source_offset": 0,
        "symbol": "<addr_lib::Address as core::str::FromStr>::from_str",
        "body_sha256": body_sha,
        "source_body_sha256": body_sha,
        "target_body_sha256": sha256_bytes(tbody),
        "raw_equal_bytes": cmp["raw_equal_bytes"],
        "non_reloc_diff_bytes": len(cmp["non_relocation_difference_offsets"]),
        "relocation_qualified": cmp["relocation_qualified"],
        "relocations": relocs,
    }
    doc = {
        "schema_version": 1,
        "target_rel": TARGET_REL,
        "target_size": TARGET_SIZE,
        "target_sha256": TARGET_SHA256,
        "bodies_sha256": body_sha,
        "bodies_bytes": len(body),
        "total_windows": 1,
        "total_bytes": want_len,
        "total_raw_equal_bytes": cmp["raw_equal_bytes"],
        "total_relocations": len(relocs),
        "records": [rec],
    }
    return body, doc


def run_binary_negative_controls(body: bytes, rec: dict, text_va: int, text: bytes) -> int:
    tbody = text[rec["start"] - text_va : rec["end"] - text_va]
    rel_set = {o for r in rec["relocations"] for o in range(r["offset"], r["offset"] + r["width"])}
    non_rel = [i for i in range(len(body)) if i not in rel_set]
    probes = (non_rel[0], non_rel[len(non_rel) // 3], non_rel[(2 * len(non_rel)) // 3], non_rel[-1])
    for idx in probes:
        mut = bytearray(body)
        mut[idx] ^= 0xFF
        res = byte_progress.compare(bytes(mut), tbody, rec["relocations"])
        require(not res["relocation_qualified"], f"binary mutation at +{idx} was not rejected")
    return len(probes)


def run_source_negative_controls(text_va: int, text: bytes) -> int:
    tbody = text[CASE["start"] - text_va : CASE["end"] - text_va]
    mutations = (
        ("bytes_all_instead_of_chars_all", ".chars()\n            .all(|c| c == '0')", ".bytes()\n            .all(|b| b == b'0')"),
        ("omit_outer_0x_strip", 'let s = s.strip_prefix("0x").unwrap_or(s);', "let s = s;"),
    )
    for label, old, new in mutations:
        with tempfile.TemporaryDirectory(prefix=f"addr150d640-neg-{label}-") as td:
            hcopy = pathlib.Path(td) / "harness"
            shutil.copytree(HERE / "harness", hcopy)
            # Rewrite relative paths so the copied harness resolves repo crates cleanly.
            for rel_toml, depth in (("Cargo.toml", 4), ("addr_lib/Cargo.toml", 5)):
                tp = hcopy / rel_toml
                prefix = "../" * depth
                tp.write_text(tp.read_text().replace(prefix + "src/", str(ROOT / "src") + "/"))
            src_path = hcopy / "addr_lib/src/lib.rs"
            src_txt = src_path.read_text()
            require(old in src_txt, f"control {label}: anchor not found")
            src_path.write_text(src_txt.replace(old, new, 1))
            ext = build_and_extract(hcopy, locked=False)
            same_len = len(ext["body"]) == len(tbody)
            if same_len:
                res = byte_progress.compare(ext["body"], tbody, ext["relocations"])
                require(not res["relocation_qualified"], f"source control {label} unexpectedly qualified")
    return len(mutations)


def check_live_overlaps() -> int:
    va, end = CASE["start"], CASE["end"]
    overlaps = []
    for p in sorted(glob.glob(str(ROOT / "research/byte-windows/*.json"))):
        d = json.loads(pathlib.Path(p).read_text())
        ws = d.get("windows", d) if isinstance(d, dict) else d
        for w in ws:
            if w.get("id") == CASE["id"]:
                continue
            ws_s, ws_e = int(w["start"]), int(w["end"])
            if not (end <= ws_s or va >= ws_e):
                overlaps.append((os.path.basename(p), w.get("id"), hex(ws_s), hex(ws_e)))
    require(len(overlaps) == 0, f"live shard overlaps detected: {overlaps}")
    return 0


def write_manifest() -> None:
    entries = []
    for p in sorted(HERE.rglob("*")):
        if not p.is_file():
            continue
        rel = p.relative_to(HERE).as_posix()
        if rel == "MANIFEST.sha256" or "/target/" in f"/{rel}/" or "__pycache__" in rel:
            continue
        entries.append(f"{sha256_bytes(p.read_bytes())}  {rel}\n")
    (HERE / "MANIFEST.sha256").write_text("".join(entries))


def format_log(doc: dict, test_summary: str, bin_neg: int, src_neg: int) -> str:
    rec = doc["records"][0]
    lines = [
        f"target: {doc['target_rel']}",
        f"target_size: {doc['target_size']}",
        f"target_sha256: {doc['target_sha256']}",
        f"bodies_sha256: {doc['bodies_sha256']} ({doc['bodies_bytes']} B)",
        (
            f"window {rec['id']}: {rec['target_start']}..{rec['target_end']} "
            f"({rec['bytes']} B, raw_equal={rec['raw_equal_bytes']}, "
            f"relocs={len(rec['relocations'])}, non_reloc_diffs={rec['non_reloc_diff_bytes']}, "
            f"rq={rec['relocation_qualified']})"
        ),
        "double_build: deterministic bit-identical bodies.bin",
        f"rust_unit_tests: {test_summary}",
        f"binary_negative_controls: {bin_neg}/{bin_neg} rejected",
        f"source_negative_controls: {src_neg}/{src_neg} rejected",
        "live_shard_overlaps: 0",
    ]
    return "\n".join(lines) + "\n"


def main() -> int:
    ap = argparse.ArgumentParser()
    mode = ap.add_mutually_exclusive_group(required=True)
    mode.add_argument("--write", action="store_true", help="rebuild, verify, and write packet artifacts")
    mode.add_argument("--check", action="store_true", help="rebuild, verify controls, and check committed artifacts")
    mode.add_argument("--rebuild", action="store_true", help="alias for --check")
    args = ap.parse_args()

    text_va, text = load_target_text()
    ext1 = build_and_extract(HERE / "harness", locked=True)
    ext2 = build_and_extract(HERE / "harness", locked=True)
    require(ext1["body"] == ext2["body"] and ext1["relocations"] == ext2["relocations"], "non-deterministic double-build")

    body, doc = build_record(ext1, text_va, text)
    test_summary = run_rust_tests()
    bin_neg = run_binary_negative_controls(body, doc["records"][0], text_va, text)
    src_neg = run_source_negative_controls(text_va, text)
    check_live_overlaps()
    log_text = format_log(doc, test_summary, bin_neg, src_neg)

    if args.write:
        (HERE / "bodies.bin").write_bytes(body)
        (HERE / "records.json").write_text(json.dumps(doc, indent=2) + "\n")
        (HERE / "offline.log").write_text(log_text)
        write_manifest()
    else:
        require((HERE / "bodies.bin").read_bytes() == body, "bodies.bin differs from clean rebuild")
        committed = json.loads((HERE / "records.json").read_text())
        require(committed == doc, "records.json differs from clean rebuild")
        require((HERE / "offline.log").read_text() == log_text, "offline.log differs from clean rebuild")

    sys.stdout.write(log_text)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
