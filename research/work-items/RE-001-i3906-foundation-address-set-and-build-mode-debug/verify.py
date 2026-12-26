#!/usr/bin/env python3
"""Deterministic double-build verifier for RE-001-i3906-foundation-address-set-and-build-mode-debug (#3906)."""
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

PACKET_DIR = Path(__file__).resolve().parent
ROOT = PACKET_DIR.parents[2]
PROBE_DIR = PACKET_DIR / "probe"
BODIES_PATH = PACKET_DIR / "bodies.bin"
RECORDS_PATH = PACKET_DIR / "records.json"

sys.path.insert(0, str(ROOT / "tools"))
import byte_progress  # noqa: E402

TARGET_SHA256 = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"

TARGETS = [
    {
        "id": "node115-fp-foundation-build-mode-debug-156f110",
        "key": "build_mode",
        "label": "base::<BuildMode as core::fmt::Debug>::fmt (Test(Crate)|Debug(Mode)|Release(Mode), 0x156f110)",
        "start": 0x156F110,
        "end": 0x156F383,
        "control_feature": "control_rename_release",
    },
    {
        "id": "node115-fp-foundation-btreeset-addr-array-from-iter-5349620",
        "key": "addr_set",
        "label": "alloc::collections::BTreeSet<[u8; 20]>::from_iter(array::IntoIter<[u8; 20], 2>) (0x5349620)",
        "start": 0x5349620,
        "end": 0x53497E6,
        "control_feature": "control_addr_len_16",
    },
]


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def find_target_binary(explicit: str | None) -> Path:
    cands = [
        explicit,
        os.environ.get("HL_NODE_115_BIN"),
        str(ROOT / "artifacts" / "node" / "115" / "hl-node"),
        str(ROOT / "artifacts" / "hl-node-115"),
        str(ROOT / "work" / "hl-node-115"),
    ]
    for c in cands:
        if c:
            p = Path(c)
            if p.is_file() and p.stat().st_size > 1_000_000:
                return p
    raise FileNotFoundError("Node #115 binary not found; pass --binary or set HL_NODE_115_BIN")


def load_text_section(bin_path: Path) -> tuple[bytes, int, int]:
    raw = bin_path.read_bytes()
    if sha256_bytes(raw) != TARGET_SHA256:
        raise ValueError(f"Target SHA-256 mismatch for {bin_path}")
    for sec in byte_progress.sections(raw):
        if sec["name"] == ".text":
            return raw, sec["address"], sec["offset"]
    raise ValueError("Missing .text section in target ELF")


def extract_matching_sections(obj_path: Path, key: str) -> list[tuple[bytes, list[dict]]]:
    data = obj_path.read_bytes()
    if data[:4] != b"\x7fELF" or data[4] != 2 or data[5] != 1:
        return []
    e_shoff = struct.unpack_from("<Q", data, 40)[0]
    e_shentsize, e_shnum, e_shstrndx = struct.unpack_from("<HHH", data, 58)
    shdrs = [
        struct.unpack_from("<IIQQQQIIQQ", data, e_shoff + i * e_shentsize)
        for i in range(e_shnum)
    ]
    shstr_off, shstr_sz = shdrs[e_shstrndx][4], shdrs[e_shstrndx][5]
    shstr = data[shstr_off : shstr_off + shstr_sz]

    def sname(idx: int) -> str:
        end = shstr.index(b"\x00", idx)
        return shstr[idx:end].decode("utf-8", errors="replace")

    out: list[tuple[bytes, list[dict]]] = []
    for idx, sh in enumerate(shdrs):
        name = sname(sh[0])
        if not name.startswith(".text."):
            continue
        matched = (
            (key == "addr_set" and "BTreeSet" in name and "from_iter" in name)
            or (key == "build_mode" and "BuildMode" in name and "Debug" in name and "3fmt" in name)
        )
        if not matched:
            continue
        body = data[sh[4] : sh[4] + sh[5]]
        relocs: list[dict] = []
        for sh_r in shdrs:
            if sh_r[1] == 4 and sh_r[7] == idx:
                r_off, r_sz, r_entsize = sh_r[4], sh_r[5], sh_r[9] or 24
                for pos in range(r_off, r_off + r_sz, r_entsize):
                    r_offset, r_info, r_addend = struct.unpack_from("<QQq", data, pos)
                    r_type = r_info & 0xFFFFFFFF
                    if r_type not in (2, 4, 9, 41, 42):
                        raise ValueError(f"Unexpected relocation type {r_type} at offset {r_offset}")
                    relocs.append({
                        "offset": int(r_offset),
                        "width": 4,
                        "kind": int(r_type),
                        "addend": int(r_addend),
                    })
        relocs.sort(key=lambda r: r["offset"])
        out.append((body, relocs))
    return out


def build_once(
    target_dir: Path,
    cargo_home: Path,
    extra_args: list[str] | None = None,
) -> dict[str, tuple[bytes, list[dict]]]:
    env = os.environ.copy()
    env["CARGO_HOME"] = str(cargo_home)
    env["CARGO_TARGET_DIR"] = str(target_dir)
    env["CARGO_INCREMENTAL"] = "0"
    env["RUSTFLAGS"] = "-C save-temps"
    cmd = [
        "cargo", "+1.95.0", "build", "--release", "--offline", "--locked", "-j4",
        "--manifest-path", str(PROBE_DIR / "Cargo.toml"),
    ]
    if extra_args:
        cmd.extend(extra_args)
    res = subprocess.run(cmd, env=env, capture_output=True, text=True)
    if res.returncode != 0:
        raise RuntimeError(f"cargo build failed:\n{res.stdout}\n{res.stderr}")

    deps = target_dir / "release" / "deps"
    by_key: dict[str, list[tuple[bytes, list[dict]]]] = {"addr_set": [], "build_mode": []}
    for obj in sorted(deps.glob("driver-*.rcgu.o")):
        if ".addr_set-" in obj.name:
            by_key["addr_set"].extend(extract_matching_sections(obj, "addr_set"))
        elif ".build_mode-" in obj.name:
            by_key["build_mode"].extend(extract_matching_sections(obj, "build_mode"))

    result: dict[str, tuple[bytes, list[dict]]] = {}
    for key in ("addr_set", "build_mode"):
        if len(by_key[key]) != 1:
            raise RuntimeError(f"Expected 1 match for {key}, found {len(by_key[key])}")
        result[key] = by_key[key][0]
    return result


def run_rust_tests(target_dir: Path, cargo_home: Path) -> None:
    env = os.environ.copy()
    env["CARGO_HOME"] = str(cargo_home)
    env["CARGO_TARGET_DIR"] = str(target_dir)
    env["CARGO_INCREMENTAL"] = "0"
    env["RUSTFLAGS"] = "-D warnings"
    cmd = [
        "cargo", "+1.95.0", "test", "--lib", "--offline", "--locked",
        "--manifest-path", str(PROBE_DIR / "Cargo.toml"),
        "-p", "addr_set", "-p", "build_mode",
    ]
    res = subprocess.run(cmd, env=env, capture_output=True, text=True)
    if res.returncode != 0:
        raise RuntimeError(f"cargo test failed:\n{res.stdout}\n{res.stderr}")


def build_and_verify(bin_path: Path, write_outputs: bool, double_build: bool) -> dict:
    raw_bin, text_va, text_off = load_text_section(bin_path)

    with tempfile.TemporaryDirectory(prefix="re001_addr_bm_") as td:
        td_path = Path(td)
        ch1 = td_path / "ch1"
        ch1.mkdir()
        td1 = td_path / "t1"
        run_rust_tests(td1, ch1)
        built1 = build_once(td1, ch1)

        if double_build:
            ch2 = td_path / "ch2"
            ch2.mkdir()
            td2 = td_path / "t2"
            built2 = build_once(td2, ch2)
            if built1 != built2:
                raise AssertionError("Non-deterministic double-build output!")

        # Compiled source negative controls (one per target)
        source_controls_rejected = 0
        for idx, spec in enumerate(TARGETS):
            for stale in (td1 / "release" / "deps").glob("driver-*.rcgu.o"):
                stale.unlink()
            ch_ctl = td_path / f"ch_ctl_{idx}"
            ch_ctl.mkdir()
            built_ctl = build_once(td1, ch_ctl, ["--features", spec["control_feature"]])
            c_body, c_relocs = built_ctl[spec["key"]]
            t_slice = raw_bin[text_off + (spec["start"] - text_va) : text_off + (spec["end"] - text_va)]
            rejected = len(c_body) != len(t_slice)
            if not rejected:
                cmp_ctl = byte_progress.compare(c_body, t_slice, c_relocs)
                rejected = not cmp_ctl["relocation_qualified"]
            if not rejected:
                raise AssertionError(
                    f"Source negative control {spec['control_feature']} unexpectedly matched {spec['id']}!"
                )
            source_controls_rejected += 1

    bodies_blob = bytearray()
    records = []
    total_bytes = 0
    total_raw_eq = 0
    total_relocs = 0
    mutation_checked = 0
    reloc_drop_checked = 0

    for spec in TARGETS:
        start, end = spec["start"], spec["end"]
        length = end - start
        body, relocs = built1[spec["key"]]
        target_slice = raw_bin[text_off + (start - text_va) : text_off + (end - text_va)]
        if len(body) != length:
            raise AssertionError(f"Length mismatch for {spec['id']}: built {len(body)} != target {length}")

        cmp_res = byte_progress.compare(body, target_slice, relocs)
        if not cmp_res["relocation_qualified"] or cmp_res["non_relocation_difference_offsets"]:
            raise AssertionError(
                f"Non-relocation diffs for {spec['id']}: {cmp_res['non_relocation_difference_offsets']}"
            )

        reloc_mask = {r["offset"] + k for r in relocs for k in range(r["width"])}
        non_reloc_positions = [i for i in range(length) if i not in reloc_mask]
        for pos in (non_reloc_positions[0], non_reloc_positions[len(non_reloc_positions) // 2], non_reloc_positions[-1]):
            mut = bytearray(body)
            mut[pos] ^= 0x01
            m_cmp = byte_progress.compare(bytes(mut), target_slice, relocs)
            if m_cmp["relocation_qualified"]:
                raise AssertionError(f"Byte mutation at offset {pos} of {spec['id']} was not rejected!")
            mutation_checked += 1

        for drop_idx in range(len(relocs)):
            dropped = relocs[:drop_idx] + relocs[drop_idx + 1 :]
            d_cmp = byte_progress.compare(body, target_slice, dropped)
            if d_cmp["relocation_qualified"]:
                raise AssertionError(f"Dropping reloc #{drop_idx} of {spec['id']} was not rejected!")
            reloc_drop_checked += 1

        src_offset = len(bodies_blob)
        bodies_blob.extend(body)
        total_bytes += length
        total_raw_eq += cmp_res["raw_equal_bytes"]
        total_relocs += len(relocs)
        records.append({
            "id": spec["id"],
            "label": spec["label"],
            "component": "foundation",
            "target": "node115",
            "start": start,
            "end": end,
            "target_start": hex(start),
            "target_end": hex(end),
            "length": length,
            "source_offset": src_offset,
            "source_body_sha256": sha256_bytes(body),
            "target_body_sha256": sha256_bytes(target_slice),
            "raw_equal_bytes": cmp_res["raw_equal_bytes"],
            "relocation_count": len(relocs),
            "non_reloc_diff_bytes": len(cmp_res["non_relocation_difference_offsets"]),
            "relocations": relocs,
        })

    doc = {
        "packet_id": "RE-001-i3906-foundation-address-set-and-build-mode-debug",
        "issue": "#3906",
        "component": "foundation",
        "target_release": "hl-node-115",
        "target_sha256": TARGET_SHA256,
        "summary": {
            "window_count": len(records),
            "bytes_total": total_bytes,
            "raw_equal_bytes_total": total_raw_eq,
            "relocation_count_total": total_relocs,
            "non_reloc_diff_bytes_total": 0,
            "bodies_sha256": sha256_bytes(bytes(bodies_blob)),
        },
        "controls": {
            "double_build_deterministic": bool(double_build),
            "source_controls_rejected": source_controls_rejected,
            "byte_mutations_rejected": mutation_checked,
            "relocation_omissions_rejected": reloc_drop_checked,
        },
        "records": records,
    }

    if write_outputs:
        BODIES_PATH.write_bytes(bytes(bodies_blob))
        RECORDS_PATH.write_text(json.dumps(doc, indent=2) + "\n", encoding="utf-8")
    else:
        if not BODIES_PATH.is_file() or not RECORDS_PATH.is_file():
            raise FileNotFoundError("Committed bodies.bin / records.json missing; run with --write")
        if BODIES_PATH.read_bytes() != bytes(bodies_blob):
            raise AssertionError("Rebuilt bodies.bin differs from committed bodies.bin")
        committed = json.loads(RECORDS_PATH.read_text(encoding="utf-8"))
        if committed["summary"]["bodies_sha256"] != doc["summary"]["bodies_sha256"]:
            raise AssertionError("Rebuilt bodies_sha256 differs from records.json")
        if committed["records"] != doc["records"]:
            raise AssertionError("Rebuilt records differ from committed records.json")

    return doc


def verify_static(bin_path: Path | None) -> dict:
    doc = json.loads(RECORDS_PATH.read_text(encoding="utf-8"))
    blob = BODIES_PATH.read_bytes()
    if sha256_bytes(blob) != doc["summary"]["bodies_sha256"]:
        raise AssertionError("bodies.bin SHA-256 mismatch against records.json")
    raw_bin = text_va = text_off = None
    if bin_path is not None:
        raw_bin, text_va, text_off = load_text_section(bin_path)
    for rec in doc["records"]:
        off, length = rec["source_offset"], rec["length"]
        sl = blob[off : off + length]
        if sha256_bytes(sl) != rec["source_body_sha256"]:
            raise AssertionError(f"source_body_sha256 mismatch for {rec['id']}")
        if raw_bin is not None:
            tbytes = raw_bin[text_off + (rec["start"] - text_va) : text_off + (rec["end"] - text_va)]
            cmp_res = byte_progress.compare(sl, tbytes, rec["relocations"])
            if not cmp_res["relocation_qualified"] or cmp_res["non_relocation_difference_offsets"]:
                raise AssertionError(f"Static check failed for {rec['id']}")
    return doc


EXPECTED_README_MD_EXACT = ['# RE-001-i3906-foundation-address-set-and-build-mode-debug', '', 'Independent Rust 1.95.0 thin-LTO reconstruction and deterministic double-build verification of two uncovered Node `#115` `foundation` (`#3906`) `.eh_frame` FDEs (`+1,081 B` net-new `.text`, `958 / 1,081 B = 88.62%` raw-equal, `31` ELF relocations, `0` non-relocation differences).', '', '## Target binding', '', '- **Artifact:** Linux x86-64 `hl-node` release `#115`', '- **Target SHA-256:** `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`', '- **Component:** `foundation` (`#3906`)', '- **`bodies.bin` SHA-256:** `822253cb072b8df9aa9640b6d6b0cf7e609f4a816c880624f7418f34db43cfa3` (`1,081 B`)', '', '## Matched windows', '', '| Window ID | Target VA Range | Length | Raw-Equal | ELF Relocs | Non-Reloc Diffs | Source SHA-256 |', '| --- | --- | ---: | ---: | ---: | ---: | --- |', '| `node115-fp-foundation-build-mode-debug-156f110` | `0x156f110..0x156f383` | `627 B` | `547 / 627 B` (`87.24%`) | `20` | `0` | `8e8b4fd033b62e19...` |', '| `node115-fp-foundation-btreeset-addr-array-from-iter-5349620` | `0x5349620..0x53497e6` | `454 B` | `411 / 454 B` (`90.53%`) | `11` | `0` | `690ed1a6e8995a56...` |', '| **Total** | **2 complete FDEs** | **`1,081 B`** | **`958 / 1,081 B` (`88.62%`)** | **`31`** | **`0`** | — |', '', '## Observations vs. inferred stand-ins', '', '### Binary-grounded observations', '- **`0x156f110..0x156f383` (`627 B`):** Derived `core::fmt::Debug::fmt` for a 3-variant enum (`0 => "Test"`, `1 => "Debug"`, `2 => "Release"`):', '  - Variant `0` (`Test`) formats a single tuple payload via `<&Crate as core::fmt::Debug>::fmt` (`0x1534270`, 13 workspace crates).', '  - Variants `1` (`Debug`) and `2` (`Release`) each format a 2-variant `#[repr(u8)]` payload enum (`0 => "Study"`, `1 => "Live"`, encoded via `xor $0x5` length selection).', '  - Both compact (`{:?}`) and pretty/alternate (`{:#?}` via `PadAdapter` vtable `0x64078f8`) paths match byte-for-byte outside the 20 ELF relocations.', '- **`0x5349620..0x53497e6` (`454 B`):** `<BTreeSet<[u8; 20]> as FromIterator<[u8; 20]>>::from_iter` for `core::array::IntoIter<[u8; 20], N>`:', '  - Computes alive slice length `end - start`, multiplies by `0x14` (20 B), allocates a temporary `Vec<[u8; 20]>`, copies the alive elements via `memcpy`, sorts with the 2-argument dead-arg-eliminated insertion sort (`0x53e5830`, `< 21` elements) or GOT-called `driftsort_main` (`0x36f6870` via `.got` `0x64e4de0`, `>= 21` elements), allocates a `0xe8`-byte `LeafNode`, and builds the set via `bulk_push` (`0x4ca9730`).', '', '### Inferred stand-ins & unknowns', '- Type names `BuildMode`, `Mode`, and `Address` are descriptive names matching the observed variant strings (`Test`/`Debug`/`Release`, `Study`/`Live`), the known 13-variant `Crate` enum (`0x1534270`), and the 20-byte element stride (`0x14`).', '- `arr2` uses array length `N = 2` as a representative fixed-size array iterator; any `N` where `IntoIter<[u8; 20], N>` does not trigger constant-length dead-code elimination emits the same `FromIterator` body.', '', '## Build, controls, and reproduction', '', 'The `probe/` workspace uses `#![forbid(unsafe_code)]`, `rustc +1.95.0 --offline --locked`, zero `-Z` flags, and only 6 repo-vendored packages (`tikv-jemallocator =0.6.0` and its transitive C/libc build dependencies via relative `[patch.crates-io]` paths).', '', '```bash', 'python3 -O -B research/work-items/RE-001-i3906-foundation-address-set-and-build-mode-debug/verify.py --rebuild --double-build', 'python3 -O -B -m unittest tests/test_foundation_i3906_address_set_and_build_mode_debug_115.py', '```', '', 'Negative controls verified on every rebuild:', '1. Compiled source mutations (`--features control_rename_release` and `--features control_addr_len_16`): `2/2` rejected.', '2. Non-relocation single-byte flips (first, middle, last non-reloc byte per window): `6/6` rejected.', '3. Single relocation omission (every relocation individually removed): `31/31` rejected.', '4. `cargo +1.95.0 test --lib --offline --locked -p addr_set -p build_mode` (`-D warnings`): unit tests pass.']

def readme_md_exact_mismatch(lines):
    return None if list(lines) == EXPECTED_README_MD_EXACT else 'README.md'


def main() -> None:
    from pathlib import Path as _ExactPath
    import json as _exact_json
    _exact_dir = _ExactPath(__file__).resolve().parent
    if readme_md_exact_mismatch(open(_exact_dir / 'README.md').read().splitlines()):
        raise AssertionError('README.md exact mismatch')
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--binary", help="Path to hl-node-115 ELF binary")
    ap.add_argument("--write", action="store_true", help="Rebuild and write bodies.bin & records.json")
    ap.add_argument("--rebuild", action="store_true", help="Rebuild deterministically and compare against committed outputs")
    ap.add_argument("--double-build", action="store_true", help="Run two independent clean CARGO_TARGET_DIR builds")
    args = ap.parse_args()

    if args.write or args.rebuild:
        bp = find_target_binary(args.binary)
        doc = build_and_verify(bp, write_outputs=args.write, double_build=(args.double_build or args.write))
        s = doc["summary"]
        print(
            f"PASS {doc['packet_id']}: {s['window_count']} windows, "
            f"{s['bytes_total']} B ({s['raw_equal_bytes_total']} B raw-equal, "
            f"{s['relocation_count_total']} ELF relocs, 0 non-reloc diffs), "
            f"bodies.bin={s['bodies_sha256'][:16]}..."
        )
    else:
        bp = None
        try:
            bp = find_target_binary(args.binary)
        except FileNotFoundError:
            pass
        doc = verify_static(bp)
        s = doc["summary"]
        print(
            f"STATIC_OK {doc['packet_id']}: {s['window_count']} windows, "
            f"{s['bytes_total']} B ({s['raw_equal_bytes_total']} B raw-equal, "
            f"binary_checked={bp is not None})"
        )


if __name__ == "__main__":
    main()
