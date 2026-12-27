#!/usr/bin/env python3
"""Deterministic double-build verifier for RE-001-i3906-foundation-l1map-pop-first-pair (#3906)."""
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
        "id": "node115-fp-foundation-l1map-pop-first-4de3f20",
        "crate": "n32",
        "label": "base::l1_map::L1Map<KDrop, V56A>::pop_first (64 B niche row, 0x4de3f20)",
        "start": 0x4DE3F20,
        "end": 0x4DE4103,
        "expected_len": 483,
    },
    {
        "id": "node115-fp-foundation-l1map-pop-first-4de4110",
        "crate": "node",
        "label": "base::l1_map::L1Map<u64, BTreeMap<u64, [u32; 3]>>::pop_first (32 B row, 0x4de4110)",
        "start": 0x4DE4110,
        "end": 0x4DE433D,
        "expected_len": 557,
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


def extract_pop_first_from_obj(obj_path: Path) -> list[tuple[bytes, list[dict]]]:
    """Parse ELF64 .text.* sections and RELA relocations for base::l1_map::L1Map::pop_first."""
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
        if name.startswith(".text.") and "l1_map" in name and "pop_first" in name:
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
    by_crate: dict[str, list[tuple[bytes, list[dict]]]] = {"n32": [], "node": []}
    for obj in sorted(deps.glob("hl-*.rcgu.o")):
        crate = None
        if ".n32-" in obj.name:
            crate = "n32"
        elif ".node-" in obj.name:
            crate = "node"
        if crate is None:
            continue
        by_crate[crate].extend(extract_pop_first_from_obj(obj))

    result: dict[str, tuple[bytes, list[dict]]] = {}
    for crate in ("n32", "node"):
        if len(by_crate[crate]) != 1:
            raise RuntimeError(
                f"Expected 1 L1Map::pop_first match for crate {crate}, found {len(by_crate[crate])}"
            )
        result[crate] = by_crate[crate][0]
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
        "-p", "base",
    ]
    res = subprocess.run(cmd, env=env, capture_output=True, text=True)
    if res.returncode != 0:
        raise RuntimeError(f"cargo test failed:\n{res.stdout}\n{res.stderr}")


def build_and_verify(bin_path: Path, write_outputs: bool, double_build: bool) -> dict:
    raw_bin, text_va, text_off = load_text_section(bin_path)

    with tempfile.TemporaryDirectory(prefix="re001_l1map_pf_") as td:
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

        # Source negative control: control_min_large_16 changes MIN_LARGE from 32 to 16,
        # which must fail relocation-qualified comparison on BOTH targets.
        for stale in (td1 / "release" / "deps").glob("hl-*.rcgu.o"):
            stale.unlink()
        ch_ctl = td_path / "ch_ctl"
        ch_ctl.mkdir()
        built_ctl = build_once(td1, ch_ctl, ["--features", "control_min_large_16"])
        ctl_rejected_count = 0
        for spec in TARGETS:
            c_body, c_relocs = built_ctl[spec["crate"]]
            t_slice = raw_bin[text_off + (spec["start"] - text_va) : text_off + (spec["end"] - text_va)]
            if len(c_body) != len(t_slice):
                ctl_rejected_count += 1
            else:
                cmp_ctl = byte_progress.compare(c_body, t_slice, c_relocs)
                if not cmp_ctl["relocation_qualified"]:
                    ctl_rejected_count += 1
        if ctl_rejected_count != len(TARGETS):
            raise AssertionError(
                f"Source control control_min_large_16 rejected {ctl_rejected_count}/{len(TARGETS)} targets!"
            )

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
        body, relocs = built1[spec["crate"]]
        target_slice = raw_bin[text_off + (start - text_va) : text_off + (end - text_va)]
        if len(body) != length:
            raise AssertionError(f"Length mismatch for {spec['id']}: built {len(body)} != target {length}")

        cmp_res = byte_progress.compare(body, target_slice, relocs)
        if not cmp_res["relocation_qualified"] or cmp_res["non_relocation_difference_offsets"]:
            raise AssertionError(
                f"Non-relocation diffs for {spec['id']}: {cmp_res['non_relocation_difference_offsets']}"
            )

        # Negative control 1: non-reloc byte mutations (first, middle, last) must fail
        reloc_mask = {r["offset"] + k for r in relocs for k in range(r["width"])}
        non_reloc_positions = [i for i in range(length) if i not in reloc_mask]
        for pos in (non_reloc_positions[0], non_reloc_positions[len(non_reloc_positions) // 2], non_reloc_positions[-1]):
            mut = bytearray(body)
            mut[pos] ^= 0x01
            m_cmp = byte_progress.compare(bytes(mut), target_slice, relocs)
            if m_cmp["relocation_qualified"]:
                raise AssertionError(f"Byte mutation at offset {pos} of {spec['id']} was not rejected!")
            mutation_checked += 1

        # Negative control 2: dropping any relocation must fail (every relocation is live)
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
        "packet_id": "RE-001-i3906-foundation-l1map-pop-first-pair",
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
            "source_control_min_large_16_rejected": ctl_rejected_count,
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


EXPECTED_README_MD_EXACT = ['# RE-001-i3906-foundation-l1map-pop-first-pair', '', 'Independent Rust 1.95.0 thin-LTO reconstruction and deterministic double-build verification of two uncovered Node `#115` `foundation` (`#3906`) `base::l1_map::L1Map::pop_first` `.eh_frame` FDEs (`+1,040 B` net-new `.text`, `1,001 / 1,040 B` raw-equal, `12` ELF relocations, `0` non-relocation differences).', '', '## Target binding', '', '- **Artifact:** Linux x86-64 `hl-node` release `#115`', '- **Target SHA-256:** `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`', '- **Component:** `foundation` (`#3906`)', '- **`bodies.bin` SHA-256:** `c8f1fab5cca3246fe0f1d5c4e77a50fc193b919ec6819bc0d1701e53451f9de9` (`1,040 B`)', '', '## Matched windows', '', '| Window ID | Target VA Range | Length | Raw-Equal | ELF Relocs | Non-Reloc Diffs | Source SHA-256 |', '| --- | --- | ---: | ---: | ---: | ---: | --- |', '| `node115-fp-foundation-l1map-pop-first-4de3f20` | `0x4de3f20..0x4de4103` | `483 B` | `464 / 483 B` (`96.07%`) | `6` | `0` | `ae379e1c246fb568...` |', '| `node115-fp-foundation-l1map-pop-first-4de4110` | `0x4de4110..0x4de433d` | `557 B` | `537 / 557 B` (`96.41%`) | `6` | `0` | `d265f0973d76150a...` |', '| **Total** | **2 complete FDEs** | **`1,040 B`** | **`1,001 / 1,040 B` (`96.25%`)** | **`12`** | **`0`** | — |', '', '## Observations vs. inferred stand-in types', '', '### Binary-grounded observations', '- Both functions implement `base::l1_map::L1Map<K, V>::pop_first`:', '  - Dispatch on `Entries::Small(VecDeque<(K, V)>)` (`pop_front`) vs. `Entries::Large(BTreeMap<K, V>)` (out-of-line `BTreeMap::pop_first`).', '  - Demote `Entries::Large` back to `Entries::Small` via `std::mem::take(tree).into_iter().collect()` when `tree.len() < 32` (`MIN_LARGE = 32`).', '- **`0x4de3f20..0x4de4103` (`483 B`):** 64-byte `(K, V)` row (`Option<Vec<u64>>` niche `0x8000_0000_0000_0001` at `+8`, `Drop` on both key and value). All 6 ELF relocations align with Node `#115` targets:', '  - `+0x034` (`R_X86_64_PLT32`): `BTreeMap::pop_first` (`0x51d9e00`)', '  - `+0x139` (`R_X86_64_PLT32`): `Vec::SpecFromIter::from_iter` (`0x5ba10e0`)', '  - `+0x151` (`R_X86_64_PLT32`): `<BTreeMap as Drop>::drop` (`0x524ad30`)', '  - `+0x1d1` (`R_X86_64_PLT32`): `drop_in_place<(K, V)>` (`0x4de7c20`)', '  - `+0x1d9` (`R_X86_64_PLT32`): `_Unwind_Resume@plt` (`0x63f0a50`)', '  - `+0x1df` (`R_X86_64_GOTPCREL`): `core::panicking::panic_in_cleanup` GOT slot (`0x64df4c0`)', '- **`0x4de4110..0x4de433d` (`557 B`):** 32-byte `(K, V)` row with explicit `Option` discriminant (`0`/`1`) and inlined `BTreeMap::drop` unwind path. All 6 ELF relocations align with Node `#115` targets:', '  - `+0x039` (`R_X86_64_PLT32`): `BTreeMap::pop_first` (`0x51d9aa0`)', '  - `+0x13a` (`R_X86_64_PLT32`): `Vec::SpecFromIter::from_iter` (`0x5b841f0`)', '  - `+0x1a4` (`R_X86_64_PLT32`): `<btree_map::IntoIter as Drop>::drop` (`0x5252730`)', '  - `+0x21b` (`R_X86_64_PLT32`): `<BTreeMap as Drop>::drop` (`0x5242510`)', '  - `+0x223` (`R_X86_64_PLT32`): `_Unwind_Resume@plt` (`0x63f0a50`)', '  - `+0x229` (`R_X86_64_GOTPCREL`): `core::panicking::panic_in_cleanup` GOT slot (`0x64df4c0`)', '', '### Inferred stand-ins & unknowns', '- Stand-in type names `KDrop`, `V56A`, and `V24 = BTreeMap<u64, [u32; 3]>` represent the exact ABI layouts, niches, and drop glue observed in the `#115` FDEs; the original domain struct names for those two instantiations are not encoded in the stripped `.text` bodies.', '', '## Build, controls, and reproduction', '', 'The `probe/` workspace uses `#![forbid(unsafe_code)]`, `rustc +1.95.0 --offline --locked`, zero `-Z` flags, and only 6 repo-vendored packages (`tikv-jemallocator =0.6.0` and its transitive C/libc build dependencies via relative `[patch.crates-io]` paths).', '', '```bash', 'python3 -O -B research/work-items/RE-001-i3906-foundation-l1map-pop-first-pair/verify.py --rebuild --double-build', 'python3 -O -B -m unittest tests/test_foundation_i3906_l1map_pop_first_pair_115.py', '```', '', 'Negative controls verified on every rebuild:', '1. Compiled source mutation (`--features control_min_large_16`, `MIN_LARGE = 16`): rejected on `2/2` targets.', '2. Non-relocation single-byte flips (first, middle, last non-reloc byte per window): `6/6` rejected.', '3. Single relocation omission (every relocation individually removed): `12/12` rejected.', '4. `cargo +1.95.0 test --lib --offline --locked -p base` (`-D warnings`): `4/4` unit tests pass.']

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
