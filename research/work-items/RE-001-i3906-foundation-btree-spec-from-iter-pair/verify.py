#!/usr/bin/env python3
"""Deterministic double-build verifier for RE-001-i3906-foundation-btree-spec-from-iter-pair (#3906)."""
from __future__ import annotations

import argparse
import hashlib
import json
import os
import re
import shutil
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

RELOC_KIND_MAP = {
    "R_X86_64_PC32": 2,
    "R_X86_64_PLT32": 4,
    "R_X86_64_GOTPCREL": 9,
    "R_X86_64_GOTPCRELX": 41,
    "R_X86_64_REX_GOTPCRELX": 42,
}

TARGETS = [
    {
        "id": "node115-fp-foundation-btree-spec-from-iter-5b908b0",
        "label": "alloc::vec::Vec<(u32, Vec<[u64; 2]>)> SpecFromIterNested::from_iter(btree_map::IntoIter) (0x5b908b0)",
        "start": 0x5B908B0,
        "end": 0x5B90B46,
    },
    {
        "id": "node115-fp-foundation-btree-spec-from-iter-5b9ed90",
        "label": "alloc::vec::Vec<(u32, Vec<[u64; 2]>)> SpecFromIterNested::from_iter(btree_map::IntoIter) (0x5b9ed90)",
        "start": 0x5B9ED90,
        "end": 0x5B9F026,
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


def extract_spec_from_iter_from_obj(obj_path: Path) -> tuple[bytes, list[dict]] | None:
    """Parse ELF64 .text.* section bytes and RELA relocations for SpecFromIterNested::from_iter."""
    data = obj_path.read_bytes()
    if data[:4] != b"\x7fELF" or data[4] != 2 or data[5] != 1:
        return None
    e_shoff = struct.unpack_from("<Q", data, 40)[0]
    e_shentsize, e_shnum, e_shstrndx = struct.unpack_from("<HHH", data, 58)

    shdrs = []
    for i in range(e_shnum):
        off = e_shoff + i * e_shentsize
        shdrs.append(struct.unpack_from("<IIQQQQIIQQ", data, off))

    shstr_off = shdrs[e_shstrndx][4]
    shstr_sz = shdrs[e_shstrndx][5]
    shstr = data[shstr_off : shstr_off + shstr_sz]

    def sname(idx: int) -> str:
        end = shstr.index(b"\x00", idx)
        return shstr[idx:end].decode("utf-8", errors="replace")

    # Find matching .text.* section containing SpecFromIterNested::from_iter
    target_sec_idx = None
    for idx, sh in enumerate(shdrs):
        name = sname(sh[0])
        if name.startswith(".text.") and "SpecFromIterNested" in name and "9from_iter" in name:
            target_sec_idx = idx
            break
    if target_sec_idx is None:
        return None

    sh = shdrs[target_sec_idx]
    body = data[sh[4] : sh[4] + sh[5]]

    # Find matching SHT_RELA (type 4) section with sh_info == target_sec_idx
    relocs: list[dict] = []
    for sh_r in shdrs:
        if sh_r[1] == 4 and sh_r[7] == target_sec_idx:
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
    return body, relocs


def build_once(target_dir: Path, cargo_home: Path, extra_args: list[str] | None = None) -> tuple[bytes, list[dict]]:
    env = os.environ.copy()
    env["CARGO_HOME"] = str(cargo_home)
    env["CARGO_TARGET_DIR"] = str(target_dir)
    env["RUSTFLAGS"] = "-C save-temps"
    cmd = [
        "cargo", "+1.95.0", "build", "--release", "--offline", "--locked",
        "--manifest-path", str(PROBE_DIR / "Cargo.toml"),
    ]
    if extra_args:
        cmd.extend(extra_args)
    res = subprocess.run(cmd, env=env, capture_output=True, text=True)
    if res.returncode != 0:
        raise RuntimeError(f"cargo build failed:\n{res.stdout}\n{res.stderr}")

    deps = target_dir / "release" / "deps"
    matches = []
    for obj in sorted(deps.glob("driver-*.rcgu.o")):
        found = extract_spec_from_iter_from_obj(obj)
        if found is not None:
            matches.append((obj.name, found[0], found[1]))
    if len(matches) != 1:
        raise RuntimeError(f"Expected 1 SpecFromIterNested::from_iter object match, found {len(matches)}: {[m[0] for m in matches]}")
    return matches[0][1], matches[0][2]


def run_rust_tests(target_dir: Path, cargo_home: Path) -> None:
    env = os.environ.copy()
    env["CARGO_HOME"] = str(cargo_home)
    env["CARGO_TARGET_DIR"] = str(target_dir)
    env["RUSTFLAGS"] = "-D warnings"
    cmd = [
        "cargo", "+1.95.0", "test", "--lib", "--offline", "--locked",
        "--manifest-path", str(PROBE_DIR / "Cargo.toml"),
        "-p", "iter-probe",
    ]
    res = subprocess.run(cmd, env=env, capture_output=True, text=True)
    if res.returncode != 0:
        raise RuntimeError(f"cargo test failed:\n{res.stdout}\n{res.stderr}")


def build_and_verify(bin_path: Path, write_outputs: bool, double_build: bool) -> dict:
    raw_bin, text_va, text_off = load_text_section(bin_path)

    with tempfile.TemporaryDirectory(prefix="re001_btree_spec_") as td:
        td_path = Path(td)
        ch1 = td_path / "ch1"
        ch1.mkdir()
        td1 = td_path / "t1"
        run_rust_tests(td1, ch1)
        body1, relocs1 = build_once(td1, ch1)

        if double_build:
            ch2 = td_path / "ch2"
            ch2.mkdir()
            td2 = td_path / "t2"
            body2, relocs2 = build_once(td2, ch2)
            if body1 != body2 or relocs1 != relocs2:
                raise AssertionError("Non-deterministic double-build output!")

        # Source negative control: control_u64_key (Key = u64 instead of u32) must fail comparison.
        # Reuse td1's compiled jemalloc C dependency while cleaning driver/iter_probe objects so
        # only the control_u64_key build is inspected under an empty CARGO_HOME.
        for stale in (td1 / "release" / "deps").glob("driver-*.rcgu.o"):
            stale.unlink()
        ch_ctl = td_path / "ch_ctl"
        ch_ctl.mkdir()
        ctl_body, ctl_relocs = build_once(td1, ch_ctl, ["--features", "control_u64_key"])
        t0 = raw_bin[text_off + (TARGETS[0]["start"] - text_va) : text_off + (TARGETS[0]["end"] - text_va)]
        ctl_rejected = False
        if len(ctl_body) != len(t0):
            ctl_rejected = True
        else:
            cmp_ctl = byte_progress.compare(ctl_body, t0, ctl_relocs)
            ctl_rejected = not cmp_ctl["relocation_qualified"]
        if not ctl_rejected:
            raise AssertionError("Source negative control control_u64_key unexpectedly matched target!")

    # Compare against both Node #115 targets and run 6 non-reloc byte mutation controls (3 per target)
    bodies_blob = bytearray()
    records = []
    total_bytes = 0
    total_raw_eq = 0
    total_relocs = 0
    mutation_checked = 0

    for spec in TARGETS:
        start, end = spec["start"], spec["end"]
        length = end - start
        target_slice = raw_bin[text_off + (start - text_va) : text_off + (end - text_va)]
        if len(body1) != length:
            raise AssertionError(f"Length mismatch for {spec['id']}: built {len(body1)} != target {length}")

        cmp_res = byte_progress.compare(body1, target_slice, relocs1)
        if not cmp_res["relocation_qualified"] or cmp_res["non_relocation_difference_offsets"]:
            raise AssertionError(f"Non-relocation diffs for {spec['id']}: {cmp_res['non_relocation_difference_offsets']}")

        reloc_mask = {r["offset"] + k for r in relocs1 for k in range(r["width"])}
        non_reloc_positions = [i for i in range(length) if i not in reloc_mask]
        for pos in (non_reloc_positions[0], non_reloc_positions[len(non_reloc_positions) // 2], non_reloc_positions[-1]):
            mut = bytearray(body1)
            mut[pos] ^= 0x01
            m_cmp = byte_progress.compare(bytes(mut), target_slice, relocs1)
            if m_cmp["relocation_qualified"]:
                raise AssertionError(f"Byte mutation at offset {pos} of {spec['id']} was not rejected!")
            mutation_checked += 1

        src_offset = len(bodies_blob)
        bodies_blob.extend(body1)
        total_bytes += length
        total_raw_eq += cmp_res["raw_equal_bytes"]
        total_relocs += len(relocs1)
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
            "source_body_sha256": sha256_bytes(body1),
            "target_body_sha256": sha256_bytes(target_slice),
            "raw_equal_bytes": cmp_res["raw_equal_bytes"],
            "relocation_count": len(relocs1),
            "non_reloc_diff_bytes": len(cmp_res["non_relocation_difference_offsets"]),
            "relocations": relocs1,
        })

    doc = {
        "packet_id": "RE-001-i3906-foundation-btree-spec-from-iter-pair",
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
            "source_control_u64_key_rejected": True,
            "byte_mutations_rejected": mutation_checked,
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


EXPECTED_README_MD_EXACT = ['# RE-001 #3906 · Node #115 `foundation` `BTreeMap<u32, Vec<[u64; 2]>>` `SpecFromIterNested::from_iter` Pair (`0x5b908b0` & `0x5b9ed90`)', '', '- **Component:** `foundation` (issue `#3906`)', '- **Target:** Linux x86-64 Node `#115` (`artifacts/node/115/hl-node`), SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`', '- **Claim status:** Reproducible relocation-qualified `.eh_frame` FDE byte match (`0` non-relocation byte differences across both complete FDEs). Static analysis and offline compilation only; the captured binary is never executed.', '', '## Matched `.eh_frame` FDE Windows (`+1,324 B` net-new, `component: foundation`)', '', '| Window ID | ELF VA Range | Length | Raw-Equal | ELF Relocations | Non-Reloc Diffs |', '| --- | --- | ---: | ---: | ---: | ---: |', '| `node115-fp-foundation-btree-spec-from-iter-5b908b0` | `0x5b908b0..0x5b90b46` | `662 B` | `606 / 662 B` (`91.54%`) | `16` (`width: 4`) | `0` |', '| `node115-fp-foundation-btree-spec-from-iter-5b9ed90` | `0x5b9ed90..0x5b9f026` | `662 B` | `606 / 662 B` (`91.54%`) | `16` (`width: 4`) | `0` |', '| **Total** | **2 complete FDEs** | **`1,324 B`** | **`1,212 / 1,324 B` (`91.54%`)** | **`32`** | **`0`** |', '', '## Established Semantics & Observations', '', '- Both FDEs (`0x5b908b0` and `0x5b9ed90`, listed as uncovered `component:foundation` leads in `research/work-items/RE-001-node115-function-owners/owners.tsv.gz`) are compiled instances of `alloc::vec::spec_from_iter_nested::SpecFromIterNested::from_iter` collecting an owned `alloc::collections::btree::map::IntoIter<K, Vec<E>>` into `Vec<(K, Vec<E>)>`:', '  - `K` is a 4-byte `Ord` key (`u32` layout stand-in; leaf key array starts at offset `+0x110` = `8 + 11 * 24` with `4`-byte stride).', '  - `V` is a 24-byte `Vec<E>` whose elements are 16-byte `Copy` values (`[u64; 2]` layout stand-in; deallocation path shifts capacity left by `4` = `16 B` and drops via `_rjem_sdallocx`).', "  - `Option<(K, Vec<E>)>` uses `Vec`'s `Cap` niche (`0x8000_0000_0000_0000`) to detect end-of-iteration from `IntoIter::dying_next` (`0x51dcbd0`).", '  - Both target FDEs differ from each other only in their 10 distinct PC-relative relocation displacements (`40` bytes); all non-relocation instructions are identical.', '- Original domain type names for `K` and `E` are inferred layout stand-ins and remain open unknowns.', '', '## Build Profile & Controls', '', '- **Compiler & Profile:** `rustc +1.95.0`, `edition = "2024"`, `--release --offline --locked`, `lto = "thin"`, `overflow-checks = true`, default `codegen-units = 16`, `#![forbid(unsafe_code)]`, `RUSTFLAGS="-D warnings"` clean on `iter-probe`.', '- **Dependencies:** Zero external downloads; patches `tikv-jemallocator = "=0.6.0"` (and its 5 transitive crates) strictly to copies already vendored in `src/` with an empty `CARGO_HOME`.', '- **Determinism:** Two independent clean `CARGO_TARGET_DIR` builds emit bit-identical `bodies.bin` (`1,324 B`).', '- **Negative controls:**', '  - Source control (`--features control_u64_key`, changing `Key` from `u32` to `u64`): rejected against Node `#115`.', '  - Byte mutation controls: 6 single-bit flips on non-relocation bytes (3 per target window) are all rejected by `tools/byte_progress.compare`.', '- **Rust unit tests (`cargo +1.95.0 test --offline --locked -p iter-probe`):** `2/2` PASS (`collects_sorted_entries_preserving_inner_allocations`, `collects_empty_map`).', '', '## Reproduce', '', '```sh', 'python3 -B research/work-items/RE-001-i3906-foundation-btree-spec-from-iter-pair/verify.py', 'python3 -B research/work-items/RE-001-i3906-foundation-btree-spec-from-iter-pair/verify.py --rebuild --double-build', 'python3 -O -B -m unittest -v tests/test_foundation_i3906_btree_spec_from_iter_pair_115.py', '```', '', 'New code is MIT.']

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
