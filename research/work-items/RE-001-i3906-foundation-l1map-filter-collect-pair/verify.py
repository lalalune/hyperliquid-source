#!/usr/bin/env python3
"""Deterministic double-build verifier for RE-001-i3906-foundation-l1map-filter-collect-pair (#3906)."""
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
        "id": "node115-fp-foundation-l1map-filter-closure-5a329e0",
        "key": "closure",
        "label": "<&mut F as FnMut<(&User,)>>::call_mut (L1Map::get + v.a <= 100 filter_map closure, 0x5a329e0)",
        "start": 0x5A329E0,
        "end": 0x5A32BD9,
        "expected_len": 505,
    },
    {
        "id": "node115-fp-foundation-l1map-filter-collect-5b7ca10",
        "key": "collect",
        "label": "<Vec<(User, Val24)> as SpecFromIterNested>::from_iter (BTreeSet::iter().filter_map(...).collect(), 0x5b7ca10)",
        "start": 0x5B7CA10,
        "end": 0x5B7CC7D,
        "expected_len": 621,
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


def extract_pair_from_obj(obj_path: Path) -> dict[str, list[tuple[bytes, list[dict]]]]:
    """Parse ELF64 .text.* sections and RELA relocations for closure call_mut and SpecFromIterNested::from_iter."""
    data = obj_path.read_bytes()
    out: dict[str, list[tuple[bytes, list[dict]]]] = {"closure": [], "collect": []}
    if data[:4] != b"\x7fELF" or data[4] != 2 or data[5] != 1:
        return out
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

    for idx, sh in enumerate(shdrs):
        name = sname(sh[0])
        if not name.startswith(".text."):
            continue
        key = None
        if "FnMut" in name and "call_mut" in name:
            key = "closure"
        elif "SpecFromIterNested" in name and "from_iter" in name:
            key = "collect"
        if key is None:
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
        out[key].append((body, relocs))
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
    found: dict[str, list[tuple[bytes, list[dict]]]] = {"closure": [], "collect": []}
    for obj in sorted(deps.glob("hl-*.rcgu.o")):
        if ".node-" not in obj.name:
            continue
        ext = extract_pair_from_obj(obj)
        for k in ("closure", "collect"):
            found[k].extend(ext[k])

    result: dict[str, tuple[bytes, list[dict]]] = {}
    for k in ("closure", "collect"):
        if len(found[k]) != 1:
            raise RuntimeError(f"Expected 1 match for {k}, found {len(found[k])}")
        result[k] = found[k][0]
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
        "-p", "base", "-p", "node",
    ]
    res = subprocess.run(cmd, env=env, capture_output=True, text=True)
    if res.returncode != 0:
        raise RuntimeError(f"cargo test failed:\n{res.stdout}\n{res.stderr}")


def _check_control_rejects(
    built_ctl: dict[str, tuple[bytes, list[dict]]],
    spec: dict,
    raw_bin: bytes,
    text_va: int,
    text_off: int,
) -> bool:
    c_body, c_relocs = built_ctl[spec["key"]]
    t_slice = raw_bin[text_off + (spec["start"] - text_va) : text_off + (spec["end"] - text_va)]
    if len(c_body) != len(t_slice):
        return True
    cmp_ctl = byte_progress.compare(c_body, t_slice, c_relocs)
    return not cmp_ctl["relocation_qualified"]


def build_and_verify(bin_path: Path, write_outputs: bool, double_build: bool) -> dict:
    raw_bin, text_va, text_off = load_text_section(bin_path)

    with tempfile.TemporaryDirectory(prefix="re001_l1map_fc_") as td:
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

        # Compiled source negative control 1: threshold 100 -> 99 must fail 0x5a329e0.
        for stale in (td1 / "release" / "deps").glob("hl-*.rcgu.o"):
            stale.unlink()
        ch_c1 = td_path / "ch_c1"
        ch_c1.mkdir()
        built_c1 = build_once(td1, ch_c1, ["--features", "control_threshold_99"])
        if not _check_control_rejects(built_c1, TARGETS[0], raw_bin, text_va, text_off):
            raise AssertionError("Source control control_threshold_99 was not rejected on 0x5a329e0!")

        # Compiled source negative control 2: .skip(1) adapter must fail 0x5b7ca10.
        for stale in (td1 / "release" / "deps").glob("hl-*.rcgu.o"):
            stale.unlink()
        ch_c2 = td_path / "ch_c2"
        ch_c2.mkdir()
        built_c2 = build_once(td1, ch_c2, ["--features", "control_skip_one"])
        if not _check_control_rejects(built_c2, TARGETS[1], raw_bin, text_va, text_off):
            raise AssertionError("Source control control_skip_one was not rejected on 0x5b7ca10!")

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
        "packet_id": "RE-001-i3906-foundation-l1map-filter-collect-pair",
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
            "source_controls_rejected": 2,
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


EXPECTED_README_MD_EXACT = ['# RE-001-i3906-foundation-l1map-filter-collect-pair', '', '- **Target:** Linux x86-64 Node `#115` (`artifacts/node/115/hl-node`, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`)', '- **Component / Issue:** `foundation` (`#3906`)', '- **Scope:** Two previously uncovered complete `.eh_frame` FDEs (`+1,126 B` net-new `.text`, `0` non-relocation byte differences):', '  1. `0x5a329e0..0x5a32bd9` (`505 B`, `498/505 B` raw-equal, `2` ELF relocations, `0` non-reloc diffs): `<&mut F as FnMut<(&User,)>>::call_mut` closure performing `L1Map<User, Val24>::get(&key).filter(|v| v.a <= 100).map(|v| (*user, *v))` at offset `+0x128` of the enclosing state struct (`Small` `VecDeque::binary_search_by` via `0x57f6cd0`, `Large` inline `BTreeMap` search via `memcmp(..., 0x14)`).', '  2. `0x5b7ca10..0x5b7cc7d` (`621 B`, `585/621 B` raw-equal, `10` ELF relocations, `0` non-reloc diffs): `<Vec<(User, Val24)> as SpecFromIterNested>::from_iter` collecting `BTreeSet<User>::iter().filter_map(closure)` with non-inlined calls to `btree::map::Iter::next` (`0x5138730`), `<&mut F as FnMut>::call_mut` (`0x5a329e0`), and `RawVecInner::do_reserve_and_handle` (`0x5963a10`).', '', '## Verification & Controls', '', 'The `probe/` workspace uses `#![forbid(unsafe_code)]`, `rustc +1.95.0 --offline --locked`, zero `-Z` flags, empty `CARGO_HOME`, and only 6 repo-vendored packages (`tikv-jemallocator =0.6.0` and its transitive C/libc build dependencies via relative `[patch.crates-io]` paths).', '', '- `verify.py --rebuild --double-build` runs strictly read-only (disk writes gated behind `--write`), verifies two independent clean-target-dir builds produce bit-identical `bodies.bin`, runs `cargo +1.95.0 test --lib --offline --locked -p base -p node` under `-D warnings`, and verifies:', '  - 2 compiled source negative controls (`control_threshold_99` changing `<= 100` to `<= 99` rejected on `0x5a329e0`; `control_skip_one` adding `.skip(1)` rejected on `0x5b7ca10`),', '  - 6 non-relocation byte-flip mutations (first/middle/last on each window) rejected,', '  - 12/12 single-relocation omissions rejected.']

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
