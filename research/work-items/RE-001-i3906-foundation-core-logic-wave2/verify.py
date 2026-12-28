#!/usr/bin/env python3
"""Clean-room rustc +1.95.0 verifier for RE-001-i3906-foundation-core-logic-wave2 (node #115).

Reconstructs 10 previously uncovered first-party foundation (`base/src/*`) FDEs
(1,332 B total, 1,024/1,024 non-relocation bytes exact, 0 diffs, 77 relocations)
with `#![forbid(unsafe_code)]`, ThinLTO, and `tikv-jemallocator = "=0.6.0"`.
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

PACKET_DIR = Path(__file__).resolve().parent
REPO_ROOT = PACKET_DIR.parents[2]
HARNESS_DIR = PACKET_DIR / "harness"
TARGET_BINARY = REPO_ROOT / "artifacts/node/115/hl-node"
TARGET_SHA256 = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"

sys.path.insert(0, str(REPO_ROOT / "tools"))
import byte_progress  # noqa: E402
from elf_index import sections  # noqa: E402

TARGETS = [
    {
        "id": "node115-fp-i3906-w2-lazy-item3-drop-14c5640",
        "label": "base/src/lazy_mutex.rs drop_in_place::<LazyItem3> (0x14c5640)",
        "symbol_match": "drop_in_place$LT$foundation_wave2_app..LazyItem3$GT$",
        "start": 0x14C5640,
        "end": 0x14C5685,
        "module_hint": "base/src/lazy_mutex.rs",
    },
    {
        "id": "node115-fp-i3906-w2-lazy-item2-drop-14c56b0",
        "label": "base/src/lazy_mutex.rs drop_in_place::<LazyItem2> (0x14c56b0)",
        "symbol_match": "drop_in_place$LT$foundation_wave2_app..LazyItem2$GT$",
        "start": 0x14C56B0,
        "end": 0x14C56E0,
        "module_hint": "base/src/lazy_mutex.rs",
    },
    {
        "id": "node115-fp-i3906-w2-u-crit-prune-1564120",
        "label": "base/src/u.rs:665:9 crit_if_production!(prune_evm_checkpoints_if_tarred) (0x1564120)",
        "symbol_match": "9u_1564120",
        "start": 0x1564120,
        "end": 0x156421D,
        "module_hint": "base/src/u.rs:665:9",
    },
    {
        "id": "node115-fp-i3906-w2-u-sleep-1564220",
        "label": "base/src/u.rs std::thread::sleep(dur) wrapper (0x1564220)",
        "symbol_match": "9u_1564220",
        "start": 0x1564220,
        "end": 0x15642E2,
        "module_hint": "base/src/u.rs",
    },
    {
        "id": "node115-fp-i3906-w2-u-four-opt-files-drop-1569ed0",
        "label": "base/src/u.rs drop_in_place::<FourOptFiles> (0x1569ed0)",
        "symbol_match": "drop_in_place$LT$foundation_wave2_app..FourOptFiles$GT$",
        "start": 0x1569ED0,
        "end": 0x1569F0F,
        "module_hint": "base/src/u.rs",
    },
    {
        "id": "node115-fp-i3906-w2-lu-crash-exit-15d6070",
        "label": "base/src/lu.rs crash flush and exit(1) (0x15d6070)",
        "symbol_match": "10lu_15d6070",
        "start": 0x15D6070,
        "end": 0x15D60A7,
        "module_hint": "base/src/lu.rs",
    },
    {
        "id": "node115-fp-i3906-w2-lu-arc-ptr-drop-15d8860",
        "label": "base/src/lu.rs drop_in_place::<TwoExtPtrs> (0x15d8860)",
        "symbol_match": "drop_in_place$LT$foundation_wave2_app..TwoExtPtrs$GT$",
        "start": 0x15D8860,
        "end": 0x15D889F,
        "module_hint": "base/src/lu.rs",
    },
    {
        "id": "node115-fp-i3906-w2-lu-zst-inner-drop-15df8e0",
        "label": "base/src/lu.rs drop_in_place::<OuterZstInnerLocal> (0x15df8e0)",
        "symbol_match": "drop_in_place$LT$foundation_wave2_app..OuterZstInnerLocal$GT$",
        "start": 0x15DF8E0,
        "end": 0x15DF915,
        "module_hint": "base/src/lu.rs",
    },
    {
        "id": "node115-fp-i3906-w2-lu-spawn-traffic-logger-4780990",
        "label": "base/src/lu.rs:215:36 lu::spawn(traffic_logger, true, ...) (0x4780990)",
        "symbol_match": "13spawn_4780990",
        "start": 0x4780990,
        "end": 0x4780AA8,
        "module_hint": "base/src/lu.rs:215:36",
    },
    {
        "id": "node115-fp-i3906-w2-lu-spawn-lz4-stats-47833c0",
        "label": "base/src/lu.rs:215:36 lu::spawn(lz4_stats, true, ...) (0x47833c0)",
        "symbol_match": "13spawn_47833c0",
        "start": 0x47833C0,
        "end": 0x47834BE,
        "module_hint": "base/src/lu.rs:215:36",
    },
]

RELOC_KIND_NAMES = {
    1: "R_X86_64_64",
    2: "R_X86_64_PC32",
    4: "R_X86_64_PLT32",
    9: "R_X86_64_GOTPCREL",
    41: "R_X86_64_GOTPCRELX",
    42: "R_X86_64_REX_GOTPCRELX",
}


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def parse_elf_relocatable(obj_path: Path) -> tuple[bytes, list[dict], dict[int, list[tuple[int, int, int, int]]]]:
    raw = obj_path.read_bytes()
    shoff = struct.unpack_from("<Q", raw, 40)[0]
    shentsize, shnum, shstrndx = struct.unpack_from("<HHH", raw, 58)
    secs = []
    for i in range(shnum):
        o = shoff + i * shentsize
        sh_name, sh_type, sh_flags, sh_addr, sh_offset, sh_size, sh_link, sh_info, _align, sh_entsize = (
            struct.unpack_from("<IIQQQQIIQQ", raw, o)
        )
        secs.append(
            {
                "idx": i,
                "name_off": sh_name,
                "type": sh_type,
                "flags": sh_flags,
                "addr": sh_addr,
                "offset": sh_offset,
                "size": sh_size,
                "link": sh_link,
                "info": sh_info,
                "entsize": sh_entsize,
            }
        )
    shstr = raw[secs[shstrndx]["offset"] : secs[shstrndx]["offset"] + secs[shstrndx]["size"]]
    for s in secs:
        end = shstr.index(b"\0", s["name_off"])
        s["name"] = shstr[s["name_off"] : end].decode("utf-8", "replace")
    relas: dict[int, list[tuple[int, int, int, int]]] = {}
    for s in secs:
        if s["type"] == 4:
            arr = []
            for off in range(s["offset"], s["offset"] + s["size"], s["entsize"]):
                r_offset, r_info, r_addend = struct.unpack_from("<QQq", raw, off)
                arr.append((r_offset, r_info & 0xFFFFFFFF, r_info >> 32, r_addend))
            relas[s["info"]] = arr
    return raw, secs, relas


def build_and_extract(target_dir: Path) -> tuple[bytes, list[dict]]:
    env = os.environ.copy()
    cargo_bin = Path.home() / ".cargo/bin"
    if cargo_bin.is_dir():
        env["PATH"] = f"{cargo_bin}:{env.get('PATH', '')}"
    if "CARGO_HOME" not in env and Path("/srv/cargo").is_dir() and not (Path.home() / ".cargo/registry").is_dir():
        env["CARGO_HOME"] = "/srv/cargo"
    env["CARGO_TARGET_DIR"] = str(target_dir)
    env["RUSTFLAGS"] = "-C relocation-model=pic -C save-temps"

    subprocess.run(
        ["cargo", "+1.95.0", "build", "--release", "--offline", "--locked"],
        cwd=HARNESS_DIR,
        env=env,
        check=True,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
    )

    objs = [
        Path(p)
        for p in glob.glob(str(target_dir / "release/deps/foundation_wave2_app-*.rcgu.o"))
        if ".foundation_wave2_app." in p and not p.endswith(".rcgu.o.rcgu.o")
    ]
    if not objs:
        raise RuntimeError(f"No compiled foundation_wave2_app object found in {target_dir}")
    objs.sort(key=lambda p: p.stat().st_mtime, reverse=True)
    obj = objs[0]

    raw, secs, relas = parse_elf_relocatable(obj)
    symtab = [s for s in secs if s["type"] == 2][0]
    strtab = secs[symtab["link"]]
    strbytes = raw[strtab["offset"] : strtab["offset"] + strtab["size"]]

    sym_entries = []
    for off in range(symtab["offset"], symtab["offset"] + symtab["size"], symtab["entsize"]):
        st_name, st_info, _other, st_shndx, st_value, st_size = struct.unpack_from("<IBBHQQ", raw, off)
        end = strbytes.index(b"\0", st_name)
        name = strbytes[st_name:end].decode("utf-8", "replace")
        sym_entries.append((name, st_info & 0xF, st_shndx, st_value, st_size))

    bodies = bytearray()
    extracted = []
    for spec in TARGETS:
        matches = [
            e for e in sym_entries if e[1] == 2 and e[4] > 0 and spec["symbol_match"] in e[0]
        ]
        if len(matches) != 1:
            raise RuntimeError(f"Expected 1 symbol matching {spec['symbol_match']}, found {len(matches)}: {matches}")
        sym_name, _ty, shndx, st_value, st_size = matches[0]
        sec = secs[shndx]
        code = raw[sec["offset"] + st_value : sec["offset"] + st_value + st_size]
        relocs = []
        for r_off, r_type, r_sym, r_addend in sorted(relas.get(shndx, [])):
            ro = r_off - st_value
            if 0 <= ro < st_size:
                kind_name = RELOC_KIND_NAMES.get(r_type)
                if kind_name is None or r_type not in (2, 4, 9, 41, 42):
                    raise RuntimeError(f"Unsupported relocation type {r_type} in {sym_name}")
                rel_sym_name = sym_entries[r_sym][0] if r_sym < len(sym_entries) else ""
                relocs.append(
                    {
                        "offset": ro,
                        "width": 4,
                        "kind": r_type,
                        "type_name": kind_name,
                        "symbol": rel_sym_name,
                        "addend": r_addend,
                    }
                )
        src_off = len(bodies)
        bodies.extend(code)
        extracted.append(
            {
                "id": spec["id"],
                "label": spec["label"],
                "module_hint": spec["module_hint"],
                "symbol": sym_name,
                "start": spec["start"],
                "end": spec["end"],
                "size": spec["end"] - spec["start"],
                "compiled_size": st_size,
                "source_offset": src_off,
                "source_body_sha256": sha256_bytes(code),
                "relocations": relocs,
            }
        )
    return bytes(bodies), extracted


def run_negative_controls(records: list[dict], blob: bytes, tgt_img: bytes, text_sec: dict) -> dict:
    bit_flip_rejected = 0
    reloc_shift_rejected = 0
    bad_kind_rejected = 0
    truncation_rejected = 0

    for rec in records:
        body = blob[rec["source_offset"] : rec["source_offset"] + rec["size"]]
        t_off = text_sec["offset"] + rec["start"] - text_sec["address"]
        tgt = tgt_img[t_off : t_off + rec["size"]]
        rels = rec["relocations"]

        # 1. Non-relocation 1-bit flip must fail relocation_qualified
        mask = bytearray(len(body))
        for r in rels:
            for k in range(r.get("width", 4)):
                mask[r["offset"] + k] = 1
        flip_pos = next(i for i in range(len(body)) if not mask[i])
        flipped = bytearray(body)
        flipped[flip_pos] ^= 0x01
        c1 = byte_progress.compare(bytes(flipped), tgt, rels)
        if not c1["relocation_qualified"]:
            bit_flip_rejected += 1

        # 2. Target FDE +4B shift must fail relocation_qualified
        shifted_tgt = tgt_img[t_off + 4 : t_off + 4 + rec["size"]]
        c2 = byte_progress.compare(body, shifted_tgt, rels)
        if not c2["relocation_qualified"]:
            reloc_shift_rejected += 1

        # 3. Invalid relocation kind must raise ValueError
        bad_rels = [dict(rels[0], kind=999)] + list(rels[1:])
        try:
            byte_progress.compare(body, tgt, bad_rels)
        except ValueError:
            bad_kind_rejected += 1

        # 4. Truncated compiled body must raise ValueError
        try:
            byte_progress.compare(body[:-1], tgt, rels)
        except ValueError:
            truncation_rejected += 1

    return {
        "bit_flip_rejected": bit_flip_rejected,
        "reloc_shift_rejected": reloc_shift_rejected,
        "bad_kind_rejected": bad_kind_rejected,
        "truncation_rejected": truncation_rejected,
    }


def evaluate_records(records: list[dict], blob: bytes) -> dict:
    tgt_img = TARGET_BINARY.read_bytes()
    tgt_sha = sha256_bytes(tgt_img)
    if tgt_sha != TARGET_SHA256:
        raise RuntimeError(f"Target digest mismatch: {tgt_sha} != {TARGET_SHA256}")
    text_sec = [s for s in sections(tgt_img) if s["name"] == ".text"][0]

    total_bytes = 0
    raw_equal_bytes = 0
    relocation_bytes = 0
    relocation_count = 0
    non_relocation_bytes = 0
    non_relocation_diffs = 0

    enriched = []
    for rec in records:
        if rec["compiled_size"] != rec["size"]:
            raise RuntimeError(
                f"Size mismatch for {rec['id']}: compiled={rec['compiled_size']} target={rec['size']}"
            )
        body = blob[rec["source_offset"] : rec["source_offset"] + rec["size"]]
        if sha256_bytes(body) != rec["source_body_sha256"]:
            raise RuntimeError(f"Source body digest mismatch for {rec['id']}")
        t_off = text_sec["offset"] + rec["start"] - text_sec["address"]
        tgt = tgt_img[t_off : t_off + rec["size"]]
        cmp = byte_progress.compare(body, tgt, rec["relocations"])
        if not cmp["relocation_qualified"] or cmp["non_relocation_difference_offsets"]:
            raise RuntimeError(
                f"Byte mismatch for {rec['id']}: diffs={cmp['non_relocation_difference_offsets']}"
            )

        out_rec = dict(rec)
        out_rec["target_body_sha256"] = sha256_bytes(tgt)
        out_rec["raw_equal_bytes"] = cmp["raw_equal_bytes"]
        out_rec["relocation_bytes"] = cmp["relocation_bytes"]
        out_rec["non_relocation_bytes"] = cmp["non_relocation_bytes"]
        out_rec["relocation_qualified"] = cmp["relocation_qualified"]
        enriched.append(out_rec)

        total_bytes += rec["size"]
        raw_equal_bytes += cmp["raw_equal_bytes"]
        relocation_bytes += cmp["relocation_bytes"]
        relocation_count += len(rec["relocations"])
        non_relocation_bytes += cmp["non_relocation_bytes"]
        non_relocation_diffs += len(cmp["non_relocation_difference_offsets"])

    neg = run_negative_controls(enriched, blob, tgt_img, text_sec)
    n = len(enriched)
    if any(v != n for v in neg.values()):
        raise RuntimeError(f"Negative control failure: {neg}")

    return {
        "schema_version": 1,
        "packet": "RE-001-i3906-foundation-core-logic-wave2",
        "issue": 3906,
        "component": "foundation",
        "target": {
            "release": 115,
            "path": "artifacts/node/115/hl-node",
            "sha256": TARGET_SHA256,
        },
        "toolchain": {
            "rustc": "1.95.0",
            "profile": "release (opt-level=3, overflow-checks=true, lto=thin, codegen-units=1)",
            "rustflags": "-C relocation-model=pic -C save-temps",
            "forbid_unsafe_code": True,
        },
        "bodies_sha256": sha256_bytes(blob),
        "summary": {
            "window_count": n,
            "total_bytes": total_bytes,
            "raw_equal_bytes": raw_equal_bytes,
            "relocation_bytes": relocation_bytes,
            "relocation_count": relocation_count,
            "non_relocation_bytes": non_relocation_bytes,
            "non_relocation_diffs": non_relocation_diffs,
        },
        "negative_controls": neg,
        "records": enriched,
    }


def write_manifest() -> None:
    files = [
        "README.md",
        "bodies.bin",
        "harness/Cargo.lock",
        "harness/Cargo.toml",
        "harness/app/Cargo.toml",
        "harness/app/src/main.rs",
        "harness/ext/Cargo.toml",
        "harness/ext/src/lib.rs",
        "records.json",
        "verify.py",
    ]
    lines = []
    for rel in sorted(files):
        p = PACKET_DIR / rel
        lines.append(f"{sha256_bytes(p.read_bytes())}  {rel}")
    (PACKET_DIR / "MANIFEST.sha256").write_text("\n".join(lines) + "\n", encoding="utf-8")


EXPECTED_README_MD_EXACT = ['# RE-001-i3906-foundation-core-logic-wave2', '', 'Clean-room `#![forbid(unsafe_code)]` Rust `1.95.0` compiled-byte reconstruction of **10**', 'previously uncovered first-party `foundation` (`base/src/*`) FDEs in Linux x86-64 node `#115`', '(`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`) for issue `#3906`.', '', '## Scope & Results', '', '- **Target:** `artifacts/node/115/hl-node` (`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`)', '- **Toolchain:** `rustc +1.95.0`, `opt-level = 3`, `overflow-checks = true`, `lto = "thin"`, `codegen-units = 1`, `RUSTFLAGS="-C relocation-model=pic -C save-temps"`, `tikv-jemallocator = "=0.6.0"`, `#![forbid(unsafe_code)]`.', '- **Reconstructed FDEs (10 windows, 1,332 B total, 1,024 / 1,024 non-relocation bytes exact, 0 diffs, 77 relocations):**', '  1. `0x14c5640..0x14c5685` (`69 B`, 1-to-1 unique): `base/src/lazy_mutex.rs` `drop_in_place::<LazyItem3>` (3x `Option<String>` drop glue called by `0x14c2a40`).', '  2. `0x14c56b0..0x14c56e0` (`48 B`): `base/src/lazy_mutex.rs` `drop_in_place::<LazyItem2>` (2x `Option<String>` drop glue called by `0x14c2b50`).', '  3. `0x1564120..0x156421d` (`253 B`, 1-to-1 unique): `base/src/u.rs:665:9` `crit_if_production!("prune_evm_checkpoints_if_tarred failed: {err:?}")`.', '  4. `0x1564220..0x15642e2` (`194 B`, 1-to-1 unique): `base/src/u.rs` `std::thread::sleep(dur)` wrapper.', '  5. `0x1569ed0..0x1569f0f` (`63 B`): `base/src/u.rs` `drop_in_place::<FourOptFiles>` (4x `Option<std::fs::File>` pipe descriptor drop glue).', '  6. `0x15d6070..0x15d60a7` (`55 B`, 1-to-1 unique): `base/src/lu.rs` crash flush and `std::process::exit(1)` path.', '  7. `0x15d8860..0x15d889f` (`63 B`): `base/src/lu.rs` `drop_in_place::<TwoExtPtrs>` (`Arc<T>` + `extern "C"` GOT drop).', '  8. `0x15df8e0..0x15df915` (`53 B`): `base/src/lu.rs` `drop_in_place::<OuterZstInnerLocal>` (external GOT drop + local inner drop).', '  9. `0x4780990..0x4780aa8` (`280 B`, 1-to-1 unique): `base/src/lu.rs:215:36` `lu::spawn("traffic_logger", true, ...)`.', '  10. `0x47833c0..0x47834be` (`254 B`, 1-to-1 unique): `base/src/lu.rs:215:36` `lu::spawn("lz4_stats", true, ...)`.', '', '## Verification', '', '```bash', 'python3 research/work-items/RE-001-i3906-foundation-core-logic-wave2/verify.py --write --double-build', 'PYTHONDONTWRITEBYTECODE=1 python3 -O -m unittest -v tests/test_foundation_i3906_core_logic_wave2_115.py', 'python3 tools/verify_packets.py', '```']

def readme_md_exact_mismatch(lines):
    return None if list(lines) == EXPECTED_README_MD_EXACT else 'README.md'


def main() -> int:
    from pathlib import Path as _ExactPath
    import json as _exact_json
    _exact_dir = _ExactPath(__file__).resolve().parent
    if readme_md_exact_mismatch(open(_exact_dir / 'README.md').read().splitlines()):
        raise AssertionError('README.md exact mismatch')
    ap = argparse.ArgumentParser()
    ap.add_argument("--write", action="store_true", help="Build and write bodies.bin, records.json, MANIFEST.sha256")
    ap.add_argument("--double-build", action="store_true", help="Build twice into separate target dirs and assert byte identity")
    ap.add_argument("--self-test", action="store_true", help="Verify committed bodies.bin and records.json without rebuilding")
    args = ap.parse_args()

    if args.self_test:
        doc = json.loads((PACKET_DIR / "records.json").read_text(encoding="utf-8"))
        blob = (PACKET_DIR / "bodies.bin").read_bytes()
        if sha256_bytes(blob) != doc["bodies_sha256"]:
            raise RuntimeError("bodies.bin sha256 mismatch")
        result = evaluate_records(doc["records"], blob)
        print(json.dumps(result, indent=2, sort_keys=False))
        return 0

    with tempfile.TemporaryDirectory(prefix="s1f_w2_b1_") as d1:
        blob1, recs1 = build_and_extract(Path(d1))
        if args.double_build:
            with tempfile.TemporaryDirectory(prefix="s1f_w2_b2_") as d2:
                blob2, recs2 = build_and_extract(Path(d2))
                if blob1 != blob2:
                    raise RuntimeError("Double-build non-determinism detected in bodies.bin")
                if recs1 != recs2:
                    raise RuntimeError("Double-build non-determinism detected in extracted records")

    doc = evaluate_records(recs1, blob1)
    if args.write:
        (PACKET_DIR / "bodies.bin").write_bytes(blob1)
        (PACKET_DIR / "records.json").write_text(json.dumps(doc, indent=2) + "\n", encoding="utf-8")
        write_manifest()
    print(json.dumps(doc["summary"], indent=2))
    print("negative_controls:", json.dumps(doc["negative_controls"]))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
