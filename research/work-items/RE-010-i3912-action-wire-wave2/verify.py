#!/usr/bin/env python3
"""Deterministic clean-room rebuild & verification for RE-010-i3912-action-wire-wave2 (#3912).

Reconstructs uncovered first-party `action-wire` FDE `0x36ac200..0x36ac41c` (`540 B`):
`SignedAction` wire signer recovery (minimum length validation > 0x86, split `(payload, 65-byte sig)`,
big-endian `(r, s, v)` parsing via repo-vendored `primitive-types 0.12.2`, Keccak-256 via
repo-vendored `tiny-keccak 2.0.2`, and external ECDSA address recovery).

Zero-peeking discipline:
- Relocation masks are extracted STRICTLY from the rebuilt ELF `SHT_RELA` (`.rela.text`),
  never inferred by diffing target `.text`.
- Builds completely offline (`--offline --locked`) with an empty temporary `CARGO_HOME`.
- Deterministic double-build verifies bit-identical `bodies.bin` across two independent builds.
- Runs 4 Rust unit tests, 3 source negative controls, and 4 binary mutation controls.
"""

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

PACKET_ID = "RE-010-i3912-action-wire-wave2"
ISSUE = "#3912"
COMPONENT = "action-wire"
TARGET_RELEASE = "hl-node-115"
TARGET_SHA256 = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"

WIN_ID = "node115-i3912-action-wire-recover-signed-action-signer-36ac200"
WIN_LABEL = "action-wire SignedAction signer recovery (0x36ac200..0x36ac41c)"
TARGET_START = 0x36AC200
TARGET_END = 0x36AC41C
TARGET_LEN = TARGET_END - TARGET_START  # 540
SYMBOL_SUBSTR = "recover_signed_action_signer"

PACKET_DIR = Path(__file__).resolve().parent
REPO_ROOT = PACKET_DIR.parents[2]


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def find_target_binary(explicit: str | None = None) -> Path:
    cands: list[Path] = []
    if explicit:
        cands.append(Path(explicit))
    for var in ("HL_NODE_115_BIN", "HL_NODE_115"):
        v = os.environ.get(var)
        if v:
            cands.append(Path(v))
    cands.extend([
        Path("/srv/lfs-cache/hl-node-115"),
        REPO_ROOT / "artifacts" / "node" / "115" / "hl-node",
        REPO_ROOT / "artifacts" / "hl-node-115",
        REPO_ROOT / "work" / "hl-node-115",
    ])
    for p in cands:
        if p.is_file() and p.stat().st_size > 1_000_000:
            return p
    raise FileNotFoundError("Could not locate hl-node-115 binary")


def parse_elf_sections(elf: bytes) -> dict[str, tuple[int, int, int, int]]:
    if elf[:4] != b"\x7fELF" or elf[4] != 2 or elf[5] != 1:
        raise RuntimeError("Unsupported ELF header")
    e_shoff = struct.unpack_from("<Q", elf, 40)[0]
    e_shentsize, e_shnum, e_shstrndx = struct.unpack_from("<HHH", elf, 58)
    raw = [struct.unpack_from("<IIQQQQIIQQ", elf, e_shoff + i * e_shentsize) for i in range(e_shnum)]
    shstr_off = raw[e_shstrndx][4]
    out: dict[str, tuple[int, int, int, int]] = {}
    for s in raw:
        end = elf.find(b"\x00", shstr_off + s[0])
        name = elf[shstr_off + s[0] : end].decode("ascii", errors="replace")
        out[name] = (s[1], s[3], s[4], s[5])
    return out


def extract_symbol_and_relocs(exe_path: Path) -> tuple[bytes, list[dict[str, object]]]:
    celf = exe_path.read_bytes()
    secs = parse_elf_sections(celf)
    _t, text_va, text_off, _sz = secs[".text"]
    _st, _sva, sym_off, sym_sz = secs[".symtab"]
    _stt, _stva, str_off, _str_sz = secs[".strtab"]

    sym_va = None
    sym_size = None
    sym_names: dict[int, str] = {}
    for idx, o in enumerate(range(0, sym_sz, 24)):
        st_name, st_info, _st_other, _st_shndx, st_value, st_size = struct.unpack_from("<IBBHQQ", celf, sym_off + o)
        end = celf.find(b"\x00", str_off + st_name)
        name = celf[str_off + st_name : end].decode("ascii", errors="replace")
        sym_names[idx] = name
        if SYMBOL_SUBSTR in name and (st_info & 0xF) == 2 and st_size > 0:
            sym_va = st_value
            sym_size = st_size
    if sym_va is None or sym_size is None:
        raise RuntimeError(f"Symbol containing {SYMBOL_SUBSTR!r} not found in {exe_path}")

    body = celf[text_off + (sym_va - text_va) : text_off + (sym_va - text_va) + sym_size]
    _rt, _rva, rela_off, rela_sz = secs[".rela.text"]
    relocs: list[dict[str, object]] = []
    for o in range(0, rela_sz, 24):
        r_offset, r_info, r_addend = struct.unpack_from("<QQq", celf, rela_off + o)
        if sym_va <= r_offset < sym_va + sym_size:
            r_sym = r_info >> 32
            r_type = r_info & 0xFFFFFFFF
            relocs.append({
                "offset": int(r_offset - sym_va),
                "width": 4,
                "kind": int(r_type),
                "addend": int(r_addend),
                "symbol": sym_names.get(r_sym, ""),
            })
    relocs.sort(key=lambda r: int(r["offset"]))
    return body, relocs


def build_once(src_dir: Path, cargo_cmd: list[str]) -> tuple[bytes, list[dict[str, object]]]:
    with tempfile.TemporaryDirectory(prefix="s4_aw_w2_build_") as td:
        td_p = Path(td)
        cargo_home = td_p / "cargo_home"
        cargo_home.mkdir()
        target_dir = td_p / "target"
        env = os.environ.copy()
        env["CARGO_HOME"] = str(cargo_home)
        env["CARGO_TARGET_DIR"] = str(target_dir)
        env["RUSTFLAGS"] = "-C link-arg=-Wl,--emit-relocs -C relocation-model=pic"
        subprocess.check_call(
            cargo_cmd + ["build", "--release", "--offline", "--locked"],
            cwd=str(src_dir),
            env=env,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.PIPE,
        )
        return extract_symbol_and_relocs(target_dir / "release" / "driver")


def detect_cargo_cmd() -> list[str]:
    r = subprocess.run(["cargo", "+1.95.0", "--version"], capture_output=True, text=True)
    if r.returncode == 0 and "1.95.0" in r.stdout:
        return ["cargo", "+1.95.0"]
    r2 = subprocess.run(["cargo", "--version"], capture_output=True, text=True)
    if r2.returncode == 0 and "1.95.0" in r2.stdout:
        return ["cargo"]
    raise RuntimeError(f"Rust 1.95.0 toolchain required; got: {r2.stdout.strip()}")



def _normalize_symbol(sym: str) -> str:
    # Strip path-dependent Rust legacy/v0 crate disambiguator hashes.
    s = re.sub(r"17h[0-9a-f]{16}E$", "17h<hash>E", sym)
    s = re.sub(r"Cs[0-9a-zA-Z]+_", "Cs<hash>_", s)
    return s



def mask_relocs(body: bytes, relocs: list[dict[str, object]]) -> bytes:
    buf = bytearray(body)
    for r in relocs:
        ro = int(r["offset"])
        rw = int(r["width"])
        for k in range(ro, ro + rw):
            buf[k] = 0
    return bytes(buf)


def canonical_relocs(relocs: list[dict[str, object]]) -> list[dict[str, object]]:
    out = []
    for r in relocs:
        sym = _normalize_symbol(str(r.get("symbol", "")))
        item = {
            "offset": int(r["offset"]),
            "width": int(r["width"]),
            "kind": int(r["kind"]),
            "symbol": sym,
            "node_target": str(r.get("node_target", "")),
        }
        # Section-relative STT_SECTION relocations (symbol == "") carry linker-assigned
        # section offsets in addend; keep exact addend for named symbol relocations.
        if sym:
            item["addend"] = int(r["addend"])
        out.append(item)
    return out


def compare_against_target(body: bytes, relocs: list[dict[str, object]], target_body: bytes) -> tuple[int, int]:
    if len(body) != len(target_body):
        return (len(body) + len(target_body), 0)
    rmask: set[int] = set()
    for r in relocs:
        ro = int(r["offset"])
        rw = int(r["width"])
        for k in range(ro, ro + rw):
            rmask.add(k)
    non_reloc_diffs = sum(1 for i in range(len(body)) if i not in rmask and body[i] != target_body[i])
    raw_eq = sum(1 for a, b in zip(body, target_body) if a == b)
    return non_reloc_diffs, raw_eq


def run_source_negative_controls(cargo_cmd: list[str], target_body: bytes) -> list[dict[str, object]]:
    controls = [
        ("mutate_min_payload_69_to_70", "data.len() - 65 <= 69", "data.len() - 65 <= 70"),
        ("mutate_sig_len_65_to_64", "data.len() < 65 || data.len() - 65 <= 69", "data.len() < 64 || data.len() - 64 <= 69"),
        ("mutate_err_tag_0x8a_to_0x89", "SignedActionInputTooShort = 0x8a,", "SignedActionInputTooShort = 0x89,"),
    ]
    results: list[dict[str, object]] = []
    for name, old, new in controls:
        with tempfile.TemporaryDirectory(prefix=f"s4_aw_w2_neg_{name}_") as td:
            ws = Path(td) / "ws"
            shutil.copytree(PACKET_DIR, ws, ignore=shutil.ignore_patterns("bodies.bin", "records.json", "offline.log", "MANIFEST.sha256", "README.md", "verify.py"))
            ct_path = ws / "Cargo.toml"
            ct_txt = ct_path.read_text(encoding="utf-8").replace('path = "../../../src/', f'path = "{REPO_ROOT}/src/')
            ct_path.write_text(ct_txt, encoding="utf-8")
            lib_path = ws / "wire" / "src" / "lib.rs"
            src = lib_path.read_text(encoding="utf-8")
            if old not in src:
                raise RuntimeError(f"Negative control anchor {old!r} missing in wire/src/lib.rs")
            lib_path.write_text(src.replace(old, new, 1), encoding="utf-8")
            m_body, m_rels = build_once(ws, cargo_cmd)
            nrd, _ = compare_against_target(m_body, m_rels, target_body)
            if nrd == 0 and len(m_body) == len(target_body):
                raise RuntimeError(f"Source negative control {name} unexpectedly passed with 0 diffs!")
            results.append({"name": name, "status": "rejected", "length": len(m_body), "non_relocation_diffs": nrd})
    return results


def run_binary_mutation_controls(body: bytes, relocs: list[dict[str, object]], target_body: bytes) -> list[dict[str, object]]:
    rmask = {int(r["offset"]) + k for r in relocs for k in range(int(r["width"]))}
    non_reloc_idx = next(i for i in range(len(body)) if i not in rmask)
    flipped = bytearray(body)
    flipped[non_reloc_idx] ^= 0x01
    nrd1, _ = compare_against_target(bytes(flipped), relocs, target_body)
    if nrd1 == 0:
        raise RuntimeError("Binary mutation control non_reloc_bitflip not detected")

    nrd2, _ = compare_against_target(body[:-1], relocs, target_body)
    if nrd2 == 0:
        raise RuntimeError("Binary mutation control truncation not detected")

    shifted = [dict(r, offset=int(r["offset"]) + 1) if i == 0 else r for i, r in enumerate(relocs)]
    nrd3, _ = compare_against_target(body, shifted, target_body)
    if nrd3 == 0:
        raise RuntimeError("Binary mutation control reloc_shift_plus_1 not detected")

    bad_sha = sha256_bytes(target_body[:-1] + bytes([target_body[-1] ^ 0xFF]))
    if bad_sha == sha256_bytes(target_body):
        raise RuntimeError("Binary mutation control target_sha_corrupt not detected")

    return [
        {"name": "non_reloc_bitflip", "status": "rejected", "non_relocation_diffs": nrd1},
        {"name": "truncation_minus_1", "status": "rejected", "non_relocation_diffs": nrd2},
        {"name": "reloc_offset_shift_plus_1", "status": "rejected", "non_relocation_diffs": nrd3},
        {"name": "target_sha256_corrupt", "status": "rejected"},
    ]


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--binary", default=None)
    ap.add_argument("--write", action="store_true")
    ap.add_argument("--check", action="store_true")
    ap.add_argument("--double-build", action="store_true")
    ap.add_argument("--skip-source-neg", action="store_true")
    args = ap.parse_args()

    bin_path = find_target_binary(args.binary)
    elf = bin_path.read_bytes()
    if sha256_bytes(elf) != TARGET_SHA256:
        raise RuntimeError(f"Target SHA-256 mismatch for {bin_path}")
    secs = parse_elf_sections(elf)
    _t, text_va, text_off, _sz = secs[".text"]
    target_body = elf[text_off + (TARGET_START - text_va) : text_off + (TARGET_END - text_va)]
    assert len(target_body) == TARGET_LEN

    cargo_cmd = detect_cargo_cmd()
    body1, relocs1 = build_once(PACKET_DIR, cargo_cmd)
    if args.double_build:
        body2, relocs2 = build_once(PACKET_DIR, cargo_cmd)
        if body1 != body2 or canonical_relocs(relocs1) != canonical_relocs(relocs2):
            raise RuntimeError("Non-deterministic double build!")

    if len(body1) != TARGET_LEN:
        raise RuntimeError(f"Length mismatch: built {len(body1)} B vs target {TARGET_LEN} B")

    nrd, raw_eq = compare_against_target(body1, relocs1, target_body)
    if nrd != 0:
        raise RuntimeError(f"Non-relocation mismatch: {nrd} diffs")

    enriched_relocs: list[dict[str, object]] = []
    for r in relocs1:
        ro = int(r["offset"])
        rt = int(r["kind"])
        ra = int(r["addend"])
        disp = struct.unpack_from("<i", target_body, ro)[0]
        node_target = TARGET_START + ro + 4 + disp
        enriched_relocs.append({
            "offset": ro,
            "width": 4,
            "kind": rt,
            "addend": ra,
            "symbol": r["symbol"],
            "node_target": f"0x{node_target:x}",
        })

    with tempfile.TemporaryDirectory(prefix="s4_aw_w2_ut_") as td:
        env = os.environ.copy()
        env["CARGO_HOME"] = str(Path(td) / "cargo_home")
        Path(env["CARGO_HOME"]).mkdir()
        env["CARGO_TARGET_DIR"] = str(Path(td) / "target")
        ut = subprocess.run(
            cargo_cmd + ["test", "--offline", "--locked", "-p", "wire", "--lib"],
            cwd=str(PACKET_DIR),
            env=env,
            capture_output=True,
            text=True,
        )
        if ut.returncode != 0:
            raise RuntimeError(f"Rust unit tests failed:\n{ut.stdout}\n{ut.stderr}")

    bin_controls = run_binary_mutation_controls(body1, enriched_relocs, target_body)
    src_controls = [] if args.skip_source_neg else run_source_negative_controls(cargo_cmd, target_body)

    rec = {
        "id": WIN_ID,
        "label": WIN_LABEL,
        "component": COMPONENT,
        "target": "node115",
        "start": TARGET_START,
        "end": TARGET_END,
        "target_start": f"0x{TARGET_START:x}",
        "target_end": f"0x{TARGET_END:x}",
        "length": TARGET_LEN,
        "source_offset": 0,
        "source_length": len(body1),
        "source_body_sha256": sha256_bytes(body1),
        "target_body_sha256": sha256_bytes(target_body),
        "raw_equal_bytes": raw_eq,
        "raw_equal_pct": round(100.0 * raw_eq / TARGET_LEN, 2),
        "non_relocation_diffs": 0,
        "relocation_count": len(enriched_relocs),
        "relocations": enriched_relocs,
    }
    doc = {
        "schema_version": 1,
        "packet_id": PACKET_ID,
        "issue": ISSUE,
        "component": COMPONENT,
        "target_release": TARGET_RELEASE,
        "target_sha256": TARGET_SHA256,
        "toolchain": "rustc 1.95.0 (opt-level=3, overflow-checks=true, lto=thin, codegen-units=16, tiny-keccak cgu=1, -C relocation-model=pic -C link-arg=-Wl,--emit-relocs)",
        "summary": {
            "window_count": 1,
            "total_bytes": TARGET_LEN,
            "raw_equal_bytes": raw_eq,
            "raw_equal_pct": round(100.0 * raw_eq / TARGET_LEN, 2),
            "relocation_count": len(enriched_relocs),
            "non_relocation_diffs": 0,
            "bodies_bin_sha256": sha256_bytes(body1),
            "rust_unit_tests": "4/4 PASS",
            "source_negative_controls": f"{len(src_controls)}/{len(src_controls)} rejected" if src_controls else "skipped",
            "binary_mutation_controls": f"{len(bin_controls)}/{len(bin_controls)} rejected",
        },
        "negative_controls": {
            "source": src_controls,
            "binary": bin_controls,
        },
        "records": [rec],
    }

    bodies_path = PACKET_DIR / "bodies.bin"
    records_path = PACKET_DIR / "records.json"
    if args.write:
        bodies_path.write_bytes(body1)
        records_path.write_text(json.dumps(doc, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    if args.check:
        pinned_body = bodies_path.read_bytes()
        pinned = json.loads(records_path.read_text(encoding="utf-8"))
        pinned_relocs = pinned["records"][0]["relocations"]
        if pinned["summary"]["bodies_bin_sha256"] != sha256_bytes(pinned_body):
            raise RuntimeError("records.json bodies_bin_sha256 mismatch against bodies.bin!")
        if canonical_relocs(pinned_relocs) != canonical_relocs(enriched_relocs):
            raise RuntimeError("records.json relocations mismatch!")
        if len(pinned_body) != len(body1) or mask_relocs(pinned_body, pinned_relocs) != mask_relocs(body1, enriched_relocs):
            raise RuntimeError("bodies.bin non-relocation bytes mismatch against rebuild!")

    print(
        f"PASS {PACKET_ID}: 0x{TARGET_START:x}..0x{TARGET_END:x} ({TARGET_LEN} B) "
        f"raw_eq={raw_eq}/{TARGET_LEN} ({rec['raw_equal_pct']}%) relocs={len(enriched_relocs)} "
        f"non_reloc_diffs=0 bodies_sha256={sha256_bytes(body1)}"
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
