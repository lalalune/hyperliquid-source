#!/usr/bin/env python3
"""Deterministic clean-room rebuild & verification for RE-006-i3915-books-order-eval-and-pair-wave2."""
from __future__ import annotations

import argparse
import hashlib
import json
import os
import shutil
import struct
import subprocess
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[3]
PACKET_DIR = Path(__file__).resolve().parent
TARGET_BIN = ROOT / "artifacts/node/115/hl-node"
TARGET_SHA256 = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
FDE_INDEX = ROOT / "work/index/node-115-fde.tsv"
BYTE_WINDOWS = ROOT / "research/byte-windows.json"

sys.path.insert(0, str(ROOT / "tools"))
import byte_progress  # noqa: E402

SPECS = [
    {
        "id": "node115-i3915-w2-orderbook-46deb90",
        "symbol": "ob_books_pair_285",
        "start": 0x46DEB90,
        "size": 285,
        "label": "Books::pair_last_trade_px_lookup (l1/src/books.rs:14:16)",
    },
    {
        "id": "node115-i3915-w2-orderbook-556c5e0",
        "symbol": "ob_eval_perp_404",
        "start": 0x556C5E0,
        "size": 404,
        "label": "Books::eval_perp_order_by_oid (l1/src/books.rs:14:16, +0x3ae0)",
    },
    {
        "id": "node115-i3915-w2-orderbook-556c780",
        "symbol": "ob_eval_spot_404",
        "start": 0x556C780,
        "size": 404,
        "label": "Books::eval_spot_order_by_oid (l1/src/books.rs:14:16, +0x4650)",
    },
]


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def load_elf_text(path: Path) -> tuple[int, bytes]:
    raw = path.read_bytes()
    got = sha256_bytes(raw)
    if got != TARGET_SHA256:
        raise RuntimeError(f"Target SHA-256 mismatch: {got} != {TARGET_SHA256}")
    e_shoff = struct.unpack_from("<Q", raw, 40)[0]
    e_shentsize, e_shnum, e_shstrndx = struct.unpack_from("<HHH", raw, 58)
    shstr_off = struct.unpack_from("<Q", raw, e_shoff + e_shstrndx * e_shentsize + 24)[0]
    for i in range(e_shnum):
        off = e_shoff + i * e_shentsize
        sh_name, _, _, sh_addr, sh_offset, sh_size = struct.unpack_from("<IIQQQQ", raw, off)
        end = raw.index(b"\x00", shstr_off + sh_name)
        if raw[shstr_off + sh_name : end] == b".text":
            return sh_addr, raw[sh_offset : sh_offset + sh_size]
    raise RuntimeError(".text section not found")


def find_rustc() -> list[str]:
    env_rustc = os.environ.get("RUSTC")
    if env_rustc:
        return [env_rustc]
    if shutil.which("rustup"):
        r = subprocess.run(["rustup", "which", "--toolchain", "1.95.0", "rustc"], capture_output=True, text=True)
        if r.returncode == 0 and r.stdout.strip():
            return [r.stdout.strip()]
    return ["rustc"]


def build_once(tmp_dir: Path) -> dict[str, tuple[bytes, list[dict]]]:
    rustc = find_rustc()
    stubs_rlib = tmp_dir / "libstubs.rlib"
    main_o = tmp_dir / "main.o"
    subprocess.run(
        rustc + [
            "--edition=2021",
            "--crate-type=rlib",
            "-C", "opt-level=3",
            "-C", "overflow-checks=yes",
            "-C", "embed-bitcode=no",
            str(PACKET_DIR / "stubs.rs"),
            "-o", str(stubs_rlib),
        ],
        check=True,
    )
    subprocess.run(
        rustc + [
            "--edition=2021",
            "--crate-type=bin",
            "-C", "opt-level=3",
            "-C", "overflow-checks=yes",
            "-C", "relocation-model=pie",
            "-C", "codegen-units=1",
            "--emit=obj",
            "--extern", f"stubs={stubs_rlib}",
            str(PACKET_DIR / "main.rs"),
            "-o", str(main_o),
        ],
        check=True,
    )
    obj = main_o.read_bytes()
    e_shoff = struct.unpack_from("<Q", obj, 40)[0]
    e_shentsize, e_shnum, e_shstrndx = struct.unpack_from("<HHH", obj, 58)
    shstr_off = struct.unpack_from("<Q", obj, e_shoff + e_shstrndx * e_shentsize + 24)[0]
    secs = []
    for i in range(e_shnum):
        off = e_shoff + i * e_shentsize
        sh_name, sh_type, _, _, sh_offset, sh_size, _, sh_info = struct.unpack_from("<IIQQQQII", obj, off)
        end = obj.index(b"\x00", shstr_off + sh_name)
        name = obj[shstr_off + sh_name : end].decode("ascii", "replace")
        secs.append((i, name, sh_type, sh_offset, sh_size, sh_info))

    out: dict[str, tuple[bytes, list[dict]]] = {}
    for spec in SPECS:
        sym = spec["symbol"]
        matches = [s for s in secs if s[1].startswith(".text.") and sym in s[1]]
        if len(matches) != 1:
            raise RuntimeError(f"Expected 1 .text section for {sym}, got {len(matches)}")
        idx, _, _, foff, sz, _ = matches[0]
        body = obj[foff : foff + sz]
        relocs = []
        for _, _, rtype, rfoff, rsz, rinfo in secs:
            if rtype == 4 and rinfo == idx:
                for p in range(0, rsz, 24):
                    ro, ri, ra = struct.unpack_from("<QQq", obj, rfoff + p)
                    relocs.append({"offset": ro, "length": 4, "type": ri & 0xFFFFFFFF, "addend": ra})
        relocs.sort(key=lambda r: r["offset"])
        out[sym] = (body, relocs)
    return out


def check_fde_and_overlaps() -> None:
    if FDE_INDEX.is_file():
        fdes = {}
        with FDE_INDEX.open() as f:
            f.readline()
            for line in f:
                cols = line.strip().split("\t")
                if len(cols) >= 3:
                    fdes[int(cols[0], 16)] = int(cols[2])
        for spec in SPECS:
            if fdes.get(spec["start"]) != spec["size"]:
                raise RuntimeError(
                    f"FDE mismatch for {hex(spec['start'])}: index={fdes.get(spec['start'])} want={spec['size']}"
                )
    bw = byte_progress.load_registry(ROOT)
    wins = bw["windows"] if isinstance(bw, dict) and "windows" in bw else bw
    for spec in SPECS:
        s, e = spec["start"], spec["start"] + spec["size"]
        for w in wins:
            if not isinstance(w, dict) or w.get("id") == spec["id"]:
                continue
            ws, we = w.get("start"), w.get("end")
            if isinstance(ws, int) and isinstance(we, int) and max(s, ws) < min(e, we) and (s, e) != (ws, we):
                raise RuntimeError(f"Partial window overlap for {spec['id']} with {w.get('id')}")


def run_self_tests(text_va: int, text_bytes: bytes, built: dict[str, tuple[bytes, list[dict]]]) -> None:
    # Control 1: non-relocation 1-bit flip on 0x46deb90
    b0, r0 = built["ob_books_pair_285"]
    t0 = text_bytes[0x46DEB90 - text_va : 0x46DEB90 - text_va + 285]
    masked = {k for r in r0 for k in range(r["offset"], r["offset"] + r["length"])}
    flip_idx = next(i for i in range(len(b0)) if i not in masked)
    mut = bytearray(b0)
    mut[flip_idx] ^= 0x01
    if byte_progress.compare(t0, bytes(mut), r0)["relocation_qualified"]:
        raise RuntimeError("Self-test 1 FAILED: 1-bit flip was not rejected")

    # Control 2: shifted target VA (+1 byte) on 0x556c5e0
    b1, r1 = built["ob_eval_perp_404"]
    t1_shift = text_bytes[0x556C5E1 - text_va : 0x556C5E1 - text_va + 404]
    if byte_progress.compare(t1_shift, b1, r1)["relocation_qualified"]:
        raise RuntimeError("Self-test 2 FAILED: +1B VA shift was not rejected")

    # Control 3: dropped relocation entry on 0x556c780
    b2, r2 = built["ob_eval_spot_404"]
    t2 = text_bytes[0x556C780 - text_va : 0x556C780 - text_va + 404]
    if byte_progress.compare(t2, b2, r2[1:])["relocation_qualified"]:
        raise RuntimeError("Self-test 3 FAILED: truncated reloc mask was not rejected")

    # Control 4: cross-match perp (+0x3ae0) body against spot (+0x4650) target
    if byte_progress.compare(t2, b1, r1)["relocation_qualified"]:
        raise RuntimeError("Self-test 4 FAILED: perp/spot cross-match was not rejected")


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--write", action="store_true", help="Write bodies.bin and records.json")
    ap.add_argument("--double-build", action="store_true", help="Verify two independent builds are identical")
    ap.add_argument("--self-test", action="store_true", help="Run negative/corruption controls")
    args = ap.parse_args()

    text_va, text_bytes = load_elf_text(TARGET_BIN)
    check_fde_and_overlaps()

    with tempfile.TemporaryDirectory(prefix="re006-w2-a-") as td1:
        built = build_once(Path(td1))
    if args.double_build:
        with tempfile.TemporaryDirectory(prefix="re006-w2-b-") as td2:
            built2 = build_once(Path(td2))
        for sym in built:
            if built[sym] != built2[sym]:
                raise RuntimeError(f"Non-deterministic double build for {sym}")

    bodies = bytearray()
    records = []
    tot_bytes = tot_raw = tot_reloc = tot_nonreloc = 0
    for spec in SPECS:
        body, relocs = built[spec["symbol"]]
        if len(body) != spec["size"]:
            raise RuntimeError(f"Extent mismatch for {spec['id']}: {len(body)} != {spec['size']}")
        tgt = text_bytes[spec["start"] - text_va : spec["start"] - text_va + spec["size"]]
        cmp = byte_progress.compare(tgt, body, relocs)
        if not cmp["relocation_qualified"] or cmp["non_relocation_difference_offsets"]:
            raise RuntimeError(f"Comparison failed for {spec['id']}: {cmp}")
        offset = len(bodies)
        bodies.extend(body)
        tot_bytes += cmp["bytes"]
        tot_raw += cmp["raw_equal_bytes"]
        tot_reloc += cmp["relocation_bytes"]
        tot_nonreloc += cmp["equal_non_relocation_bytes"]
        records.append({
            "id": spec["id"],
            "label": spec["label"],
            "component": "orderbook",
            "target": "node115",
            "target_sha256": TARGET_SHA256,
            "start": spec["start"],
            "end": spec["start"] + spec["size"],
            "size": spec["size"],
            "target_body_sha256": sha256_bytes(tgt),
            "source": {
                "path": "research/work-items/RE-006-i3915-books-order-eval-and-pair-wave2/bodies.bin",
                "encoding": "binary",
                "offset": offset,
                "length": len(body),
                "body_sha256": sha256_bytes(body),
            },
            "relocations": relocs,
            "raw_equal_bytes": cmp["raw_equal_bytes"],
            "non_relocation_bytes": cmp["non_relocation_bytes"],
            "equal_non_relocation_bytes": cmp["equal_non_relocation_bytes"],
            "relocation_qualified": cmp["relocation_qualified"],
        })

    payload = {
        "work_item": "RE-006-i3915-books-order-eval-and-pair-wave2",
        "component": "orderbook",
        "issue": 3915,
        "target_sha256": TARGET_SHA256,
        "summary": {
            "windows": len(records),
            "total_bytes": tot_bytes,
            "raw_equal_bytes": tot_raw,
            "relocation_bytes": tot_reloc,
            "non_relocation_bytes": tot_nonreloc,
            "non_relocation_diffs": 0,
        },
        "windows": records,
    }

    bodies_path = PACKET_DIR / "bodies.bin"
    records_path = PACKET_DIR / "records.json"
    if args.write:
        bodies_path.write_bytes(bytes(bodies))
        records_path.write_text(json.dumps(payload, indent=2) + "\n", encoding="utf-8")
    else:
        if bodies_path.read_bytes() != bytes(bodies):
            raise RuntimeError("Rebuilt bodies.bin differs from committed bodies.bin")
        if json.loads(records_path.read_text(encoding="utf-8")) != payload:
            raise RuntimeError("Rebuilt records.json differs from committed records.json")

    if args.self_test:
        run_self_tests(text_va, text_bytes, built)

    print(
        f"PASS RE-006-i3915-books-order-eval-and-pair-wave2: "
        f"{len(records)} FDEs, {tot_bytes} B, raw_eq={tot_raw}/{tot_bytes} B, "
        f"non_reloc={tot_nonreloc}/{tot_nonreloc} B (0 diffs), self_test={args.self_test}"
    )


if __name__ == "__main__":
    main()
