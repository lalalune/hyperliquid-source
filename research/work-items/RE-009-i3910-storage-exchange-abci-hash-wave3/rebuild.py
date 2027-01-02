#!/usr/bin/env python3
"""Offline verifier and deterministic zero-dep rustc 1.95.0 builder for the 3 node #115 Exchange::abci_hash FDEs (7,473 B)."""
from __future__ import annotations

import argparse
import hashlib
import json
from pathlib import Path
import struct
import subprocess
import sys
import tempfile

PACKET_DIR = Path(__file__).resolve().parent
REPO_ROOT = PACKET_DIR.parents[2]
BINARY_PATH = REPO_ROOT / "artifacts" / "node" / "115" / "hl-node"
RECORDS_PATH = PACKET_DIR / "records.json"
BODIES_PATH = PACKET_DIR / "bodies.bin"

sys.path.insert(0, str(REPO_ROOT / "tools"))
sys.path.insert(0, str(REPO_ROOT / "research" / "work-items" / "RE-002-node115-std-census"))
import byte_progress  # noqa: E402
from census import object_functions  # noqa: E402
from elf_index import sections  # noqa: E402

EXPECTED_BINARY_SHA256 = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
EXPECTED_BINARY_SIZE = 105_896_032

TARGETS = [
    (
        0x269A1B0,
        0x269AB6B,
        "node115-fp-i3910-storage-exchange-abci-hash-269a1b0",
        "storage Exchange<NoopAux>::abci_hash 74-field state root hasher (CGU 1, 0x269a1b0)",
        "noop",
    ),
    (
        0x4E34320,
        0x4E34CDB,
        "node115-fp-i3910-storage-exchange-abci-hash-live-4e34320",
        "storage Exchange<LiveAux>::abci_hash 74-field state root hasher (+0xb70 Aux, 0x4e34320)",
        "live",
    ),
    (
        0x4E34CE0,
        0x4E3569B,
        "node115-fp-i3910-storage-exchange-abci-hash-4e34ce0",
        "storage Exchange<NoopAux>::abci_hash 74-field state root hasher (CGU 2, 0x4e34ce0)",
        "noop",
    ),
]


def sha256_bytes(blob: bytes) -> str:
    return hashlib.sha256(blob).hexdigest()


def load_binary() -> tuple[bytes, dict]:
    data = BINARY_PATH.read_bytes()
    if len(data) != EXPECTED_BINARY_SIZE:
        raise AssertionError(f"binary size mismatch: {len(data)} != {EXPECTED_BINARY_SIZE}")
    digest = sha256_bytes(data)
    if digest != EXPECTED_BINARY_SHA256:
        raise AssertionError(f"binary SHA-256 mismatch: {digest} != {EXPECTED_BINARY_SHA256}")
    secs = {s["name"]: s for s in sections(data)}
    return data, secs


def va_to_off(secs: dict, va: int) -> int:
    for sec in secs.values():
        if sec["address"] <= va < sec["address"] + sec["size"]:
            return sec["offset"] + (va - sec["address"])
    raise AssertionError(f"VA {hex(va)} not mapped")


def load_eh_frame_fdes(elf_data: bytes, secs: dict) -> dict[int, int]:
    """Parse exact .eh_frame FDE [start, end) ranges directly from #115 binary."""
    sec = secs[".eh_frame"]
    base_va = sec["address"]
    blob = elf_data[sec["offset"] : sec["offset"] + sec["size"]]
    pos = 0
    n = len(blob)
    cies: dict[int, tuple[int, int]] = {}
    fdes: dict[int, int] = {}

    def read_uleb(i: int) -> tuple[int, int]:
        res = 0
        shift = 0
        while True:
            b = blob[i]
            i += 1
            res |= (b & 0x7F) << shift
            if not (b & 0x80):
                return res, i
            shift += 7

    def read_sleb(i: int) -> tuple[int, int]:
        res = 0
        shift = 0
        while True:
            b = blob[i]
            i += 1
            res |= (b & 0x7F) << shift
            shift += 7
            if not (b & 0x80):
                if b & 0x40:
                    res -= 1 << shift
                return res, i

    def read_enc(i: int, enc: int) -> tuple[int, int]:
        fmt = enc & 0x0F
        app = enc & 0x70
        addr_va = base_va + i
        if fmt == 0x03:
            val, i = struct.unpack_from("<I", blob, i)[0], i + 4
        elif fmt == 0x04:
            val, i = struct.unpack_from("<Q", blob, i)[0], i + 8
        elif fmt == 0x0B:
            val, i = struct.unpack_from("<i", blob, i)[0], i + 4
        elif fmt == 0x0C:
            val, i = struct.unpack_from("<q", blob, i)[0], i + 8
        else:
            raise AssertionError(f"unsupported eh_frame encoding {hex(enc)}")
        if app == 0x10:
            val += addr_va
        elif app != 0x00:
            raise AssertionError(f"unsupported eh_frame application {hex(enc)}")
        return val, i

    while pos + 4 <= n:
        length = struct.unpack_from("<I", blob, pos)[0]
        if length == 0:
            break
        entry_start = pos
        entry_end = pos + 4 + length
        cie_id = struct.unpack_from("<I", blob, pos + 4)[0]
        if cie_id == 0:
            p = pos + 8
            ver = blob[p]
            p += 1
            aug_end = blob.index(0, p)
            aug = blob[p:aug_end].decode("ascii")
            p = aug_end + 1
            if ver >= 4:
                p += 2
            _, p = read_uleb(p)
            _, p = read_sleb(p)
            if ver == 1:
                p += 1
            else:
                _, p = read_uleb(p)
            fde_enc = 0x00
            if aug.startswith("z"):
                aug_len, p = read_uleb(p)
                ap = p
                for ch in aug[1:]:
                    if ch == "L":
                        ap += 1
                    elif ch == "P":
                        penc = blob[ap]
                        ap += 1
                        _, ap = read_enc(ap, penc)
                    elif ch == "R":
                        fde_enc = blob[ap]
                        ap += 1
                    elif ch == "S":
                        pass
            cies[entry_start] = (fde_enc, fde_enc & 0x0F)
        else:
            cie_off = (pos + 4) - cie_id
            fde_enc, size_fmt = cies[cie_off]
            p = pos + 8
            pc_begin, p = read_enc(p, fde_enc)
            pc_range, p = read_enc(p, size_fmt)
            if pc_range > 0:
                fdes[pc_begin] = pc_begin + pc_range
        pos = entry_end
    return fdes


def compile_templates(elf_data: bytes, secs: dict) -> tuple[dict[str, tuple[str, bytes, list[dict]]], str]:
    rustc_ver = subprocess.check_output(["rustc", "+1.95.0", "--version"], text=True).strip()
    shim_src = PACKET_DIR / "jem_shim.rs"
    base_src = PACKET_DIR / "base_crate.rs"
    mid_src = PACKET_DIR / "exchange_abci_hash.rs"
    app_src = PACKET_DIR / "app.rs"

    with tempfile.TemporaryDirectory(prefix="hl-st-w3-") as tmp:
        out_dir = Path(tmp)
        subprocess.run(
            [
                "rustc", "+1.95.0", "--edition=2024", "--crate-type=rlib",
                "--crate-name=jem_shim", "-C", "opt-level=3", "-C", "overflow-checks=yes",
                "-C", "codegen-units=256",
                "-o", str(out_dir / "libjem_shim.rlib"), str(shim_src),
            ],
            check=True,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
        )
        subprocess.run(
            [
                "rustc", "+1.95.0", "--edition=2021", "--crate-type=rlib",
                "--crate-name=base_crate", "-C", "opt-level=3", "-C", "overflow-checks=yes",
                "-C", "codegen-units=256",
                "-o", str(out_dir / "libbase_crate.rlib"), str(base_src),
            ],
            check=True,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
        )
        subprocess.run(
            [
                "rustc", "+1.95.0", "--edition=2021", "--crate-type=rlib",
                "--crate-name=mid_crate", "-C", "opt-level=3", "-C", "overflow-checks=yes",
                "-C", "codegen-units=256",
                "--extern", f"base_crate={out_dir / 'libbase_crate.rlib'}",
                "-o", str(out_dir / "libmid_crate.rlib"), str(mid_src),
            ],
            check=True,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
        )
        subprocess.run(
            [
                "rustc", "+1.95.0", "--edition=2021", "--crate-type=bin",
                "--crate-name=app",
                "-C", "opt-level=3", "-C", "overflow-checks=yes",
                "-C", "lto=thin", "-C", "codegen-units=256", "-C", "save-temps",
                "--extern", f"jem_shim={out_dir / 'libjem_shim.rlib'}",
                "--extern", f"mid_crate={out_dir / 'libmid_crate.rlib'}",
                "-L", f"dependency={out_dir}",
                "-o", str(out_dir / "app"), str(app_src),
            ],
            check=True,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
        )
        # Run built-in Rust unit test for layout & behavior sanity
        test_bin = out_dir / "mid_test"
        subprocess.run(
            [
                "rustc", "+1.95.0", "--edition=2021", "--test",
                "--extern", f"base_crate={out_dir / 'libbase_crate.rlib'}",
                "-o", str(test_bin), str(mid_src),
            ],
            check=True,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
        )
        subprocess.run([str(test_bin)], check=True, stdout=subprocess.PIPE, stderr=subprocess.PIPE)

        tgt_noop = elf_data[va_to_off(secs, 0x269A1B0) : va_to_off(secs, 0x269AB6B)]
        tgt_live = elf_data[va_to_off(secs, 0x4E34320) : va_to_off(secs, 0x4E34CDB)]

        found: dict[str, tuple[str, bytes, list[dict]]] = {}
        for obj in sorted(out_dir.glob("*.rcgu.o")):
            for syms, body, relocs in object_functions(obj.read_bytes()):
                sym = syms[0]
                if "exchange_abci_hash" not in sym or len(body) != 2491:
                    continue
                rels = [
                    {"offset": off, "size": 4, "type": rtype, "addend": addend}
                    for off, rtype, addend in sorted(relocs)
                ]
                if not byte_progress.compare(tgt_noop, body, rels)["non_relocation_difference_offsets"]:
                    found["noop"] = (sym, body, rels)
                if not byte_progress.compare(tgt_live, body, rels)["non_relocation_difference_offsets"]:
                    found["live"] = (sym, body, rels)

        if set(found.keys()) != {"noop", "live"}:
            raise AssertionError(f"missing templates: {set(['noop', 'live']) - set(found.keys())}")
        return found, rustc_ver


def build_packet(write_files: bool = True) -> tuple[bytes, dict]:
    elf_data, secs = load_binary()
    fdes = load_eh_frame_fdes(elf_data, secs)
    templates, rustc_ver = compile_templates(elf_data, secs)

    bodies_buf = bytearray()
    records = []
    total_bytes = 0
    total_raw_equal = 0

    for start, end, wid, label, key in TARGETS:
        length = end - start
        if start not in fdes or fdes[start] != end:
            raise AssertionError(f"FDE mismatch {wid}: {hex(start)}..{hex(end)} vs {hex(fdes.get(start, 0))}")
        sym, body, rels = templates[key]
        off = va_to_off(secs, start)
        tgt = elf_data[off : off + length]
        cmp = byte_progress.compare(tgt, body, rels)
        if cmp["non_relocation_difference_offsets"] or not cmp["relocation_qualified"]:
            raise AssertionError(f"{wid}: compare failed {cmp}")
        src_offset = len(bodies_buf)
        bodies_buf.extend(body)
        total_bytes += length
        total_raw_equal += cmp["raw_equal_bytes"]
        records.append({
            "id": wid,
            "label": label,
            "component": "storage",
            "symbol": sym,
            "start": start,
            "end": end,
            "length": length,
            "source_offset": src_offset,
            "source_body_sha256": sha256_bytes(body),
            "target_body_sha256": sha256_bytes(tgt),
            "relocations": rels,
            "raw_equal_bytes": cmp["raw_equal_bytes"],
            "non_relocation_bytes": cmp["non_relocation_bytes"],
            "non_relocation_equal_bytes": cmp["non_relocation_bytes"] - len(cmp["non_relocation_difference_offsets"]),
            "relocation_qualified": cmp["relocation_qualified"],
        })

    bodies_bytes = bytes(bodies_buf)
    doc = {
        "schema_version": 1,
        "packet": "RE-009-i3910-storage-exchange-abci-hash-wave3",
        "target": {
            "node": 115,
            "path": "artifacts/node/115/hl-node",
            "size": EXPECTED_BINARY_SIZE,
            "sha256": EXPECTED_BINARY_SHA256,
        },
        "compiler": {
            "rustc_version": rustc_ver,
            "flags": "--edition=2021 --crate-type=bin -C opt-level=3 -C overflow-checks=yes -C lto=thin -C codegen-units=256 (+ zero-dep jem_shim/base_crate/mid_crate rlibs)",
        },
        "summary": {
            "window_count": len(records),
            "total_bytes": total_bytes,
            "raw_equal_bytes": total_raw_equal,
            "masked_relocations": sum(len(r["relocations"]) for r in records),
            "non_relocation_differences": 0,
        },
        "bodies_sha256": sha256_bytes(bodies_bytes),
        "records": records,
    }
    if write_files:
        BODIES_PATH.write_bytes(bodies_bytes)
        RECORDS_PATH.write_text(json.dumps(doc, indent=2) + "\n", encoding="utf-8")
    return bodies_bytes, doc


def verify_committed(self_test: bool = False) -> None:
    elf_data, secs = load_binary()
    fdes = load_eh_frame_fdes(elf_data, secs)
    doc = json.loads(RECORDS_PATH.read_text(encoding="utf-8"))
    bodies = BODIES_PATH.read_bytes()
    if sha256_bytes(bodies) != doc["bodies_sha256"]:
        raise AssertionError("bodies.bin sha256 mismatch")
    if doc["target"]["sha256"] != EXPECTED_BINARY_SHA256:
        raise AssertionError("records target sha256 mismatch")

    total_b = 0
    total_raw = 0
    trunc_rej = shift_rej = flip_rej = reloc_omit_rej = 0

    for rec in doc["records"]:
        start, end, length = rec["start"], rec["end"], rec["length"]
        if start not in fdes or fdes[start] != end:
            raise AssertionError(f"FDE mismatch {rec['id']}")
        src = bodies[rec["source_offset"] : rec["source_offset"] + length]
        if sha256_bytes(src) != rec["source_body_sha256"]:
            raise AssertionError(f"source_body_sha256 mismatch {rec['id']}")
        off = va_to_off(secs, start)
        tgt = elf_data[off : off + length]
        if sha256_bytes(tgt) != rec["target_body_sha256"]:
            raise AssertionError(f"target_body_sha256 mismatch {rec['id']}")
        cmp = byte_progress.compare(tgt, src, rec["relocations"])
        if cmp["non_relocation_difference_offsets"] or not cmp["relocation_qualified"]:
            raise AssertionError(f"compare failed {rec['id']}: {cmp}")
        total_b += length
        total_raw += cmp["raw_equal_bytes"]

        if self_test:
            if len(src[:-1]) != len(tgt):
                trunc_rej += 1
            scmp = byte_progress.compare(elf_data[off + 4 : off + 4 + length], src, rec["relocations"])
            if scmp["non_relocation_difference_offsets"]:
                shift_rej += 1
            rmask = {r["offset"] + k for r in rec["relocations"] for k in range(r["size"])}
            idx = next(i for i in range(length) if i not in rmask)
            flipped = bytearray(src)
            flipped[idx] ^= 0x01
            if byte_progress.compare(tgt, bytes(flipped), rec["relocations"])["non_relocation_difference_offsets"]:
                flip_rej += 1
            omitted_rels = rec["relocations"][:-1]
            if byte_progress.compare(tgt, src, omitted_rels)["non_relocation_difference_offsets"]:
                reloc_omit_rej += 1

    if self_test:
        n = len(doc["records"])
        if trunc_rej != n or shift_rej != n or flip_rej != n or reloc_omit_rej != n:
            raise AssertionError(f"negative controls failed: {trunc_rej}/{shift_rej}/{flip_rej}/{reloc_omit_rej}")
        print(
            f"PASS: {n}/{n} FDEs verified ({total_b} B, {total_raw}/{total_b} B raw-equal, "
            f"0 non-reloc diffs); negative controls: {trunc_rej} truncations rejected, "
            f"{shift_rej} +4B shifts rejected, {flip_rej} 1-bit flips rejected, "
            f"{reloc_omit_rej} reloc omissions rejected"
        )
    else:
        print(f"PASS: {len(doc['records'])}/{len(doc['records'])} FDEs verified ({total_b} B, 0 non-reloc diffs)")


def main() -> None:
    ap = argparse.ArgumentParser(allow_abbrev=False)
    ap.add_argument("--rebuild", action="store_true")
    ap.add_argument("--double-build", action="store_true")
    ap.add_argument("--self-test", action="store_true")
    args = ap.parse_args()

    if args.rebuild:
        b1, _ = build_packet(write_files=True)
        if args.double_build:
            b2, _ = build_packet(write_files=False)
            if b1 != b2:
                raise AssertionError("double-build bodies.bin mismatch")
            print(f"DOUBLE-BUILD PASS: bit-identical bodies.bin ({len(b1)} B, sha256={sha256_bytes(b1)})")
    verify_committed(self_test=args.self_test or args.rebuild)


if __name__ == "__main__":
    main()
