#!/usr/bin/env python3
"""Live-compile and verify 4 first-party HyperEVM precompile routing & provider
FDEs (3,217 bytes) against Linux x86-64 node #115.

Target: artifacts/node/115/hl-node
SHA-256: a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301
"""

from __future__ import annotations

import argparse
import glob
import hashlib
import json
import struct
import subprocess
import sys
import tempfile
from pathlib import Path

PACKET_DIR = Path(__file__).resolve().parent
REPO_ROOT = PACKET_DIR.parents[2]
sys.path.insert(0, str(REPO_ROOT / "tools"))
import byte_progress as bp  # noqa: E402
from elf_index import sections as elf_sections  # noqa: E402

TARGET_REL = "artifacts/node/115/hl-node"
TARGET_BIN = REPO_ROOT / TARGET_REL
TARGET_SHA256 = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
FDE_TSV = REPO_ROOT / "work/index/node-115-fde.tsv"
PACKET_REL = "research/work-items/RE-011-i3918-precompile-routing"

SPECS = [
    {
        "id": "node115-fp-i3918-evm-format-scaled-1e5-38c0450",
        "label": "l1/evm CoreWriter format_scaled_1e5 (0x38c0450)",
        "symbol": "evm_format_scaled_1e5",
        "source_file": "routing.rs",
        "crate_name": "evm_precompile_routing_115",
        "cgu": 1,
        "start": 0x38C0450,
        "end": 0x38C0503,
        "static_table_va": "0x7a08ee",
        "description": "CoreWriter 5-decimal fixed-point string formatter (raw / 100_000, optional .%05u)",
    },
    {
        "id": "node115-fp-i3918-evm-read-precompile-dispatcher-38be030",
        "label": "l1/evm read_precompile_dispatcher (0x38be030)",
        "symbol": "evm_read_precompile_dispatcher",
        "source_file": "routing.rs",
        "crate_name": "evm_precompile_routing_115",
        "cgu": 1,
        "start": 0x38BE030,
        "end": 0x38BE494,
        "static_table_va": "0x646e4e0",
        "description": "21-address HyperEVM read precompile dispatcher with disabled BTreeSet check",
    },
    {
        "id": "node115-fp-i3918-evm-read-precompile-addresses-set-38be4a0",
        "label": "l1/evm read_precompile_addresses_set (0x38be4a0)",
        "symbol": "evm_read_precompile_addresses_set",
        "source_file": "provider.rs",
        "crate_name": "evm_precompile_provider_115",
        "cgu": 16,
        "start": 0x38BE4A0,
        "end": 0x38BE7F6,
        "static_table_va": "0x646e4e0",
        "description": "HyperEVM read precompile address HashSet builder (clones std addresses + extends 21 read addresses)",
    },
    {
        "id": "node115-fp-i3918-evm-read-precompile-provider-ctor-38be800",
        "label": "l1/evm read_precompile_provider_ctor (0x38be800)",
        "symbol": "evm_read_precompile_provider_ctor",
        "source_file": "provider.rs",
        "crate_name": "evm_precompile_provider_115",
        "cgu": 16,
        "start": 0x38BE800,
        "end": 0x38BEBE6,
        "static_table_va": "0x646e4e0",
        "description": "HyperEVM PrecompileProvider constructor (SpecId->PrecompileSpecId OnceLock + clones std addresses + extends 21 read addresses)",
    },
]


def sha256_hex(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def load_target_text() -> tuple[int, int, bytes]:
    raw = TARGET_BIN.read_bytes()
    actual = sha256_hex(raw)
    if actual != TARGET_SHA256:
        raise RuntimeError(f"Target SHA-256 mismatch: {actual} != {TARGET_SHA256}")
    text_secs = [s for s in elf_sections(raw) if s["name"] == ".text"]
    if len(text_secs) != 1:
        raise RuntimeError("Expected exactly one .text section")
    sec = text_secs[0]
    return sec["address"], sec["offset"], raw[sec["offset"] : sec["offset"] + sec["size"]]


def load_fdes() -> dict[int, int]:
    if not FDE_TSV.is_file():
        return {}
    out: dict[int, int] = {}
    with FDE_TSV.open("r", encoding="utf-8") as fh:
        fh.readline()
        for line in fh:
            parts = line.strip().split("\t")
            if len(parts) >= 2:
                s = int(parts[0], 16) if parts[0].startswith("0x") else int(parts[0])
                e = int(parts[1], 16) if parts[1].startswith("0x") else int(parts[1])
                out[s] = e
    return out


def parse_elf_objects(obj_paths: list[Path]) -> dict[str, tuple[str, bytes, list[dict]]]:
    syms: dict[str, tuple[str, bytes, list[dict]]] = {}
    for obj_path in obj_paths:
        data = obj_path.read_bytes()
        e_shoff = struct.unpack_from("<Q", data, 40)[0]
        e_shentsize, e_shnum, e_shstrndx = struct.unpack_from("<HHH", data, 58)
        shstr_off = struct.unpack_from("<Q", data, e_shoff + e_shstrndx * e_shentsize + 24)[0]
        shstr_sz = struct.unpack_from("<Q", data, e_shoff + e_shstrndx * e_shentsize + 32)[0]
        shstr = data[shstr_off : shstr_off + shstr_sz]
        secs = []
        for i in range(e_shnum):
            flds = struct.unpack_from("<IIQQQQIIQQ", data, e_shoff + i * e_shentsize)
            name = shstr[flds[0] : shstr.index(b"\x00", flds[0])].decode("ascii", "ignore")
            sdata = data[flds[4] : flds[4] + flds[5]] if flds[1] != 8 else b""
            secs.append((name, flds, sdata))
        symtab = b""
        strtab = b""
        rela_by_sec: dict[int, bytes] = {}
        for _name, flds, sdata in secs:
            if flds[1] == 2:
                symtab = sdata
                strtab = secs[flds[6]][2]
            elif flds[1] == 4:
                rela_by_sec[flds[7]] = sdata
        for off in range(0, len(symtab), 24):
            st_name, st_info, _st_other, st_shndx, st_val, st_sz = struct.unpack_from("<IBBHQQ", symtab, off)
            if st_sz == 0 or st_shndx == 0 or st_shndx >= len(secs) or (st_info & 0xF) != 2:
                continue
            sname = strtab[st_name : strtab.index(b"\x00", st_name)].decode("ascii", "ignore")
            body = secs[st_shndx][2][st_val : st_val + st_sz]
            rels = []
            rdata = rela_by_sec.get(st_shndx, b"")
            for roff in range(0, len(rdata), 24):
                r_off, r_info, r_add = struct.unpack_from("<QQq", rdata, roff)
                if st_val <= r_off < st_val + st_sz:
                    rels.append(
                        {
                            "offset": r_off - st_val,
                            "width": 4,
                            "type": r_info & 0xFFFFFFFF,
                            "addend": r_add,
                        }
                    )
            rels.sort(key=lambda r: r["offset"])
            syms[sname] = (sname, body, rels)
    return syms


def compile_unit(source_file: str, crate_name: str, cgu: int) -> tuple[dict[str, tuple[str, bytes, list[dict]]], list[str]]:
    with tempfile.TemporaryDirectory(prefix=f"evm_i3918_{crate_name}_") as tmpdir:
        out_dir = Path(tmpdir)
        cmd = [
            "rustc",
            "+1.95.0",
            "--edition=2021",
            f"--crate-name={crate_name}",
            "--crate-type=rlib",
            "-C",
            "opt-level=3",
            "-C",
            "overflow-checks=yes",
            "-C",
            f"codegen-units={cgu}",
            "--emit=obj",
            "--out-dir",
            str(out_dir),
            str(PACKET_DIR / source_file),
        ]
        subprocess.check_call(cmd)
        objs = sorted(Path(p) for p in glob.glob(str(out_dir / "*.o")))
        if not objs:
            raise RuntimeError(f"No .o files emitted for {source_file}")
        return parse_elf_objects(objs), cmd


def run_negative_controls(
    records: list[dict],
    bodies: list[bytes],
    targets: list[bytes],
    text_addr: int,
    text_bytes: bytes,
) -> dict[str, bool]:
    # NC1: Flipping 1 non-relocation byte in every candidate must fail relocation_qualified.
    for rec, src, tgt in zip(records, bodies, targets):
        masked = set()
        for r in rec["relocations"]:
            masked.update(range(r["offset"], r["offset"] + r["width"]))
        flip_idx = next(i for i in range(len(src)) if i not in masked)
        corrupted = bytearray(src)
        corrupted[flip_idx] ^= 0x01
        res = bp.compare(bytes(corrupted), tgt, rec["relocations"])
        if res["relocation_qualified"]:
            raise RuntimeError(f"NC1 failed: bit flip at {flip_idx} was not rejected for {rec['id']}")

    # NC2: Truncating any candidate by 1 byte must raise ValueError.
    for rec, src, tgt in zip(records, bodies, targets):
        try:
            bp.compare(src[:-1], tgt, rec["relocations"])
        except ValueError:
            pass
        else:
            raise RuntimeError(f"NC2 failed: truncated body accepted for {rec['id']}")

    # NC3: Shifting target VA by +16 bytes must fail relocation_qualified.
    for rec, src in zip(records, bodies):
        s_off = (rec["start"] + 16) - text_addr
        shifted_tgt = text_bytes[s_off : s_off + len(src)]
        res = bp.compare(src, shifted_tgt, rec["relocations"])
        if res["relocation_qualified"]:
            raise RuntimeError(f"NC3 failed: +16 shifted target accepted for {rec['id']}")

    # NC4: Shifting relocation offsets by +1 must fail (either out-of-bounds or non-reloc diff).
    for rec, src, tgt in zip(records, bodies, targets):
        shifted_rels = [{**r, "offset": r["offset"] + 1} for r in rec["relocations"]]
        try:
            res = bp.compare(src, tgt, shifted_rels)
        except ValueError:
            continue
        if res["relocation_qualified"]:
            raise RuntimeError(f"NC4 failed: +1 shifted relocations accepted for {rec['id']}")

    return {
        "NC1_bitflip_non_reloc_byte_rejected": True,
        "NC2_truncated_body_rejected": True,
        "NC3_shifted_target_va_rejected": True,
        "NC4_corrupted_relocation_offset_rejected": True,
    }


def build_all() -> tuple[bytes, dict, dict, list[str]]:
    rustc_ver = subprocess.check_output(["rustc", "+1.95.0", "--version"], text=True).strip()
    text_addr, text_file_off, text_bytes = load_target_text()
    fdes = load_fdes()

    compiled_units: dict[tuple[str, str, int], dict[str, tuple[str, bytes, list[dict]]]] = {}
    commands: list[str] = []
    for spec in SPECS:
        key = (spec["source_file"], spec["crate_name"], spec["cgu"])
        if key not in compiled_units:
            syms, cmd = compile_unit(*key)
            compiled_units[key] = syms
            commands.append(" ".join(cmd))

    bodies_buf = bytearray()
    records = []
    bodies_list = []
    targets_list = []
    windows = []

    for idx, spec in enumerate(SPECS):
        start, end = spec["start"], spec["end"]
        length = end - start
        if fdes:
            if start not in fdes or fdes[start] != end:
                raise RuntimeError(
                    f"FDE mismatch for {spec['id']}: expected 0x{start:x}..0x{end:x}, got {hex(fdes.get(start, 0))}"
                )
        t_off = start - text_addr
        target_body = text_bytes[t_off : t_off + length]
        if len(target_body) != length:
            raise RuntimeError(f"Target slice truncated for {spec['id']}")

        key = (spec["source_file"], spec["crate_name"], spec["cgu"])
        syms = compiled_units[key]
        matches = [v for k, v in syms.items() if spec["symbol"] in k]
        if len(matches) != 1:
            raise RuntimeError(f"Expected 1 symbol matching {spec['symbol']}, found {len(matches)}")
        mangled, src_body, rels = matches[0]
        if len(src_body) != length:
            raise RuntimeError(
                f"Length mismatch for {spec['id']}: compiled {len(src_body)} != target {length}"
            )
        cmp_res = bp.compare(src_body, target_body, rels)
        if not cmp_res["relocation_qualified"]:
            raise RuntimeError(
                f"Non-relocation mismatch for {spec['id']}: {cmp_res['non_relocation_difference_offsets']}"
            )

        src_offset = len(bodies_buf)
        bodies_buf.extend(src_body)
        src_sha = sha256_hex(src_body)
        tgt_sha = sha256_hex(target_body)

        rec = {
            "id": spec["id"],
            "label": spec["label"],
            "component": "evm",
            "symbol": spec["symbol"],
            "mangled_symbol": mangled,
            "source_file": f"{PACKET_REL}/{spec['source_file']}",
            "codegen_units": spec["cgu"],
            "start": start,
            "end": end,
            "start_hex": f"0x{start:x}",
            "end_hex": f"0x{end:x}",
            "file_offset_hex": f"0x{text_file_off + t_off:x}",
            "length": length,
            "static_table_va": spec["static_table_va"],
            "description": spec["description"],
            "source_offset": src_offset,
            "source_body_sha256": src_sha,
            "target_body_sha256": tgt_sha,
            "raw_equal_bytes": cmp_res["raw_equal_bytes"],
            "relocation_bytes": cmp_res["relocation_bytes"],
            "non_relocation_bytes": cmp_res["non_relocation_bytes"],
            "equal_non_relocation_bytes": cmp_res["equal_non_relocation_bytes"],
            "relocation_count": len(rels),
            "relocation_qualified": cmp_res["relocation_qualified"],
            "non_relocation_difference_offsets": cmp_res["non_relocation_difference_offsets"],
            "relocations": rels,
        }
        records.append(rec)
        bodies_list.append(src_body)
        targets_list.append(target_body)

        windows.append(
            {
                "id": spec["id"],
                "label": spec["label"],
                "component": "evm",
                "target": "node115",
                "start": start,
                "end": end,
                "target_body_sha256": tgt_sha,
                "source": {
                    "path": f"{PACKET_REL}/bodies.bin",
                    "encoding": "binary",
                    "offset": src_offset,
                    "length": length,
                    "body_sha256": src_sha,
                },
                "source_kind": "first-party clean-room rebuild",
                "boundary_basis": (
                    f"Exact node #115 .text FDE matched by rustc 1.95.0 -C opt-level=3 "
                    f"-C overflow-checks=yes -C codegen-units={spec['cgu']} first-party clean-room rebuild"
                ),
                "evidence": f"{PACKET_REL}/records.json",
                "relocations": {
                    "path": f"{PACKET_REL}/records.json",
                    "pointer": ["records", idx, "relocations"],
                },
            }
        )

    controls = run_negative_controls(records, bodies_list, targets_list, text_addr, text_bytes)
    bodies_bytes = bytes(bodies_buf)

    records_doc = {
        "schema_version": 1,
        "packet": "RE-011-i3918-precompile-routing",
        "issue": 3918,
        "component": "evm",
        "target": {
            "path": TARGET_REL,
            "sha256": TARGET_SHA256,
            "text_vaddr": f"0x{text_addr:x}",
            "text_file_offset": f"0x{text_file_off:x}",
        },
        "toolchain": {
            "rustc": rustc_ver,
            "edition": "2021",
            "flags": ["-C opt-level=3", "-C overflow-checks=yes", "--crate-type=rlib", "--emit=obj"],
            "unsafe_code": "forbidden (#![forbid(unsafe_code)])",
            "external_dependencies": 0,
        },
        "summary": {
            "fdes": len(records),
            "total_bytes": sum(r["length"] for r in records),
            "raw_equal_bytes": sum(r["raw_equal_bytes"] for r in records),
            "relocation_bytes": sum(r["relocation_bytes"] for r in records),
            "non_relocation_bytes": sum(r["non_relocation_bytes"] for r in records),
            "equal_non_relocation_bytes": sum(r["equal_non_relocation_bytes"] for r in records),
            "relocation_count": sum(r["relocation_count"] for r in records),
            "all_relocation_qualified": all(r["relocation_qualified"] for r in records),
            "bodies_bin_sha256": sha256_hex(bodies_bytes),
            "negative_controls": controls,
        },
        "records": records,
    }

    records_bytes = (json.dumps(records_doc, indent=2, sort_keys=True) + "\n").encode("utf-8")
    delta_doc = {
        "evidence_sha256": {
            f"{PACKET_REL}/bodies.bin": sha256_hex(bodies_bytes),
            f"{PACKET_REL}/records.json": sha256_hex(records_bytes),
        },
        "windows": windows,
    }
    return bodies_bytes, records_doc, delta_doc, commands


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--write", action="store_true", help="Write bodies.bin, records.json, offline.log, and delta JSON")
    parser.add_argument("--self-test", action="store_true", help="Recompile and verify against committed files")
    parser.add_argument(
        "--delta-out",
        default=str(REPO_ROOT / "work/i3918/delta-batch1-precompile-routing.json"),
        help="Path to write byte-window delta JSON when --write is set",
    )
    args = parser.parse_args()

    bodies_bytes, records_doc, delta_doc, commands = build_all()
    records_text = json.dumps(records_doc, indent=2, sort_keys=True) + "\n"

    summary = records_doc["summary"]
    log_lines = [
        f"Packet: RE-011-i3918-precompile-routing (issue #3918, component evm)",
        f"Target: {TARGET_REL} sha256={TARGET_SHA256}",
        f"Toolchain: {records_doc['toolchain']['rustc']}",
        f"FDEs matched: {summary['fdes']} ({summary['total_bytes']} B total, "
        f"{summary['raw_equal_bytes']} raw-equal B, {summary['relocation_bytes']} reloc B, "
        f"{summary['relocation_count']} relocs, 0 non-reloc diffs)",
    ]
    for r in records_doc["records"]:
        log_lines.append(
            f"  {r['id']}: {r['start_hex']}..{r['end_hex']} ({r['length']} B, "
            f"raw_equal={r['raw_equal_bytes']}, relocs={r['relocation_count']}, "
            f"cgu={r['codegen_units']}, qualified={r['relocation_qualified']})"
        )
    log_lines.append("Negative controls:")
    for k, v in summary["negative_controls"].items():
        log_lines.append(f"  {k}: {v}")
    log_text = "\n".join(log_lines) + "\n"

    if args.write:
        (PACKET_DIR / "bodies.bin").write_bytes(bodies_bytes)
        (PACKET_DIR / "records.json").write_text(records_text, encoding="utf-8")
        (PACKET_DIR / "offline.log").write_text(log_text, encoding="utf-8")
        delta_path = Path(args.delta_out)
        delta_path.parent.mkdir(parents=True, exist_ok=True)
        delta_path.write_text(json.dumps(delta_doc, indent=2, sort_keys=True) + "\n", encoding="utf-8")
        print(log_text, end="")
        print(f"Wrote bodies.bin, records.json, offline.log, and {delta_path}")
        return 0

    if args.self_test:
        committed_bodies = (PACKET_DIR / "bodies.bin").read_bytes()
        if committed_bodies != bodies_bytes:
            raise RuntimeError("Live-compiled bodies.bin differs from committed bodies.bin")
        committed_records = json.loads((PACKET_DIR / "records.json").read_text(encoding="utf-8"))
        if committed_records != records_doc:
            raise RuntimeError("Live-compiled records.json differs from committed records.json")
        print(log_text, end="")
        print("SELF-TEST PASS: live compilation matches committed bodies.bin & records.json identically.")
        return 0

    print(log_text, end="")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
