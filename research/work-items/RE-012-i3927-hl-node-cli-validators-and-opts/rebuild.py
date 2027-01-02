#!/usr/bin/env python3
"""Live-compile and verify 9 first-party node/src/hl_node.rs FDEs (3,301 bytes)
against Linux x86-64 node #115.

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
PACKET_REL = "research/work-items/RE-012-i3927-hl-node-cli-validators-and-opts"
DELTA_OUT = REPO_ROOT / "work/i3927/delta-batch1-hl-node-cli-validators-and-opts.json"

SPECS = [
    {
        "id": "node115-fp-i3927-hl-node-parse-non-validator-opts-564d390",
        "label": "node/src/hl_node.rs parse_non_validator_opts (0x564d390)",
        "symbol_tokens": ["parse_non_validator_opts"],
        "start": 0x564D390,
        "end": 0x564D6D8,
        "description": "CLI parser for run-non-validator boolean flags, optional write-user-clearinghouse-states path, and replica-cmds-style (hl_node.rs:57..58)",
    },
    {
        "id": "node115-fp-i3927-hl-node-validator-chain-564df90",
        "label": "node/src/hl_node.rs clap validator closure for Chain (0x564df90)",
        "symbol_tokens": ["validator_chain", "closure"],
        "start": 0x564DF90,
        "end": 0x564E0E9,
        "description": "clap Arg::validator closure validating Local/Sandbox/Testnet/Mainnet chain names with strum VariantNotFound Display error",
    },
    {
        "id": "node115-fp-i3927-hl-node-validator-string-564e0f0",
        "label": "node/src/hl_node.rs clap validator closure for String (0x564e0f0)",
        "symbol_tokens": ["validator_string", "closure"],
        "start": 0x564E0F0,
        "end": 0x564E19B,
        "description": "clap Arg::validator closure validating String arguments via FromStr (alloc+copy+drop round-trip returning Ok(()))",
    },
    {
        "id": "node115-fp-i3927-hl-node-validator-u64-56544b0",
        "label": "node/src/hl_node.rs clap validator closure for u64 (0x56544b0)",
        "symbol_tokens": ["validator_u64", "closure"],
        "start": 0x56544B0,
        "end": 0x56546C0,
        "description": "clap Arg::validator closure validating decimal u64 arguments with ParseIntError Display formatting",
    },
    {
        "id": "node115-fp-i3927-hl-node-validator-node-ip-56546c0",
        "label": "node/src/hl_node.rs clap validator closure for NodeIp (0x56546c0)",
        "symbol_tokens": ["validator_node_ip", "closure"],
        "start": 0x56546C0,
        "end": 0x56547CC,
        "description": "clap Arg::validator closure validating IPv4 NodeIp strings with NodeIpParseError formatting",
    },
    {
        "id": "node115-fp-i3927-hl-node-validator-bool-56547d0",
        "label": "node/src/hl_node.rs clap validator closure for bool (0x56547d0)",
        "symbol_tokens": ["validator_bool", "closure"],
        "start": 0x56547D0,
        "end": 0x5654913,
        "description": "clap Arg::validator closure validating lowercase true/false bool strings with ParseBoolError formatting",
    },
    {
        "id": "node115-fp-i3927-hl-node-validator-user-5654920",
        "label": "node/src/hl_node.rs clap validator closure for User (0x5654920)",
        "symbol_tokens": ["validator_user", "closure"],
        "start": 0x5654920,
        "end": 0x5654A8D,
        "description": "clap Arg::validator closure validating User hex addresses mapping parse failure to CoreError variant 0xb3 Display formatting",
    },
    {
        "id": "node115-fp-i3927-hl-node-validator-address-5654a90",
        "label": "node/src/hl_node.rs clap validator closure for Address (0x5654a90)",
        "symbol_tokens": ["validator_address", "closure"],
        "start": 0x5654A90,
        "end": 0x5654BEA,
        "description": "clap Arg::validator closure validating hex Address strings with anyhow::Error Display formatting and vtable drop",
    },
    {
        "id": "node115-fp-i3927-hl-node-str-to-owned-5655d60",
        "label": "node/src/hl_node.rs str_to_owned helper for parse_subcommand (0x5655d60)",
        "symbol_tokens": ["str_to_owned_priv"],
        "start": 0x5655D60,
        "end": 0x5655DD3,
        "description": "Private str::to_owned helper called at 0x5654df2, 0x5654eed, and 0x5654f17 inside parse_subcommand (0x5654bf0)",
    },
]


def sha256_hex(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def load_target_text() -> tuple[int, int, bytes]:
    raw = TARGET_BIN.read_bytes()
    actual = sha256_hex(raw)
    if actual != TARGET_SHA256:
        raise RuntimeError(f"Target SHA-256 mismatch: {actual} != {TARGET_SHA256}")
    text = next(s for s in elf_sections(raw) if s["name"] == ".text")
    off = text["offset"]
    size = text["size"]
    return text["address"], off, raw[off : off + size]


def load_fdes() -> dict[int, int]:
    if not FDE_TSV.is_file():
        return {}
    fdes: dict[int, int] = {}
    for line in FDE_TSV.read_text(encoding="utf-8").splitlines():
        if not line or line.startswith("#"):
            continue
        parts = line.split("\t")
        if parts[0].startswith("0x"):
            fdes[int(parts[0], 16)] = int(parts[1], 16)
    return fdes


def parse_elf64_objects(obj_paths: list[Path]) -> dict[str, tuple[str, bytes, list[dict]]]:
    """Parse ELF64 relocatable objects without external tools."""
    out: dict[str, tuple[str, bytes, list[dict]]] = {}
    for path in obj_paths:
        raw = path.read_bytes()
        if raw[:4] != b"\x7fELF" or raw[4] != 2 or raw[5] != 1:
            raise RuntimeError(f"Not an ELF64 little-endian object: {path}")
        e_shoff = struct.unpack_from("<Q", raw, 40)[0]
        e_shentsize, e_shnum, e_shstrndx = struct.unpack_from("<HHH", raw, 58)
        shdrs = []
        for idx in range(e_shnum):
            base = e_shoff + idx * e_shentsize
            sh_name, sh_type, sh_flags, sh_addr, sh_offset, sh_size, sh_link, sh_info, sh_addralign, sh_entsize = (
                struct.unpack_from("<IIQQQQIIQQ", raw, base)
            )
            shdrs.append(
                {
                    "idx": idx,
                    "name_off": sh_name,
                    "type": sh_type,
                    "offset": sh_offset,
                    "size": sh_size,
                    "link": sh_link,
                    "info": sh_info,
                    "entsize": sh_entsize,
                }
            )
        shstr_off = shdrs[e_shstrndx]["offset"]
        shstr_end = shstr_off + shdrs[e_shstrndx]["size"]
        shstr = raw[shstr_off:shstr_end]

        def read_cstr(buf: bytes, off: int) -> str:
            end = buf.find(b"\x00", off)
            return buf[off : end if end != -1 else len(buf)].decode("utf-8", errors="replace")

        for sh in shdrs:
            sh["name"] = read_cstr(shstr, sh["name_off"])

        symtab = next((s for s in shdrs if s["type"] == 2), None)
        if symtab is None:
            continue
        strtab_sh = shdrs[symtab["link"]]
        strtab = raw[strtab_sh["offset"] : strtab_sh["offset"] + strtab_sh["size"]]

        syms = []
        n_syms = symtab["size"] // symtab["entsize"]
        for i in range(n_syms):
            base = symtab["offset"] + i * symtab["entsize"]
            st_name, st_info, st_other, st_shndx, st_value, st_size = struct.unpack_from(
                "<IBBHQQ", raw, base
            )
            syms.append(
                {
                    "name": read_cstr(strtab, st_name),
                    "type": st_info & 0xF,
                    "bind": st_info >> 4,
                    "shndx": st_shndx,
                    "value": st_value,
                    "size": st_size,
                }
            )

        rela_by_sec: dict[int, list[dict]] = {}
        for sh in shdrs:
            if sh["type"] != 4:  # SHT_RELA
                continue
            target_sec = sh["info"]
            rels = []
            n_rels = sh["size"] // sh["entsize"]
            for i in range(n_rels):
                base = sh["offset"] + i * sh["entsize"]
                r_offset, r_info, r_addend = struct.unpack_from("<QQq", raw, base)
                r_sym = r_info >> 32
                r_type = r_info & 0xFFFFFFFF
                sym_name = syms[r_sym]["name"] if r_sym < len(syms) else ""
                if not sym_name and r_sym < len(syms) and syms[r_sym]["type"] == 3:
                    sec_i = syms[r_sym]["shndx"]
                    if sec_i < len(shdrs):
                        sym_name = shdrs[sec_i]["name"]
                rels.append(
                    {
                        "offset": r_offset,
                        "width": 4,
                        "type": r_type,
                        "symbol": sym_name,
                        "addend": r_addend,
                    }
                )
            rela_by_sec[target_sec] = rels

        for sym in syms:
            if sym["type"] != 2 or sym["shndx"] == 0 or sym["size"] == 0:  # STT_FUNC
                continue
            if sym["shndx"] >= len(shdrs):
                continue
            sh = shdrs[sym["shndx"]]
            start_in_sec = sym["value"]
            end_in_sec = start_in_sec + sym["size"]
            body = raw[sh["offset"] + start_in_sec : sh["offset"] + end_in_sec]
            sec_rels = rela_by_sec.get(sym["shndx"], [])
            fn_rels = []
            for r in sec_rels:
                if start_in_sec <= r["offset"] < end_in_sec:
                    fn_rels.append(
                        {
                            "offset": r["offset"] - start_in_sec,
                            "width": r["width"],
                            "type": r["type"],
                            "symbol": r["symbol"],
                            "addend": r["addend"],
                        }
                    )
            fn_rels.sort(key=lambda r: r["offset"])
            out[sym["name"]] = (sym["name"], body, fn_rels)
    return out


def compile_thinlto_probe() -> tuple[dict[str, tuple[str, bytes, list[dict]]], list[str]]:
    commands: list[str] = []
    with tempfile.TemporaryDirectory(prefix="re012_i3927_batch1_") as tmp:
        out_dir = Path(tmp)
        steps = [
            [
                "rustc", "+1.95.0", "--edition=2024",
                "--crate-type=rlib", "--crate-name=jem_shim",
                "-C", "opt-level=3", "-C", "overflow-checks=yes",
                "-C", "codegen-units=16", "-C", "relocation-model=pic",
                "-C", "embed-bitcode=yes",
                str(PACKET_DIR / "jem_shim.rs"),
                "-o", str(out_dir / "libjem_shim.rlib"),
            ],
            [
                "rustc", "+1.95.0", "--edition=2021",
                "--crate-type=rlib", "--crate-name=hl_deps",
                "-C", "opt-level=3", "-C", "overflow-checks=yes",
                "-C", "codegen-units=16", "-C", "relocation-model=pic",
                "-C", "embed-bitcode=yes",
                str(PACKET_DIR / "hl_deps.rs"),
                "-o", str(out_dir / "libhl_deps.rlib"),
            ],
            [
                "rustc", "+1.95.0", "--edition=2021",
                "--crate-type=rlib", "--crate-name=node_lib",
                "-C", "opt-level=3", "-C", "overflow-checks=yes",
                "-C", "codegen-units=16", "-C", "relocation-model=pie",
                "-C", "embed-bitcode=yes",
                "-L", str(out_dir),
                "--extern", f"hl_deps={out_dir / 'libhl_deps.rlib'}",
                str(PACKET_DIR / "node_lib.rs"),
                "-o", str(out_dir / "libnode_lib.rlib"),
            ],
            [
                "rustc", "+1.95.0", "--edition=2021",
                "--crate-type=bin", "--crate-name=driver",
                "-C", "opt-level=3", "-C", "overflow-checks=yes",
                "-C", "codegen-units=16", "-C", "lto=thin",
                "-C", "save-temps",
                "-L", str(out_dir),
                "--extern", f"hl_deps={out_dir / 'libhl_deps.rlib'}",
                "--extern", f"node_lib={out_dir / 'libnode_lib.rlib'}",
                "--extern", f"jem_shim={out_dir / 'libjem_shim.rlib'}",
                str(PACKET_DIR / "driver.rs"),
                "-o", str(out_dir / "driver"),
            ],
        ]
        for cmd in steps:
            subprocess.check_call(cmd)
            sanitized = [
                c.replace(str(out_dir), "<OUT>").replace(str(REPO_ROOT) + "/", "")
                for c in cmd
            ]
            commands.append(" ".join(sanitized))
        objs = sorted(Path(p) for p in sorted(glob.glob(str(out_dir / "driver*node_lib*.o"))))
        if not objs:
            raise RuntimeError("No ThinLTO node_lib .o files emitted")
        return parse_elf64_objects(objs), commands


def run_negative_controls(
    records: list[dict],
    bodies: list[bytes],
    targets: list[bytes],
    text_addr: int,
    text_bytes: bytes,
) -> dict[str, bool]:
    # NC1: Flipping 1 bit in a non-relocation byte in every candidate must fail.
    for rec, src, tgt in zip(records, bodies, targets):
        masked = set()
        for r in rec["relocations"]:
            masked.update(range(r["offset"], r["offset"] + r["width"]))
        flip_idx = next(i for i in range(len(src)) if i not in masked)
        corrupted = bytearray(src)
        corrupted[flip_idx] ^= 0x01
        res = bp.compare(bytes(corrupted), tgt, rec["relocations"])
        if res["relocation_qualified"]:
            raise RuntimeError(f"NC1 failed for {rec['id']} at byte {flip_idx}")

    # NC2: Truncating any candidate by 1 byte must raise ValueError.
    for rec, src, tgt in zip(records, bodies, targets):
        try:
            bp.compare(src[:-1], tgt, rec["relocations"])
        except ValueError:
            pass
        else:
            raise RuntimeError(f"NC2 failed for {rec['id']}: truncated body accepted")

    # NC3: Shifting target VA by +16 bytes must fail relocation_qualified.
    for rec, src in zip(records, bodies):
        s_off = (rec["start"] + 16) - text_addr
        shifted_tgt = text_bytes[s_off : s_off + len(src)]
        res = bp.compare(src, shifted_tgt, rec["relocations"])
        if res["relocation_qualified"]:
            raise RuntimeError(f"NC3 failed for {rec['id']}: +16B shifted target accepted")

    # NC4: Shifting relocation offsets by +1 must fail or raise ValueError.
    for rec, src, tgt in zip(records, bodies, targets):
        shifted_rels = [{**r, "offset": r["offset"] + 1} for r in rec["relocations"]]
        try:
            res = bp.compare(src, tgt, shifted_rels)
        except ValueError:
            continue
        if res["relocation_qualified"]:
            raise RuntimeError(f"NC4 failed for {rec['id']}: +1B shifted relocations accepted")

    return {
        "NC1_bitflip_non_reloc_byte_rejected": True,
        "NC2_truncated_body_rejected": True,
        "NC3_shifted_target_va_rejected": True,
        "NC4_corrupted_relocation_offset_rejected": True,
    }


def build_all() -> tuple[bytes, dict, dict]:
    rustc_ver = subprocess.check_output(["rustc", "+1.95.0", "--version"], text=True).strip()
    text_addr, text_file_off, text_bytes = load_target_text()
    fdes = load_fdes()
    syms, commands = compile_thinlto_probe()

    bodies_buf = bytearray()
    records = []
    bodies_list = []
    targets_list = []
    windows = []

    for idx, spec in enumerate(SPECS):
        start, end = spec["start"], spec["end"]
        length = end - start
        if fdes and (start not in fdes or fdes[start] != end):
            raise RuntimeError(
                f"FDE mismatch for {spec['id']}: expected 0x{start:x}..0x{end:x}, got {hex(fdes.get(start, 0))}"
            )
        t_off = start - text_addr
        target_body = text_bytes[t_off : t_off + length]
        if len(target_body) != length:
            raise RuntimeError(f"Target slice truncated for {spec['id']}")

        tokens = spec["symbol_tokens"]
        matches = [
            v for k, v in syms.items()
            if all(tok in k for tok in tokens) and "vtable.shim" not in k
        ]
        if len(matches) != 1:
            raise RuntimeError(
                f"Expected 1 symbol matching {tokens}, found {len(matches)}: {[m[0] for m in matches]}"
            )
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
            "component": "node-runtime",
            "mangled_symbol": mangled,
            "source_file": f"{PACKET_REL}/node_lib.rs",
            "start": start,
            "end": end,
            "start_hex": f"0x{start:x}",
            "end_hex": f"0x{end:x}",
            "file_offset": text_file_off + t_off,
            "file_offset_hex": f"0x{text_file_off + t_off:x}",
            "length": length,
            "source_offset": src_offset,
            "source_body_sha256": src_sha,
            "target_body_sha256": tgt_sha,
            "relocations": rels,
            "relocation_count": len(rels),
            "relocation_bytes": cmp_res["relocation_bytes"],
            "raw_equal_bytes": cmp_res["raw_equal_bytes"],
            "raw_difference_offsets": cmp_res["raw_difference_offsets"],
            "non_relocation_bytes": cmp_res["non_relocation_bytes"],
            "equal_non_relocation_bytes": cmp_res["equal_non_relocation_bytes"],
            "non_relocation_difference_offsets": cmp_res["non_relocation_difference_offsets"],
            "relocation_qualified": cmp_res["relocation_qualified"],
            "description": spec["description"],
        }
        records.append(rec)
        bodies_list.append(src_body)
        targets_list.append(target_body)

        windows.append(
            {
                "id": spec["id"],
                "label": spec["label"],
                "component": "node-runtime",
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
                    "Exact node #115 .text FDE matched by rustc 1.95.0 -C opt-level=3 "
                    "-C overflow-checks=yes -C codegen-units=16 -C relocation-model=pie "
                    "-C lto=thin first-party clean-room rebuild"
                ),
                "evidence": f"{PACKET_REL}/records.json",
                "relocations": {
                    "path": f"{PACKET_REL}/records.json",
                    "pointer": ["records", idx, "relocations"],
                },
            }
        )

    neg = run_negative_controls(records, bodies_list, targets_list, text_addr, text_bytes)
    bodies_bytes = bytes(bodies_buf)
    summary = {
        "fdes": len(records),
        "total_bytes": sum(r["length"] for r in records),
        "raw_equal_bytes": sum(r["raw_equal_bytes"] for r in records),
        "relocation_count": sum(r["relocation_count"] for r in records),
        "relocation_bytes": sum(r["relocation_bytes"] for r in records),
        "non_relocation_bytes": sum(r["non_relocation_bytes"] for r in records),
        "equal_non_relocation_bytes": sum(r["equal_non_relocation_bytes"] for r in records),
        "all_relocation_qualified": all(r["relocation_qualified"] for r in records),
        "negative_controls": neg,
        "negative_controls_checked": len(records) * len(neg),
    }
    doc = {
        "work_item": "RE-012-i3927-hl-node-cli-validators-and-opts",
        "issue": 3927,
        "component": "node-runtime",
        "target": {
            "artifact": TARGET_REL,
            "sha256": TARGET_SHA256,
            "text_vaddr": f"0x{text_addr:x}",
            "text_file_offset": f"0x{text_file_off:x}",
        },
        "toolchain": {
            "rustc": rustc_ver,
            "python": sys.version.split()[0],
            "commands": commands,
        },
        "bodies_sha256": sha256_hex(bodies_bytes),
        "summary": summary,
        "records": records,
    }
    delta = {
        "work_item": "RE-012-i3927-hl-node-cli-validators-and-opts",
        "issue": 3927,
        "evidence_sha256": {
            f"{PACKET_REL}/bodies.bin": sha256_hex(bodies_bytes),
        },
        "windows": windows,
    }
    return bodies_bytes, doc, delta


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--write", action="store_true", help="Write bodies.bin, records.json, and work/i3927 delta JSON")
    ap.add_argument("--self-test", action="store_true", help="Rebuild from source and assert byte-for-byte match with committed files")
    args = ap.parse_args()

    bodies_bytes, doc, delta = build_all()
    records_text = json.dumps(doc, indent=2) + "\n"
    delta["evidence_sha256"][f"{PACKET_REL}/records.json"] = sha256_hex(records_text.encode("utf-8"))

    if args.write:
        (PACKET_DIR / "bodies.bin").write_bytes(bodies_bytes)
        (PACKET_DIR / "records.json").write_text(records_text, encoding="utf-8")
        DELTA_OUT.parent.mkdir(parents=True, exist_ok=True)
        DELTA_OUT.write_text(json.dumps(delta, indent=2) + "\n", encoding="utf-8")
        print(
            f"WROTE {PACKET_REL}/bodies.bin ({len(bodies_bytes)} B), "
            f"{PACKET_REL}/records.json, and {DELTA_OUT.relative_to(REPO_ROOT)}"
        )

    if args.self_test:
        committed_bodies = (PACKET_DIR / "bodies.bin").read_bytes()
        if committed_bodies != bodies_bytes:
            raise RuntimeError("Rebuilt bodies.bin differs from committed bodies.bin")
        committed_doc = json.loads((PACKET_DIR / "records.json").read_text(encoding="utf-8"))
        # Normalize nondeterministic CGU hash suffixes in mangled_symbol if any, check all byte/reloc fields strictly
        if committed_doc["bodies_sha256"] != doc["bodies_sha256"]:
            raise RuntimeError("Rebuilt bodies_sha256 differs from committed records.json")
        if committed_doc["summary"] != doc["summary"]:
            raise RuntimeError("Rebuilt summary differs from committed records.json")
        if len(committed_doc["records"]) != len(doc["records"]):
            raise RuntimeError("Record count mismatch")
        for cr, dr in zip(committed_doc["records"], doc["records"]):
            for key in (
                "id", "start", "end", "file_offset", "length", "source_offset",
                "source_body_sha256", "target_body_sha256", "relocation_count",
                "relocation_bytes", "raw_equal_bytes", "non_relocation_difference_offsets",
                "relocation_qualified",
            ):
                if cr[key] != dr[key]:
                    raise RuntimeError(f"Mismatch on {cr['id']}.{key}: {cr[key]} != {dr[key]}")
            if [(r["offset"], r["width"], r["type"], r["addend"]) for r in cr["relocations"]] != [
                (r["offset"], r["width"], r["type"], r["addend"]) for r in dr["relocations"]
            ]:
                raise RuntimeError(f"Relocation table mismatch on {cr['id']}")

        s = doc["summary"]
        print(
            f"SELF-TEST PASS: {s['fdes']}/{len(SPECS)} FDEs, {s['total_bytes']} B, "
            f"{s['raw_equal_bytes']} raw-equal B, {s['relocation_count']} relocs ({s['relocation_bytes']} B), "
            f"0 non-reloc diffs, {s['negative_controls_checked']}/{s['negative_controls_checked']} negative controls passed"
        )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
