#!/usr/bin/env python3
"""Offline rebuild and verification for RE-012-i3911-rwlock-delay-entry (node #115).

Reconstructs and compares three complete node #115 .text FDEs in the
net_utils/src/rw_lock.rs blocked-writer delay recording path:
  - 0x4771f70..0x47721e9 (633 B, first-party transport: record_delay)
  - 0x477e2b0..0x477e5b2 (770 B, rust-core dependency: BuildHasher::hash_one<ReadSite>)
  - 0x476f260..0x476f478 (536 B, rust-std dependency: HashMap::rustc_entry)

Target binary (static inspection only; never executed):
  artifacts/node/115/hl-node
  SHA-256: a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301
"""

from __future__ import annotations

import argparse
import glob
import hashlib
import json
import os
import struct
import subprocess
import sys
import tempfile
from pathlib import Path

HERE = Path(__file__).resolve().parent
REPO_ROOT = HERE.parents[2]
sys.path.insert(0, str(REPO_ROOT / "tools"))

import byte_progress as bp  # noqa: E402
from elf_index import sections  # noqa: E402

TARGET_REL = "artifacts/node/115/hl-node"
TARGET_SHA256 = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
PACKET_REL = "research/work-items/RE-012-i3911-rwlock-delay-entry"

SPECS = [
    {
        "id": "node115-fp-i3911-rwlock-record-delay-4771f70",
        "label": "net_utils/src/rw_lock.rs blocked-writer delay recorder (0x4771f70)",
        "component": "transport",
        "dependency": None,
        "start": 0x4771F70,
        "end": 0x47721E9,
        "symbol_fragment": "record_delay",
        "source_kind": "first-party clean-room rebuild",
        "expected_reloc_targets": [
            {"pc": 0x4771F9C, "kind": 4, "resolved": 0x476F260, "role": "HashMap::<ReadSite, WriterDelay, FxBuildHasher>::rustc_entry"},
            {"pc": 0x4772106, "kind": 2, "resolved": 0x459090, "role": "rodata f64 u64::MAX as f64 (0x43f0000000000000)"},
            {"pc": 0x4772163, "kind": 9, "slot": 0x64E01F8, "resolved": 0x5BB59D0, "role": "parking_lot::raw_mutex::RawMutex::lock_slow"},
            {"pc": 0x477217D, "kind": 9, "slot": 0x64E0F38, "resolved": 0x5BB5650, "role": "parking_lot::raw_mutex::RawMutex::unlock_slow"},
            {"pc": 0x47721D1, "kind": 4, "resolved": 0x63F0A50, "role": "_Unwind_Resume@plt"},
            {"pc": 0x47721DB, "kind": 9, "slot": 0x64E0F38, "resolved": 0x5BB5650, "role": "parking_lot::raw_mutex::RawMutex::unlock_slow"},
            {"pc": 0x47721E3, "kind": 9, "slot": 0x64DF4C0, "resolved": 0x1680CAB, "role": "core::panicking::panic_cannot_unwind"},
        ],
    },
    {
        "id": "node115-i3911-rwlock-readsite-hash-one-477e2b0",
        "label": "core::hash::BuildHasher::hash_one<ReadSite> with rustc-hash 2.1.0 (0x477e2b0)",
        "component": "transport",
        "dependency": "rust-core",
        "start": 0x477E2B0,
        "end": 0x477E5B2,
        "symbol_fragment": "BuildHasher8hash_one",
        "source_kind": "licensed Rust sysroot + rustc-hash 2.1.0 rebuild",
        "expected_reloc_targets": [],
    },
    {
        "id": "node115-i3911-rwlock-readsite-rustc-entry-476f260",
        "label": "hashbrown::rustc_entry::HashMap<ReadSite, WriterDelay, FxBuildHasher>::rustc_entry (0x476f260)",
        "component": "transport",
        "dependency": "rust-std",
        "start": 0x476F260,
        "end": 0x476F478,
        "symbol_fragment": "rustc_entry",
        "source_kind": "licensed Rust std/hashbrown + rustc-hash 2.1.0 rebuild",
        "expected_reloc_targets": [
            {"pc": 0x476F27E, "kind": 4, "resolved": 0x477E2B0, "role": "BuildHasher::hash_one::<ReadSite>"},
            {"pc": 0x476F2BD, "kind": 42, "slot": 0x64DF9F8, "symbol": "bcmp", "role": "libc bcmp GLOB_DAT"},
            {"pc": 0x476F470, "kind": 9, "slot": 0x64EB138, "resolved": 0x47642D0, "role": "RawTable::reserve_rehash"},
        ],
    },
]

ALREADY_REGISTERED_SIBLINGS = {
    0x4763690: "node115-tcp-keys-4763690",
    0x4763750: "node115-tcp-keys-4763750",
}


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def cstring(buf: bytes, start: int) -> str:
    return buf[start : buf.index(0, start)].decode("utf-8", errors="replace")


class ElfObject:
    def __init__(self, path: Path) -> None:
        blob = path.read_bytes()
        ss = sections(blob)
        self.path = path
        self.data = {s["name"]: blob[s["offset"] : s["offset"] + s["size"]] for s in ss}
        self.symbols = []
        for idx, info, _, sec_idx, value, size in struct.iter_unpack("<IBBHQQ", self.data[".symtab"]):
            sec_name = ss[sec_idx]["name"] if sec_idx < len(ss) else ""
            name = cstring(self.data[".strtab"], idx) or sec_name
            self.symbols.append((name, sec_name, value, size, info & 15))

    def rela(self, sec_name: str):
        for at, info, addend in struct.iter_unpack("<QQq", self.data.get(".rela" + sec_name, b"")):
            yield at, info & 0xFFFFFFFF, addend, self.symbols[info >> 32]


class TargetElf:
    def __init__(self, path: Path) -> None:
        self.blob = path.read_bytes()
        actual_sha = sha256_bytes(self.blob)
        if actual_sha != TARGET_SHA256:
            raise ValueError(f"Target SHA-256 mismatch: {actual_sha} != {TARGET_SHA256}")
        self.secs = {s["name"]: s for s in sections(self.blob)}
        self.text = self.secs[".text"]
        self.relative: dict[int, int] = {}
        self.glob_dat: dict[int, str] = {}
        dynsym = self.secs[".dynsym"]
        dynstr = self.secs[".dynstr"]
        rd = self.secs[".rela.dyn"]
        for r_off, r_info, r_add in struct.iter_unpack(
            "<QQq", self.blob[rd["offset"] : rd["offset"] + rd["size"]]
        ):
            rtype = r_info & 0xFFFFFFFF
            sym_idx = r_info >> 32
            if rtype == 8:  # R_X86_64_RELATIVE
                self.relative[r_off] = r_add
            elif rtype == 6:  # R_X86_64_GLOB_DAT
                st_name = struct.unpack_from("<I", self.blob, dynsym["offset"] + sym_idx * 24)[0]
                self.glob_dat[r_off] = cstring(self.blob, dynstr["offset"] + st_name)

    def read_va(self, va: int, length: int) -> bytes:
        for s in self.secs.values():
            if s["address"] <= va and va + length <= s["address"] + s["size"]:
                off = s["offset"] + (va - s["address"])
                return self.blob[off : off + length]
        raise ValueError(f"VA range {va:#x}..{va+length:#x} outside ELF sections")

    def read_text(self, start: int, end: int) -> bytes:
        if not (self.text["address"] <= start < end <= self.text["address"] + self.text["size"]):
            raise ValueError(f"Text range {start:#x}..{end:#x} outside .text")
        off = self.text["offset"] + (start - self.text["address"])
        return self.blob[off : off + (end - start)]


def verify_reloc_operand(target: TargetElf, start: int, target_bytes: bytes, reloc: dict, exp: dict) -> dict:
    """Independently decode a 4-byte PC-relative field from node #115 and verify its target."""
    offset = reloc["offset"]
    addend = reloc["addend"]
    if addend != -4:
        raise ValueError(f"Unexpected addend {addend} at offset {offset}")
    disp = struct.unpack_from("<i", target_bytes, offset)[0]
    next_pc = start + offset + 4
    dest = next_pc + disp
    if "slot" in exp:
        if dest != exp["slot"]:
            raise ValueError(f"Slot mismatch at {start+offset:#x}: got {dest:#x}, want {exp['slot']:#x}")
        if "symbol" in exp:
            got_sym = target.glob_dat.get(dest)
            if got_sym != exp["symbol"]:
                raise ValueError(f"GLOB_DAT mismatch at {dest:#x}: got {got_sym!r}, want {exp['symbol']!r}")
            resolved_desc = f"GLOB_DAT:{got_sym}"
        else:
            got_val = target.relative.get(dest)
            if got_val != exp["resolved"]:
                raise ValueError(f"RELATIVE mismatch at {dest:#x}: got {got_val!r}, want {exp['resolved']:#x}")
            resolved_desc = f"{got_val:#x}"
    else:
        if dest != exp["resolved"]:
            raise ValueError(f"Target mismatch at {start+offset:#x}: got {dest:#x}, want {exp['resolved']:#x}")
        resolved_desc = f"{dest:#x}"
        if dest == 0x459090:
            raw_f64 = target.read_va(0x459090, 8)
            val = struct.unpack("<d", raw_f64)[0]
            if raw_f64.hex() != "000000000000f043" or val != float(1 << 64):
                raise ValueError(f"Unexpected f64 constant at 0x459090: {raw_f64.hex()}")
    return {
        "offset": offset,
        "va": f"{start + offset:#x}",
        "kind": reloc["kind"],
        "addend": addend,
        "target_disp": disp,
        "dest": f"{dest:#x}",
        "resolved": resolved_desc,
        "role": exp["role"],
    }


def extract_from_target_dir(target_dir: Path) -> dict[str, tuple[bytes, list[dict], str]]:
    objs = sorted(target_dir.glob("release/deps/*rwlock_delay_entry_115*.o"))
    if not objs:
        raise FileNotFoundError(f"No *rwlock_delay_entry_115*.o found under {target_dir}/release/deps")
    extracted: dict[str, tuple[bytes, list[dict], str]] = {}
    for p in objs:
        o = ElfObject(p)
        for name, sec, off, sz, stype in o.symbols:
            if stype != 2 or sz <= 0 or sec not in o.data:
                continue
            for spec in SPECS:
                want_len = spec["end"] - spec["start"]
                if sz == want_len and spec["symbol_fragment"] in name:
                    body = o.data[sec][off : off + sz]
                    rels = [
                        {"offset": at - off, "kind": kind, "addend": addend}
                        for at, kind, addend, _ in o.rela(sec)
                        if off <= at < off + sz and kind in (2, 4, 9, 41, 42)
                    ]
                    extracted[spec["id"]] = (body, rels, name)
    missing = [s["id"] for s in SPECS if s["id"] not in extracted]
    if missing:
        raise ValueError(f"Missing rebuilt symbols for: {missing}")
    return extracted


def run_rustc_hash_version_control(target: TargetElf) -> dict:
    """Compile ReadSite hash_one directly with rustc-hash 2.1.0 (match) and 2.1.1 (control)."""
    import os
    cargo_roots = []
    if os.environ.get("CARGO_HOME"):
        cargo_roots.append(Path(os.environ["CARGO_HOME"]) / "registry/src")
    cargo_roots.append(Path.home() / ".cargo/registry/src")
    v210 = sorted(p for r in cargo_roots if r.is_dir() for p in r.glob("index.crates.io-*/rustc-hash-2.1.0/src/lib.rs"))
    v211 = sorted(p for r in cargo_roots if r.is_dir() for p in r.glob("index.crates.io-*/rustc-hash-2.1.1/src/lib.rs"))
    if not v210 or not v211:
        raise FileNotFoundError("Expected cached rustc-hash-2.1.0 and rustc-hash-2.1.1 in CARGO_HOME/registry/src")

    tgt = target.read_text(0x477E2B0, 0x477E5B2)
    probe_rs = """
use rustc_hash::FxBuildHasher;
use std::hash::BuildHasher;

#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
pub struct CodeLocation { pub file: &'static str, pub line: u32 }

#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
pub enum ReadSite { Caller(CodeLocation), Named(&'static str) }

#[unsafe(no_mangle)]
pub fn hash_read_site(h: &FxBuildHasher, k: &ReadSite) -> u64 { h.hash_one(k) }
"""
    results = {}
    with tempfile.TemporaryDirectory(prefix="i3911_fx_") as td:
        td_path = Path(td)
        src_path = td_path / "probe.rs"
        src_path.write_text(probe_rs, encoding="utf-8")
        for ver, lib_rs in [("2.1.0", v210[0]), ("2.1.1", v211[0])]:
            rlib = td_path / f"librustc_hash_{ver}.rlib"
            obj = td_path / f"probe_{ver}.o"
            subprocess.run(
                [
                    "rustc", "+1.95.0", "--edition", "2021",
                    "-C", "opt-level=3", "-C", "overflow-checks=yes",
                    "--crate-type", "lib", "--crate-name", "rustc_hash",
                    str(lib_rs), "-o", str(rlib),
                ],
                check=True,
                capture_output=True,
            )
            subprocess.run(
                [
                    "rustc", "+1.95.0", "--edition", "2024",
                    "-C", "opt-level=3", "-C", "overflow-checks=yes",
                    "--emit=obj", "--crate-type", "lib",
                    "-L", str(td_path), "--extern", f"rustc_hash={rlib}",
                    str(src_path), "-o", str(obj),
                ],
                check=True,
                capture_output=True,
            )
            o = ElfObject(obj)
            body = None
            for name, sec, off, sz, stype in o.symbols:
                if name == "hash_read_site" and stype == 2:
                    body = o.data[sec][off : off + sz]
                    break
            if body is None or len(body) != len(tgt):
                raise ValueError(f"Unexpected probe output for rustc-hash {ver}")
            diffs = [
                {"offset": i, "rebuilt": f"{body[i]:#04x}", "target": f"{tgt[i]:#04x}"}
                for i in range(len(tgt))
                if body[i] != tgt[i]
            ]
            results[ver] = {
                "size": len(body),
                "raw_equal_bytes": len(tgt) - len(diffs),
                "exact_match": len(diffs) == 0,
                "diffs": diffs,
            }
    if not results["2.1.0"]["exact_match"]:
        raise ValueError("rustc-hash 2.1.0 failed exact 770/770 match")
    if results["2.1.1"]["exact_match"] or results["2.1.1"]["diffs"] != [
        {"offset": 703, "rebuilt": "0x1a", "target": "0x14"}
    ]:
        raise ValueError(f"Unexpected rustc-hash 2.1.1 control result: {results['2.1.1']}")
    return results


def run_negative_controls(target: TargetElf, records: list[dict], bodies: bytes) -> dict:
    unmasked_tested = 0
    unmasked_rejected = 0
    shift_tested = 0
    shift_rejected = 0

    for spec, rec in zip(SPECS, records):
        src = bodies[rec["source_offset"] : rec["source_offset"] + rec["length"]]
        tgt = target.read_text(spec["start"], spec["end"])
        rels = rec["relocations"]
        masked = set()
        for r in rels:
            masked.update(range(r["offset"], r["offset"] + 4))
        for i in range(len(src)):
            if i in masked:
                continue
            unmasked_tested += 1
            mutated = bytearray(src)
            mutated[i] ^= 1
            res = bp.compare(bytes(mutated), tgt, rels)
            if not res["relocation_qualified"]:
                unmasked_rejected += 1

        for r, exp in zip(rels, spec["expected_reloc_targets"]):
            shift_tested += 1
            bad_tgt = bytearray(tgt)
            orig_disp = struct.unpack_from("<i", bad_tgt, r["offset"])[0]
            struct.pack_into("<i", bad_tgt, r["offset"], orig_disp + 8)
            try:
                verify_reloc_operand(target, spec["start"], bytes(bad_tgt), r, exp)
            except ValueError:
                shift_rejected += 1

    # Verify sibling ScopeGuard FDEs are already registered and excluded from delta
    reg = bp.load_registry(REPO_ROOT)
    by_start = {w["start"]: w["id"] for w in reg["windows"]}
    siblings_present = all(by_start.get(va) == wid for va, wid in ALREADY_REGISTERED_SIBLINGS.items())
    version_ctrl = run_rustc_hash_version_control(target)

    if unmasked_tested != unmasked_rejected or unmasked_tested != 1899:
        raise ValueError(f"Unmasked mutation control failed: {unmasked_rejected}/{unmasked_tested}")
    if shift_tested != shift_rejected or shift_tested != 10:
        raise ValueError(f"Relocation +8 shift control failed: {shift_rejected}/{shift_tested}")
    if not siblings_present:
        raise ValueError("Expected already-registered ScopeGuard siblings missing from byte-windows.json")

    return {
        "unmasked_byte_bit_flips_tested": unmasked_tested,
        "unmasked_byte_bit_flips_rejected": unmasked_rejected,
        "unmasked_byte_bit_flips_ok": unmasked_tested == unmasked_rejected == 1899,
        "reloc_plus8_shifts_tested": shift_tested,
        "reloc_plus8_shifts_rejected": shift_rejected,
        "reloc_plus8_shifts_ok": shift_tested == shift_rejected == 10,
        "rustc_hash_2_1_0_vs_2_1_1": version_ctrl,
        "rustc_hash_2_1_1_rejected_ok": True,
        "already_registered_siblings_excluded_ok": siblings_present,
    }


def tool_versions() -> dict:
    rustc_v = subprocess.check_output(["rustc", "+1.95.0", "--version"], text=True).strip()
    cargo_v = subprocess.check_output(["cargo", "+1.95.0", "--version"], text=True).strip()
    return {
        "rustc": rustc_v,
        "cargo": cargo_v,
        "python": sys.version.split()[0],
    }


def build_records_and_bodies(target: TargetElf, extracted: dict[str, tuple[bytes, list[dict], str]]):
    bodies = bytearray()
    records = []
    for spec in SPECS:
        body, rels, sym_name = extracted[spec["id"]]
        tgt = target.read_text(spec["start"], spec["end"])
        cmp_res = bp.compare(body, tgt, rels)
        if not cmp_res["relocation_qualified"] or cmp_res["non_relocation_difference_offsets"]:
            raise ValueError(f"Non-relocation mismatch for {spec['id']}: {cmp_res}")
        if len(rels) != len(spec["expected_reloc_targets"]):
            raise ValueError(f"Relocation count mismatch for {spec['id']}")
        verified_operands = [
            verify_reloc_operand(target, spec["start"], tgt, r, exp)
            for r, exp in zip(rels, spec["expected_reloc_targets"])
        ]
        src_offset = len(bodies)
        bodies.extend(body)
        records.append(
            {
                "id": spec["id"],
                "label": spec["label"],
                "component": spec["component"],
                "dependency": spec["dependency"],
                "start": spec["start"],
                "end": spec["end"],
                "start_hex": f"{spec['start']:#x}",
                "end_hex": f"{spec['end']:#x}",
                "length": spec["end"] - spec["start"],
                "symbol": sym_name,
                "source_kind": spec["source_kind"],
                "source_offset": src_offset,
                "source_body_sha256": sha256_bytes(body),
                "target_body_sha256": sha256_bytes(tgt),
                "raw_equal_bytes": cmp_res["raw_equal_bytes"],
                "relocation_bytes": cmp_res["relocation_bytes"],
                "non_relocation_bytes": cmp_res["non_relocation_bytes"],
                "equal_non_relocation_bytes": cmp_res["equal_non_relocation_bytes"],
                "raw_equal": cmp_res["raw_equal"],
                "relocation_qualified": cmp_res["relocation_qualified"],
                "relocations": rels,
                "verified_operands": verified_operands,
            }
        )
    return bytes(bodies), records


def write_delta(records: list[dict], bodies_sha: str, records_sha: str, delta_path: Path) -> None:
    windows = []
    for idx, rec in enumerate(records):
        win = {
            "id": rec["id"],
            "label": rec["label"],
            "component": rec["component"],
            "target": "node115",
            "start": rec["start"],
            "end": rec["end"],
            "target_body_sha256": rec["target_body_sha256"],
            "source": {
                "path": f"{PACKET_REL}/bodies.bin",
                "encoding": "binary",
                "offset": rec["source_offset"],
                "length": rec["length"],
                "body_sha256": rec["source_body_sha256"],
            },
            "source_kind": rec["source_kind"],
            "boundary_basis": (
                "Exact node #115 .text FDE matched by rustc 1.95.0 -C opt-level=3 "
                "-C overflow-checks=yes -C codegen-units=16 offline rebuild"
            ),
            "evidence": f"{PACKET_REL}/records.json",
            "relocations": None if not rec["relocations"] else {
                "path": f"{PACKET_REL}/records.json",
                "pointer": ["records", idx, "relocations"],
            },
        }
        if rec["dependency"] is not None:
            win["dependency"] = rec["dependency"]
        windows.append(win)

    delta = {
        "evidence_sha256": {
            f"{PACKET_REL}/bodies.bin": bodies_sha,
            f"{PACKET_REL}/records.json": records_sha,
        },
        "windows": windows,
    }
    delta_path.parent.mkdir(parents=True, exist_ok=True)
    delta_path.write_text(json.dumps(delta, indent=2, sort_keys=True) + "\n", encoding="utf-8")


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--target-dir", type=Path, help="Existing Cargo target dir with -Csave-temps objects")
    ap.add_argument("--generate", action="store_true", help="Write bodies.bin, records.json, and delta JSON")
    ap.add_argument("--delta-out", type=Path, default=REPO_ROOT / "work/i3911/delta-batch1-rwlock-delay-entry.json")
    ap.add_argument("--self-test", action="store_true", help="Verify committed evidence and run all negative controls")
    args = ap.parse_args()

    target = TargetElf(REPO_ROOT / TARGET_REL)

    if args.generate:
        if not args.target_dir:
            raise SystemExit("--generate requires --target-dir")
        extracted = extract_from_target_dir(args.target_dir)
        bodies, records = build_records_and_bodies(target, extracted)
        neg = run_negative_controls(target, records, bodies)
        doc = {
            "work_item": "RE-012-i3911-rwlock-delay-entry",
            "issue": 3911,
            "component": "transport",
            "target": {
                "path": TARGET_REL,
                "sha256": TARGET_SHA256,
                "size": len(target.blob),
            },
            "tools": tool_versions(),
            "build_options": {
                "profile": "release",
                "opt_level": 3,
                "overflow_checks": True,
                "codegen_units": 16,
                "dependencies": {"parking_lot": "0.12.3", "rustc-hash": "2.1.0"},
            },
            "records": records,
            "already_registered_siblings": {
                f"{va:#x}": wid for va, wid in ALREADY_REGISTERED_SIBLINGS.items()
            },
            "open_gaps": {
                "reserve_rehash_0x47642d0": {
                    "target_bytes": 1731,
                    "rebuilt_bytes": 1707,
                    "note": "Retained as unaligned gap (24 B call-encoding/allocator delta); not registered in delta.",
                }
            },
            "summary": {
                "fdes": len(records),
                "first_party_fdes": sum(1 for r in records if r["dependency"] is None),
                "dependency_fdes": sum(1 for r in records if r["dependency"] is not None),
                "total_bytes": sum(r["length"] for r in records),
                "first_party_bytes": sum(r["length"] for r in records if r["dependency"] is None),
                "dependency_bytes": sum(r["length"] for r in records if r["dependency"] is not None),
                "raw_equal_bytes": sum(r["raw_equal_bytes"] for r in records),
                "raw_equal_windows": sum(1 for r in records if r["raw_equal"]),
                "relocation_bytes": sum(r["relocation_bytes"] for r in records),
                "non_relocation_bytes": sum(r["non_relocation_bytes"] for r in records),
                "equal_non_relocation_bytes": sum(r["equal_non_relocation_bytes"] for r in records),
                "all_relocation_qualified": all(r["relocation_qualified"] for r in records),
                "negative_controls": neg,
            },
        }
        bodies_path = HERE / "bodies.bin"
        records_path = HERE / "records.json"
        bodies_path.write_bytes(bodies)
        records_path.write_text(json.dumps(doc, indent=2, sort_keys=True) + "\n", encoding="utf-8")
        write_delta(records, sha256_bytes(bodies), sha256_bytes(records_path.read_bytes()), args.delta_out)
        print(
            f"GENERATED {len(records)} FDEs ({doc['summary']['total_bytes']} B total: "
            f"{doc['summary']['first_party_bytes']} B first-party + {doc['summary']['dependency_bytes']} B dep, "
            f"{doc['summary']['raw_equal_bytes']} raw-equal B, 0 non-reloc diffs)"
        )
        return 0

    if args.self_test:
        bodies = (HERE / "bodies.bin").read_bytes()
        doc = json.loads((HERE / "records.json").read_text(encoding="utf-8"))
        records = doc["records"]
        if len(records) != len(SPECS):
            raise ValueError("Unexpected record count")
        for spec, rec in zip(SPECS, records):
            src = bodies[rec["source_offset"] : rec["source_offset"] + rec["length"]]
            tgt = target.read_text(spec["start"], spec["end"])
            if sha256_bytes(src) != rec["source_body_sha256"]:
                raise ValueError(f"Source digest mismatch for {spec['id']}")
            if sha256_bytes(tgt) != rec["target_body_sha256"]:
                raise ValueError(f"Target digest mismatch for {spec['id']}")
            cmp_res = bp.compare(src, tgt, rec["relocations"])
            if not cmp_res["relocation_qualified"] or cmp_res["non_relocation_difference_offsets"]:
                raise ValueError(f"Comparison failed for {spec['id']}")
            for r, exp in zip(rec["relocations"], spec["expected_reloc_targets"]):
                verify_reloc_operand(target, spec["start"], tgt, r, exp)

        if args.target_dir:
            extracted = extract_from_target_dir(args.target_dir)
            live_bodies, _ = build_records_and_bodies(target, extracted)
            if live_bodies != bodies:
                raise ValueError("Live Cargo build bodies differ from committed bodies.bin")

        neg = run_negative_controls(target, records, bodies)
        print(
            f"SELF-TEST PASS: {len(records)}/3 FDEs ({sum(r['length'] for r in records)} B, "
            f"{sum(r['raw_equal_bytes'] for r in records)} raw-equal B, 0 non-reloc diffs, "
            f"{neg['unmasked_byte_bit_flips_rejected']}/{neg['unmasked_byte_bit_flips_tested']} bit-flips rejected, "
            f"{neg['reloc_plus8_shifts_rejected']}/{neg['reloc_plus8_shifts_tested']} +8 shifts rejected, "
            f"rustc-hash 2.1.0=770/770 exact, 2.1.1=769/770 rejected)"
        )
        return 0

    ap.print_help()
    return 1


if __name__ == "__main__":
    raise SystemExit(main())
