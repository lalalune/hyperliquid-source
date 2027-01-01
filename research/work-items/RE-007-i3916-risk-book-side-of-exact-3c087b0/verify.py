#!/usr/bin/env python3
"""Build, verify, and negative-control RE-007-i3916-risk-book-side-of-exact-3c087b0 (node #115, Issue #3916)."""
from __future__ import annotations

import argparse
import hashlib
import json
import struct
import subprocess
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[3]
PACKET = Path(__file__).resolve().parent
TARGET_REL = "artifacts/node/115/hl-node"
TARGET_SHA256 = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
WORK_ITEM = "RE-007-i3916-risk-book-side-of-exact-3c087b0"
COMPONENT = "risk"

sys.path.insert(0, str(ROOT / "tools"))
import byte_progress as bp  # noqa: E402
from elf_index import sections  # noqa: E402

TARGETS = [
    {
        "id": "node115-risk-book-side-of-3c087b0",
        "start": 0x3C087B0,
        "size": 338,
        "symbol_needle": "side_of",
        "label": "id map (IndexMap<u64, u64> at self+0) then row lookup (error 0x04); Ok(Some((id, A|B))) when Row+0x18 or Row+0x38 equals the key, error 0x02 otherwise; Ok(None) for an unknown key (exact 338 B rebuild, 0x3c087b0)",
        "role": "Book::side_of(key) exact 338 B match resolving extent-mismatch on node115-risk-book-side-of-3c087b0",
    },
]


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def read_elf_sections(raw: bytes):
    e_shoff, = struct.unpack_from("<Q", raw, 40)
    e_shentsize, e_shnum, e_shstrndx = struct.unpack_from("<HHH", raw, 58)
    secs = []
    for i in range(e_shnum):
        off = e_shoff + i * e_shentsize
        sh_name, sh_type, sh_flags, sh_addr, sh_offset, sh_size, sh_link, sh_info, sh_addralign, sh_entsize = (
            struct.unpack_from("<IIQQQQIIQQ", raw, off)
        )
        secs.append((sh_name, sh_type, sh_addr, sh_offset, sh_size, sh_link, sh_info, sh_entsize))
    shstr_off = secs[e_shstrndx][3]
    by_name = {}
    for idx, s in enumerate(secs):
        end = raw.index(b"\x00", shstr_off + s[0])
        name = raw[shstr_off + s[0] : end].decode("utf-8", "replace")
        by_name[name] = (idx, s, raw[s[3] : s[3] + s[4]])
    return secs, by_name


def extract_symbol_and_relocs(obj_path: Path, needle: str):
    raw = obj_path.read_bytes()
    secs, by_name = read_elf_sections(raw)
    _, sym_hdr, sym_data = by_name[".symtab"]
    str_hdr = secs[sym_hdr[5]]
    str_data = raw[str_hdr[3] : str_hdr[3] + str_hdr[4]]
    entsz = sym_hdr[7] or 24

    sym_table = []
    for i in range(0, len(sym_data), entsz):
        st_name, st_info, st_other, st_shndx, st_value, st_size = struct.unpack_from("<IBBHQQ", sym_data, i)
        end = str_data.index(b"\x00", st_name)
        name = str_data[st_name:end].decode("utf-8", "replace")
        sym_table.append((name, st_info, st_shndx, st_value, st_size))

    for name, st_info, st_shndx, st_value, st_size in sym_table:
        if st_shndx == 0 or st_shndx >= len(secs) or st_size == 0:
            continue
        if needle in name:
            sec = secs[st_shndx]
            body = raw[sec[3] + st_value : sec[3] + st_value + st_size]
            relocs = []
            for _, (_, rs, rdata) in by_name.items():
                if rs[1] == 4 and rs[6] == st_shndx:
                    for j in range(0, len(rdata), 24):
                        r_off, r_info, r_add = struct.unpack_from("<QQq", rdata, j)
                        ro = r_off - st_value
                        if 0 <= ro < st_size:
                            r_sym = r_info >> 32
                            r_type = r_info & 0xFFFFFFFF
                            sym_name = sym_table[r_sym][0] if r_sym < len(sym_table) else ""
                            if not sym_name and r_sym < len(sym_table):
                                sec_idx = sym_table[r_sym][2]
                                if 0 < sec_idx < len(secs):
                                    shstr_off = secs[struct.unpack_from("<H", raw, 62)[0]][3]
                                    sn_off = secs[sec_idx][0]
                                    sn_end = raw.index(b"\x00", shstr_off + sn_off)
                                    sym_name = raw[shstr_off + sn_off : sn_end].decode("utf-8", "replace")
                            relocs.append({
                                "offset": int(ro),
                                "width": 4,
                                "kind": int(r_type),
                                "addend": int(r_add),
                                "symbol": sym_name,
                            })
            relocs.sort(key=lambda r: r["offset"])
            return name, body, relocs
    raise RuntimeError(f"Symbol containing {needle!r} not found in {obj_path}")


def build_object(target_dir: Path) -> Path:
    cmd = [
        "cargo", "+1.95.0", "rustc",
        "--manifest-path", str(PACKET / "Cargo.toml"),
        "--offline", "--locked", "--release", "--bin", "risk_book",
        "--target-dir", str(target_dir), "-q", "--", "--emit=obj",
    ]
    res = subprocess.run(cmd, cwd=str(ROOT), capture_output=True, text=True)
    if res.returncode != 0:
        raise RuntimeError(f"cargo build failed:\n{res.stdout}\n{res.stderr}")
    objs = sorted((target_dir / "release/deps").glob("risk_book-*.o"))
    if not objs:
        raise RuntimeError("No risk_book-*.o object produced")
    return objs[0]


def load_target_text():
    tpath = ROOT / TARGET_REL
    raw = tpath.read_bytes()
    actual = sha256_bytes(raw)
    if actual != TARGET_SHA256:
        raise RuntimeError(f"Target digest mismatch: {actual} != {TARGET_SHA256}")
    ttext = [s for s in sections(raw) if s["name"] == ".text"][0]
    return raw, ttext


def run_negative_controls(tbody: bytes, pbody: bytes, relocs: list[dict], start: int, ttext_bytes: bytes, ttext_addr: int, ttext_off: int) -> dict:
    rel_bytes = set()
    for r in relocs:
        for k in range(r["width"]):
            rel_bytes.add(r["offset"] + k)
    flip_idx = next(i for i in range(len(pbody)) if i not in rel_bytes)
    flipped = bytearray(pbody)
    flipped[flip_idx] ^= 1
    bitflip_ok = not bp.compare(tbody, bytes(flipped), relocs)["relocation_qualified"]

    shifted_off = ttext_off + (start + 1) - ttext_addr
    shifted_tbody = ttext_bytes[shifted_off : shifted_off + len(tbody)]
    va_shift1_ok = not bp.compare(shifted_tbody, pbody, relocs)["relocation_qualified"]

    shifted_relocs = [dict(r, offset=r["offset"] + 1) for r in relocs if r["offset"] + 1 + r["width"] <= len(pbody)]
    reloc_shift_ok = not bp.compare(tbody, pbody, shifted_relocs)["relocation_qualified"]

    if not (bitflip_ok and va_shift1_ok and reloc_shift_ok):
        raise RuntimeError(
            f"Negative control failure at 0x{start:x}: bitflip={bitflip_ok} va_shift1={va_shift1_ok} reloc_shift={reloc_shift_ok}"
        )
    return {
        "bitflip_rejected": bitflip_ok,
        "va_shift1_rejected": va_shift1_ok,
        "reloc_shift_rejected": reloc_shift_ok,
    }


def generate(double_build: bool) -> dict:
    target_raw, ttext = load_target_text()
    rustc_ver = subprocess.check_output(["rustc", "+1.95.0", "--version"], text=True).strip()

    work_dir = ROOT / "work"
    work_dir.mkdir(exist_ok=True)
    with tempfile.TemporaryDirectory(dir=work_dir) as td1:
        obj1 = build_object(Path(td1))
        extracted1 = [extract_symbol_and_relocs(obj1, t["symbol_needle"]) for t in TARGETS]

    if double_build:
        with tempfile.TemporaryDirectory(dir=work_dir) as td2:
            obj2 = build_object(Path(td2))
            extracted2 = [extract_symbol_and_relocs(obj2, t["symbol_needle"]) for t in TARGETS]
        for (_, b1, r1), (_, b2, r2) in zip(extracted1, extracted2):
            if b1 != b2 or r1 != r2:
                raise RuntimeError("Double-build nondeterminism detected")

    unlinked_buf = bytearray()
    placed_buf = bytearray()
    records = []

    for t, (sym_name, ubody, relocs) in zip(TARGETS, extracted1):
        s, sz = t["start"], t["size"]
        if len(ubody) != sz:
            raise RuntimeError(f"Extent mismatch for 0x{s:x}: built {len(ubody)} != target {sz}")
        toff = ttext["offset"] + s - ttext["address"]
        tbody = target_raw[toff : toff + sz]
        pbody = bytes(ubody)

        cmp = bp.compare(tbody, pbody, relocs)
        if not cmp["relocation_qualified"] or cmp["non_relocation_difference_offsets"]:
            raise RuntimeError(f"Verification failed for 0x{s:x}: {cmp}")
        controls = run_negative_controls(tbody, pbody, relocs, s, target_raw, ttext["address"], ttext["offset"])

        u_off = len(unlinked_buf)
        unlinked_buf.extend(ubody)
        p_off = len(placed_buf)
        placed_buf.extend(pbody)

        records.append({
            "id": t["id"],
            "component": COMPONENT,
            "label": t["label"],
            "role": t["role"],
            "start": s,
            "end": s + sz,
            "start_hex": f"0x{s:x}",
            "end_hex": f"0x{s + sz:x}",
            "size": sz,
            "built_symbol": sym_name,
            "target_body_sha256": sha256_bytes(tbody),
            "unlinked_offset": u_off,
            "unlinked_body_sha256": sha256_bytes(ubody),
            "placed_offset": p_off,
            "placed_body_sha256": sha256_bytes(pbody),
            "source_offset": p_off,
            "source_body_sha256": sha256_bytes(pbody),
            "raw_equal": cmp["raw_equal"],
            "relocation_qualified": cmp["relocation_qualified"],
            "raw_equal_bytes": cmp["raw_equal_bytes"],
            "relocation_bytes": cmp["relocation_bytes"],
            "non_relocation_bytes": cmp["non_relocation_bytes"],
            "non_relocation_diffs": len(cmp["non_relocation_difference_offsets"]),
            "relocations_total": len(relocs),
            "relocations_placed": 0,
            "fields": [],
            "remaining_relocations": relocs,
            "relocations": relocs,
            "negative_controls": controls,
        })

    (PACKET / "unlinked.bin").write_bytes(bytes(unlinked_buf))
    (PACKET / "placed.bin").write_bytes(bytes(placed_buf))

    doc = {
        "schema_version": 1,
        "work_item": WORK_ITEM,
        "task": "RE-007",
        "issue": 3916,
        "component": COMPONENT,
        "target": {
            "path": TARGET_REL,
            "sha256": TARGET_SHA256,
        },
        "compiler": rustc_ver,
        "build": {
            "command": [
                "cargo", "+1.95.0", "rustc", "--offline", "--locked",
                "--release", "--bin", "risk_book", "-q", "--", "--emit=obj",
            ],
            "profile": ["opt-level=3", "codegen-units=1", "overflow-checks=true"],
            "double_build_verified": bool(double_build),
        },
        "summary": {
            "windows": len(records),
            "total_bytes": sum(r["size"] for r in records),
            "raw_equal_windows_after": sum(1 for r in records if r["raw_equal"]),
            "relocation_qualified_windows": sum(1 for r in records if r["relocation_qualified"]),
            "raw_equal_bytes": sum(r["raw_equal_bytes"] for r in records),
            "relocation_bytes": sum(r["relocation_bytes"] for r in records),
            "non_relocation_diffs_total": sum(r["non_relocation_diffs"] for r in records),
            "relocations_total": sum(r["relocations_total"] for r in records),
            "relocations_placed": 0,
            "bitflip_controls_failed": sum(1 for r in records if r["negative_controls"]["bitflip_rejected"]),
            "va_shift1_controls_failed": sum(1 for r in records if r["negative_controls"]["va_shift1_rejected"]),
            "reloc_shift_controls_failed": sum(1 for r in records if r["negative_controls"]["reloc_shift_rejected"]),
            "reversibility_verified": len(records),
        },
        "records": records,
    }
    (PACKET / "comparison.json").write_text(json.dumps(doc, indent=2, sort_keys=True) + "\n", encoding="utf-8")

    manifest_files = [
        "Cargo.lock",
        "Cargo.toml",
        "README.md",
        "comparison.json",
        "main.rs",
        "placed.bin",
        "unlinked.bin",
        "verify.py",
    ]
    lines = []
    for name in sorted(manifest_files):
        p = PACKET / name
        rel = p.relative_to(ROOT).as_posix()
        lines.append(f"{sha256_bytes(p.read_bytes())}  {rel}")
    (PACKET / "MANIFEST.sha256").write_text("\n".join(lines) + "\n", encoding="utf-8")
    return doc


def check() -> dict:
    target_raw, ttext = load_target_text()
    doc = json.loads((PACKET / "comparison.json").read_text(encoding="utf-8"))
    unlinked_all = (PACKET / "unlinked.bin").read_bytes()
    placed_all = (PACKET / "placed.bin").read_bytes()
    if doc["target"]["sha256"] != TARGET_SHA256:
        raise RuntimeError("comparison.json target sha256 mismatch")

    bitflip_ok = 0
    va_shift_ok = 0
    reloc_shift_ok = 0
    rev_ok = 0
    nd_total = 0

    for rec in doc["records"]:
        s, sz = rec["start"], rec["size"]
        toff = ttext["offset"] + s - ttext["address"]
        tbody = target_raw[toff : toff + sz]
        if sha256_bytes(tbody) != rec["target_body_sha256"]:
            raise RuntimeError(f"target_body_sha256 mismatch at 0x{s:x}")
        ubody = unlinked_all[rec["unlinked_offset"] : rec["unlinked_offset"] + sz]
        pbody = placed_all[rec["placed_offset"] : rec["placed_offset"] + sz]
        if sha256_bytes(ubody) != rec["unlinked_body_sha256"]:
            raise RuntimeError(f"unlinked_body_sha256 mismatch at 0x{s:x}")
        if sha256_bytes(pbody) != rec["placed_body_sha256"]:
            raise RuntimeError(f"placed_body_sha256 mismatch at 0x{s:x}")
        if ubody != pbody:
            raise RuntimeError(f"unexpected placement diff at 0x{s:x}")
        rev_ok += 1

        relocs = rec["relocations"]
        cmp = bp.compare(tbody, pbody, relocs)
        if not cmp["relocation_qualified"] or cmp["non_relocation_difference_offsets"]:
            raise RuntimeError(f"compare failed at 0x{s:x}: {cmp}")
        nd_total += len(cmp["non_relocation_difference_offsets"])

        ctrls = run_negative_controls(tbody, pbody, relocs, s, target_raw, ttext["address"], ttext["offset"])
        if ctrls["bitflip_rejected"]:
            bitflip_ok += 1
        if ctrls["va_shift1_rejected"]:
            va_shift_ok += 1
        if ctrls["reloc_shift_rejected"]:
            reloc_shift_ok += 1

    return {
        "status": "CHECK_PASS",
        "work_item": WORK_ITEM,
        "summary": {
            "windows": len(doc["records"]),
            "total_bytes": sum(r["size"] for r in doc["records"]),
            "non_relocation_diffs_total": nd_total,
            "raw_equal_windows_after": sum(1 for r in doc["records"] if r["raw_equal"]),
            "relocation_qualified_windows": len(doc["records"]),
            "raw_equal_bytes": sum(r["raw_equal_bytes"] for r in doc["records"]),
            "relocations_total": sum(r["relocations_total"] for r in doc["records"]),
            "relocations_placed": 0,
            "bitflip_controls_failed": bitflip_ok,
            "va_shift1_controls_failed": va_shift_ok,
            "reloc_shift_controls_failed": reloc_shift_ok,
            "reversibility_verified": rev_ok,
        },
    }


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--check", action="store_true")
    ap.add_argument("--double-build", action="store_true")
    args = ap.parse_args()
    if args.check:
        print(json.dumps(check(), indent=2, sort_keys=True))
        return 0
    doc = generate(double_build=args.double_build)
    print(json.dumps({"status": "BUILD_PASS", "summary": doc["summary"]}, indent=2, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
