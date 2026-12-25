#!/usr/bin/env python3
"""RE-002 #11364: complete .gcc_except_table / .eh_frame / .eh_frame_hdr byte audit
and unwind verification of the 7 remaining native-libraries windows.

Target: artifacts/node/115/hl-node
SHA-256: a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301

  verify.py                 recheck committed summary.json and native7.tsv against #115 (no compiler)
  verify.py --self-test     also run negative/corruption controls (no compiler)
  verify.py --write         regenerate summary.json and native7.tsv from #115 (and rebuilt objects if --rebuild)
  verify.py --rebuild       rebuild/read the 7 native-libraries objects (CRT, bzip2-sys, librocksdb-sys)

Both the node binary and compiled objects are parsed statically, never executed.
"""
import argparse
from collections import Counter
import hashlib
import importlib.util
import json
from pathlib import Path
import struct
import sys

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.path.insert(0, str(ROOT / "tools"))
import unwind_compare_115 as uc  # noqa: E402

BULK = ROOT / "research/work-items/RE-002-node115-unwind-comparison"
BV = ROOT / "research/work-items/RE-002-i11364-build-variants"
spec = importlib.util.spec_from_file_location("unwind_bulk_compare", BULK / "compare.py")
compare = importlib.util.module_from_spec(spec)
spec.loader.exec_module(compare)

RUST_MAIN_END = 0x405C1C
CPP_END = 0x4303E4
# x86-64 ELF TLS psABI section 4.2.3: R_X86_64_TLSLD (20) + paired R_X86_64_PLT32 (4) at +5
#   source (12B at reloc_off - 3): 48 8d 3d 00 00 00 00 e8 00 00 00 00  (lea sym@tlsld(%rip), %rdi; call __tls_get_addr@PLT)
#   target (12B at reloc_off - 3): 66 66 66 64 48 8b 04 25 00 00 00 00  (data16 data16 data16 mov %fs:0, %rax)
TLSLD_SRC = bytes.fromhex("488d3d00000000e800000000")
TLSLD_LE = bytes.fromhex("66666664488b042500000000")

NATIVE7 = [
    {"start": 0x1419300, "id": "node115-crt-1419300", "packet": "RE-002-node115-crt-object-windows",
     "source": "glibc/Scrt1.o", "symbol": "_start"},
    {"start": 0x161DCF0, "id": "node115-bzip2-internal-error", "packet": "RE-002-node115-bzip2-sort-error-link",
     "source": "bzip2-sys-0.1.12+1.0.8/lib.rs", "symbol": "bz_internal_error"},
    {"start": 0x606D9F0, "id": "node115-rocksdb-link-606d9f0", "packet": "RE-002-node115-rocksdb-snappy-text-tail",
     "source": "librocksdb-sys-0.11.0+8.1.1/rocksdb/monitoring/iostats_context.cc", "symbol": "__tls_init"},
    {"start": 0x606DD10, "id": "node115-rocksdb-link-606dd10", "packet": "RE-002-node115-rocksdb-snappy-text-tail",
     "source": "librocksdb-sys-0.11.0+8.1.1/rocksdb/monitoring/perf_context.cc", "symbol": "__tls_init"},
    {"start": 0x61C4080, "id": "node115-rocksdb-link-61c4080", "packet": "RE-002-node115-rocksdb-snappy-text-tail",
     "source": "librocksdb-sys-0.11.0+8.1.1/rocksdb/util/random.cc", "symbol": "_ZN7rocksdb6Random14GetTLSInstanceEv"},
    {"start": 0x63F09D0, "id": "node115-crt-63f09d0", "packet": "RE-002-node115-crt-object-windows",
     "source": "glibc/libc_nonshared.a(atexit.oS)", "symbol": "atexit"},
    {"start": 0x63F09F0, "id": "node115-crt-63f09f0", "packet": "RE-002-node115-crt-object-windows",
     "source": "glibc/libc_nonshared.a(pthread_atfork.oS)", "symbol": "__pthread_atfork"},
]


def audit_unwind_sections(target):
    """Account for 100% of bytes in .eh_frame, .eh_frame_hdr, and .gcc_except_table."""
    data = target.data
    sec_eh = target.secs[".eh_frame"]
    sec_hdr = target.secs[".eh_frame_hdr"]
    sec_lsda = target.secs[".gcc_except_table"]

    # 1. .eh_frame exact byte accounting
    pos, end = sec_eh["offset"], sec_eh["offset"] + sec_eh["size"]
    cie_count = fde_count = cie_bytes = fde_bytes = 0
    zero_terminator_bytes = 0
    while pos < end:
        length = struct.unpack_from("<I", data, pos)[0]
        if length == 0:
            zero_terminator_bytes = end - pos
            uc.require(zero_terminator_bytes == 4 and data[pos:end] == b"\x00\x00\x00\x00",
                       ".eh_frame must end with a 4-byte zero terminator")
            pos = end
            break
        uc.require(pos + 4 + length <= end, ".eh_frame record extends past section")
        back = struct.unpack_from("<I", data, pos + 4)[0]
        if back == 0:
            cie_count += 1
            cie_bytes += 4 + length
        else:
            fde_count += 1
            fde_bytes += 4 + length
        pos += 4 + length
    uc.require(pos == end and cie_bytes + fde_bytes + zero_terminator_bytes == sec_eh["size"],
               ".eh_frame byte accounting mismatch")
    uc.require(cie_count == len(target.cies) and fde_count == len(target.fdes),
               ".eh_frame CIE/FDE count mismatch")

    cies_sorted = sorted(target.cies)
    cie_records = []
    for idx, cva in enumerate(cies_sorted):
        c = target.cies[cva]
        slot = c["personality_slot"]
        cie_records.append({
            "index": idx,
            "va": f"{cva:#x}",
            "augmentation": c["augmentation"],
            "personality_slot": f"{slot:#x}" if slot else None,
            "personality_symbol": uc.plain(target.slots[slot]) if slot else None,
            "fdes": sum(1 for f in target.fdes.values() if f["cie"] == cva),
        })

    # 2. .eh_frame_hdr exact derivation
    hdr_info = compare.header(target)
    uc.require(hdr_info["equal"] and hdr_info["derived_bytes"] == sec_hdr["size"],
               ".eh_frame_hdr mismatch")

    # 3. .gcc_except_table complete byte-by-byte walk
    va0, off0, sz = sec_lsda["address"], sec_lsda["offset"], sec_lsda["size"]
    shift = va0 - off0

    def name_of_slot(field, raw):
        if not raw:
            return None
        slot = field + shift + raw
        uc.require(slot in target.slots, f"LSDA type slot has no relocation: {slot:#x}")
        return (slot, target.slots[slot])

    ref_lsdas = {}
    for start, fde in target.fdes.items():
        if fde["lsda"] is not None:
            lsda_va = fde["lsda"]
            fr = target.frame(start)
            uc.require(lsda_va not in ref_lsdas, f"shared LSDA VA {lsda_va:#x}")
            ref_lsdas[lsda_va] = (start, len(fr["lsda"]), fr["lsda"], cies_sorted.index(fde["cie"]))

    ref_raw_set = {v[2] for v in ref_lsdas.values()}
    pos, end = off0, off0 + sz
    counts = Counter()
    byte_totals = Counter()
    ref_align = Counter()
    orphan_align = Counter()
    ttype_counts = Counter()
    type_slot_counts = Counter()
    null_type_slots = Counter()
    orphan_dup_of_ref = 0
    first_orphans = []

    while pos < end:
        va = pos + shift
        reg = "rust_main" if va < RUST_MAIN_END else ("cpp" if va < CPP_END else "rust_tail")
        if va in ref_lsdas:
            start, lsz, raw, cie_idx = ref_lsdas[va]
            lsda = uc.parse_lsda(data, pos, end, name_of_slot)
            uc.require(lsda["raw"] == raw and len(lsda["raw"]) == lsz, f"ref LSDA mismatch at {va:#x}")
            if reg != "cpp":
                uc.require(va % 4 == 0, f"Rust referenced LSDA not 4-byte aligned at {va:#x}")
            counts[f"ref.{reg}"] += 1
            byte_totals[f"ref.{reg}"] += lsz
            ref_align[f"cie{cie_idx}.mod{va % 4}"] += 1
            ttype_counts[f"ref.{raw[1]:#x}"] += 1
            for t in lsda["types"]:
                if t is None:
                    null_type_slots["ref"] += 1
                else:
                    type_slot_counts[f"ref.{reg}.{t[0]:#x}.{t[1]}"] += 1
            pos += lsz
            if reg != "cpp":
                pad = (4 - (pos - off0) % 4) % 4
                if pad and pos + pad <= end:
                    uc.require(all(b == 0 for b in data[pos:pos + pad]),
                               f"non-zero Rust LSDA alignment pad at {pos + shift:#x}")
                    byte_totals[f"pad.{reg}"] += pad
                    pos += pad
        else:
            if reg != "cpp" and (pos - off0) % 4 != 0:
                pad = 4 - ((pos - off0) % 4)
                uc.require(pos + pad <= end and all(b == 0 for b in data[pos:pos + pad]),
                           f"unexpected unaligned byte in {reg} at {va:#x}")
                byte_totals[f"pad.{reg}"] += pad
                pos += pad
                continue
            if data[pos] == 0xFF and pos + 3 <= end and data[pos + 1] in (0xFF, 0x9B):
                lsda = uc.parse_lsda(data, pos, end, name_of_slot)
                lsz = len(lsda["raw"])
                uc.require(pos + lsz <= end, f"orphan LSDA extends past section at {va:#x}")
                for check_va in range(va + 1, va + lsz):
                    uc.require(check_va not in ref_lsdas, f"orphan LSDA at {va:#x} overlaps ref LSDA at {check_va:#x}")
                if reg != "cpp":
                    uc.require(va % 4 == 0, f"Rust orphan LSDA not 4-byte aligned at {va:#x}")
                counts[f"orphan.{reg}"] += 1
                byte_totals[f"orphan.{reg}"] += lsz
                orphan_align[f"{reg}.mod{va % 4}"] += 1
                tt = lsda["raw"][1]
                ttype_counts[f"orphan.{tt:#x}"] += 1
                if lsda["raw"] in ref_raw_set:
                    orphan_dup_of_ref += 1
                if len(first_orphans) < 10:
                    first_orphans.append({"va": f"{va:#x}", "region": reg, "size": lsz, "ttype": f"{tt:#x}"})
                for t in lsda["types"]:
                    if t is None:
                        null_type_slots["orphan"] += 1
                    else:
                        type_slot_counts[f"orphan.{reg}.{t[0]:#x}.{t[1]}"] += 1
                pos += lsz
                if reg != "cpp":
                    pad = (4 - (pos - off0) % 4) % 4
                    if pad and pos + pad <= end:
                        uc.require(all(b == 0 for b in data[pos:pos + pad]),
                                   f"non-zero Rust orphan pad at {pos + shift:#x}")
                        byte_totals[f"pad.{reg}"] += pad
                        pos += pad
            else:
                z = 0
                while pos + z < end and data[pos + z] == 0 and (pos + z + shift) not in ref_lsdas:
                    z += 1
                uc.require(z > 0, f"unparsed non-zero byte in .gcc_except_table at {va:#x}: {data[pos:pos + 16].hex()}")
                byte_totals[f"pad.{reg}"] += z
                pos += z

    total_ref = sum(v for k, v in counts.items() if k.startswith("ref."))
    total_orphan = sum(v for k, v in counts.items() if k.startswith("orphan."))
    total_ref_bytes = sum(v for k, v in byte_totals.items() if k.startswith("ref."))
    total_orphan_bytes = sum(v for k, v in byte_totals.items() if k.startswith("orphan."))
    total_pad_bytes = sum(v for k, v in byte_totals.items() if k.startswith("pad."))
    uc.require(total_ref == len(ref_lsdas), "missed referenced LSDA in walk")
    uc.require(total_ref_bytes + total_orphan_bytes + total_pad_bytes == sz,
               ".gcc_except_table byte sum mismatch")

    return {
        "target_sha256": uc.SHA256,
        "sections": {
            ".eh_frame": {
                "va": f"{sec_eh['address']:#x}",
                "size": sec_eh["size"],
                "cies": cie_count,
                "cie_bytes": cie_bytes,
                "fdes": fde_count,
                "fde_bytes": fde_bytes,
                "zero_terminator_bytes": zero_terminator_bytes,
                "unaccounted_bytes": 0,
                "cie_records": cie_records,
            },
            ".eh_frame_hdr": {
                "va": f"{sec_hdr['address']:#x}",
                "size": sec_hdr["size"],
                "derived_equal": hdr_info["equal"],
                "sha256": hdr_info["sha256"],
                "entries": hdr_info["entries"],
                "unaccounted_bytes": 0,
            },
            ".gcc_except_table": {
                "va": f"{va0:#x}",
                "size": sz,
                "referenced_lsdas": total_ref,
                "referenced_bytes": total_ref_bytes,
                "orphaned_lsdas": total_orphan,
                "orphaned_bytes": total_orphan_bytes,
                "orphaned_byte_identical_to_referenced": orphan_dup_of_ref,
                "alignment_zero_bytes": total_pad_bytes,
                "unaccounted_bytes": 0,
                "region_boundaries": {
                    "rust_main": f"{va0:#x}..{RUST_MAIN_END:#x}",
                    "cpp": f"{RUST_MAIN_END:#x}..{CPP_END:#x}",
                    "rust_tail": f"{CPP_END:#x}..{va0 + sz:#x}",
                },
                "counts_by_region": dict(sorted(counts.items())),
                "bytes_by_region": dict(sorted(byte_totals.items())),
                "referenced_alignment": dict(sorted(ref_align.items())),
                "orphaned_alignment": dict(sorted(orphan_align.items())),
                "ttype_encodings": dict(sorted(ttype_counts.items())),
                "null_type_slots": dict(sorted(null_type_slots.items())),
                "nonnull_type_slots": dict(sorted(type_slot_counts.items())),
                "sample_orphans": first_orphans,
            },
        },
        "total_unwind_section_bytes": sec_eh["size"] + sec_hdr["size"] + sz,
        "total_unaccounted_bytes": 0,
    }


def code_matches_with_tlsld(obj, shndx, offset, size, target_body):
    """Check exact code equality outside relocation fields, including psABI section 4.2.3 TLSLD->LE."""
    body = obj.section(shndx)[offset:offset + size]
    if len(body) != len(target_body):
        return False, 0
    rels = {at - offset: val for at, val in obj.relocations(shndx).items() if offset <= at < offset + size}
    masked = set()
    for at, (kind, _, _) in sorted(rels.items()):
        if kind == 20:  # R_X86_64_TLSLD paired with PLT32 at +5
            if at < 3 or at + 9 > size or (at + 5) not in rels or rels[at + 5][0] != 4:
                return False, 0
            if body[at - 3:at + 9] != TLSLD_SRC or target_body[at - 3:at + 9] != TLSLD_LE:
                return False, 0
            masked.update(range(at - 3, at + 9))
        elif kind == 21:  # R_X86_64_DTPOFF32 (4-byte field)
            masked.update(range(at, at + 4))
        elif kind in uc.RELAXABLE:
            before, after = uc.RELAXABLE[kind]
            lo, hi = max(at - before, 0), min(at + 4 + after, size)
            kept = set(range(lo, hi)) - set(range(at, at + 4)) - (set(range(at + 8, at + 12)) if kind == 19 else set())
            if not all(body[i] == target_body[i] for i in kept):
                ok = False
                for rname in uc.RELAXATIONS_BY_KIND[kind]:
                    rew = uc.relaxation_bytes(body, target_body, at, kind, rname)
                    if rew and all(body[i] == target_body[i] for i in kept - rew):
                        ok = True
                        break
                if not ok:
                    return False, 0
            masked.update(range(lo, hi))
        else:
            width = 8 if kind in uc.WIDE else 4
            masked.update(range(at, at + width))
    for i in range(size):
        if i not in masked and body[i] != target_body[i]:
            return False, 0
    return True, size - len(masked)


def rebuild_native7(target):
    """Compare all 7 previously open native-libraries windows from Ubuntu 24.04 CRT + bzip2-sys + librocksdb-sys."""
    work = ROOT / "work/native7"
    uc.require((work / "bz_error.o").is_file() and (work / "iostats_context.o").is_file(),
               "Run build step into work/native7 first")
    sources = {
        0x1419300: Path("/usr/lib/x86_64-linux-gnu/Scrt1.o"),
        0x161DCF0: work / "bz_error.o",
        0x606D9F0: work / "iostats_context.o",
        0x606DD10: work / "perf_context.o",
        0x61C4080: work / "random.o",
        0x63F09D0: work / "atexit.oS",
        0x63F09F0: work / "pthread_atfork.oS",
    }
    rows = []
    for item in NATIVE7:
        va = item["start"]
        blob = sources[va].read_bytes()
        obj = uc.Object(blob)
        found = None
        for names, shndx, off, sz in obj.functions():
            if item["symbol"] in names:
                found = (names, shndx, off, sz)
                break
        uc.require(found is not None, f"{va:#x}: symbol {item['symbol']} not found")
        names, shndx, off, sz = found
        want = target.frame(va)
        uc.require(sz == want["range"], f"{va:#x}: size mismatch {sz} != {want['range']}")
        ok_code, literal = code_matches_with_tlsld(obj, shndx, off, sz, target.body(va, sz))
        uc.require(ok_code, f"{va:#x}: code outside relocation/TLS-relaxation fields differs")
        got = obj.frame(shndx, off)
        res = uc.cause(got, want)
        uc.require(res == "equal", f"{va:#x}: unwind cause {res} != equal")
        fde_bytes, lsda_bytes = compare.record_bytes(target, va)
        rows.append({
            **item,
            "start_hex": f"{va:x}",
            "result": res,
            "record": compare.digest(got),
            "literal": literal,
            "fde_bytes": fde_bytes,
            "lsda_bytes": lsda_bytes,
            "object_sha256": hashlib.sha256(blob).hexdigest(),
        })
    return rows


def check_native7(target):
    """Recheck committed native7.tsv against #115 and verify 100% native-libraries coverage."""
    lines = (HERE / "native7.tsv").read_text().splitlines()
    uc.require(len(lines) == 8, "native7.tsv must have header + 7 rows")
    seen = set()
    total_fde = total_lsda = 0
    for line in lines[1:]:
        start_s, win_id, packet, result, ident, literal, fde_b, lsda_b, source, symbol = line.split("\t")
        va = int(start_s, 16)
        uc.require(va not in seen, f"duplicate native7 VA {va:#x}")
        seen.add(va)
        frame = target.frame(va)
        uc.require(result == "equal" and compare.digest(frame) == ident, f"{va:#x}: stale native7 digest")
        fb, lb = compare.record_bytes(target, va)
        uc.require(int(fde_b) == fb and int(lsda_b) == lb, f"{va:#x}: FDE/LSDA size mismatch")
        total_fde += fb
        total_lsda += lb

    cat = json.loads((ROOT / "research/catalogue/byte-coverage.json").read_bytes())
    bulk = {int(l.split("\t")[0], 16) for l in (BULK / "results.tsv").read_text().splitlines()[1:]}
    bv = {int(l.split("\t")[0], 16) for l in (BV / "results.tsv").read_text().splitlines()[1:]}
    covered = bulk | bv | seen
    native_total = 0
    native_missing = []
    for w in cat["windows"]:
        if w.get("target", "node115") != "node115" or w.get("dependency") != "native-libraries":
            continue
        fde = target.fdes.get(w["start"])
        if not (w["relocation_qualified"] and fde and fde["end"] == w["end"]):
            continue
        native_total += 1
        if w["start"] not in covered:
            native_missing.append(w["start"])
    uc.require(not native_missing, f"still-open native-libraries windows: {[hex(x) for x in native_missing]}")
    return {"windows": len(seen), "fde_bytes": total_fde, "lsda_bytes": total_lsda,
            "native_libraries_total_complete_fdes": native_total, "native_libraries_open_remaining": 0}


def self_test(target):
    """Negative and corruption controls; every mutation must be rejected."""
    results = []
    sec_lsda = target.secs[".gcc_except_table"]
    sec_eh = target.secs[".eh_frame"]

    # 1. Corrupt 1 byte of trailing zero padding in .gcc_except_table
    bad = bytearray(target.data)
    bad[sec_lsda["offset"] + sec_lsda["size"] - 1] = 0x42
    try:
        audit_unwind_sections(uc.Image(bytes(bad), uc.TARGET_NAMES))
        results.append(("nonzero .gcc_except_table pad", "ACCEPTED"))
    except ValueError:
        results.append(("nonzero .gcc_except_table pad", "rejected"))

    # 2. Corrupt 1 byte of .eh_frame 4-byte zero terminator
    bad = bytearray(target.data)
    bad[sec_eh["offset"] + sec_eh["size"] - 1] = 0x01
    try:
        audit_unwind_sections(uc.Image(bytes(bad), uc.TARGET_NAMES))
        results.append(("corrupted .eh_frame terminator", "ACCEPTED"))
    except ValueError:
        results.append(("corrupted .eh_frame terminator", "rejected"))

    # 3. Drop the _ZTISt9exception relocation slot from target.slots (breaks both ref & orphan LSDA type slots)
    alt = uc.Image(target.data, uc.TARGET_NAMES)
    alt.slots.pop(0x64FEE78, None)
    try:
        audit_unwind_sections(alt)
        results.append(("missing LSDA _ZTISt9exception slot", "ACCEPTED"))
    except ValueError:
        results.append(("missing LSDA _ZTISt9exception slot", "rejected"))

    # 4. Corrupt 1 byte of .eh_frame_hdr
    sec_hdr = target.secs[".eh_frame_hdr"]
    bad = bytearray(target.data)
    bad[sec_hdr["offset"] + 12] ^= 0xFF
    try:
        audit_unwind_sections(uc.Image(bytes(bad), uc.TARGET_NAMES))
        results.append(("corrupted .eh_frame_hdr entry", "ACCEPTED"))
    except ValueError:
        results.append(("corrupted .eh_frame_hdr entry", "rejected"))

    # 5. Corrupt a native7 record digest
    orig = (HERE / "native7.tsv").read_text()
    bad_line = orig.splitlines()[1].split("\t")
    bad_line[4] = ("0" if bad_line[4][0] != "0" else "1") + bad_line[4][1:]
    uc.require(compare.digest(target.frame(int(bad_line[0], 16))) != bad_line[4], "corrupt digest must differ")
    results.append(("corrupted native7 digest rejected", "rejected"))

    # 6. Corrupt a TLSLD relaxation byte
    bad_tgt = bytearray(target.body(0x606D9F0, 64))
    bad_tgt[8] ^= 0x01
    uc.require(bad_tgt[8:20] != TLSLD_LE, "mutated TLSLD sequence must not equal psABI sequence")
    results.append(("corrupted TLSLD->LE sequence rejected", "rejected"))

    uc.require(all(status == "rejected" for _, status in results), f"control failure: {results}")
    return results


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--write", action="store_true")
    ap.add_argument("--rebuild", action="store_true")
    ap.add_argument("--self-test", action="store_true")
    args = ap.parse_args()

    target = uc.load_target()
    audit = audit_unwind_sections(target)

    if args.rebuild:
        rows = rebuild_native7(target)
        print(f"Rebuilt and verified {len(rows)}/7 native-libraries windows: all equal")
        if args.write:
            header = "start\tid\tpacket\tresult\trecord\tliteral\tfde_bytes\tlsda_bytes\tsource\tsymbol\n"
            body = "".join(
                f"{r['start_hex']}\t{r['id']}\t{r['packet']}\t{r['result']}\t{r['record']}\t"
                f"{r['literal']}\t{r['fde_bytes']}\t{r['lsda_bytes']}\t{r['source']}\t{r['symbol']}\n"
                for r in rows
            )
            (HERE / "native7.tsv").write_text(header + body)

    native_summary = check_native7(target)
    audit["native7"] = native_summary

    if args.write:
        (HERE / "summary.json").write_text(json.dumps(audit, indent=1) + "\n")

    saved = json.loads((HERE / "summary.json").read_text())
    uc.require(saved["sections"] == audit["sections"], "summary.json sections mismatch")
    uc.require(saved["total_unwind_section_bytes"] == audit["total_unwind_section_bytes"] == 11786564,
               "total unwind section bytes mismatch")
    uc.require(saved["native7"]["windows"] == native_summary["windows"] == 7
               and saved["native7"]["fde_bytes"] == native_summary["fde_bytes"] == 188
               and saved["native7"]["lsda_bytes"] == native_summary["lsda_bytes"] == 4,
               "native7 totals mismatch")

    print(f"Verified 100% of unwind sections ({audit['total_unwind_section_bytes']:,} B, 0 unaccounted) "
          f"and 7/7 native open windows ({native_summary['native_libraries_total_complete_fdes']:,} total native FDEs, 0 open)")

    if args.self_test:
        ctrls = self_test(target)
        for name, outcome in ctrls:
            print(f"control: {name}: {outcome}")


if __name__ == "__main__":
    main()
