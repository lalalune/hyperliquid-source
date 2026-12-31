#!/usr/bin/env python3
"""Offline verifier and live rustc +1.95.0 rebuilder for RE-009-i3923-abci-field-serializers-wave1."""
from __future__ import annotations

import argparse
import hashlib
import json
from pathlib import Path
import struct
import subprocess
import tempfile

PACKET_DIR = Path(__file__).resolve().parent
ROOT = PACKET_DIR.parents[2]
TARGET_REL = "artifacts/node/115/hl-node"
TARGET_SHA256 = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"


def _sha256(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def parse_elf64(path: Path):
    data = path.read_bytes()
    if data[:4] != b"\x7fELF" or data[4] != 2 or data[5] != 1:
        raise ValueError("Unsupported ELF64 input: %s" % path)
    e_shoff = struct.unpack_from("<Q", data, 40)[0]
    e_shentsize, e_shnum, e_shstrndx = struct.unpack_from("<HHH", data, 58)
    secs = [
        struct.unpack_from("<IIQQQQIIQQ", data, e_shoff + i * e_shentsize)
        for i in range(e_shnum)
    ]
    shstr_off = secs[e_shstrndx][4]

    def get_str(tbl_off: int, idx: int) -> str:
        end = data.index(b"\x00", tbl_off + idx)
        return data[tbl_off + idx : end].decode("utf-8", "replace")

    named = {get_str(shstr_off, sh[0]): (i, sh) for i, sh in enumerate(secs)}
    return data, secs, named, get_str


def load_target_text() -> tuple[bytes, int, int, str]:
    bin_path = ROOT / TARGET_REL
    data, _secs, named, _gs = parse_elf64(bin_path)
    digest = _sha256(data)
    if digest != TARGET_SHA256:
        raise ValueError("Target SHA-256 mismatch: %s != %s" % (digest, TARGET_SHA256))
    _, text_sh = named[".text"]
    return data, text_sh[3], text_sh[4], digest


def extract_target(tdata: bytes, text_va: int, text_off: int, start: int, end: int) -> bytes:
    return tdata[text_off + (start - text_va) : text_off + (end - text_va)]


def build_object() -> dict[str, dict]:
    src = PACKET_DIR / "field_serializers.rs"
    with tempfile.TemporaryDirectory(prefix="i3923_abci_w1_") as tmp:
        obj = Path(tmp) / "field_serializers.o"
        subprocess.run(
            [
                "rustc",
                "+1.95.0",
                "--edition=2021",
                "--crate-type=rlib",
                "--crate-name=abci_field_serializers_w1",
                "-C",
                "opt-level=3",
                "-C",
                "overflow-checks=yes",
                "-C",
                "relocation-model=pie",
                "--emit=obj",
                "-o",
                str(obj),
                str(src),
            ],
            check=True,
            cwd=str(ROOT),
        )
        odata, osecs, onamed, get_str = parse_elf64(obj)

    _, sym_sh = onamed[".symtab"]
    str_sh = osecs[sym_sh[6]]
    syms = []
    for pos in range(sym_sh[4], sym_sh[4] + sym_sh[5], sym_sh[9]):
        st_name, st_info, _st_other, st_shndx, st_val, st_sz = struct.unpack_from("<IBBHQQ", odata, pos)
        syms.append((get_str(str_sh[4], st_name), st_info, st_shndx, st_val, st_sz))

    rel_by_sec: dict[int, list[dict]] = {}
    for sh in osecs:
        if sh[1] == 4:
            tsec = sh[7]
            rels = []
            for pos in range(sh[4], sh[4] + sh[5], sh[9]):
                r_off, r_info, r_add = struct.unpack_from("<QQq", odata, pos)
                sym_idx = r_info >> 32
                r_type = r_info & 0xFFFFFFFF
                sym_name = syms[sym_idx][0] if sym_idx < len(syms) else ""
                rels.append({"r_offset": r_off, "kind": r_type, "addend": r_add, "width": 4, "symbol": sym_name})
            rel_by_sec[tsec] = rels

    by_key: dict[str, dict] = {}
    for nm, st_info, st_shndx, st_val, st_sz in syms:
        if (st_info & 0xF) != 2 or st_sz == 0 or st_shndx >= len(osecs):
            continue
        sh = osecs[st_shndx]
        body = odata[sh[4] + st_val : sh[4] + st_val + st_sz]
        rels = []
        for r in rel_by_sec.get(st_shndx, []):
            if st_val <= r["r_offset"] < st_val + st_sz:
                rels.append({
                    "offset": r["r_offset"] - st_val,
                    "width": r["width"],
                    "kind": r["kind"],
                    "addend": r["addend"],
                    "symbol": r["symbol"],
                })
        rels.sort(key=lambda x: x["offset"])
        # Extract short function name between crate name and hash
        parts = nm.split("25abci_field_serializers_w1")
        if len(parts) == 2:
            rest = parts[1]
            i = 0
            while i < len(rest) and rest[i].isdigit():
                i += 1
            if i > 0:
                flen = int(rest[:i])
                fname = rest[i : i + flen]
                by_key[fname] = {"symbol": nm, "size": st_sz, "body": body, "relocations": rels}
    return by_key


def compare_window(source: bytes, target: bytes, relocations: list[dict]) -> dict:
    if len(source) != len(target):
        raise ValueError("Length mismatch: %d != %d" % (len(source), len(target)))
    length = len(source)
    masked: set[int] = set()
    for r in relocations:
        off = r["offset"]
        width = r.get("width", 4)
        if off < 0 or width <= 0 or off + width > length:
            raise ValueError("Out-of-bounds relocation offset=%d width=%d len=%d" % (off, width, length))
        for k in range(off, off + width):
            masked.add(k)
    raw_diffs = [i for i in range(length) if source[i] != target[i]]
    non_reloc_diffs = [i for i in raw_diffs if i not in masked]
    return {
        "bytes": length,
        "raw_equal_bytes": length - len(raw_diffs),
        "raw_equal": len(raw_diffs) == 0,
        "relocation_count": len(relocations),
        "relocation_bytes": len(masked),
        "non_relocation_diffs": len(non_reloc_diffs),
        "relocation_qualified": len(non_reloc_diffs) == 0,
    }


def _spec_fn_name(spec: dict) -> str:
    k = spec["kind"]
    if k == "field_86_val_first":
        return "field_86_val_first"
    if k == "field_86_ser_first":
        return "field_86_ser_first"
    if k == "field_92_val_first":
        return "f92_" + spec["field_name"]
    if k == "field_96_ser_first":
        return "f96_" + spec["field_name"]
    raise ValueError("Unknown kind: %s" % k)


def run_negative_controls(records: list[dict], bodies: bytes, tdata: bytes, text_va: int, text_off: int) -> int:
    passed = 0
    r0 = records[0]
    src0 = bodies[r0["source_offset"] : r0["source_offset"] + r0["bytes"]]
    tgt0 = extract_target(tdata, text_va, text_off, r0["start"], r0["end"])

    # 1. non_reloc_1byte_flip
    mut = bytearray(src0)
    mut[0] ^= 0x01
    if compare_window(bytes(mut), tgt0, r0["relocations"])["relocation_qualified"]:
        raise RuntimeError("Negative control 1 failed")
    passed += 1

    # 2. target_va_shift_plus1
    if compare_window(src0, extract_target(tdata, text_va, text_off, r0["start"] + 1, r0["end"] + 1), r0["relocations"])["relocation_qualified"]:
        raise RuntimeError("Negative control 2 failed")
    passed += 1

    # 3. target_va_shift_minus1
    if compare_window(src0, extract_target(tdata, text_va, text_off, r0["start"] - 1, r0["end"] - 1), r0["relocations"])["relocation_qualified"]:
        raise RuntimeError("Negative control 3 failed")
    passed += 1

    # 4. dropped_reloc on first 92B/96B record
    r92 = next(r for r in records if r["bytes"] == 92)
    src92 = bodies[r92["source_offset"] : r92["source_offset"] + r92["bytes"]]
    tgt92 = extract_target(tdata, text_va, text_off, r92["start"], r92["end"])
    if compare_window(src92, tgt92, r92["relocations"][1:])["relocation_qualified"]:
        raise RuntimeError("Negative control 4 failed")
    passed += 1

    # 5. dropped_reloc on first 86B record
    r86 = next(r for r in records if r["bytes"] == 86)
    src86 = bodies[r86["source_offset"] : r86["source_offset"] + r86["bytes"]]
    tgt86 = extract_target(tdata, text_va, text_off, r86["start"], r86["end"])
    if compare_window(src86, tgt86, r86["relocations"][:-1])["relocation_qualified"]:
        raise RuntimeError("Negative control 5 failed")
    passed += 1

    # 6. out_of_bounds_relocation raises ValueError
    raised = False
    try:
        compare_window(src92, tgt92, r92["relocations"] + [{"offset": 90, "width": 4, "kind": 2, "addend": -4}])
    except ValueError:
        raised = True
    if not raised:
        raise RuntimeError("Negative control 6 failed")
    passed += 1

    return passed


def write_packet() -> None:
    tdata, text_va, text_off, digest = load_target_text()
    targets = json.loads((PACKET_DIR / "targets.json").read_text(encoding="utf-8"))["targets"]
    built = build_object()

    # Deduplicate compiled bodies in bodies.bin by (fn_name) while storing exact offset per window
    bodies_buf = bytearray()
    fn_to_offset: dict[str, int] = {}
    records = []
    for spec in targets:
        fname = _spec_fn_name(spec)
        if fname not in built:
            raise RuntimeError("Missing compiled function %s" % fname)
        b = built[fname]
        src_body = b["body"]
        tgt_body = extract_target(tdata, text_va, text_off, spec["start"], spec["end"])
        cmp_res = compare_window(src_body, tgt_body, b["relocations"])
        if not cmp_res["relocation_qualified"]:
            raise RuntimeError("Unqualified match for %s (%#x): %s" % (fname, spec["start"], cmp_res))
        if fname not in fn_to_offset:
            fn_to_offset[fname] = len(bodies_buf)
            bodies_buf.extend(src_body)
        src_off = fn_to_offset[fname]
        wid = "node115-abci-i3923-w1-serfield-%x" % spec["start"]
        field_desc = ("field %r" % spec["field_name"]) if spec["field_name"] else "dynamic field"
        records.append({
            "id": wid,
            "label": "abci rmp_serde serialize_field %s (%s, %#x)" % (field_desc, spec["kind"], spec["start"]),
            "component": "abci",
            "target": "node115",
            "kind": spec["kind"],
            "field_name": spec["field_name"],
            "fn_name": fname,
            "symbol": b["symbol"],
            "start": spec["start"],
            "end": spec["end"],
            "start_hex": hex(spec["start"]),
            "end_hex": hex(spec["end"]),
            "bytes": cmp_res["bytes"],
            "source_offset": src_off,
            "source_body_sha256": _sha256(src_body),
            "target_body_sha256": _sha256(tgt_body),
            "boundary_basis": (
                "Exact node #115 .eh_frame .text FDE matched by rustc 1.95.0 "
                "(-C opt-level=3 -C overflow-checks=yes -C relocation-model=pie) clean-room rebuild"
            ),
            "raw_equal": cmp_res["raw_equal"],
            "raw_equal_bytes": cmp_res["raw_equal_bytes"],
            "relocation_count": cmp_res["relocation_count"],
            "relocation_bytes": cmp_res["relocation_bytes"],
            "non_relocation_diffs": cmp_res["non_relocation_diffs"],
            "relocation_qualified": cmp_res["relocation_qualified"],
            "relocations": [
                {"offset": r["offset"], "width": r["width"], "kind": r["kind"], "addend": r["addend"]}
                for r in b["relocations"]
            ],
        })

    bodies_bytes = bytes(bodies_buf)
    (PACKET_DIR / "bodies.bin").write_bytes(bodies_bytes)

    doc = {
        "schema_version": 1,
        "work_item": "RE-009-i3923-abci-field-serializers-wave1",
        "issue": 3923,
        "component": "abci",
        "target_release": "115",
        "target_path": TARGET_REL,
        "target_sha256": digest,
        "toolchain": {
            "rustc": "rustc 1.95.0 (59807616e 2026-04-14)",
            "flags": "--edition=2021 --crate-type=rlib -C opt-level=3 -C overflow-checks=yes -C relocation-model=pie",
        },
        "bodies_sha256": _sha256(bodies_bytes),
        "summary": {
            "windows": len(records),
            "unique_compiled_templates": len(fn_to_offset),
            "bytes": sum(r["bytes"] for r in records),
            "raw_equal_bytes": sum(r["raw_equal_bytes"] for r in records),
            "relocation_count": sum(r["relocation_count"] for r in records),
            "relocation_bytes": sum(r["relocation_bytes"] for r in records),
            "relocation_qualified_windows": sum(1 for r in records if r["relocation_qualified"]),
            "non_relocation_diffs": sum(r["non_relocation_diffs"] for r in records),
        },
        "records": records,
    }
    (PACKET_DIR / "records.json").write_text(json.dumps(doc, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    print("Wrote bodies.bin (%d B, %d templates) and records.json (%d FDEs, %d B)" % (
        len(bodies_bytes), len(fn_to_offset), len(records), doc["summary"]["bytes"]
    ))


def self_test(rebuild: bool) -> None:
    tdata, text_va, text_off, digest = load_target_text()
    doc = json.loads((PACKET_DIR / "records.json").read_text(encoding="utf-8"))
    bodies = (PACKET_DIR / "bodies.bin").read_bytes()
    if doc["target_sha256"] != digest:
        raise ValueError("target_sha256 mismatch")
    if doc["bodies_sha256"] != _sha256(bodies):
        raise ValueError("bodies.bin SHA-256 mismatch")
    rebuilt = build_object() if rebuild else None

    records = doc["records"]
    tot_b = 0
    tot_raw = 0
    tot_nr = 0
    for r in records:
        src = bodies[r["source_offset"] : r["source_offset"] + r["bytes"]]
        if _sha256(src) != r["source_body_sha256"]:
            raise ValueError("source_body_sha256 mismatch for %s" % r["id"])
        tgt = extract_target(tdata, text_va, text_off, r["start"], r["end"])
        if _sha256(tgt) != r["target_body_sha256"]:
            raise ValueError("target_body_sha256 mismatch for %s" % r["id"])
        cmp_res = compare_window(src, tgt, r["relocations"])
        if not cmp_res["relocation_qualified"]:
            raise ValueError("Window %s failed relocation_qualified" % r["id"])
        if rebuilt is not None:
            rb = rebuilt[r["fn_name"]]
            if rb["body"] != src:
                raise ValueError("Live rebuild body mismatch for %s" % r["id"])
            rb_rels = [(x["offset"], x["width"], x["kind"], x["addend"]) for x in rb["relocations"]]
            rec_rels = [(x["offset"], x["width"], x["kind"], x["addend"]) for x in r["relocations"]]
            if rb_rels != rec_rels:
                raise ValueError("Live rebuild relocations mismatch for %s" % r["id"])
        tot_b += cmp_res["bytes"]
        tot_raw += cmp_res["raw_equal_bytes"]
        tot_nr += cmp_res["non_relocation_diffs"]

    neg_ok = run_negative_controls(records, bodies, tdata, text_va, text_off)
    mode = "rebuild+verify" if rebuild else "verify"
    print(
        "PASS: %d/%d abci Wave 1 field-serializer FDEs verified (%s), %d B total, raw_equal=%d B, non_reloc_diffs=%d, negative_controls=%d/6"
        % (len(records), len(records), mode, tot_b, tot_raw, tot_nr, neg_ok)
    )


def main() -> None:
    parser = argparse.ArgumentParser(description="Verify RE-009-i3923-abci-field-serializers-wave1")
    parser.add_argument("--write", action="store_true")
    parser.add_argument("--self-test", action="store_true")
    parser.add_argument("--rebuild", action="store_true")
    args = parser.parse_args()
    if args.write:
        write_packet()
    if args.self_test or not args.write:
        self_test(rebuild=args.rebuild)


if __name__ == "__main__":
    main()
