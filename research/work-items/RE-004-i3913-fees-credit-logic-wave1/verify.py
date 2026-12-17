#!/usr/bin/env python3
"""Build, verify, and self-test RE-004-i3913-fees-credit-logic-wave1 (Issue #3913, node #115).

Reconstructs two unmatched first-party `FeeTracker` business-logic FDEs from
`RE-004-node115-fees-closure/records.json` using `#![forbid(unsafe_code)]` Rust
with `rustc +1.95.0 --offline --locked`:
  - `0x3c1a250..0x3c1a3eb` (411 B): `FeeTracker::credit_fee_secondary`
  - `0x3c1a3f0..0x3c1a50b` (283 B): `FeeTracker::credit_fee_extra`
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import shutil
import struct
import subprocess
import sys
from pathlib import Path

PACKET_DIR = Path(__file__).resolve().parent
REPO_ROOT = PACKET_DIR.parents[2]
HARNESS_DIR = PACKET_DIR / "harness"
BINARY_PATH = REPO_ROOT / "artifacts" / "node" / "115" / "hl-node"
BYTE_WINDOWS_JSON = REPO_ROOT / "research" / "byte-windows.json"
COMPONENTS_JSON = REPO_ROOT / "research" / "components.json"
FDE_TSV = REPO_ROOT / "work" / "index" / "node-115-fde.tsv"

BODIES_BIN = PACKET_DIR / "bodies.bin"
RECORDS_JSON = PACKET_DIR / "records.json"

EXPECTED_BINARY_SHA256 = (
    "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
)
EXPECTED_BINARY_SIZE = 105_896_032

sys.path.insert(0, str(REPO_ROOT / "tools"))
import byte_progress  # noqa: E402
from elf_index import sections  # noqa: E402

TARGETS = [
    {
        "id": "node115-fp-i3913-fees-credit-fee-secondary-3c1a250",
        "symbol_substr": "credit_fee_secondary",
        "label": "fees FeeTracker::credit_fee_secondary (0x3c1a250)",
        "start": 0x3C1A250,
        "end": 0x3C1A3EB,
        "role": "FeeTracker_credit_fee_secondary",
    },
    {
        "id": "node115-fp-i3913-fees-credit-fee-extra-3c1a3f0",
        "symbol_substr": "credit_fee_extra",
        "label": "fees FeeTracker::credit_fee_extra (0x3c1a3f0)",
        "start": 0x3C1A3F0,
        "end": 0x3C1A50B,
        "role": "FeeTracker_credit_fee_extra",
    },
]


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def check_forbid_unsafe() -> None:
    for rs in sorted(HARNESS_DIR.rglob("*.rs")):
        text = rs.read_text(encoding="utf-8")
        if "#![forbid(unsafe_code)]" not in text:
            raise AssertionError(f"Missing #![forbid(unsafe_code)] in {rs}")


def build_object(target_dir: Path) -> Path:
    if target_dir.exists():
        shutil.rmtree(target_dir)
    target_dir.mkdir(parents=True, exist_ok=True)
    env = os.environ.copy()
    env["CARGO_TARGET_DIR"] = str(target_dir)
    cmd = [
        "cargo",
        "+1.95.0",
        "rustc",
        "--release",
        "--offline",
        "--locked",
        "--manifest-path",
        str(HARNESS_DIR / "Cargo.toml"),
        "-p",
        "fees_credit",
        "--",
        "--emit=obj",
        "-C",
        "relocation-model=pie",
    ]
    subprocess.check_call(cmd, cwd=REPO_ROOT, env=env)
    objs = sorted((target_dir / "release" / "deps").glob("fees_credit-*.o"))
    if len(objs) != 1:
        raise AssertionError(f"Expected 1 fees_credit object, found {objs}")
    return objs[0]


def extract_compiled_bodies(obj_path: Path) -> dict[str, dict]:
    obj = obj_path.read_bytes()
    osecs = sections(obj)
    out: dict[str, dict] = {}
    for spec in TARGETS:
        sub = spec["symbol_substr"]
        matches = [
            s
            for s in osecs
            if s["name"].startswith(".text.") and sub in s["name"]
        ]
        if len(matches) != 1:
            raise AssertionError(
                f"Expected 1 section matching {sub}, found {[m['name'] for m in matches]}"
            )
        sec = matches[0]
        body = obj[sec["offset"] : sec["offset"] + sec["size"]]
        rela_name = ".rela" + sec["name"]
        rela_secs = [s for s in osecs if s["name"] == rela_name]
        rels = []
        if rela_secs:
            rs = rela_secs[0]
            for off in range(rs["offset"], rs["offset"] + rs["size"], 24):
                r_off, r_info, r_add = struct.unpack_from("<QQq", obj, off)
                rels.append(
                    {
                        "offset": r_off,
                        "size": 4,
                        "kind": r_info & 0xFFFFFFFF,
                        "addend": r_add,
                    }
                )
        rels.sort(key=lambda r: r["offset"])
        out[spec["id"]] = {
            "section": sec["name"],
            "body": body,
            "relocations": rels,
        }
    return out


def verify_fde_bounds() -> None:
    fde_map: dict[int, int] = {}
    with FDE_TSV.open("r", encoding="utf-8") as fh:
        fh.readline()
        for ln in fh:
            parts = ln.strip().split("\t")
            if len(parts) >= 2:
                fde_map[int(parts[0], 16)] = int(parts[1], 16)
    for spec in TARGETS:
        if fde_map.get(spec["start"]) != spec["end"]:
            raise AssertionError(
                f"FDE mismatch for {spec['id']}: expected 0x{spec['end']:x}, got {fde_map.get(spec['start'])}"
            )


def load_target_image() -> tuple[bytes, dict]:
    img = BINARY_PATH.read_bytes()
    if len(img) != EXPECTED_BINARY_SIZE or sha256_bytes(img) != EXPECTED_BINARY_SHA256:
        raise AssertionError("Node #115 binary size/SHA-256 mismatch")
    text = [s for s in sections(img) if s["name"] == ".text"][0]
    return img, text


def build_and_verify(
    write: bool = False,
    double_build: bool = False,
    self_test: bool = False,
    stage_check: bool = False,
    delta_out: Path | None = None,
) -> dict:
    check_forbid_unsafe()
    verify_fde_bounds()
    img, text = load_target_image()

    rustc_ver = subprocess.check_output(
        ["rustc", "+1.95.0", "--version"], text=True
    ).strip()

    if write or double_build:
        tdir_a = REPO_ROOT / "work" / "i3913" / "b3_build_a"
        obj_a = build_object(tdir_a)
        compiled = extract_compiled_bodies(obj_a)
        if double_build:
            tdir_b = REPO_ROOT / "work" / "i3913" / "b3_build_b"
            obj_b = build_object(tdir_b)
            compiled_b = extract_compiled_bodies(obj_b)
            for spec in TARGETS:
                wid = spec["id"]
                if compiled[wid]["body"] != compiled_b[wid]["body"]:
                    raise AssertionError(f"Non-deterministic body for {wid}")
                if compiled[wid]["relocations"] != compiled_b[wid]["relocations"]:
                    raise AssertionError(f"Non-deterministic relocs for {wid}")
    else:
        # Load committed bodies.bin & records.json and verify against target image
        blob = BODIES_BIN.read_bytes()
        doc = json.loads(RECORDS_JSON.read_text(encoding="utf-8"))
        compiled = {}
        for rec in doc["records"]:
            off = rec["source_offset"]
            ln = rec["size"]
            body = blob[off : off + ln]
            if sha256_bytes(body) != rec["source_body_sha256"]:
                raise AssertionError(f"Committed bodies.bin mismatch for {rec['id']}")
            compiled[rec["id"]] = {
                "section": rec["section"],
                "body": body,
                "relocations": rec["relocations"],
            }

    rel_packet = PACKET_DIR.relative_to(REPO_ROOT).as_posix()
    bodies_buf = bytearray()
    records = []
    delta_windows = []

    tot_bytes = 0
    tot_raw = 0
    tot_reloc_bytes = 0
    tot_relocs = 0

    for idx, spec in enumerate(TARGETS):
        wid = spec["id"]
        st, en = spec["start"], spec["end"]
        sz = en - st
        entry = compiled[wid]
        body = entry["body"]
        rels = entry["relocations"]
        if len(body) != sz:
            raise AssertionError(f"{wid}: compiled len {len(body)} != target {sz}")
        t_off = text["offset"] + st - text["address"]
        target_body = img[t_off : t_off + sz]
        cmp = byte_progress.compare(body, target_body, rels)
        if not cmp["relocation_qualified"] or cmp["non_relocation_difference_offsets"]:
            raise AssertionError(f"{wid} failed comparison: {cmp}")

        src_off = len(bodies_buf)
        bodies_buf.extend(body)
        body_sha = sha256_bytes(body)
        target_sha = sha256_bytes(target_body)

        records.append(
            {
                "id": wid,
                "label": spec["label"],
                "role": spec["role"],
                "section": entry["section"],
                "start": st,
                "end": en,
                "start_hex": f"0x{st:x}",
                "end_hex": f"0x{en:x}",
                "size": sz,
                "source_offset": src_off,
                "source_body_sha256": body_sha,
                "target_body_sha256": target_sha,
                "raw_equal_bytes": cmp["raw_equal_bytes"],
                "relocation_bytes": cmp["relocation_bytes"],
                "non_relocation_bytes": cmp["non_relocation_bytes"],
                "equal_non_relocation_bytes": cmp["equal_non_relocation_bytes"],
                "relocation_count": len(rels),
                "relocation_qualified": cmp["relocation_qualified"],
                "relocations": rels,
            }
        )

        delta_windows.append(
            {
                "id": wid,
                "label": spec["label"],
                "component": "fees",
                "target": "node115",
                "start": st,
                "end": en,
                "target_body_sha256": target_sha,
                "source": {
                    "path": f"{rel_packet}/bodies.bin",
                    "encoding": "binary",
                    "offset": src_off,
                    "length": sz,
                    "body_sha256": body_sha,
                },
                "source_kind": "first-party clean-room rebuild",
                "boundary_basis": "Exact node #115 .text FDE matched by rustc +1.95.0 --offline --locked first-party FeeTracker rebuild",
                "evidence": f"{rel_packet}/records.json",
                "relocations": {
                    "path": f"{rel_packet}/records.json",
                    "pointer": ["records", idx, "relocations"],
                },
            }
        )

        tot_bytes += sz
        tot_raw += cmp["raw_equal_bytes"]
        tot_reloc_bytes += cmp["relocation_bytes"]
        tot_relocs += len(rels)

    summary = {
        "packet": PACKET_DIR.name,
        "issue": 3913,
        "component": "fees",
        "target_binary": "artifacts/node/115/hl-node",
        "target_sha256": EXPECTED_BINARY_SHA256,
        "target_size": EXPECTED_BINARY_SIZE,
        "rustc_version": rustc_ver,
        "window_count": len(records),
        "total_bytes": tot_bytes,
        "raw_equal_bytes": tot_raw,
        "relocation_bytes": tot_reloc_bytes,
        "relocation_count": tot_relocs,
        "non_relocation_diffs": 0,
        "bodies_bin_sha256": sha256_bytes(bytes(bodies_buf)),
        "double_build_deterministic": bool(double_build),
    }

    doc = {"schema_version": 1, "summary": summary, "records": records}
    doc_bytes = (json.dumps(doc, indent=2) + "\n").encode("utf-8")

    if write:
        BODIES_BIN.write_bytes(bytes(bodies_buf))
        RECORDS_JSON.write_bytes(doc_bytes)
    else:
        if BODIES_BIN.read_bytes() != bytes(bodies_buf):
            raise AssertionError("Rebuilt bodies.bin differs from committed bodies.bin")
        committed_doc = json.loads(RECORDS_JSON.read_text(encoding="utf-8"))
        if committed_doc["records"] != doc["records"]:
            raise AssertionError("Rebuilt records differ from committed records.json")

    if delta_out is not None:
        delta_doc = {
            "issue": 3913,
            "packet": PACKET_DIR.name,
            "mode": "append_new",
            "evidence_sha256": {
                f"{rel_packet}/bodies.bin": sha256_bytes(bytes(bodies_buf)),
                f"{rel_packet}/records.json": sha256_bytes(doc_bytes),
            },
            "windows": delta_windows,
        }
        delta_out.parent.mkdir(parents=True, exist_ok=True)
        delta_out.write_text(json.dumps(delta_doc, indent=2) + "\n", encoding="utf-8")

    result: dict = {"summary": summary}

    if self_test:
        neg = {"bit_flip_rejected": 0, "reloc_shift_rejected": 0, "bad_kind_rejected": 0, "truncation_rejected": 0}
        for rec in records:
            body = bytes(bodies_buf[rec["source_offset"] : rec["source_offset"] + rec["size"]])
            t_off = text["offset"] + rec["start"] - text["address"]
            target_body = img[t_off : t_off + rec["size"]]
            rels = rec["relocations"]

            # 1. Non-reloc 1-bit flip must fail
            corrupt = bytearray(body)
            corrupt[0] ^= 0x01
            if not byte_progress.compare(bytes(corrupt), target_body, rels)["relocation_qualified"]:
                neg["bit_flip_rejected"] += 1

            # 2. Relocation offset +1 shift must fail
            shifted = [dict(r, offset=r["offset"] + 1) if i == 0 else r for i, r in enumerate(rels)]
            if not byte_progress.compare(body, target_body, shifted)["relocation_qualified"]:
                neg["reloc_shift_rejected"] += 1

            # 3. Invalid relocation kind must raise ValueError
            bad_kind = [dict(r, kind=999) if i == 0 else r for i, r in enumerate(rels)]
            try:
                byte_progress.compare(body, target_body, bad_kind)
            except Exception:
                neg["bad_kind_rejected"] += 1

            # 4. Truncated body must fail
            try:
                byte_progress.compare(body[:-1], target_body, rels)
            except Exception:
                neg["truncation_rejected"] += 1

        for k, v in neg.items():
            if v != len(records):
                raise AssertionError(f"Negative control {k} failed: {v}/{len(records)}")
        result["negative_controls"] = neg

    if stage_check:
        bw = json.loads(BYTE_WINDOWS_JSON.read_text(encoding="utf-8"))
        existing_ids = {w["id"] for w in bw["windows"]}
        for w in delta_windows:
            if w["id"] in existing_ids:
                raise AssertionError(f"Window id {w['id']} already exists in byte-windows.json")
            bw["windows"].append(w)
        bw.setdefault("evidence_sha256", {}).update(
            {
                f"{rel_packet}/bodies.bin": sha256_bytes(bytes(bodies_buf)),
                f"{rel_packet}/records.json": sha256_bytes(doc_bytes),
            }
        )
        tmp = REPO_ROOT / "work" / "i3913" / "validate-batch3-byte-windows.json"
        tmp.parent.mkdir(parents=True, exist_ok=True)
        tmp.write_text(json.dumps(bw) + "\n", encoding="utf-8")
        components = json.loads(COMPONENTS_JSON.read_text(encoding="utf-8"))["components"]
        cov = byte_progress.load_coverage(REPO_ROOT, tmp, components)
        fees_cov = cov["components"]["fees"]
        result["stage_check"] = {
            "fees_windows": fees_cov["windows"],
            "fees_bytes": fees_cov["bytes"],
            "fees_raw_equal_bytes": fees_cov["raw_equal_bytes"],
            "fees_relocation_bytes": fees_cov["relocation_bytes"],
        }

    return result


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--write", action="store_true")
    ap.add_argument("--double-build", action="store_true")
    ap.add_argument("--self-test", action="store_true")
    ap.add_argument("--stage-check", action="store_true")
    ap.add_argument("--delta-out", type=Path, default=None)
    args = ap.parse_args()

    out = build_and_verify(
        write=args.write,
        double_build=args.double_build,
        self_test=args.self_test,
        stage_check=args.stage_check,
        delta_out=args.delta_out,
    )
    print(json.dumps(out, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
