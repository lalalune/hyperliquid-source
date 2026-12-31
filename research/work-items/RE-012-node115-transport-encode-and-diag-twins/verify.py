#!/usr/bin/env python3
"""Static verifier for RE-012-node115-transport-encode-and-diag-twins (Issue #3911).

Verifies 21 first-party transport .eh_frame FDEs (+4,804 B) directly against raw
artifacts/node/115/hl-node (SHA-256 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301)
using the existing compiled Rust ThinLTO object bodies and relocation tables:

  1. 8 x 383 B (3,064 B) net_utils/src/tcp/write.rs outlined encode wrappers
     (0x5860f30, 0x5861230, 0x58613b0, 0x5861530, 0x58616b0, 0x5861830, 0x5861b30, 0x5861cb0)
     compared against RE-012-node115-transport-rejection-encode/rebuilt.hex (311/311 unmasked B,
     18 relocations; each calls a verified 534 B foundation-blocking two-pass encoder).
  2. 10 x 120 B (1,200 B) LimitedDebug 10,000-byte frame-read diagnostic formatters
     (0x5829720..0x582a2a0, surrounding registered node115-fp-frame-read-582a1a0)
     compared against RE-012-node115-frame-read/rebuilt.hex (100/100 unmasked B, 5 relocations).
  3. 1 x 198 B (0x4773ef0) ip-config-reader helper (in transport mapped inventory.tsv)
     compared against RE-012-node115-ip-config-reader/rebuilt.hex (150/150 unmasked B, 12 relocs).
  4. 1 x 198 B (0x50df4c0) rateconfig helper
     compared against RE-012-node115-ip-config-file/rebuilt.hex (150/150 unmasked B, 12 relocs).
  5. 1 x 144 B (0x2ced620) async-greeting/channel helper adjacent to 0x2ced6b0
     compared against RE-012-node115-async-greeting/rebuilt.hex (112/112 unmasked B, 8 relocs).

Runs 5 negative corruption controls (tampered target digest, tampered FDE end, flipped unmasked
byte, tampered relocation target outside ELF sections, and duplicate window check).
"""
from __future__ import annotations

import argparse
import copy
import hashlib
import importlib.util
import json
import struct
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
RECORDS_PATH = HERE / "records.json"
TARGET_REL = "artifacts/node/115/hl-node"
TARGET_SHA256 = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
OWNERSHIP_PY = ROOT / "research/work-items/RE-001-node115-fde-component-ownership/ownership.py"

SPECS = [
    {
        "group": "tcp_write_encode_383",
        "id_prefix": "node115-i3911-tcp-write-encode",
        "label_prefix": "transport net_utils/src/tcp/write.rs outlined encode wrapper",
        "source_path": "research/work-items/RE-012-node115-transport-rejection-encode/rebuilt.hex",
        "source_offset": 0,
        "length": 383,
        "reloc_path": "research/work-items/RE-012-node115-transport-rejection-encode/records.json",
        "reloc_pointer": ["object", "relocations"],
        "vas": [0x5860F30, 0x5861230, 0x58613B0, 0x5861530, 0x58616B0, 0x5861830, 0x5861B30, 0x5861CB0],
    },
    {
        "group": "frame_read_diag_120",
        "id_prefix": "node115-i3911-frame-diag",
        "label_prefix": "transport LimitedDebug 10,000-byte diagnostic formatter",
        "source_path": "research/work-items/RE-012-node115-frame-read/rebuilt.hex",
        "source_offset": 0,
        "length": 120,
        "reloc_path": "research/work-items/RE-012-node115-frame-read/records.json",
        "reloc_pointer": ["records", 0, "relocations"],
        "vas": [0x5829720, 0x58297A0, 0x58298A0, 0x58299A0, 0x5829A20, 0x5829B20, 0x5829C20, 0x582A020, 0x582A0A0, 0x582A2A0],
    },
    {
        "group": "ip_config_reader_198",
        "id_prefix": "node115-i3911-ip-config-reader",
        "label_prefix": "transport ip-config-reader helper twin",
        "source_path": "research/work-items/RE-012-node115-ip-config-reader/rebuilt.hex",
        "source_offset": 1783,
        "length": 198,
        "reloc_path": "research/work-items/RE-012-node115-ip-config-reader/records.json",
        "reloc_pointer": ["records", 3, "relocations"],
        "vas": [0x4773EF0],
    },
    {
        "group": "rateconfig_198",
        "id_prefix": "node115-i3911-rateconfig",
        "label_prefix": "transport rateconfig file helper twin",
        "source_path": "research/work-items/RE-012-node115-ip-config-file/rebuilt.hex",
        "source_offset": 115,
        "length": 198,
        "reloc_path": "research/work-items/RE-012-node115-ip-config-file/records.json",
        "reloc_pointer": ["records", 1, "relocations"],
        "vas": [0x50DF4C0],
    },
    {
        "group": "async_greeting_144",
        "id_prefix": "node115-i3911-async-greeting",
        "label_prefix": "transport async-greeting/channel helper twin",
        "source_path": "research/work-items/RE-012-node115-async-greeting/rebuilt.hex",
        "source_offset": 627,
        "length": 144,
        "reloc_path": "research/work-items/RE-012-node115-async-greeting/records.json",
        "reloc_pointer": ["records", 1, "relocations"],
        "vas": [0x2CED620],
    },
]


def _load_ownership():
    spec = importlib.util.spec_from_file_location("own_tx_twins", OWNERSHIP_PY)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def _get_ptr(obj, ptr):
    for k in ptr:
        obj = obj[k]
    return obj


def _reloc_mask(rels: list[dict]) -> set[int]:
    m: set[int] = set()
    for r in rels:
        w = r.get("size", r.get("width", 4))
        for i in range(r["offset"], r["offset"] + w):
            m.add(i)
    return m


def derive() -> dict:
    raw = (ROOT / TARGET_REL).read_bytes()
    if hashlib.sha256(raw).hexdigest() != TARGET_SHA256:
        raise ValueError("target binary sha256 mismatch")
    own = _load_ownership()
    img = own.Image(raw)
    fde_map = dict(own.load_fdes(raw))

    records = []
    for sp in SPECS:
        src_bytes = bytes.fromhex((ROOT / sp["source_path"]).read_text(encoding="utf-8").strip())[
            sp["source_offset"] : sp["source_offset"] + sp["length"]
        ]
        src_sha = hashlib.sha256(src_bytes).hexdigest()
        rels = _get_ptr(json.loads((ROOT / sp["reloc_path"]).read_text(encoding="utf-8")), sp["reloc_pointer"])
        mask = _reloc_mask(rels)
        unmasked_total = sp["length"] - len(mask)

        for va in sp["vas"]:
            end = fde_map.get(va)
            if end != va + sp["length"]:
                raise ValueError(f"FDE extent mismatch at {hex(va)}: expected {sp['length']} B, live {end}")
            tgt = raw[img.offset(va) : img.offset(va) + sp["length"]]
            unmasked_eq = sum(tgt[i] == src_bytes[i] for i in range(sp["length"]) if i not in mask)
            if unmasked_eq != unmasked_total:
                raise ValueError(f"Unmasked mismatch at {hex(va)}: {unmasked_eq}/{unmasked_total}")
            raw_eq = sum(tgt[i] == src_bytes[i] for i in range(sp["length"]))
            # Resolve every relocation target into a valid mapped ELF section
            resolved_targets = []
            for r in rels:
                off = r["offset"]
                disp = struct.unpack_from("<i", tgt, off)[0]
                dest = va + off + 4 + disp
                sec = next((k for k in img.sections if img.within(dest, k)), None)
                if sec is None:
                    raise ValueError(f"Relocation at {hex(va)}+{off} points outside mapped sections: {hex(dest)}")
                resolved_targets.append({"offset": off, "dest": hex(dest), "section": sec})
            records.append(
                {
                    "id": f"{sp['id_prefix']}-{va:x}",
                    "group": sp["group"],
                    "label": f"{sp['label_prefix']} ({hex(va)})",
                    "start": hex(va),
                    "end": hex(end),
                    "length": sp["length"],
                    "target_body_sha256": hashlib.sha256(tgt).hexdigest(),
                    "source_path": sp["source_path"],
                    "source_offset": sp["source_offset"],
                    "source_body_sha256": src_sha,
                    "reloc_path": sp["reloc_path"],
                    "reloc_pointer": sp["reloc_pointer"],
                    "relocation_count": len(rels),
                    "unmasked_bytes": unmasked_total,
                    "equal_unmasked_bytes": unmasked_eq,
                    "raw_equal_bytes": raw_eq,
                    "resolved_targets": resolved_targets,
                }
            )

    return {
        "work_item": "RE-012-node115-transport-encode-and-diag-twins",
        "component": "transport",
        "issue": 3911,
        "target_binary": {"path": TARGET_REL, "sha256": TARGET_SHA256},
        "total_fdes": len(records),
        "total_bytes": sum(r["length"] for r in records),
        "total_unmasked_bytes": sum(r["unmasked_bytes"] for r in records),
        "total_relocations": sum(r["relocation_count"] for r in records),
        "records": records,
    }


def validate(rec: dict, raw: bytes, img, fde_map: dict[int, int]) -> None:
    if rec.get("target_binary", {}).get("sha256") != TARGET_SHA256:
        raise ValueError("tampered target_binary.sha256")
    seen: set[int] = set()
    total_b = 0
    for r in rec["records"]:
        va = int(r["start"], 16)
        end = int(r["end"], 16)
        length = int(r["length"])
        if va in seen:
            raise ValueError(f"duplicate FDE {hex(va)}")
        seen.add(va)
        if fde_map.get(va) != end or (end - va) != length:
            raise ValueError(f"FDE extent mismatch at {hex(va)}")
        tgt = raw[img.offset(va) : img.offset(va) + length]
        if hashlib.sha256(tgt).hexdigest() != r["target_body_sha256"]:
            raise ValueError(f"target body sha256 mismatch at {hex(va)}")
        src_bytes = bytes.fromhex((ROOT / r["source_path"]).read_text(encoding="utf-8").strip())[
            r["source_offset"] : r["source_offset"] + length
        ]
        if hashlib.sha256(src_bytes).hexdigest() != r["source_body_sha256"]:
            raise ValueError(f"source body sha256 mismatch at {hex(va)}")
        rels = _get_ptr(json.loads((ROOT / r["reloc_path"]).read_text(encoding="utf-8")), r["reloc_pointer"])
        mask = _reloc_mask(rels)
        unmasked_total = length - len(mask)
        if r["unmasked_bytes"] != unmasked_total or r["equal_unmasked_bytes"] != unmasked_total:
            raise ValueError(f"unmasked byte count mismatch at {hex(va)}")
        for i in range(length):
            if i not in mask and tgt[i] != src_bytes[i]:
                raise ValueError(f"unmasked byte diff at {hex(va)}+{i}")
        for rt in r["resolved_targets"]:
            dest = int(rt["dest"], 16)
            if not img.within(dest, rt["section"]):
                raise ValueError(f"resolved relocation outside section at {hex(va)}+{rt['offset']}")
        total_b += length
    if len(rec["records"]) != rec["total_fdes"] or total_b != rec["total_bytes"]:
        raise ValueError("summary count/byte mismatch")


def run_self_test() -> None:
    raw = (ROOT / TARGET_REL).read_bytes()
    if hashlib.sha256(raw).hexdigest() != TARGET_SHA256:
        raise ValueError("target binary sha256 mismatch")
    own = _load_ownership()
    img = own.Image(raw)
    fde_map = dict(own.load_fdes(raw))
    rec = json.loads(RECORDS_PATH.read_text(encoding="utf-8"))

    # Positive validation
    validate(rec, raw, img, fde_map)

    # 5 negative corruption controls
    controls = []
    # 1. Tampered target SHA-256
    c1 = copy.deepcopy(rec)
    c1["target_binary"]["sha256"] = "0" * 64
    controls.append(("tampered_target_sha256", c1, raw))
    # 2. Tampered FDE end
    c2 = copy.deepcopy(rec)
    c2["records"][0]["end"] = hex(int(c2["records"][0]["end"], 16) + 1)
    controls.append(("tampered_fde_end", c2, raw))
    # 3. Flipped unmasked byte in target buffer
    va0 = int(rec["records"][0]["start"], 16)
    bad_raw = bytearray(raw)
    bad_raw[img.offset(va0)] ^= 0xFF
    c3 = copy.deepcopy(rec)
    c3["records"][0]["target_body_sha256"] = hashlib.sha256(
        bad_raw[img.offset(va0) : img.offset(va0) + rec["records"][0]["length"]]
    ).hexdigest()
    controls.append(("flipped_unmasked_byte", c3, bytes(bad_raw)))
    # 4. Relocation pointing outside mapped section
    c4 = copy.deepcopy(rec)
    c4["records"][0]["resolved_targets"][0]["dest"] = "0xdeadbeef"
    controls.append(("bad_reloc_dest", c4, raw))
    # 5. Duplicate FDE entry
    c5 = copy.deepcopy(rec)
    c5["records"].append(copy.deepcopy(c5["records"][0]))
    c5["total_fdes"] += 1
    c5["total_bytes"] += c5["records"][0]["length"]
    controls.append(("duplicate_fde", c5, raw))

    rejected = 0
    for name, r_mut, raw_mut in controls:
        try:
            validate(r_mut, raw_mut, img, fde_map)
        except ValueError:
            rejected += 1
        else:
            raise AssertionError(f"Negative control {name} was NOT rejected!")

    print(
        f"PASS: {rec['total_fdes']} transport FDEs (+{rec['total_bytes']:,} B, "
        f"{rec['total_unmasked_bytes']:,}/{rec['total_unmasked_bytes']:,} unmasked B, "
        f"{rec['total_relocations']} relocations verified), {rejected}/{len(controls)} controls rejected."
    )


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--write", action="store_true")
    ap.add_argument("--self-test", action="store_true")
    args = ap.parse_args()
    if args.write:
        rec = derive()
        RECORDS_PATH.write_text(json.dumps(rec, indent=2, sort_keys=True) + "\n", encoding="utf-8", newline="\n")
        print(f"WROTE {rec['total_fdes']} FDEs (+{rec['total_bytes']:,} B)")
    else:
        run_self_test()


if __name__ == "__main__":
    main()
