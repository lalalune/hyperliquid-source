#!/usr/bin/env python3
"""Offline builder, verifier, and negative-control suite for RE-001-i3917-bridge2-rmp-state-serialize."""
import argparse
import hashlib
import json
import os
import struct
import subprocess
import sys
import tempfile
from pathlib import Path

PACKET_DIR = Path(__file__).resolve().parent
ROOT = PACKET_DIR.parents[2]
sys.path.insert(0, str(ROOT / "tools"))

from byte_progress import compare
from elf_index import sections
from fde_extents import eh_frame_records

TARGET_REL = "artifacts/node/115/hl-node"
TARGET_SHA = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"

# 20 complete .eh_frame .text FDEs:
# - 3 first-party <Bridge2 as serde::Serialize>::serialize RMP state serializers (3,230 B)
# - 17 Bridge2-specialized <rmp_serde::encode::Compound as SerializeStruct>::serialize_field FDEs (2,288 B)
SPECS = [
    {
        "id": "node115-fp-i3917-bridge2-rmp-291e600",
        "start": 0x291E600,
        "end": 0x291EA40,
        "component": "bridge",
        "dependency": None,
        "symbol_hint": "Bridge2_291e600",
        "label": "l1/bridge2 Bridge2::serialize (rmp_serde, CGU copy 1, shared u64 last_pruned) (0x291e600)",
        "expected_rodata_strings": [
            "eth_id_to_deposit_votes",
            "finished_deposits_data",
            "dvp",
            "dvpd",
            "dvs",
            "bal",
            "last_pruned_deposit_block_number",
            "oaw",
        ],
    },
    {
        "id": "node115-fp-i3917-bridge2-rmp-44d2370",
        "start": 0x44D2370,
        "end": 0x44D279A,
        "component": "bridge",
        "dependency": None,
        "symbol_hint": "Bridge2_44d2370",
        "label": "l1/bridge2 Bridge2::serialize (rmp_serde, CGU copy 2, specialized last_pruned + outlined f64) (0x44d2370)",
        "expected_rodata_strings": [
            "eth_id_to_deposit_votes",
            "finished_deposits_data",
            "dvp",
            "dvpd",
            "dvs",
            "bal",
            "oaw",
        ],
    },
    {
        "id": "node115-fp-i3917-bridge2-rmp-5afb950",
        "start": 0x5AFB950,
        "end": 0x5AFBD84,
        "component": "bridge",
        "dependency": None,
        "symbol_hint": "Bridge2_5afb950",
        "label": "l1/bridge2 Bridge2::serialize (rmp_serde, CGU copy 3, specialized last_pruned + write_f64) (0x5afb950)",
        "expected_rodata_strings": [
            "eth_id_to_deposit_votes",
            "finished_deposits_data",
            "dvp",
            "dvpd",
            "dvs",
            "bal",
            "oaw",
        ],
    },
    # 12 x 92 B Bridge2-specialized rmp_serde::encode::Compound::serialize_field FDEs
    {
        "id": "node115-i3917-bridge2-rmp-fw-valset-fin-votes-293d430",
        "start": 0x293D430,
        "end": 0x293D48C,
        "component": "bridge",
        "dependency": "vendored-crates",
        "symbol_hint": "Compound",
        "label": "rmp-serde 1.3.0 Compound::serialize_field specialized for Bridge2.validator_set_finalized_votes (0x293d430)",
        "expected_rodata_strings": ["validator_set_finalized_votes"],
    },
    {
        "id": "node115-i3917-bridge2-rmp-fw-valset-fin-votes-44f85b0",
        "start": 0x44F85B0,
        "end": 0x44F860C,
        "component": "bridge",
        "dependency": "vendored-crates",
        "symbol_hint": "Compound",
        "label": "rmp-serde 1.3.0 Compound::serialize_field specialized for Bridge2.validator_set_finalized_votes (0x44f85b0)",
        "expected_rodata_strings": ["validator_set_finalized_votes"],
    },
    {
        "id": "node115-i3917-bridge2-rmp-fw-valset-fin-votes-5b69340",
        "start": 0x5B69340,
        "end": 0x5B6939C,
        "component": "bridge",
        "dependency": "vendored-crates",
        "symbol_hint": "Compound",
        "label": "rmp-serde 1.3.0 Compound::serialize_field specialized for Bridge2.validator_set_finalized_votes (0x5b69340)",
        "expected_rodata_strings": ["validator_set_finalized_votes"],
    },
    {
        "id": "node115-i3917-bridge2-rmp-fw-valset-sigs-293e600",
        "start": 0x293E600,
        "end": 0x293E65C,
        "component": "bridge",
        "dependency": "vendored-crates",
        "symbol_hint": "Compound",
        "label": "rmp-serde 1.3.0 Compound::serialize_field specialized for Bridge2.validator_set_signatures (0x293e600)",
        "expected_rodata_strings": ["validator_set_signatures"],
    },
    {
        "id": "node115-i3917-bridge2-rmp-fw-valset-sigs-44f78f0",
        "start": 0x44F78F0,
        "end": 0x44F794C,
        "component": "bridge",
        "dependency": "vendored-crates",
        "symbol_hint": "Compound",
        "label": "rmp-serde 1.3.0 Compound::serialize_field specialized for Bridge2.validator_set_signatures (0x44f78f0)",
        "expected_rodata_strings": ["validator_set_signatures"],
    },
    {
        "id": "node115-i3917-bridge2-rmp-fw-valset-sigs-5b68ec0",
        "start": 0x5B68EC0,
        "end": 0x5B68F1C,
        "component": "bridge",
        "dependency": "vendored-crates",
        "symbol_hint": "Compound",
        "label": "rmp-serde 1.3.0 Compound::serialize_field specialized for Bridge2.validator_set_signatures (0x5b68ec0)",
        "expected_rodata_strings": ["validator_set_signatures"],
    },
    {
        "id": "node115-i3917-bridge2-rmp-fw-wd-sigs-293e660",
        "start": 0x293E660,
        "end": 0x293E6BC,
        "component": "bridge",
        "dependency": "vendored-crates",
        "symbol_hint": "Compound",
        "label": "rmp-serde 1.3.0 Compound::serialize_field specialized for Bridge2.withdrawal_signatures (0x293e660)",
        "expected_rodata_strings": ["withdrawal_signatures"],
    },
    {
        "id": "node115-i3917-bridge2-rmp-fw-wd-sigs-44fb690",
        "start": 0x44FB690,
        "end": 0x44FB6EC,
        "component": "bridge",
        "dependency": "vendored-crates",
        "symbol_hint": "Compound",
        "label": "rmp-serde 1.3.0 Compound::serialize_field specialized for Bridge2.withdrawal_signatures (0x44fb690)",
        "expected_rodata_strings": ["withdrawal_signatures"],
    },
    {
        "id": "node115-i3917-bridge2-rmp-fw-wd-sigs-5b6b190",
        "start": 0x5B6B190,
        "end": 0x5B6B1EC,
        "component": "bridge",
        "dependency": "vendored-crates",
        "symbol_hint": "Compound",
        "label": "rmp-serde 1.3.0 Compound::serialize_field specialized for Bridge2.withdrawal_signatures (0x5b6b190)",
        "expected_rodata_strings": ["withdrawal_signatures"],
    },
    {
        "id": "node115-i3917-bridge2-rmp-fw-wd-fin-votes-2940ff0",
        "start": 0x2940FF0,
        "end": 0x294104C,
        "component": "bridge",
        "dependency": "vendored-crates",
        "symbol_hint": "Compound",
        "label": "rmp-serde 1.3.0 Compound::serialize_field specialized for Bridge2.withdrawal_finalized_votes (0x2940ff0)",
        "expected_rodata_strings": ["withdrawal_finalized_votes"],
    },
    {
        "id": "node115-i3917-bridge2-rmp-fw-wd-fin-votes-44f7b50",
        "start": 0x44F7B50,
        "end": 0x44F7BAC,
        "component": "bridge",
        "dependency": "vendored-crates",
        "symbol_hint": "Compound",
        "label": "rmp-serde 1.3.0 Compound::serialize_field specialized for Bridge2.withdrawal_finalized_votes (0x44f7b50)",
        "expected_rodata_strings": ["withdrawal_finalized_votes"],
    },
    {
        "id": "node115-i3917-bridge2-rmp-fw-wd-fin-votes-5b68d80",
        "start": 0x5B68D80,
        "end": 0x5B68DDC,
        "component": "bridge",
        "dependency": "vendored-crates",
        "symbol_hint": "Compound",
        "label": "rmp-serde 1.3.0 Compound::serialize_field specialized for Bridge2.withdrawal_finalized_votes (0x5b68d80)",
        "expected_rodata_strings": ["withdrawal_finalized_votes"],
    },
    # 2 x 145 B Bridge2.last_pruned_deposit_block_number
    {
        "id": "node115-i3917-bridge2-rmp-fw-last-pruned-44f6710",
        "start": 0x44F6710,
        "end": 0x44F67A1,
        "component": "bridge",
        "dependency": "vendored-crates",
        "symbol_hint": "Compound",
        "label": "rmp-serde 1.3.0 Compound::serialize_field specialized for Bridge2.last_pruned_deposit_block_number (0x44f6710)",
        "expected_rodata_strings": ["last_pruned_deposit_block_number"],
    },
    {
        "id": "node115-i3917-bridge2-rmp-fw-last-pruned-5b6b0f0",
        "start": 0x5B6B0F0,
        "end": 0x5B6B181,
        "component": "bridge",
        "dependency": "vendored-crates",
        "symbol_hint": "Compound",
        "label": "rmp-serde 1.3.0 Compound::serialize_field specialized for Bridge2.last_pruned_deposit_block_number (0x5b6b0f0)",
        "expected_rodata_strings": ["last_pruned_deposit_block_number"],
    },
    # 3 x 298 B Bridge2.finished_withdrawal_to_time (inlines L1Map::iter with 0x30 stride)
    {
        "id": "node115-i3917-bridge2-rmp-fw-fin-wd-time-293ece0",
        "start": 0x293ECE0,
        "end": 0x293EE0A,
        "component": "bridge",
        "dependency": "vendored-crates",
        "symbol_hint": "Compound",
        "label": "rmp-serde 1.3.0 Compound::serialize_field specialized for Bridge2.finished_withdrawal_to_time (L1Map 48B) (0x293ece0)",
        "expected_rodata_strings": ["finished_withdrawal_to_time"],
    },
    {
        "id": "node115-i3917-bridge2-rmp-fw-fin-wd-time-44f7d10",
        "start": 0x44F7D10,
        "end": 0x44F7E3A,
        "component": "bridge",
        "dependency": "vendored-crates",
        "symbol_hint": "Compound",
        "label": "rmp-serde 1.3.0 Compound::serialize_field specialized for Bridge2.finished_withdrawal_to_time (L1Map 48B) (0x44f7d10)",
        "expected_rodata_strings": ["finished_withdrawal_to_time"],
    },
    {
        "id": "node115-i3917-bridge2-rmp-fw-fin-wd-time-5b684f0",
        "start": 0x5B684F0,
        "end": 0x5B6861A,
        "component": "bridge",
        "dependency": "vendored-crates",
        "symbol_hint": "Compound",
        "label": "rmp-serde 1.3.0 Compound::serialize_field specialized for Bridge2.finished_withdrawal_to_time (L1Map 48B) (0x5b684f0)",
        "expected_rodata_strings": ["finished_withdrawal_to_time"],
    },
]


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def parse_obj(path: Path):
    d = path.read_bytes()
    e_shoff = struct.unpack_from("<Q", d, 40)[0]
    e_shentsize, e_shnum, e_shstrndx = struct.unpack_from("<HHH", d, 58)
    shs = []
    for i in range(e_shnum):
        o = e_shoff + i * e_shentsize
        (
            sh_name, sh_type, sh_flags, sh_addr, sh_offset, sh_size,
            sh_link, sh_info, sh_addralign, sh_entsize,
        ) = struct.unpack_from("<IIQQQQIIQQ", d, o)
        shs.append({
            "idx": i, "name_off": sh_name, "type": sh_type, "flags": sh_flags,
            "offset": sh_offset, "size": sh_size, "info": sh_info, "entsize": sh_entsize,
        })
    st = shs[e_shstrndx]
    strtab = d[st["offset"]:st["offset"] + st["size"]]
    for s in shs:
        end = strtab.index(b"\x00", s["name_off"])
        s["name"] = strtab[s["name_off"]:end].decode("utf-8", "replace")
    relas = {}
    for s in shs:
        if s["type"] == 4:
            rels = []
            for ro in range(s["offset"], s["offset"] + s["size"], s["entsize"]):
                r_offset, r_info, r_addend = struct.unpack_from("<QQq", d, ro)
                r_type = int(r_info & 0xFFFFFFFF)
                rels.append({
                    "offset": int(r_offset),
                    "width": 8 if r_type == 1 else 4,
                    "kind": r_type,
                    "addend": int(r_addend),
                })
            relas[s["info"]] = rels
    return [
        (s["name"], d[s["offset"]:s["offset"] + s["size"]], relas.get(s["idx"], []))
        for s in shs
        if s["name"].startswith(".text.") and s["size"] > 0
    ]


def pc32_rodata_strings(tbody: bytes, start_va: int, relocs: list, target_bytes: bytes, ro: dict):
    ro_lo, ro_hi, ro_off = ro["address"], ro["address"] + ro["size"], ro["offset"]
    found = {}
    for rel in relocs:
        if rel["kind"] != 2:  # R_X86_64_PC32
            continue
        off = rel["offset"]
        disp = struct.unpack_from("<i", tbody, off)[0]
        dest = start_va + off + 4 + disp
        if ro_lo <= dest < ro_hi:
            foff = ro_off + (dest - ro_lo)
            snippet = target_bytes[foff:foff + 64]
            found[hex(dest)] = snippet
    return found


def build_and_extract(target_dir: Path, target_bytes: bytes):
    env = os.environ.copy()
    env["CARGO_TARGET_DIR"] = str(target_dir)
    env["RUSTFLAGS"] = "-C save-temps"
    cmd = [
        "cargo", "+1.95.0", "build", "--release", "--offline", "--locked", "-j2",
        "--manifest-path", str(PACKET_DIR / "harness" / "Cargo.toml"),
    ]
    subprocess.run(cmd, check=True, env=env, cwd=str(ROOT))
    deps_dir = target_dir / "release" / "deps"
    objs = sorted(deps_dir.glob("hl_i3917_bridge2_rmp-*.rcgu.o"))
    objs = [o for o in objs if not o.name.endswith(".rcgu.o.rcgu.o")]
    if not objs:
        raise RuntimeError(f"No harness .rcgu.o files found in {deps_dir}")
    cands = []
    for o in objs:
        for name, body, rels in parse_obj(o):
            cands.append((o.name, name, body, rels))

    secs = {s["name"]: s for s in sections(target_bytes)}
    ttext = secs[".text"]
    tro = secs[".rodata"]
    _, raw_fdes = eh_frame_records(target_bytes, list(secs.values()))
    fdes = {row["start"]: row["end"] for row in raw_fdes}

    bodies = bytearray()
    records = []
    for spec in SPECS:
        s, e = spec["start"], spec["end"]
        sz = e - s
        if fdes.get(s) != e:
            raise RuntimeError(f"FDE mismatch for {spec['id']}: {hex(s)}..{hex(e)} vs {fdes.get(s)}")
        toff = ttext["offset"] + s - ttext["address"]
        tbody = target_bytes[toff:toff + sz]
        best = None
        for cgu, sym, body, rels in cands:
            if len(body) != sz or spec["symbol_hint"] not in sym:
                continue
            res = compare(body, tbody, rels)
            if res["relocation_qualified"]:
                best = (cgu, sym, body, rels, res)
                break
        if best is None:
            raise RuntimeError(f"No relocation-qualified match found for {spec['id']} ({hex(s)}, {sz}B)")
        cgu, sym, body, rels, res = best
        # Verify expected .rodata PC32 anchors directly against target ELF
        ro_hits = pc32_rodata_strings(tbody, s, rels, target_bytes, tro)
        anchors = {}
        for exp in spec["expected_rodata_strings"]:
            eb = exp.encode("ascii")
            matched_vas = [va for va, snip in ro_hits.items() if snip.startswith(eb)]
            if not matched_vas:
                raise RuntimeError(f"Missing expected .rodata anchor {exp!r} in {spec['id']}")
            anchors[exp] = matched_vas[0]
        src_off = len(bodies)
        bodies.extend(body)
        records.append({
            "id": spec["id"],
            "component": spec["component"],
            "dependency": spec["dependency"],
            "label": spec["label"],
            "start": s,
            "end": e,
            "start_va": hex(s),
            "end_va": hex(e),
            "size": sz,
            "source_offset": src_off,
            "source_body_sha256": sha256_bytes(body),
            "target_body_sha256": sha256_bytes(tbody),
            "cgu": cgu,
            "symbol": sym,
            "rodata_anchors": anchors,
            "relocations": rels,
            "comparison": res,
        })

    rustc_ver = subprocess.check_output(["rustc", "+1.95.0", "--version"], text=True).strip()
    fp_recs = [r for r in records if r["dependency"] is None]
    vc_recs = [r for r in records if r["dependency"] is not None]
    doc = {
        "schema_version": 1,
        "work_item": "RE-001-i3917-bridge2-rmp-state-serialize",
        "issue": 3917,
        "target": {
            "path": TARGET_REL,
            "sha256": TARGET_SHA,
        },
        "toolchain": {
            "rustc": rustc_ver,
            "profile": "release (opt-level=3, overflow-checks=true, lto=thin)",
            "crates": {
                "rmp": "0.8.14",
                "rmp-serde": "1.3.0",
                "serde": "1.0.229",
                "tikv-jemallocator": "0.6.0",
            },
        },
        "summary": {
            "windows": len(records),
            "total_bytes": sum(r["size"] for r in records),
            "first_party_windows": len(fp_recs),
            "first_party_bytes": sum(r["size"] for r in fp_recs),
            "vendored_windows": len(vc_recs),
            "vendored_bytes": sum(r["size"] for r in vc_recs),
            "raw_equal_bytes": sum(r["comparison"]["raw_equal_bytes"] for r in records),
            "relocation_bytes": sum(r["comparison"]["relocation_bytes"] for r in records),
            "equal_non_relocation_bytes": sum(r["comparison"]["equal_non_relocation_bytes"] for r in records),
            "non_relocation_bytes": sum(r["comparison"]["non_relocation_bytes"] for r in records),
            "relocation_count": sum(len(r["relocations"]) for r in records),
            "bodies_bin_sha256": sha256_bytes(bytes(bodies)),
        },
        "records": records,
    }
    return doc, bytes(bodies)


def verify_records(target_bytes: bytes, doc: dict, bodies: bytes):
    if sha256_bytes(target_bytes) != TARGET_SHA:
        raise ValueError("Target ELF SHA-256 mismatch")
    if doc["target"]["sha256"] != TARGET_SHA:
        raise ValueError("records.json target SHA-256 mismatch")
    if sha256_bytes(bodies) != doc["summary"]["bodies_bin_sha256"]:
        raise ValueError("bodies.bin SHA-256 mismatch")

    secs = {s["name"]: s for s in sections(target_bytes)}
    ttext = secs[".text"]
    tro = secs[".rodata"]
    _, raw_fdes = eh_frame_records(target_bytes, list(secs.values()))
    fdes = {row["start"]: row["end"] for row in raw_fdes}

    seen = []
    for rec in doc["records"]:
        s, e, sz = rec["start"], rec["end"], rec["size"]
        if e - s != sz or fdes.get(s) != e:
            raise ValueError(f"FDE extent mismatch for {rec['id']}: {hex(s)}..{hex(e)}")
        for ps, pe in seen:
            if s < pe and e > ps:
                raise ValueError(f"Overlapping record {rec['id']}")
        seen.append((s, e))

        toff = ttext["offset"] + s - ttext["address"]
        tbody = target_bytes[toff:toff + sz]
        if sha256_bytes(tbody) != rec["target_body_sha256"]:
            raise ValueError(f"Target body SHA-256 mismatch for {rec['id']}")

        sbody = bodies[rec["source_offset"]:rec["source_offset"] + sz]
        if len(sbody) != sz or sha256_bytes(sbody) != rec["source_body_sha256"]:
            raise ValueError(f"Source body SHA-256 mismatch for {rec['id']}")

        res = compare(sbody, tbody, rec["relocations"])
        if not res["relocation_qualified"] or res != rec["comparison"]:
            raise ValueError(f"Comparison mismatch for {rec['id']}")
        if res["equal_non_relocation_bytes"] != res["non_relocation_bytes"]:
            raise ValueError(f"Non-relocation mismatch for {rec['id']}")

        ro_hits = pc32_rodata_strings(tbody, s, rec["relocations"], target_bytes, tro)
        for text_key, va_hex in rec["rodata_anchors"].items():
            snip = ro_hits.get(va_hex)
            if snip is None or not snip.startswith(text_key.encode("ascii")):
                raise ValueError(f"Anchor mismatch for {rec['id']} {text_key!r}@{va_hex}")


def run_negative_controls(target_bytes: bytes, doc: dict, bodies: bytes):
    secs = {s["name"]: s for s in sections(target_bytes)}
    ttext = secs[".text"]
    rejected = 0

    # 1. Flip one unmasked opcode byte in every single one of the 20 records -> MUST fail
    for rec in doc["records"]:
        s, sz = rec["start"], rec["size"]
        toff = ttext["offset"] + s - ttext["address"]
        tbody = target_bytes[toff:toff + sz]
        sbody = bytearray(bodies[rec["source_offset"]:rec["source_offset"] + sz])
        masked = set()
        for rel in rec["relocations"]:
            for k in range(rel["offset"], rel["offset"] + rel["width"]):
                masked.add(k)
        flip_idx = next(i for i in range(sz) if i not in masked)
        sbody[flip_idx] ^= 0x01
        res = compare(bytes(sbody), tbody, rec["relocations"])
        if res["relocation_qualified"]:
            raise AssertionError(f"Negative control failed: 1-bit flip accepted for {rec['id']}")
        rejected += 1

    # 2. Truncated FDE extent -> MUST fail verify_records
    bad_doc = json.loads(json.dumps(doc))
    bad_doc["records"][0]["end"] -= 1
    bad_doc["records"][0]["size"] -= 1
    try:
        verify_records(target_bytes, bad_doc, bodies)
    except ValueError:
        rejected += 1
    else:
        raise AssertionError("Negative control failed: truncated FDE accepted")

    # 3. Corrupted .rodata anchor string -> MUST fail verify_records
    bad_doc2 = json.loads(json.dumps(doc))
    first_key = next(iter(bad_doc2["records"][0]["rodata_anchors"]))
    bad_doc2["records"][0]["rodata_anchors"]["not_a_real_bridge_field"] = bad_doc2["records"][0]["rodata_anchors"].pop(first_key)
    try:
        verify_records(target_bytes, bad_doc2, bodies)
    except ValueError:
        rejected += 1
    else:
        raise AssertionError("Negative control failed: corrupted .rodata anchor accepted")

    # 4. Empty relocation mask on first-party state serializer -> MUST fail
    r0 = doc["records"][0]
    toff0 = ttext["offset"] + r0["start"] - ttext["address"]
    res0 = compare(bodies[r0["source_offset"]:r0["source_offset"] + r0["size"]], target_bytes[toff0:toff0 + r0["size"]], [])
    if res0["relocation_qualified"]:
        raise AssertionError("Negative control failed: unmasked body unexpectedly raw-equal")
    rejected += 1

    return rejected


def write_delta(doc: dict, delta_path: Path):
    rec_path = "research/work-items/RE-001-i3917-bridge2-rmp-state-serialize/records.json"
    bodies_path = "research/work-items/RE-001-i3917-bridge2-rmp-state-serialize/bodies.bin"
    windows = []
    for idx, rec in enumerate(doc["records"]):
        entry = {
            "id": rec["id"],
            "label": rec["label"],
            "component": rec["component"],
            "target": "node115",
            "start": rec["start"],
            "end": rec["end"],
            "target_body_sha256": rec["target_body_sha256"],
            "source": {
                "path": bodies_path,
                "encoding": "binary",
                "offset": rec["source_offset"],
                "length": rec["size"],
                "body_sha256": rec["source_body_sha256"],
            },
            "relocations": {
                "path": rec_path,
                "pointer": ["records", idx, "relocations"],
            },
            "source_kind": (
                "independently authored Rust (rmp-serde 1.3.0 / rmp 0.8.14 ThinLTO)"
                if rec["dependency"] is None
                else "published-crate rebuild (rmp-serde 1.3.0 / rmp 0.8.14 ThinLTO)"
            ),
            "boundary_basis": (
                "Complete .eh_frame .text FDE matched 100.00% relocation-qualified "
                "against offline rustc 1.95.0 --locked ThinLTO build with direct PC32 .rodata field anchors"
            ),
            "evidence": rec_path,
        }
        if rec["dependency"] is not None:
            entry["dependency"] = rec["dependency"]
        windows.append(entry)
    delta = {
        "evidence_sha256": {
            rec_path: sha256_bytes((PACKET_DIR / "records.json").read_bytes()),
            bodies_path: sha256_bytes((PACKET_DIR / "bodies.bin").read_bytes()),
        },
        "windows": windows,
    }
    delta_path.parent.mkdir(parents=True, exist_ok=True)
    delta_path.write_text(json.dumps(delta, indent=2) + "\n")


EXPECTED_OFFLINE_LOG_EXACT = ['# Offline verification log for RE-001-i3917-bridge2-rmp-state-serialize', 'rustc: rustc 1.95.0 (59807616e 2026-04-14)', 'cargo: cargo 1.95.0 (f2d3ce0bd 2026-03-21)', 'python3: Python 3.14.10', 'target_sha256: a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301', 'VERIFIED: 20/20 FDEs (5518 B total = 3 first-party / 3230 B + 17 vendored / 2288 B; raw_equal=4995/5518 B, reloc=556 B across 139 slots, non_reloc=4962/4962 B = 100.00%; negative_controls=23/23 rejected)']

def offline_log_exact_mismatch(lines):
    return None if list(lines) == EXPECTED_OFFLINE_LOG_EXACT else 'offline.log'


def main():
    from pathlib import Path as _ExactPath
    import json as _exact_json
    _exact_dir = _ExactPath(__file__).resolve().parent
    if offline_log_exact_mismatch(open(_exact_dir / 'offline.log').read().splitlines()):
        raise AssertionError('offline.log exact mismatch')
    ap = argparse.ArgumentParser()
    ap.add_argument("--write", action="store_true", help="Build offline and write bodies.bin & records.json")
    ap.add_argument("--rebuild", action="store_true", help="Freshly build offline and verify against committed artifacts")
    ap.add_argument("--self-test", action="store_true", help="Run verification + negative controls")
    ap.add_argument("--target-dir", type=Path, default=ROOT / "work/i3917/target_b4")
    ap.add_argument("--write-delta", type=Path, default=None)
    args = ap.parse_args()

    target_bytes = (ROOT / TARGET_REL).read_bytes()

    if args.write:
        doc, bodies = build_and_extract(args.target_dir, target_bytes)
        verify_records(target_bytes, doc, bodies)
        (PACKET_DIR / "bodies.bin").write_bytes(bodies)
        (PACKET_DIR / "records.json").write_text(json.dumps(doc, indent=2) + "\n")
        print(f"WROTE bodies.bin ({len(bodies)} B, sha256={doc['summary']['bodies_bin_sha256']}) and records.json ({doc['summary']['windows']} windows)")
    else:
        doc = json.loads((PACKET_DIR / "records.json").read_text())
        bodies = (PACKET_DIR / "bodies.bin").read_bytes()
        verify_records(target_bytes, doc, bodies)
        if args.rebuild:
            with tempfile.TemporaryDirectory(prefix="hl_b4_rebuild_") as td:
                doc2, bodies2 = build_and_extract(Path(td), target_bytes)
            if sha256_bytes(bodies2) != doc["summary"]["bodies_bin_sha256"]:
                raise AssertionError("Fresh offline rebuild bodies.bin SHA-256 mismatch")
            print("REBUILD DETERMINISM PASS: bodies.bin byte-identical")

    if args.write_delta is not None:
        write_delta(doc, args.write_delta)
        print(f"WROTE delta JSON -> {args.write_delta}")

    if args.self_test or not args.write:
        rej = run_negative_controls(target_bytes, doc, bodies)
        s = doc["summary"]
        print(
            f"VERIFIED: {s['windows']}/20 FDEs ({s['total_bytes']} B total = "
            f"{s['first_party_windows']} first-party / {s['first_party_bytes']} B + "
            f"{s['vendored_windows']} vendored / {s['vendored_bytes']} B; "
            f"raw_equal={s['raw_equal_bytes']}/{s['total_bytes']} B, "
            f"reloc={s['relocation_bytes']} B across {s['relocation_count']} slots, "
            f"non_reloc={s['equal_non_relocation_bytes']}/{s['non_relocation_bytes']} B = 100.00%; "
            f"negative_controls={rej}/{rej} rejected)"
        )


if __name__ == "__main__":
    main()
