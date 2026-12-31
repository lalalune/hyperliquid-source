#!/usr/bin/env python3
"""Live ThinLTO compiled-byte verifier for RE-007-node115-stream-e2-debug-byte-matches."""

from __future__ import annotations

import argparse
import copy
import glob
import hashlib
import json
import struct
import subprocess
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
REPO = HERE.parents[2]
sys.path.insert(0, str(REPO / "tools"))
from byte_progress import load_registry
from census_evidence import owned_repeat_extents, repeats_owned_window
from node115_thinlto import RUSTC, build_objects
from packet_files import previous

SRC_PATH = HERE / "main.rs"
RECORDS_PATH = HERE / "records.json"
BIN_PATH = REPO / "artifacts" / "node" / "115" / "hl-node"
FDE_TSV_PATH = REPO / "work" / "index" / "node-115-fde.tsv"
BYTE_WINDOWS_PATH = REPO / "research" / "byte-windows.json"

TARGET_SHA256 = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
COMPILE_FLAGS = [
    "+1.95.0",
    "--edition=2021",
    "--crate-name",
    "stream_e2_dbg",
    "-C",
    "opt-level=3",
    "-C",
    "overflow-checks=yes",
    "-C",
    "lto=thin",
    "-C",
    "save-temps",
]

# (component, label, kind, start_va, end_va, rodata_anchor_text)
SPECS: list[tuple[str, str, str, int, int, str]] = [
    # risk (8 FDEs / 2,050 B)
    ("risk", "margin_table_id_fmt_44eaf00", "MarginTableId::fmt(&self)", 0x44EAF00, 0x44EB025, "MarginTableId"),
    ("risk", "raw_leverage_fmt_44e87a0", "RawLeverage::fmt(&self)", 0x44E87A0, 0x44E88C5, "RawLeverage"),
    ("risk", "raw_leverage_ref_fmt_4228bf0", "<&RawLeverage as Debug>::fmt", 0x4228BF0, 0x4228D18, "RawLeverage"),
    ("risk", "adl_requirement_ref_fmt_44db9d0", "<&AdlRequirement as Debug>::fmt", 0x44DB9D0, 0x44DBAAD, "AdlRequirement"),
    ("risk", "liquidatable_ref2_fmt_42287a0", "<&&Liquidatable as Debug>::fmt", 0x42287A0, 0x42288A0, "Liquidatable"),
    ("risk", "position_index_fmt_4305a20", "PositionIndex::fmt(&self)", 0x4305A20, 0x4305AF6, "Isolated"),
    ("risk", "position_index_ref_fmt_3c4cda0", "<&PositionIndex as Debug>::fmt", 0x3C4CDA0, 0x3C4CE79, "Isolated"),
    ("risk", "cum_funding_fmt_44e85c0", "CumFunding::fmt(&self)", 0x44E85C0, 0x44E86C4, "CumFunding"),
    # vaults (2 FDEs / 386 B)
    ("vaults", "ownership_fmt_44e5c60", "Ownership::fmt(&self)", 0x44E5C60, 0x44E5D3D, "Ownership"),
    ("vaults", "vault_user_state_ref2_fmt_44dbab0", "<&&vaults::UserState as Debug>::fmt", 0x44DBAB0, 0x44DBB55, "UserState"),
    # l1-shared (12 FDEs / 3,413 B)
    ("l1-shared", "nonce_ref_fmt_2c7c910", "<&Nonce as Debug>::fmt", 0x2C7C910, 0x2C7CA38, "Nonce"),
    ("l1-shared", "decibps_fmt_2e21fb0", "Decibps::fmt(&self)", 0x2E21FB0, 0x2E220D5, "Decibps"),
    ("l1-shared", "decibps_fmt_5960b20", "Decibps::fmt(&self)", 0x5960B20, 0x5960C45, "Decibps"),
    ("l1-shared", "decibps_ref_fmt_2c7c7e0", "<&Decibps as Debug>::fmt", 0x2C7C7E0, 0x2C7C908, "Decibps"),
    ("l1-shared", "decibps_ref_fmt_53d4ce0", "<&Decibps as Debug>::fmt", 0x53D4CE0, 0x53D4E08, "Decibps"),
    ("l1-shared", "priority_rate_fmt_2453910", "PriorityRate::fmt(&self)", 0x2453910, 0x2453A35, "PriorityRate"),
    ("l1-shared", "priority_rate_ref_fmt_241ea90", "<&PriorityRate as Debug>::fmt", 0x241EA90, 0x241EBB8, "PriorityRate"),
    ("l1-shared", "priority_rate_ref_fmt_50d8a20", "<&PriorityRate as Debug>::fmt", 0x50D8A20, 0x50D8B48, "PriorityRate"),
    ("l1-shared", "priority_rate_limit_fmt_51f5840", "PriorityRateLimit::fmt(&self)", 0x51F5840, 0x51F5965, "PriorityRateLimit"),
    ("l1-shared", "float_ref_fmt_44db400", "<&Float as Debug>::fmt", 0x44DB400, 0x44DB528, "Float"),
    ("l1-shared", "order_builder_info_ref_fmt_5940be0", "<&OrderBuilderInfo as Debug>::fmt", 0x5940BE0, 0x5940CDD, "OrderBuilderInfo"),
    ("l1-shared", "sub_builder_ref_fmt_5941770", "<&SubBuilder as Debug>::fmt", 0x5941770, 0x594184D, "SubBuilder"),
    # action-wire (11 FDEs / 2,459 B)
    ("action-wire", "twap_id_ref_fmt_5a2e210", "<&TwapId as Debug>::fmt", 0x5A2E210, 0x5A2E338, "TwapId"),
    ("action-wire", "oid_ref_fmt_5941a80", "<&Oid as Debug>::fmt", 0x5941A80, 0x5941BA8, "Oid"),
    ("action-wire", "trailing_stop_order_ref_fmt_2d47e90", "<&TrailingStopOrder as Debug>::fmt", 0x2D47E90, 0x2D47F35, "TrailingStopOrder"),
    ("action-wire", "trailing_stop_order_ref_fmt_2d47f50", "<&TrailingStopOrder as Debug>::fmt", 0x2D47F50, 0x2D47FF5, "TrailingStopOrder"),
    ("action-wire", "trailing_stop_order_ref_fmt_5a2c0b0", "<&TrailingStopOrder as Debug>::fmt", 0x5A2C0B0, 0x5A2C155, "TrailingStopOrder"),
    ("action-wire", "trailing_stop_order_ref_fmt_5a2ea20", "<&TrailingStopOrder as Debug>::fmt", 0x5A2EA20, 0x5A2EAC5, "TrailingStopOrder"),
    ("action-wire", "trigger_order_ref_fmt_5a2c190", "<&TriggerOrder as Debug>::fmt", 0x5A2C190, 0x5A2C270, "TriggerOrder"),
    ("action-wire", "trigger_order_ref_fmt_5a2ece0", "<&TriggerOrder as Debug>::fmt", 0x5A2ECE0, 0x5A2EDC0, "TriggerOrder"),
    ("action-wire", "trigger_ref_fmt_5a2e0e0", "<&Trigger as Debug>::fmt", 0x5A2E0E0, 0x5A2E1DD, "Trigger"),
    ("action-wire", "trigger_ref_fmt_5a2e630", "<&Trigger as Debug>::fmt", 0x5A2E630, 0x5A2E72D, "Trigger"),
    ("action-wire", "relationships_fmt_5aa8480", "Relationships::fmt(&self)", 0x5AA8480, 0x5AA857D, "Relationships"),
    # exchange (3 FDEs / 584 B)
    ("exchange", "exchange_user_state_ref_fmt_5941020", "<&exchange::UserState as Debug>::fmt", 0x5941020, 0x594111D, "UserState"),
    ("exchange", "exchange_user_state_ref_fmt_5941850", "<&exchange::UserState as Debug>::fmt", 0x5941850, 0x594194D, "UserState"),
    ("exchange", "exchange_kind_display_fmt_1696db0", "<ExchangeKind as Display>::fmt", 0x1696DB0, 0x1696DFE, "Exchange"),
]


def parse_elf_sections(data: bytes) -> dict[str, tuple[int, int, int]]:
    e_shoff = struct.unpack_from("<Q", data, 0x28)[0]
    e_shentsize, e_shnum, e_shstrndx = struct.unpack_from("<HHH", data, 0x3A)
    shstr_off = struct.unpack_from("<Q", data, e_shoff + e_shstrndx * e_shentsize + 24)[0]
    sections: dict[str, tuple[int, int, int]] = {}
    for i in range(e_shnum):
        off = e_shoff + i * e_shentsize
        sh_name, _t, _f, sh_addr, sh_offset, sh_size = struct.unpack_from("<IIQQQQ", data, off)
        end = data.index(b"\x00", shstr_off + sh_name)
        sections[data[shstr_off + sh_name : end].decode("ascii")] = (sh_addr, sh_offset, sh_size)
    return sections


def parse_obj_sections(obj: bytes) -> dict[str, tuple[bytes, list[int]]]:
    o_shoff = struct.unpack_from("<Q", obj, 0x28)[0]
    o_shentsize, o_shnum, o_shstrndx = struct.unpack_from("<HHH", obj, 0x3A)
    o_shstr = struct.unpack_from("<Q", obj, o_shoff + o_shstrndx * o_shentsize + 24)[0]
    o_secs = []
    for i in range(o_shnum):
        off = o_shoff + i * o_shentsize
        sh_name, sh_type, _f, _a, sh_offset, sh_size, _l, sh_info = struct.unpack_from("<IIQQQQII", obj, off)
        end = obj.index(b"\x00", o_shstr + sh_name)
        o_secs.append((i, obj[o_shstr + sh_name : end].decode("utf-8", "replace"), sh_type, sh_offset, sh_size, sh_info))

    relocs: dict[int, list[int]] = {}
    for _idx, _name, stype, soff, ssz, sinfo in o_secs:
        if stype == 4:
            offs: set[int] = set()
            for p in range(soff, soff + ssz, 24):
                r_offset, r_info, _r_addend = struct.unpack_from("<QQq", obj, p)
                width = 8 if (r_info & 0xFFFFFFFF) == 1 else 4
                for k in range(width):
                    offs.add(r_offset + k)
            relocs[sinfo] = sorted(offs)

    by_name: dict[str, tuple[bytes, list[int]]] = {}
    for idx, name, stype, soff, ssz, _sinfo in o_secs:
        if stype == 1 and name.startswith(".text."):
            by_name[name] = (obj[soff : soff + ssz], relocs.get(idx, []))
    return by_name


def load_fde_map() -> dict[int, int]:
    fdes: dict[int, int] = {}
    with FDE_TSV_PATH.open("r", encoding="utf-8") as fh:
        for line in fh:
            parts = line.strip().split("\t")
            if len(parts) >= 2 and parts[0].startswith("0x"):
                fdes[int(parts[0], 16)] = int(parts[1], 16)
    return fdes


def compile_source(src_path: Path, flags: list[str]) -> dict[str, tuple[bytes, list[int]]]:
    by_name = {}
    for obj in build_objects(src_path, flags):
        by_name.update(parse_obj_sections(obj))
    return by_name


def extract_interval(w: dict, fdes: dict[int, int]) -> tuple[int, int] | None:
    s = None
    for k in ("start", "start_va", "va_start", "fde_start", "node115_start", "va"):
        if w.get(k) is not None:
            s = w[k]
            break
    if s is None:
        return None
    si = int(s, 16) if isinstance(s, str) else int(s)
    for k in ("end", "end_va", "va_end", "fde_end", "node115_end"):
        if w.get(k) is not None:
            return (si, int(w[k], 16) if isinstance(w[k], str) else int(w[k]))
    for k in ("size", "len", "byte_len", "bytes"):
        if isinstance(w.get(k), int):
            return (si, si + int(w[k]))
    return (si, fdes[si]) if si in fdes else None


def summary_windows(packet):
    """The windows of a one-off report without a record list: RE-006 #3915 pair-a names one `window`, RE-011 #3918
    pair-a keys each window by its address, and RE-010 #3924 pair-a holds the target bytes of one of its `frames`."""
    if isinstance(packet.get("window"), dict):
        return [packet["window"]]
    keyed = {k: v for k, v in packet.items() if k.startswith("0x") and isinstance(v, dict)}
    if not keyed and isinstance(packet.get("target_hex"), str):
        digest = hashlib.sha256(bytes.fromhex(packet["target_hex"])).hexdigest()
        keyed = {k: v for k, v in packet.get("frames", {}).items() if v.get("sha256") == digest}
    return [{"start": k, "size": v.get("size", v.get("length"))} for k, v in keyed.items()]


def peer_windows(packet):
    if isinstance(packet, list):
        return packet
    windows = packet.get("windows", packet.get("records", []))
    if isinstance(windows, int):
        # The serialization and DEX unwind packets use rows. RE-012
        # summaries use records. A declared count must agree in either case.
        records = packet.get("records", packet.get("rows"))
        if records is None:
            records = summary_windows(packet)
        if not isinstance(records, list) or len(records) != windows:
            raise ValueError("peer window count disagrees with records")
        return records
    return windows.values() if isinstance(windows, dict) else windows


def moved_restore(windows):
    """RE-001-node115-function-owners/moved.py restore: the windows with the owners they had before reviewed moves."""
    sys.path.insert(0, str(REPO / "research/work-items/RE-001-node115-function-owners"))
    import moved  # noqa: E402
    return moved.restore(windows)


def before_fields(row):
    """The reviewed registration below later rows that only filled its relocation fields from #115."""
    live = row
    while row.get("evidence", "").endswith("-relocation-fields/records.json"):
        row = previous(row, live)
    return row


def same_rate_body(window, built, peer, index, report, raw, owner, registry):
    """The later PriorityRate/Decibps probe recompiled four existing bodies."""
    if peer.parent.name != "RE-001-node115-l1shared-high-rates" or not owner:
        return False
    path = str(peer.relative_to(REPO))
    pins = registry["evidence_sha256"]
    key = "node115-fp-w5-l1-shared-" + format(owner["start"], "x")
    # Owner when this packet was built: later reviewed moves are undone by moved.restore.
    if (owner["id"] != key or moved_restore([owner])[0].get("component") != "l1-shared"
            or owner.get("relocations") != {"path": path, "pointer": ["records", index, "relocations"]}
            or hashlib.sha256(raw).hexdigest() != pins.get(path)
            or report["target_sha256"] != TARGET_SHA256):
        return False
    source = owner["source"]
    body_path = peer.with_name("bodies.bin")
    if source["path"] != str(body_path.relative_to(REPO)) or source["encoding"] != "binary":
        return False
    blob = body_path.read_bytes()
    record = report["records"][index]
    size = owner["end"] - owner["start"]
    offset = source["offset"]
    body, fields = built[window["compiled_section"]]
    offsets = sorted(i for r in record["relocations"]
                     for i in range(r["offset"], r["offset"] + r["width"]))
    return (hashlib.sha256(blob).hexdigest() == pins.get(source["path"])
            and record["start"] == owner["start"] == int(window["start_va"], 16)
            and record["end"] == owner["end"] == int(window["end_va"], 16)
            and record["target_body_sha256"] == owner["target_body_sha256"] == window["target_sha256"]
            and record["source_body_sha256"] == source["body_sha256"] == hashlib.sha256(body).hexdigest()
            and record["source_offset"] == offset >= 0
            and len(body) == source.get("length", size) == size
            and blob[offset:offset + size] == body
            and offsets == fields == window["relocation_offsets"])


# These reports cite prior registrations or add unwind metadata. Each digest
# authenticates the entire report, including its original row order and CFI.
FLOAT = "RE-001-node115-l1shared-high-float-unwind"
RATES = "RE-001-node115-l1shared-high-rate-unwind"
VAULTS = "RE-001-i3925-upper-residual-census"
TABLES = "research/work-items/RE-010-i3925-vaults-debug-tables/"
CITATIONS = {
    FLOAT: ("680e6b81ed9fff8ccc9eb5c2e31a7bd7a751f90af1b00fa76f0a755373e071fc", {0: 0x44DB400}),
    RATES: ("0c4ad7de9860f603dec5c08100af0332b09a53ac9f4514a04c55421421dac188",
            {0: 0x50D8A20, 1: 0x51F5840, 2: 0x53D4CE0, 3: 0x5960B20}),
    VAULTS: ("53c3a15502005f088ff27edc3f99d96dad47dcc793a950a7749f1e6ab729e7e7",
             {41: 0x44DBAB0, 47: 0x44E5C60}),
}


def same_citation(window, built, peer, index, report, raw, owner, registry):
    packet = peer.parent.name
    if packet not in CITATIONS or peer != HERE.parent / packet / "records.json":
        return False
    pin, starts = CITATIONS[packet]
    if index not in starts or hashlib.sha256(raw).hexdigest() != pin or json.loads(raw) != report:
        return False
    row = report["records"][index]
    start, end = row["start"], row["end"]
    body, fields = built[window["compiled_section"]]
    component = "vaults" if packet == VAULTS else "l1-shared"
    key = f"node115-fp-w5-{component}-{start:x}"
    if not (report["target_sha256"] == TARGET_SHA256 and component == window["component"]
            and start == starts[index] == int(window["start_va"], 16) and end == int(window["end_va"], 16)
            and end - start == len(body) == window["size"] and fields == window["relocation_offsets"]
            and hashlib.sha256(body).hexdigest() == window["compiled_sha256"]
            and owner.get("id") == key and owner.get("target") == "node115"):
        return False
    if packet == VAULTS:
        if (row["registrations"] != [key] or row["status"] != "exact-registration"
                or row["evidence"] != "registry:" + key or row["body_sha256"] != window["target_sha256"]):
            return False
    else:
        target = bytes.fromhex(row["target_hex"])
        linked = bytes.fromhex(row["compiled_hex"])
        relocs = row["fields"] if packet == RATES else report["code_verification"]["linked_fields"]
        if (row["target_fde"]["range"] != len(body) or len(linked) != len(body)
                or hashlib.sha256(target).hexdigest() != window["target_sha256"]
                or fields != [i for r in relocs for i in range(r["offset"], r["offset"] + 4)]
                or any(a != b and i not in fields for i, (a, b) in enumerate(zip(body, linked)))):
            return False
        if packet == RATES:
            # The independent rate probe is already the registered source.
            rates = HERE.parent / "RE-001-node115-l1shared-high-rates" / "records.json"
            data = rates.read_bytes()
            return same_rate_body(window, built, rates, index, json.loads(data), data, owner, registry)
        if report["code_verification"]["source_body_sha256"] != window["compiled_sha256"]:
            return False

    # Follow each reviewed placement back to the original Wave 5 compiler body.
    steps = [("RE-001-i3914-l1-shared-relocations", 17), ("RE-001-node115-first-party-wave5-consolidation", 98)]
    if packet == VAULTS:
        n = 0 if index == 41 else 1
        steps = [("RE-001-i3925-vaults-debug-literals", n),
                 ("RE-001-i3925-vaults-remaining-relocations", n + 4),
                 ("RE-001-node115-first-party-wave5-consolidation", n + 100)]
    pins = registry["evidence_sha256"]
    if packet == VAULTS and owner.get("source", {}).get("path") == TABLES + "placed.bin":
        # RE-010-i3925-vaults-debug-tables later placed every operand of this same compiler
        # body (raw-equal) and kept the reviewed registration as prior_candidate.
        source, prior = owner["source"], owner.get("prior_candidate", {})
        saved, data = (REPO / TABLES / "records.json").read_bytes(), (REPO / TABLES / "placed.bin").read_bytes()
        if (hashlib.sha256(saved).hexdigest() != pins.get(TABLES + "records.json")
                or hashlib.sha256(data).hexdigest() != pins.get(TABLES + "placed.bin")):
            return False
        hits = [r for r in json.loads(saved)["records"] if r["start"] == start]
        placed = data[source.get("offset", -1):source.get("offset", -1) + len(body)]
        if not (len(hits) == 1 and hits[0]["end"] == end == owner["end"] and owner["start"] == start
                and hits[0]["object_sha256"] == hashlib.sha256(body).hexdigest()
                and hits[0]["target_sha256"] == window["target_sha256"] == owner["target_body_sha256"]
                and hits[0]["placed_offset"] == source["offset"] >= 0 and source.get("length") == len(body)
                and hashlib.sha256(placed).hexdigest() == source["body_sha256"] == window["target_sha256"]
                and "relocations" not in owner and prior.get("id") == key):
            return False
        owner = prior
    for i, (folder, n) in enumerate(steps):
        last = i == len(steps) - 1
        base = f"research/work-items/{folder}/"
        path = base + ("census.json" if last else "comparison.json")
        src = base + ("bodies.bin" if last else "placed.bin")
        source = owner.get("source", {})
        if (owner.get("id") != key or owner.get("component") != component or owner.get("target") != "node115"
                or owner.get("evidence") != path or source.get("path") != src or source.get("encoding") != "binary"
                or owner.get("relocations") != {"path": path, "pointer": ["records", n, "relocations"]}):
            return False
        saved, data = (REPO / path).read_bytes(), (REPO / src).read_bytes()
        if hashlib.sha256(saved).hexdigest() != pins.get(path) or hashlib.sha256(data).hexdigest() != pins.get(src):
            return False
        record = json.loads(saved)["records"][n]
        off = record["source_offset"]
        actual = data[off:off + len(body)]
        if not (record["start"] == owner["start"] == start and record["end"] == owner["end"] == end
                and owner["target_body_sha256"] == window["target_sha256"]
                and record["source_body_sha256"] == source["body_sha256"] == hashlib.sha256(actual).hexdigest()
                and off == source["offset"] >= 0 and source.get("length", len(body)) == len(body)):
            return False
        if last:
            return (record["source_packet"] == HERE.name and record["label"] == window["label"]
                    and record["target_body_sha256"] == window["target_sha256"] and actual == body
                    and fields == [j for r in record["relocations"] for j in range(r["offset"], r["offset"] + r["width"])])
        owner = owner.get("prior_candidate", {})
    return False


def same_table_placement(window, built, peer, index, report, raw, owner, registry):
    """A cited vaults window placed by RE-010-i3925-vaults-debug-tables, accepted through its citation.

    The placement packet itself (hash-pinned), or a later RE-010 #3925 packet whose record re-derives
    the same compiler body and the same placed target bytes, cites the registration; neither claims it.
    """
    if json.loads(raw) != report or owner.get("source", {}).get("path") != TABLES + "placed.bin":
        return False
    start = int(window["start_va"], 16)
    rows = report.get("records", [])
    if not (0 <= index < len(rows) and isinstance(rows[index], dict) and rows[index].get("start") == start
            and rows[index].get("end") == int(window["end_va"], 16)):
        return False
    if peer == REPO / TABLES / "records.json":
        if hashlib.sha256(raw).hexdigest() != registry["evidence_sha256"].get(TABLES + "records.json"):
            return False
    else:
        body = built[window["compiled_section"]][0]
        if not (peer.parent.name.startswith("RE-010-i3925-vaults-")
                and rows[index].get("object_sha256") == hashlib.sha256(body).hexdigest()
                and rows[index].get("placed_sha256") == window["target_sha256"]):
            return False
    position = {va: i for i, va in CITATIONS[VAULTS][1].items()}.get(start)
    vaults = HERE.parent / VAULTS / "records.json"
    data = vaults.read_bytes()
    return position is not None and same_citation(window, built, vaults, position, json.loads(data), data, owner, registry)


def has_own_rule(peer, row):
    """Records that only the three checks above may accept: those of the reports they name, and a later RE-010 #3925
    record with both digests same_table_placement compares. Any other record is a repeat or an overlap."""
    name = peer.parent.name
    return (name in CITATIONS or name in ("RE-001-node115-l1shared-high-rates", "RE-010-i3925-vaults-debug-tables")
            or name.startswith("RE-010-i3925-vaults-") and {"object_sha256", "placed_sha256"} <= row.keys())


def check_disjointness(windows: list[dict], fdes: dict[int, int], built=None) -> None:
    own: list[tuple[int, int, str]] = []
    for w in windows:
        s = int(w["start_va"], 16)
        e = int(w["end_va"], 16)
        assert s < e, f"invalid window {w['label']}"
        own.append((s, e, w["label"]))
    own.sort()
    for i in range(len(own) - 1):
        assert own[i][1] <= own[i + 1][0], f"internal overlap: {own[i]} vs {own[i + 1]}"

    other: list[tuple[int, int, str, bool]] = []
    owners = {}
    repeats = {}
    rows = {int(w["start_va"], 16): w for w in windows}
    if BYTE_WINDOWS_PATH.exists():
        bw = load_registry(REPO)
        # The registry holds the claims. Where exactly one row covers a window of this packet at its extent and #115
        # digest, a later packet may measure the function again (unwind records, relocation placement). A #115 digest
        # that its record states must agree; a record without one is not compared beyond the extent.
        held = owned_repeat_extents(REPO, {"windows": bw["windows"]}, "node115-")
        repeats = {k: v for k, v in held.items() if k[0] in rows and rows[k[0]].get("target_sha256") == v}
        for w in bw.get("windows", []):
            if w.get("target") != "node115":
                continue
            iv = extract_interval(w, fdes)
            if iv:
                if iv[0] in rows:
                    if iv[0] in owners:
                        raise AssertionError("overlapping registry entries")
                    owners[iv[0]] = before_fields(w)
                other.append((iv[0], iv[1], "research/byte-windows.json", "dependency" not in w))

    for p in sorted((REPO / "research" / "work-items").glob("*/records.json")):
        if p.resolve() == RECORDS_PATH.resolve():
            continue
        try:
            raw = p.read_bytes()
            d = json.loads(raw)
        except Exception:
            continue
        for index, w in enumerate(peer_windows(d)):
            if not isinstance(w, dict):
                continue
            iv = extract_interval(w, fdes)
            if iv:
                if built and iv[0] in rows and iv[0] in owners:
                    args = (rows[iv[0]], built, p, index, d, raw, owners[iv[0]], bw)
                    if same_rate_body(*args) or same_citation(*args) or same_table_placement(*args):
                        continue
                if not has_own_rule(p, w) and repeats_owned_window(repeats, w, *iv):
                    continue
                other.append((iv[0], iv[1], p.parent.name, False))

    for s, e, lbl in own:
        for os_, oe_, src_lbl, allow_exact_fp in other:
            if max(s, os_) < min(e, oe_):
                if allow_exact_fp and (s, e) == (os_, oe_):
                    continue
                raise AssertionError(
                    f"overlap for {lbl} ({hex(s)}..{hex(e)}) with {src_lbl} ({hex(os_)}..{hex(oe_)})"
                )


def verify_rodata_anchor(elf: bytes, secs: dict[str, tuple[int, int, int]], start_va: int, end_va: int, anchor: str) -> None:
    text_va, text_off, _ = secs[".text"]
    ro_va, ro_off, ro_sz = secs[".rodata"]
    buf = elf[text_off + (start_va - text_va) : text_off + (end_va - text_va)]
    ro = elf[ro_off : ro_off + ro_sz]
    needle = anchor.encode("utf-8")
    for i in range(len(buf) - 7):
        if buf[i] in (0x48, 0x4C) and buf[i + 1] == 0x8D and (buf[i + 2] & 0xC7) == 0x05:
            disp = struct.unpack_from("<i", buf, i + 3)[0]
            dest = start_va + i + 7 + disp
            if ro_va <= dest < ro_va + ro_sz - len(needle):
                o = dest - ro_va
                if ro[o : o + len(needle)] == needle:
                    return
    raise AssertionError(f"RIP-relative .rodata anchor {anchor!r} not found in {hex(start_va)}..{hex(end_va)}")


def generate_records() -> dict:
    elf = BIN_PATH.read_bytes()
    actual_sha = hashlib.sha256(elf).hexdigest()
    assert actual_sha == TARGET_SHA256, f"SHA-256 mismatch: {actual_sha}"
    secs = parse_elf_sections(elf)
    text_va, text_off, _ = secs[".text"]
    fdes = load_fde_map()
    by_name = compile_source(SRC_PATH, COMPILE_FLAGS)
    rustc_ver = subprocess.check_output([*RUSTC, "--version"], text=True).strip()

    windows = []
    by_comp: dict[str, dict[str, int]] = {}
    total_bytes = 0
    total_raw_equal = 0

    for comp, label, kind, s, e, anchor in SPECS:
        assert s in fdes and fdes[s] == e, f"FDE extent mismatch for {label}: {hex(s)}..{hex(e)}"
        verify_rodata_anchor(elf, secs, s, e, anchor)
        tbytes = elf[text_off + (s - text_va) : text_off + (e - text_va)]
        best = None
        for sec_name, (cbytes, roffs) in sorted(by_name.items()):
            if len(cbytes) != len(tbytes):
                continue
            rset = set(roffs)
            diffs = [i for i in range(len(tbytes)) if cbytes[i] != tbytes[i] and i not in rset]
            if not diffs:
                raw_eq = sum(cbytes[i] == tbytes[i] for i in range(len(tbytes)))
                if best is None or raw_eq > best[0]:
                    best = (raw_eq, sec_name, cbytes, roffs)
        assert best is not None, f"no 0-diff compiled section for {label} ({hex(s)}..{hex(e)}, {e - s} B)"
        raw_eq, sec_name, cbytes, roffs = best
        total_bytes += len(tbytes)
        total_raw_equal += raw_eq
        st = by_comp.setdefault(comp, {"windows": 0, "bytes": 0, "raw_equal_bytes": 0})
        st["windows"] += 1
        st["bytes"] += len(tbytes)
        st["raw_equal_bytes"] += raw_eq
        windows.append(
            {
                "component": comp,
                "label": label,
                "kind": kind,
                "rodata_anchor": anchor,
                "compiled_section": sec_name,
                "start_va": hex(s),
                "end_va": hex(e),
                "size": len(tbytes),
                "raw_equal_bytes": raw_eq,
                "relocation_offsets": roffs,
                "relocation_qualified": True,
                "target_sha256": hashlib.sha256(tbytes).hexdigest(),
                "compiled_sha256": hashlib.sha256(cbytes).hexdigest(),
            }
        )

    check_disjointness(windows, fdes, by_name)
    return {
        "schema_version": 1,
        "work_item": "RE-007-node115-stream-e2-debug-byte-matches",
        "target_binary": {
            "path": "artifacts/node/115/hl-node",
            "sha256": TARGET_SHA256,
        },
        "source_file": "main.rs",
        "source_sha256": hashlib.sha256(SRC_PATH.read_bytes()).hexdigest(),
        "rustc_version": rustc_ver,
        "compile_flags": COMPILE_FLAGS,
        "summary": {
            "window_count": len(windows),
            "total_bytes": total_bytes,
            "raw_equal_bytes": total_raw_equal,
            "raw_equal_pct": round(100.0 * total_raw_equal / total_bytes, 2),
            "by_component": by_comp,
        },
        "windows": windows,
    }


def verify_records(rec: dict, *, run_self_test: bool = False) -> None:
    elf = BIN_PATH.read_bytes()
    assert hashlib.sha256(elf).hexdigest() == rec["target_binary"]["sha256"] == TARGET_SHA256
    assert hashlib.sha256(SRC_PATH.read_bytes()).hexdigest() == rec["source_sha256"]
    secs = parse_elf_sections(elf)
    text_va, text_off, _ = secs[".text"]
    fdes = load_fde_map()
    by_name = compile_source(SRC_PATH, rec["compile_flags"])

    windows = rec["windows"]
    assert len(windows) == rec["summary"]["window_count"] == 36
    check_disjointness(windows, fdes, by_name)

    tot_b = 0
    tot_raw = 0
    for w in windows:
        s = int(w["start_va"], 16)
        e = int(w["end_va"], 16)
        assert s in fdes and fdes[s] == e, f"FDE extent mismatch {w['label']}"
        verify_rodata_anchor(elf, secs, s, e, w["rodata_anchor"])
        tbytes = elf[text_off + (s - text_va) : text_off + (e - text_va)]
        assert hashlib.sha256(tbytes).hexdigest() == w["target_sha256"]
        cbytes, roffs = by_name[w["compiled_section"]]
        assert len(cbytes) == len(tbytes) == w["size"]
        assert roffs == w["relocation_offsets"]
        rset = set(roffs)
        diffs = [i for i in range(len(tbytes)) if cbytes[i] != tbytes[i] and i not in rset]
        assert not diffs, f"non-reloc diffs in {w['label']}: {diffs[:10]}"
        raw_eq = sum(cbytes[i] == tbytes[i] for i in range(len(tbytes)))
        assert raw_eq == w["raw_equal_bytes"]
        tot_b += len(tbytes)
        tot_raw += raw_eq

    assert tot_b == rec["summary"]["total_bytes"] == 8901
    assert tot_raw == rec["summary"]["raw_equal_bytes"]

    if run_self_test:
        # 1. Corrupt non-relocation byte
        w0 = windows[0]
        s0, e0 = int(w0["start_va"], 16), int(w0["end_va"], 16)
        tb = bytearray(elf[text_off + (s0 - text_va) : text_off + (e0 - text_va)])
        cb, ro = by_name[w0["compiled_section"]]
        non_reloc = next(i for i in range(len(tb)) if i not in set(ro))
        tb[non_reloc] ^= 0xFF
        assert [i for i in range(len(tb)) if cb[i] != tb[i] and i not in set(ro)], "neg1 failed"

        # 2. Internal overlap rejected
        dup = copy.deepcopy(windows)
        dup.append(copy.deepcopy(windows[0]))
        try:
            check_disjointness(dup, fdes)
            raise AssertionError("neg2 failed")
        except AssertionError as exc:
            assert "internal overlap" in str(exc)

        # 3. External overlap with byte-windows.json rejected
        bw = json.loads(BYTE_WINDOWS_PATH.read_text(encoding="utf-8"))
        ext0 = bw["windows"][0]
        ext_s = ext0["start"] if isinstance(ext0["start"], int) else int(ext0["start"], 16)
        ext_e = ext0["end"] if isinstance(ext0["end"], int) else int(ext0["end"], 16)
        bad_ext = copy.deepcopy(windows)
        bad_ext[0]["start_va"] = hex(ext_s + 1)
        bad_ext[0]["end_va"] = hex(ext_e)
        try:
            check_disjointness(bad_ext, fdes, by_name)
            raise AssertionError("neg3 failed")
        except AssertionError as exc:
            assert "with research/byte-windows.json" in str(exc)

        # 4. Bogus .rodata anchor rejected
        try:
            verify_rodata_anchor(elf, secs, s0, e0, "DefinitelyNotInRodataXYZ999")
            raise AssertionError("neg4 failed")
        except AssertionError as exc:
            assert "not found" in str(exc)

        print(
            f"PASS: {len(windows)}/{len(windows)} relocation-qualified Stream E2 ThinLTO Debug/Display "
            f"windows, {tot_b} B ({tot_raw}/{tot_b} = {100.0 * tot_raw / tot_b:.2f}% raw-equal), "
            f"4/4 negative controls rejected."
        )


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--generate", action="store_true")
    ap.add_argument("--self-test", action="store_true")
    args = ap.parse_args()
    if args.generate:
        rec = generate_records()
        RECORDS_PATH.write_text(json.dumps(rec, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    rec = json.loads(RECORDS_PATH.read_text(encoding="utf-8"))
    verify_records(rec, run_self_test=args.self_test)
    if not args.self_test:
        s = rec["summary"]
        print(f"PASS: {s['window_count']} windows, {s['total_bytes']} B ({s['raw_equal_bytes']} raw-equal)")
    return 0


if __name__ == "__main__":
    sys.exit(main())
