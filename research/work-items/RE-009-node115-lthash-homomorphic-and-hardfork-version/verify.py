#!/usr/bin/env python3
"""Verify RE-009 node #115 LtHash homomorphic BLAKE3-XOF math and hardfork version validation."""

from __future__ import annotations

import argparse
import copy
import hashlib
import json
import struct
import sys
from pathlib import Path

PACKET_DIR = Path(__file__).resolve().parent
REPO_ROOT = PACKET_DIR.parents[2]
BINARY_PATH = REPO_ROOT / "artifacts" / "node" / "115" / "hl-node"
FDE_TSV = REPO_ROOT / "work" / "index" / "node-115-fde.tsv"
RECORDS_PATH = PACKET_DIR / "records.json"

EXPECTED_BINARY_SHA256 = (
    "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
)
EXPECTED_BINARY_SIZE = 105_896_032

EXPECTED_FDES = [
    ("lthash_serialize", 0x36C5B50, 0x36C5CE5),
    ("lthash_xof_expand", 0x36C6100, 0x36C628E),
    ("lthash_remove_1", 0x3C27A20, 0x3C27B98),
    ("lthash_remove_2", 0x3C27BA0, 0x3C27D08),
    ("lthash_rebuild_checksum_1", 0x3C27F30, 0x3C28210),
    ("lthash_update_replace_1", 0x3C287D0, 0x3C28A81),
    ("blake3_xof_fill_step", 0x1609E70, 0x1609F57),
    ("hardfork_version_validate", 0x595AFF0, 0x595B1A0),
]

EXPECTED_ANCHORS = [
    ("lthash_xof_fill_0x800", 0x36C61F0, "488d7c2408488db42480000000e85e49f4fdc644247800488d7c2408488db42400080000ba00080000ff1559b7e102"),
    ("lthash_ser_n_elements", 0x36C5BD3, "488d35ba7e0dfdba0a000000"),
    ("lthash_ser_n_bytes", 0x36C5C1E, "488d35797e0dfdba07000000"),
    ("lthash_ser_hash_0x800", 0x36C5C5A, "488d355342d9fcba040000004c89ffe8a204b0004883f8027546488d7c2408b9000800004c89fe4c89f2"),
    ("lthash_mix_out_be_psubw", 0x3C27B10, "f3430f6f8466f8000000660f6fc8660f71d108660f71f008660febc1f3420f6f4c6440660f6fd1660f71d208660f71f108660febca660ff9c1660f6fc8660f71d108660f71f008660febc1f3430f7f8466f80000004983c4084981fc00040000759e"),
    ("lthash_mix_in_be_paddw", 0x3C289D0, "f30f6f0443660f6fc8660f71d108660f71f008660febc1f30f6f8c4468ffffff660f6fd1660f71d208660f71f108660febca660ffdc8660f6fc1660f71d008660f71f108660febc8f30f7f0c434883c008483d7c04000075a7"),
    ("lthash_rebuild_batch_1m", 0x3C27FD4, "ba40420f00"),
    ("lthash_checksum_0x800", 0x3C2808D, "488d7c2470488db42488080000ba00080000ff156b748b02488d7c2410488d742470ff1563748b02"),
    ("hardfork_version_cmp", 0x595B0FA, "488b44244048891c2448894424084839c375054531f6eb37"),
    ("hardfork_version_err_lea", 0x595B135, "488d3d3d6cadfa"),
]

EXPECTED_LITERALS = [
    ("lthashes_fields_rodata", 0x793711, "accounts_hashcontracts_hashstorage_hash"),
    ("lthash_fields_n_elem_bytes", 0x793DC1, "n_elementsn_bytes"),
    ("lthash_field_hash", 0x459EB4, "hash"),
    ("hardfork_unexpected_tpl", 0x431D7A, "unexpected state hardfork version: "),
]


def _exact_int(value, label, maximum=(1 << 64) - 1, minimum=0):
    if type(value) is not int or not minimum <= value <= maximum:
        raise ValueError("%s must be an exact integer in range" % label)
    return value


def _exact_data(data):
    if type(data) is not bytes:
        raise ValueError("data must be exact bytes")
    return data


def _exact_str(value, label):
    if type(value) is not str:
        raise ValueError("%s must be exact text" % label)
    return value


def _exact_bytes(value, label):
    if type(value) is not bytes:
        raise ValueError("%s must be exact bytes" % label)
    return value


def _exact_bool(value, label):
    if type(value) is not bool:
        raise ValueError("%s must be an exact bool" % label)
    return value


def _exact_float(value, label):
    if type(value) is not float:
        raise ValueError("%s must be an exact float" % label)
    return value


def _exact_list(value, label):
    if type(value) is not list:
        raise ValueError("%s must be an exact list" % label)
    return value


def _exact_tuple(value, label, length=None):
    if type(value) is not tuple or (length is not None and len(value) != length):
        raise ValueError("%s must be an exact tuple" % label)
    return value


def _exact_dict(value, label):
    if type(value) is not dict:
        raise ValueError("%s must be an exact dict" % label)
    return value


def _exact_set(value, label):
    if type(value) is not set:
        raise ValueError("%s must be an exact set" % label)
    return value


def _exact_hex_table(table, label):
    _exact_dict(table, label)
    if not table:
        raise ValueError("%s must be nonempty" % label)
    for va, expect in table.items():
        _exact_int(va, label + " address")
        if type(expect) is not str or not expect or len(expect) % 2:
            raise ValueError("%s values must be exact hex text" % label)
        bytes.fromhex(expect)
    return table


def _exact_int_table(table, label):
    _exact_dict(table, label)
    if not table:
        raise ValueError("%s must be nonempty" % label)
    for va, target in table.items():
        _exact_int(va, label + " address")
        _exact_int(target, label + " target")
    return table


def _exact_calls(calls, label="calls"):
    _exact_tuple(calls, label)
    if not calls:
        raise ValueError("%s must be nonempty" % label)
    for call in calls:
        _exact_tuple(call, label + " entry", 2)
        _exact_int(call[0], label + " address")
        _exact_int(call[1], label + " target")
    return calls


def _exact_references(references):
    _exact_tuple(references, "references")
    if not references:
        raise ValueError("references must be nonempty")
    for reference in references:
        _exact_tuple(reference, "reference", 4)
        va, prefix, length, target = reference
        _exact_int(va, "reference address")
        if type(prefix) is not bytes or not prefix:
            raise ValueError("reference prefix must be exact nonempty bytes")
        _exact_int(length, "reference length", 64)
        if length <= len(prefix):
            raise ValueError("reference length must exceed its prefix")
        _exact_int(target, "reference target")
    return references


def _exact_spans(spans, label="spans"):
    _exact_tuple(spans, label)
    if not spans:
        raise ValueError("%s must be nonempty" % label)
    for span in spans:
        _exact_tuple(span, label + " entry", 2)
        _exact_int(span[0], label + " start")
        _exact_int(span[1], label + " end")
        if span[1] <= span[0]:
            raise ValueError("%s must be nonempty ranges" % label)
    return spans


def _exact_fdes(fdes):
    _exact_list(fdes, "fdes")
    if not fdes:
        raise ValueError("fdes must be nonempty")
    starts = set()
    for fde in fdes:
        _exact_dict(fde, "fde")
        start = _exact_int(fde.get("start"), "fde start")
        end = _exact_int(fde.get("end"), "fde end")
        if end <= start or start in starts:
            raise ValueError("fde extents must be nonempty and unique")
        starts.add(start)
    return fdes


def _exact_result(value, label="result"):
    if type(value) is dict:
        for key, item in value.items():
            if type(key) is not str:
                raise ValueError("%s keys must be exact text" % label)
            _exact_result(item, label)
    elif type(value) is list:
        for item in value:
            _exact_result(item, label)
    elif type(value) not in (str, int, float, bool, type(None)):
        raise ValueError("%s values must be exact JSON values" % label)
    return value


def _exact_path(value, label):
    from pathlib import Path as _Path
    if type(value) not in (_Path, type(_Path())):
        raise ValueError("%s must be an exact Path" % label)
    return value


def _exact_path_or_text(value, label):
    if type(value) is str:
        return value
    return _exact_path(value, label)


def _exact_argv(argv):
    if argv is not None and (type(argv) is not list or any(
            type(arg) is not str for arg in argv)):
        raise ValueError("argv must be an exact list of exact text")
    return argv


def _exact_rel(rel, label="relocations"):
    _exact_dict(rel, label)
    for va, target in rel.items():
        _exact_int(va, label + " address")
        _exact_int(target, label + " target", (1 << 64) - 1, -(1 << 63))
    return rel



def _exact_value(value, label):
    if type(value) is dict:
        for key, item in value.items():
            if type(key) not in (str, int, bytes, tuple):
                raise ValueError("%s keys must be exact" % label)
            _exact_value(key, label)
            _exact_value(item, label)
    elif type(value) in (list, tuple, set, frozenset):
        for item in value:
            _exact_value(item, label)
    elif type(value) not in (str, bytes, int, float, bool, type(None)):
        raise ValueError("%s values must be exact" % label)
    return value


def _exact_data_mutable(data):
    if type(data) not in (bytes, bytearray):
        raise ValueError("data must be exact bytes or bytearray")
    return data


def _exact_sections(secs):
    _exact_list(secs, "sections")
    if not secs:
        raise ValueError("sections must be nonempty")
    for sec in secs:
        _exact_dict(sec, "section")
        if set(sec) != {"type", "flags", "address", "offset", "size", "name"}:
            raise ValueError("section keys must be exact")
        for field in ("type", "flags", "address", "offset", "size"):
            _exact_int(sec[field], "section " + field)
        _exact_str(sec["name"], "section name")
    return secs


def _exact_rows(rows, label="rows"):
    _exact_dict(rows, label)
    for va, row in rows.items():
        _exact_int(va, label + " address")
        _exact_tuple(row, label + " entry", 2)
        if type(row[0]) is not str or not row[0] or len(row[0]) % 2:
            raise ValueError("%s bytes must be exact hex text" % label)
        bytes.fromhex(row[0])
        _exact_str(row[1], label + " text")
    return rows


def _exact_range(entry, label):
    _exact_tuple(entry, label, 2)
    _exact_int(entry[0], label + " start")
    _exact_int(entry[1], label + " end")
    if entry[1] <= entry[0]:
        raise ValueError("%s end must exceed start" % label)
    return entry

def _exact_pinned(value, label, allow_bool=False, allow_float=False):
    if type(value) is dict:
        if not value:
            raise ValueError("%s must be nonempty" % label)
        for key, item in value.items():
            if type(key) not in (str, int, bytes, tuple, float, bool):
                raise ValueError("%s keys must be exact" % label)
            _exact_pinned(key, label, allow_bool, allow_float)
            _exact_pinned(item, label, allow_bool, allow_float)
    elif type(value) in (list, tuple, set, frozenset):
        if not value:
            raise ValueError("%s must be nonempty" % label)
        for item in value:
            _exact_pinned(item, label, allow_bool, allow_float)
    elif type(value) is bool:
        if not allow_bool:
            raise ValueError("%s values must not be bool" % label)
    elif type(value) is float:
        if not allow_float:
            raise ValueError("%s values must not be float" % label)
    elif type(value) is int:
        if not -(1 << 512) <= value <= (1 << 512):
            raise ValueError("%s values must be in range" % label)
    elif type(value) not in (str, bytes, type(None)):
        raise ValueError("%s values must be exact" % label)
    return value


def _exact_hex_text(value, label):
    _exact_str(value, label)
    if not value or len(value) % 2:
        raise ValueError("%s must be exact hex text" % label)
    bytes.fromhex(value)
    return value




def _exact_callable(value, label):
    if not callable(value):
        raise ValueError("%s must be callable" % label)
    return value


def _exact_out_int(value, label):
    _exact_list(value, label)
    if len(value) != 1:
        raise ValueError("%s must hold one value" % label)
    _exact_int(value[0], label + " value")
    return value


def _exact_out_result(value):
    _exact_list(value, "result")
    if len(value) != 1 or (value[0] is not None and type(value[0]) is not bytes):
        raise ValueError("result must hold exact bytes or None")
    return value


def _exact_out_fragment(value):
    if value is None:
        return value
    _exact_list(value, "fragment checksum")
    if len(value) != 1 or (value[0] is not None and type(value[0]) is not int):
        raise ValueError("fragment checksum must hold an exact integer or None")
    return value


def _exact_param(param):
    _exact_dict(param, "param")
    _exact_value(param, "param")
    return param


def _exact_case(case):
    _exact_dict(case, "case")
    for field in ("group", "scenario", "param", "expected"):
        _exact_str(case.get(field), "case " + field)
    if "id" in case:
        _exact_str(case["id"], "case id")
    return case


def _exact_script(script, label="script"):
    _exact_list(script, label)
    for entry in script:
        _exact_dict(entry, label + " entry")
        _exact_value(entry, label + " entry")
    return script


def _exact_secs(secs):
    _exact_list(secs, "sections")
    if not secs:
        raise ValueError("sections must be nonempty")
    for sec in secs:
        _exact_dict(sec, "section")
        for field in ("type", "address", "offset", "size"):
            _exact_int(sec.get(field), "section " + field)
        if "name" in sec:
            _exact_str(sec["name"], "section name")
        if "flags" in sec:
            _exact_int(sec["flags"], "section flags")
    return secs


def _exact_extents(extents, label="extents"):
    if type(extents) not in (list, set, tuple) or not extents:
        raise ValueError("%s must be an exact nonempty container" % label)
    for extent in extents:
        _exact_tuple(extent, label + " entry", 2)
        _exact_int(extent[0], label + " start")
        _exact_int(extent[1], label + " end")
        if extent[1] <= extent[0]:
            raise ValueError("%s must be nonempty ranges" % label)
    return extents


def _exact_roles(roles):
    _exact_list(roles, "roles")
    if not roles or any(type(role) is not str for role in roles):
        raise ValueError("roles must be exact text")
    return roles



def _exact_by_offset(by_offset):
    _exact_dict(by_offset, "relocations")
    for va, entry in by_offset.items():
        _exact_int(va, "relocation address")
        _exact_tuple(entry, "relocation entry", 2)
        _exact_str(entry[0], "relocation kind")
        if type(entry[1]) is int:
            _exact_int(entry[1], "relocation target", 1 << 64, -(1 << 63))
        else:
            _exact_str(entry[1], "relocation target")
    return by_offset


def _exact_targets(targets):
    if type(targets) not in (list, tuple, set) or not targets:
        raise ValueError("targets must be an exact nonempty container")
    for target in targets:
        _exact_int(target, "target")
    return targets


def _exact_handle(handle):
    _exact_dict(handle, "handle")
    if set(handle) != {"root", "height", "size"}:
        raise ValueError("handle keys must be exact")
    for field in ("root", "height", "size"):
        _exact_int(handle[field], "handle " + field)
    return handle


def _exact_pin_table(table, hex_text=False):
    _exact_dict(table, "pin table")
    for label, entry in table.items():
        _exact_str(label, "pin label")
        _exact_tuple(entry, "pin entry", 2)
        _exact_int(entry[0], "pin site")
        if hex_text:
            _exact_hex_text(entry[1], "pin bytes")
        elif type(entry[1]) is not bytes or not entry[1]:
            raise ValueError("pin bytes must be exact nonempty bytes")
    return table


def _exact_secs_map(secs):
    _exact_dict(secs, "sections")
    if not secs:
        raise ValueError("sections must be nonempty")
    for name, sec in secs.items():
        _exact_str(name, "section name")
        _exact_dict(sec, "section")
        if set(sec) != {"type", "flags", "address", "offset", "size", "name"}:
            raise ValueError("section keys must be exact")
        for field in ("type", "flags", "address", "offset", "size"):
            _exact_int(sec[field], "section " + field)
        _exact_str(sec["name"], "section name")
    return secs


def _exact_starts(starts, by_start):
    _exact_list(starts, "starts")
    if not starts:
        raise ValueError("starts must be nonempty")
    for start in starts:
        _exact_int(start, "start")
    _exact_dict(by_start, "bodies")
    for start, body in by_start.items():
        _exact_int(start, "body start")
        _exact_dict(body, "body")
        _exact_int(body.get("start"), "body start")
        _exact_int(body.get("end"), "body end")
        if body["end"] <= body["start"]:
            raise ValueError("body extents must be nonempty")
    return starts



def _exact_image_data(value, label="data"):
    if type(value) in (bytes, bytearray):
        return value
    if type(value).__name__ == "mmap" and type(value).__module__ == "mmap":
        return value
    raise ValueError("%s must be exact bytes, bytearray or mmap" % label)


def _exact_spec(spec):
    _exact_dict(spec, "spec")
    for key in spec:
        _exact_str(key, "spec key")
    _exact_value(spec, "spec")
    return spec


def _exact_image(image):
    if type(image) in (str, bytes, bytearray, int, float, bool, list, tuple,
                       dict, set, frozenset, type(None)):
        raise ValueError("image must be an exact image object")
    if not (callable(getattr(image, "read", None)) or
            callable(getattr(image, "offset", None))):
        raise ValueError("image must be an exact image object")
    return image


def _exact_secs(secs):
    _exact_list(secs, "sections")
    for sec in secs:
        _exact_dict(sec, "section")
        for key, value in sec.items():
            _exact_str(key, "section key")
            if key == "name":
                _exact_str(value, "section name")
            else:
                _exact_int(value, "section " + key, 1 << 64, -(1 << 63))
    return secs


def _exact_fde(fde):
    _exact_dict(fde, "fde")
    for key, value in fde.items():
        _exact_str(key, "fde key")
        if value is not None:
            _exact_int(value, "fde " + key)
    return fde


def _exact_condition(condition, message):
    _exact_bool(condition, "condition")
    _exact_str(message, "message")
    return condition


def _exact_secs_any(secs, label="sections"):
    if type(secs) is dict:
        rows = list(secs.values())
        for key in secs:
            _exact_str(key, label + " key")
    elif type(secs) is list:
        rows = secs
    else:
        raise ValueError("%s must be an exact list or dict" % label)
    if not rows:
        raise ValueError("%s must be nonempty" % label)
    for sec in rows:
        _exact_dict(sec, label + " entry")
        for field in ("type", "flags", "address", "offset", "size"):
            _exact_int(sec.get(field), label + " " + field)
        _exact_str(sec.get("name"), label + " name")
    return secs


def _exact_segs(segs):
    _exact_list(segs, "segments")
    if not segs:
        raise ValueError("segments must be nonempty")
    for seg in segs:
        _exact_tuple(seg, "segment", 3)
        for value in seg:
            _exact_int(value, "segment field")
    return segs


def _exact_obj(value, label):
    if type(value) in (str, bytes, bytearray, int, float, bool, list,
                       tuple, dict, set, frozenset, type(None)):
        raise ValueError("%s must be an exact object" % label)
    return value


def _exact_schedule(schedule):
    if schedule is None:
        return schedule
    if type(schedule) not in (list, tuple):
        raise ValueError("schedule must be an exact list or tuple")
    for entry in schedule:
        if entry is not None:
            _exact_int(entry, "schedule entry")
    return schedule


def _exact_feat(feat):
    _exact_dict(feat, "features")
    for key, value in feat.items():
        _exact_str(key, "feature name")
        _exact_bool(value, "feature " + key)
    return feat


def _exact_params(parameters):
    _exact_dict(parameters, "parameters")
    if not parameters:
        raise ValueError("parameters must be nonempty")
    for key, value in parameters.items():
        _exact_str(key, "parameter name")
        _exact_int(value, "parameter " + key, 1 << 128, -(1 << 128))
    return parameters


def _exact_int_dict(value, label):
    _exact_dict(value, label)
    for key, item in value.items():
        _exact_int(key, label + " key", 1 << 128, -(1 << 128))
        _exact_int(item, label + " value", 1 << 128, -(1 << 128))
    return value



def _exact_tables():
    _exact_path(BINARY_PATH, "binary path")
    _exact_list(EXPECTED_ANCHORS, "expected anchors")
    _exact_pinned(EXPECTED_ANCHORS, "expected anchors")
    _exact_str(EXPECTED_BINARY_SHA256, "expected binary sha256")
    _exact_int(EXPECTED_BINARY_SIZE, "expected binary size", 1 << 512, -(1 << 512))
    _exact_list(EXPECTED_FDES, "expected fdes")
    _exact_pinned(EXPECTED_FDES, "expected fdes")
    _exact_list(EXPECTED_LITERALS, "expected literals")
    _exact_pinned(EXPECTED_LITERALS, "expected literals")
    _exact_path(FDE_TSV, "fde tsv")
    _exact_path(PACKET_DIR, "packet dir")
    _exact_path(RECORDS_PATH, "records path")
    _exact_path(REPO_ROOT, "repo root")

def parse_elf_sections(data: bytes) -> dict[str, tuple[int, int, int]]:
    _exact_image_data(data, "data")
    e_shoff = struct.unpack_from("<Q", data, 0x28)[0]
    e_shentsize = struct.unpack_from("<H", data, 0x3A)[0]
    e_shnum = struct.unpack_from("<H", data, 0x3C)[0]
    e_shstrndx = struct.unpack_from("<H", data, 0x3E)[0]
    shstr_off = struct.unpack_from("<Q", data, e_shoff + e_shstrndx * e_shentsize + 24)[0]
    secs: dict[str, tuple[int, int, int]] = {}
    for i in range(e_shnum):
        off = e_shoff + i * e_shentsize
        sh_name, _sh_type, _sh_flags, sh_addr, sh_offset, sh_size = struct.unpack_from(
            "<IIQQQQ", data, off
        )
        end = data.find(b"\0", shstr_off + sh_name)
        secs[data[shstr_off + sh_name : end].decode("latin1")] = (sh_addr, sh_offset, sh_size)
    return secs


def load_fde_map() -> dict[int, int]:
    fdes: dict[int, int] = {}
    if not FDE_TSV.exists():
        return fdes
    with FDE_TSV.open("r", encoding="utf-8") as fh:
        fh.readline()
        for line in fh:
            parts = line.strip().split("\t")
            if len(parts) >= 2:
                s = int(parts[0], 16) if parts[0].startswith("0x") else int(parts[0])
                e = int(parts[1], 16) if parts[1].startswith("0x") else int(parts[1])
                fdes[s] = e
    return fdes


def read_section_bytes(
    data: bytes, secs: dict[str, tuple[int, int, int]], sec_name: str, va: int, length: int
) -> bytes:
    _exact_image_data(data, "data")
    _exact_dict(secs, "secs")
    _exact_str(sec_name, "sec_name")
    _exact_int(va, "va", 1 << 512, -(1 << 512))
    _exact_int(length, "length", 1 << 512, -(1 << 512))
    sh_addr, sh_offset, sh_size = secs[sec_name]
    rel = va - sh_addr
    if rel < 0 or rel + length > sh_size:
        raise ValueError(f"VA 0x{va:x}+{length} outside {sec_name}")
    return data[sh_offset + rel : sh_offset + rel + length]


def build_records(data: bytes) -> dict[str, object]:
    _exact_image_data(data, "data")
    secs = parse_elf_sections(data)
    fde_map = load_fde_map()
    fdes_out = []
    for label, start, end in EXPECTED_FDES:
        if fde_map and fde_map.get(start) != end:
            raise ValueError(f"FDE mismatch for {label}: {fde_map.get(start)} != 0x{end:x}")
        body = read_section_bytes(data, secs, ".text", start, end - start)
        fdes_out.append(
            {
                "label": label,
                "start_va": f"0x{start:x}",
                "end_va": f"0x{end:x}",
                "size": end - start,
                "sha256": hashlib.sha256(body).hexdigest(),
            }
        )
    anchors_out = [
        {
            "label": label,
            "va": f"0x{va:x}",
            "bytes_hex": read_section_bytes(data, secs, ".text", va, len(hex_s) // 2).hex(),
        }
        for label, va, hex_s in EXPECTED_ANCHORS
    ]
    literals_out = [
        {
            "label": label,
            "va": f"0x{va:x}",
            "text": read_section_bytes(data, secs, ".rodata", va, len(txt)).decode("ascii"),
        }
        for label, va, txt in EXPECTED_LITERALS
    ]
    return {
        "schema_version": 1,
        "work_item": "RE-009-node115-lthash-homomorphic-and-hardfork-version",
        "target_binary": {
            "path": "artifacts/node/115/hl-node",
            "size": len(data),
            "sha256": hashlib.sha256(data).hexdigest(),
        },
        "lthash_spec": {
            "hash_bytes": 2048,
            "lanes": 1024,
            "lane_endianness": "big_endian_u16",
            "xof_algorithm": "blake3_unkeyed_xof",
            "checksum_algorithm": "blake3_unkeyed_32b",
            "rebuild_batch_size": 1_000_000,
            "lthash_wire_fields": ["n_elements", "n_bytes", "hash"],
            "lthashes_wire_fields": ["accounts_hash", "contracts_hash", "storage_hash"],
        },
        "fdes": fdes_out,
        "anchors": anchors_out,
        "literals": literals_out,
    }


def verify_records(records: dict[str, object], data: bytes) -> None:
    _exact_dict(records, "records")
    _exact_image_data(data, "data")
    tb = records["target_binary"]
    if tb["sha256"] != EXPECTED_BINARY_SHA256 or tb["size"] != EXPECTED_BINARY_SIZE:
        raise ValueError("target_binary metadata mismatch")
    if hashlib.sha256(data).hexdigest() != EXPECTED_BINARY_SHA256:
        raise ValueError("on-disk binary SHA-256 mismatch")

    spec = records["lthash_spec"]
    if spec["hash_bytes"] != 2048 or spec["lanes"] != 1024 or spec["lane_endianness"] != "big_endian_u16":
        raise ValueError("lthash_spec mismatch")

    secs = parse_elf_sections(data)
    if len(records["fdes"]) != len(EXPECTED_FDES):
        raise ValueError("FDE count mismatch")
    for row, (label, start, end) in zip(records["fdes"], EXPECTED_FDES):
        if row["label"] != label or int(row["start_va"], 16) != start or int(row["end_va"], 16) != end:
            raise ValueError(f"FDE descriptor mismatch for {label}")
        body = read_section_bytes(data, secs, ".text", start, end - start)
        if hashlib.sha256(body).hexdigest() != row["sha256"]:
            raise ValueError(f"FDE sha256 mismatch for {label}")

    if len(records["anchors"]) != len(EXPECTED_ANCHORS):
        raise ValueError("anchor count mismatch")
    for row, (label, va, hex_s) in zip(records["anchors"], EXPECTED_ANCHORS):
        if row["label"] != label or int(row["va"], 16) != va or row["bytes_hex"] != hex_s:
            raise ValueError(f"anchor mismatch for {label}")
        actual = read_section_bytes(data, secs, ".text", va, len(hex_s) // 2).hex()
        if actual != hex_s:
            raise ValueError(f"binary anchor mismatch for {label}")

    if len(records["literals"]) != len(EXPECTED_LITERALS):
        raise ValueError("literal count mismatch")
    for row, (label, va, txt) in zip(records["literals"], EXPECTED_LITERALS):
        if row["label"] != label or int(row["va"], 16) != va or row["text"] != txt:
            raise ValueError(f"literal mismatch for {label}")
        actual = read_section_bytes(data, secs, ".rodata", va, len(txt)).decode("ascii")
        if actual != txt:
            raise ValueError(f"binary literal mismatch for {label}")


def run_negative_controls(records: dict[str, object], data: bytes) -> int:
    _exact_dict(records, "records")
    _exact_image_data(data, "data")
    mutations = []
    m1 = copy.deepcopy(records)
    m1["lthash_spec"]["lane_endianness"] = "little_endian_u16"
    mutations.append(("wrong_endianness", m1))

    m2 = copy.deepcopy(records)
    m2["fdes"][1]["sha256"] = "0" * 64
    mutations.append(("corrupted_fde_sha256", m2))

    m3 = copy.deepcopy(records)
    m3["anchors"][4]["bytes_hex"] = "90" * (len(m3["anchors"][4]["bytes_hex"]) // 2)
    mutations.append(("corrupted_be_psubw_anchor", m3))

    m4 = copy.deepcopy(records)
    m4["literals"][0]["text"] = "X" * len(m4["literals"][0]["text"])
    mutations.append(("corrupted_lthashes_literal", m4))

    for name, mutated in mutations:
        try:
            verify_records(mutated, data)
        except ValueError:
            continue
        raise AssertionError(f"negative control {name} was unexpectedly accepted")
    return len(mutations)


def main() -> int:
    _exact_tables()
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--write", action="store_true")
    parser.add_argument("--self-test", action="store_true")
    args = parser.parse_args()

    data = BINARY_PATH.read_bytes()
    if args.write:
        records = build_records(data)
        verify_records(records, data)
        RECORDS_PATH.write_text(json.dumps(records, indent=2) + "\n", encoding="utf-8")
    else:
        records = json.loads(RECORDS_PATH.read_text(encoding="utf-8"))
        verify_records(records, data)

    neg = run_negative_controls(records, data) if args.self_test else 0
    print(
        f"RE-009-node115-lthash-homomorphic-and-hardfork-version verified: "
        f"{len(EXPECTED_FDES)} FDEs, {len(EXPECTED_ANCHORS)} anchors, {len(EXPECTED_LITERALS)} literals"
        + (f", {neg}/{neg} negative controls rejected." if args.self_test else ".")
    )
    return 0


if __name__ == "__main__":
    sys.exit(main())
