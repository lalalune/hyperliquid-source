#!/usr/bin/env python3
"""Bind const-hex's AVX2 decoder to the node #115 CPUID cache guard.

This is static evidence only. It authenticates the retained node capture,
checks the selected FDE identities against the dependency census, resolves the
cache/helper relocations, and proves the branch from A bit 15 to decode_avx2.
It does not execute the captured node or the reconstructed function.
"""

from __future__ import annotations

import hashlib
import json
import struct
from pathlib import Path

from elf_index import sections


ROOT = Path(__file__).resolve().parents[1]
TARGET = ROOT / "artifacts/node/115/hl-node"
VENDOR_CENSUS = ROOT / "research/work-items/RE-002-node115-vendor-census/census.json"
FIELD_MAP = ROOT / "research/work-items/RE-002-node115-cpuid-field-map/records.json"
TARGET_SHA256 = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
TARGET_BYTES = 105_896_032

CALLER = (0x167A9C0, 0x167ABFB)
AVX2_BODY = (0x167AC00, 0x167AFCF)
CACHE_SLOT = 0x64DFA60
REFRESH_SLOT = 0x64DFA68
CACHE_WORD = 0x6500098
REFRESH_HELPER = 0x5CADD50
FEATURE_TEST = 0x167AAF7
FEATURE_BRANCH = 0x167AAFA
REFRESH_CALL = 0x167ABAD
POST_REFRESH_TEST = 0x167ABC3
POST_REFRESH_BRANCH = 0x167ABC6
AVX2_CALL = 0x167ABDB
AVX2_INSTRUCTION = 0x167AC11


class EvidenceError(ValueError):
    pass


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
        if not -(1 << 63) <= value <= (1 << 64):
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



def _exact_tables():
    _exact_tuple(AVX2_BODY, "avx2 body")
    _exact_pinned(AVX2_BODY, "avx2 body")
    _exact_int(AVX2_CALL, "avx2 call", 1 << 64, -(1 << 63))
    _exact_int(AVX2_INSTRUCTION, "avx2 instruction", 1 << 64, -(1 << 63))
    _exact_int(CACHE_SLOT, "cache slot", 1 << 64, -(1 << 63))
    _exact_int(CACHE_WORD, "cache word", 1 << 64, -(1 << 63))
    _exact_tuple(CALLER, "caller")
    _exact_pinned(CALLER, "caller")
    _exact_int(FEATURE_BRANCH, "feature branch", 1 << 64, -(1 << 63))
    _exact_int(FEATURE_TEST, "feature test", 1 << 64, -(1 << 63))
    _exact_path(FIELD_MAP, "field map")
    _exact_int(POST_REFRESH_BRANCH, "post refresh branch", 1 << 64, -(1 << 63))
    _exact_int(POST_REFRESH_TEST, "post refresh test", 1 << 64, -(1 << 63))
    _exact_int(REFRESH_CALL, "refresh call", 1 << 64, -(1 << 63))
    _exact_int(REFRESH_HELPER, "refresh helper", 1 << 64, -(1 << 63))
    _exact_int(REFRESH_SLOT, "refresh slot", 1 << 64, -(1 << 63))
    _exact_path(ROOT, "root")
    _exact_path(TARGET, "target")
    _exact_int(TARGET_BYTES, "target bytes", 1 << 64, -(1 << 63))
    _exact_str(TARGET_SHA256, "target sha256")
    _exact_path(VENDOR_CENSUS, "vendor census")

def _require(condition: bool, message: str) -> None:
    _exact_condition(condition, message)
    if not condition:
        raise EvidenceError(message)


def _read_va(data: bytes, address: int, size: int) -> bytes:
    _exact_image_data(data)
    _exact_int(address, "address", 1 << 128, -(1 << 128))
    _exact_int(size, "size", 1 << 128, -(1 << 128))
    _exact_tables()
    matches = [
        section for section in sections(data)
        if section["type"] != 8
        and section["address"] <= address
        and address + size <= section["address"] + section["size"]
    ]
    _require(len(matches) == 1, f"VA {address:#x}+{size:#x} has no unique file mapping")
    section = matches[0]
    offset = section["offset"] + address - section["address"]
    return data[offset:offset + size]


def _relative_relocations(data: bytes) -> dict[int, int]:
    _exact_image_data(data)
    _exact_tables()
    matches = [section for section in sections(data)
               if section["name"] == ".rela.dyn" and section["type"] == 4]
    _require(len(matches) == 1, "expected one .rela.dyn section")
    section = matches[0]
    _require(section["size"] % 24 == 0, ".rela.dyn has a partial ELF64 record")
    start = section["offset"]
    body = data[start:start + section["size"]]
    result: dict[int, int] = {}
    for offset, info, addend in struct.iter_unpack("<QQq", body):
        if offset not in (CACHE_SLOT, REFRESH_SLOT):
            continue
        _require(info >> 32 == 0 and (info & 0xFFFFFFFF) == 8,
                 f"unexpected relocation type at {offset:#x}")
        _require(offset not in result, f"duplicate relocation at {offset:#x}")
        result[offset] = addend
    _require(result == {CACHE_SLOT: CACHE_WORD, REFRESH_SLOT: REFRESH_HELPER},
             "cache/helper relative relocations changed")
    return result


def _rel32_target(data: bytes, site: int, opcode: bytes, length: int) -> int:
    _exact_image_data(data)
    _exact_int(site, "site", 1 << 128, -(1 << 128))
    _exact_bytes(opcode, "opcode")
    _exact_int(length, "length", 1 << 128, -(1 << 128))
    _exact_tables()
    instruction = _read_va(data, site, length)
    _require(instruction[:len(opcode)] == opcode,
             f"unexpected opcode at {site:#x}: {instruction.hex()}")
    displacement = struct.unpack_from("<i", instruction, len(opcode))[0]
    return site + length + displacement


def _packet_records() -> tuple[dict, dict]:
    _exact_tables()
    census = json.loads(VENDOR_CENSUS.read_text(encoding="utf-8"))
    matching = [row for row in census["records"]
                if row.get("start") == AVX2_BODY[0]
                and row.get("end") == AVX2_BODY[1]
                and "decode_avx2" in row.get("symbol", "")]
    _require(len(matching) == 1, "vendor census no longer identifies the AVX2 FDE")
    caller = [row for row in census["records"]
              if row.get("start") == CALLER[0]
              and row.get("end") == CALLER[1]
              and row.get("crate") == "const-hex"]
    _require(len(caller) == 1, "vendor census no longer identifies the caller FDE")

    fields = json.loads(FIELD_MAP.read_text(encoding="utf-8"))
    a15 = [row for row in fields["field_map"]
           if row.get("word") == "A" and row.get("bit") == 15]
    _require(len(a15) == 1, "CPUID map must contain exactly one A bit 15 record")
    _require(a15[0].get("support") == ["cpuid leaf 7 subleaf 0 ebx bit 5"],
             "A bit 15 is no longer mapped to the expected CPUID support")
    _require("xcr0 bits 1,2" in a15[0].get("driver", ""),
             "A bit 15 no longer records the XCR0 gate")
    _require(fields.get("suffix", {}).get("cache_slot") == "0x64dfa60",
             "CPUID packet cache slot changed")
    _require("raw rax return = A" in fields.get("suffix", {}).get("equations", ""),
             "CPUID packet no longer binds the refresh result to word A")
    return matching[0], caller[0]


def analyze(data: bytes) -> dict:
    _exact_image_data(data)
    _exact_tables()
    _require(len(data) == TARGET_BYTES, f"wrong target size: {len(data)}")
    target_hash = hashlib.sha256(data).hexdigest()
    _require(target_hash == TARGET_SHA256, f"wrong target digest: {target_hash}")

    vendor_avx2, vendor_caller = _packet_records()
    caller_bytes = _read_va(data, CALLER[0], CALLER[1] - CALLER[0])
    avx2_bytes = _read_va(data, AVX2_BODY[0], AVX2_BODY[1] - AVX2_BODY[0])
    _require(hashlib.sha256(caller_bytes).hexdigest() == vendor_caller["target_body_sha256"],
             "caller FDE bytes disagree with the dependency census")
    _require(hashlib.sha256(avx2_bytes).hexdigest() == vendor_avx2["target_body_sha256"],
             "AVX2 FDE bytes disagree with the dependency census")

    _relative_relocations(data)
    cache_load = _rel32_target(data, 0x167AAE4, bytes.fromhex("488b05"), 7)
    refresh_call = _rel32_target(data, REFRESH_CALL, bytes.fromhex("ff15"), 6)
    _require(cache_load == CACHE_SLOT, "caller no longer reads the mapped CPUID cache slot")
    _require(refresh_call == REFRESH_SLOT, "cache-miss path no longer calls the mapped helper slot")
    _require(_read_va(data, 0x167AAEB, 3) == bytes.fromhex("488b00"),
             "cache pointer is no longer dereferenced at the expected site")
    _require(_read_va(data, 0x167AAEE, 3) == bytes.fromhex("4885c0"),
             "cache-miss test changed")

    # TEST AX,AX sets SF to AX[15]. JS therefore reaches the AVX2 arm only
    # when the cached A word's bit 15 is set. The cold-cache path repeats the
    # same decision with JNS returning to the fallback when the bit is clear.
    _require(_read_va(data, FEATURE_TEST, 3) == bytes.fromhex("6685c0"),
             "A bit 15 test changed")
    js_target = _rel32_target(data, FEATURE_BRANCH, bytes.fromhex("0f88"), 6)
    _require(js_target == 0x167ABCC, "signed branch no longer reaches the AVX2 setup")
    _require(_read_va(data, POST_REFRESH_TEST, 3) == bytes.fromhex("6685c0"),
             "post-refresh A bit test changed")
    jns_target = _rel32_target(data, POST_REFRESH_BRANCH, bytes.fromhex("0f89"), 6)
    _require(jns_target == 0x167AB00, "clear-bit path no longer returns to the fallback")
    avx2_target = _rel32_target(data, AVX2_CALL, b"\xe8", 5)
    _require(avx2_target == AVX2_BODY[0], "gated direct call no longer targets decode_avx2")
    _require(_read_va(data, AVX2_INSTRUCTION, 9).startswith(bytes.fromhex("c4e27d7905")),
             "AVX2 FDE no longer starts with the pinned YMM broadcast")
    _require(bytes.fromhex("c5f877") in avx2_bytes,
             "AVX2 FDE no longer contains the retained VZEROUPPER sequence")

    return {
        "schema_version": 1,
        "target": {"path": "artifacts/node/115/hl-node", "bytes": TARGET_BYTES,
                   "sha256": TARGET_SHA256},
        "question": "Is the const-hex AVX2 decoder selected by the node #115 CPU-feature cache?",
        "caller_fde": {"range": f"{CALLER[0]:#x}..{CALLER[1]:#x}",
                        "bytes": len(caller_bytes),
                        "sha256": hashlib.sha256(caller_bytes).hexdigest(),
                        "vendor_census_symbol": vendor_caller["symbol"]},
        "avx2_fde": {"range": f"{AVX2_BODY[0]:#x}..{AVX2_BODY[1]:#x}",
                      "bytes": len(avx2_bytes),
                      "sha256": hashlib.sha256(avx2_bytes).hexdigest(),
                      "vendor_census_symbol": vendor_avx2["symbol"],
                      "crate": vendor_avx2["crate"],
                      "candidate_versions": vendor_avx2["candidate_versions"],
                      "candidate_source_body_sha256": vendor_avx2["source_body_sha256"]},
        "published_candidate": {
            "name": "const-hex", "version": "1.14.0",
            "archive_sha256": "4b0485bab839b018a8f1723fc5391819fea5f8f0f32288ef8a735fd096b6160c",
            "license": "MIT OR Apache-2.0",
            "source_behavior": "decode_unchecked checks has_avx2 and falls back to generic decode when false",
            "version_is_exact_for_target": False,
        },
        "cache": {"pointer_slot": f"{CACHE_SLOT:#x}", "word_address": f"{CACHE_WORD:#x}",
                  "refresh_pointer_slot": f"{REFRESH_SLOT:#x}",
                  "refresh_helper": f"{REFRESH_HELPER:#x}",
                  "relocations": {f"{CACHE_SLOT:#x}": f"{CACHE_WORD:#x}",
                                  f"{REFRESH_SLOT:#x}": f"{REFRESH_HELPER:#x}"}},
        "feature_path": {
            "cached_word": "A",
            "tested_bit": 15,
            "test_instruction": f"{FEATURE_TEST:#x}",
            "set_bit_branch": {"site": f"{FEATURE_BRANCH:#x}", "condition": "JS",
                               "target": f"{js_target:#x}"},
            "clear_bit_branch": {"site": f"{POST_REFRESH_BRANCH:#x}", "condition": "JNS",
                                 "target": f"{jns_target:#x}"},
            "gated_call": {"site": f"{AVX2_CALL:#x}", "target": f"{avx2_target:#x}"},
            "support": ["cpuid leaf 7 subleaf 0 ebx bit 5"],
            "xcr0_gate": "XCR0 bits 1 and 2, per the A bit 15 provenance record",
        },
        "claim": "The selected const-hex AVX2 decoder is reached only when cached A bit 15 is set; the mapped bit is CPUID leaf 7 subleaf 0 EBX bit 5 with the recorded XCR0 gate.",
        "global_target_cpu_features": "unresolved; this packet covers one dependency path, not every AVX/VEX/EVEX/BMI instruction",
        "captured_code_executed": False,
    }


def generate(target: Path = TARGET, output: Path | None = None) -> dict:
    _exact_path(target, "target")
    if output is not None:
        _exact_path(output, "output")
    _exact_tables()
    report = analyze(target.read_bytes())
    if output is not None:
        output.mkdir(parents=True, exist_ok=True)
        (output / "records.json").write_text(
            json.dumps(report, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    return report


if __name__ == "__main__":
    import argparse
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--write", action="store_true", help="regenerate records.json")
    args = parser.parse_args()
    out = ROOT / "research/work-items/RE-002-node115-const-hex-avx2-dispatch"
    report = generate(TARGET, out if args.write else None)
    print(f"verified {report['avx2_fde']['range']} AVX2 body behind A bit 15")
