#!/usr/bin/env python3
"""Live ThinLTO compiled-byte verifier for RE-008-node115-consensus-staking-debug-byte-matches."""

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
from node115_thinlto import RUSTC, build_objects

RECORDS_PATH = HERE / "records.json"
FDE_TSV_PATH = REPO / "work" / "index" / "node-115-fde.tsv"
BYTE_WINDOWS_PATH = REPO / "research" / "byte-windows.json"
TARGET_REL = "artifacts/node/115/hl-node"
TARGET_SHA256 = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
TARGET_SIZE = 105896032

COMPILE_FLAGS = [
    "--edition=2021",
    "--crate-name",
    "consensus_staking_dbg",
    "-C",
    "opt-level=3",
    "-C",
    "overflow-checks=yes",
    "-C",
    "lto=thin",
    "-C",
    "save-temps",
]

# (component, label, rust_symbol_hint, start_va, expected_strings)
SPECS: list[tuple[str, str, str, int, list[str]]] = [
    # consensus: Round::fmt (5 x 293 B) + <&Round as Debug>::fmt (2 x 296 B) = 2,057 B
    ("consensus", "Round::fmt@0x27876b0", "Round", 0x27876B0, ["Round"]),
    ("consensus", "Round::fmt@0x2e2ff10", "Round", 0x2E2FF10, ["Round"]),
    ("consensus", "Round::fmt@0x564d0d0", "Round", 0x564D0D0, ["Round"]),
    ("consensus", "Round::fmt@0x5966390", "Round", 0x5966390, ["Round"]),
    ("consensus", "Round::fmt@0x5aa78c0", "Round", 0x5AA78C0, ["Round"]),
    ("consensus", "<&Round as Debug>::fmt@0x2d487c0", "&Round", 0x2D487C0, ["Round"]),
    ("consensus", "<&Round as Debug>::fmt@0x53d4fc0", "&Round", 0x53D4FC0, ["Round"]),
    # consensus: CommittedRound::fmt (293 B) + <&CommittedRound as Debug>::fmt (296 B) = 589 B
    ("consensus", "CommittedRound::fmt@0x5967b80", "CommittedRound", 0x5967B80, ["CommittedRound"]),
    ("consensus", "<&CommittedRound as Debug>::fmt@0x5941440", "&CommittedRound", 0x5941440, ["CommittedRound"]),
    # consensus: BlockHash::fmt (3 x 293 B) + <&BlockHash as Debug>::fmt (2 x 296 B) = 1,471 B
    ("consensus", "BlockHash::fmt@0x2e336d0", "BlockHash", 0x2E336D0, ["BlockHash"]),
    ("consensus", "BlockHash::fmt@0x59674b0", "BlockHash", 0x59674B0, ["BlockHash"]),
    ("consensus", "BlockHash::fmt@0x5aa9320", "BlockHash", 0x5AA9320, ["BlockHash"]),
    ("consensus", "<&BlockHash as Debug>::fmt@0x2d48690", "&BlockHash", 0x2D48690, ["BlockHash"]),
    ("consensus", "<&BlockHash as Debug>::fmt@0x59408a0", "&BlockHash", 0x59408A0, ["BlockHash"]),
    # consensus: ConsensusTxHash::fmt (3 x 293 B) + <&ConsensusTxHash as Debug>::fmt (2 x 296 B) = 1,471 B
    ("consensus", "ConsensusTxHash::fmt@0x2e39420", "ConsensusTxHash", 0x2E39420, ["ConsensusTxHash"]),
    ("consensus", "ConsensusTxHash::fmt@0x4e05de0", "ConsensusTxHash", 0x4E05DE0, ["ConsensusTxHash"]),
    ("consensus", "ConsensusTxHash::fmt@0x5aaaf60", "ConsensusTxHash", 0x5AAAF60, ["ConsensusTxHash"]),
    ("consensus", "<&ConsensusTxHash as Debug>::fmt@0x2d498f0", "&ConsensusTxHash", 0x2D498F0, ["ConsensusTxHash"]),
    ("consensus", "<&ConsensusTxHash as Debug>::fmt@0x4d99280", "&ConsensusTxHash", 0x4D99280, ["ConsensusTxHash"]),
    # consensus: Qc::fmt (456 B) + <&Qc as Debug>::fmt (459 B) = 915 B
    (
        "consensus",
        "Qc::fmt@0x59660c0",
        "Qc",
        0x59660C0,
        ["Qc", "hardfork", "round", "certified_parent_round", "committed_round", "block_hash", "signatures"],
    ),
    (
        "consensus",
        "<&Qc as Debug>::fmt@0x59406d0",
        "&Qc",
        0x59406D0,
        ["Qc", "hardfork", "round", "certified_parent_round", "committed_round", "block_hash", "signatures"],
    ),
    # consensus: Tc::fmt (256 B)
    ("consensus", "Tc::fmt@0x5966290", "Tc", 0x5966290, ["Tc", "round", "high_qc", "signatures"]),
    # consensus: <&Cert as Debug>::fmt (511 B)
    ("consensus", "<&Cert as Debug>::fmt@0x5941570", "&Cert", 0x5941570, ["Qc", "Tc", "tc", "higher_qc"]),
    # consensus: <&CommitProof as Debug>::fmt (224 B)
    ("consensus", "<&CommitProof as Debug>::fmt@0x4f0dcb0", "&CommitProof", 0x4F0DCB0, ["CommitProof", "child", "grandchild_qc"]),
    # consensus: <&ClientBlock as Debug>::fmt (221 B)
    ("consensus", "<&ClientBlock as Debug>::fmt@0x4f0dd90", "&ClientBlock", 0x4F0DD90, ["ClientBlock", "proof", "txs"]),
    # consensus: <Arc<Proof> as Debug>::fmt (227 B)
    ("consensus", "<Arc<Proof> as Debug>::fmt@0x5aa79f0", "Arc<Proof>", 0x5AA79F0, ["Proof", "signed_block", "commit_proof"]),
    # consensus: Signed::fmt (2 x 221 B = 442 B)
    ("consensus", "Signed::fmt@0x4fb5970", "Signed", 0x4FB5970, ["Signed", "signature", "content"]),
    ("consensus", "Signed::fmt@0x5aaa380", "Signed", 0x5AAA380, ["Signed", "signature", "content"]),
    # staking: NodeIp::fmt (5 x 293 B) + <&NodeIp as Debug>::fmt (2 x 296 B) = 2,057 B
    ("staking", "NodeIp::fmt@0x24b8a80", "NodeIp", 0x24B8A80, ["Ip"]),
    ("staking", "NodeIp::fmt@0x2afce10", "NodeIp", 0x2AFCE10, ["Ip"]),
    ("staking", "NodeIp::fmt@0x2cc9a70", "NodeIp", 0x2CC9A70, ["Ip"]),
    ("staking", "NodeIp::fmt@0x2e220e0", "NodeIp", 0x2E220E0, ["Ip"]),
    ("staking", "NodeIp::fmt@0x5a8b000", "NodeIp", 0x5A8B000, ["Ip"]),
    ("staking", "<&NodeIp as Debug>::fmt@0x26a0fe0", "&NodeIp", 0x26A0FE0, ["Ip"]),
    ("staking", "<&NodeIp as Debug>::fmt@0x5a2d200", "&NodeIp", 0x5A2D200, ["Ip"]),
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
    _exact_path(BYTE_WINDOWS_PATH, "byte windows path")
    _exact_list(COMPILE_FLAGS, "compile flags")
    _exact_pinned(COMPILE_FLAGS, "compile flags")
    _exact_path(FDE_TSV_PATH, "fde tsv path")
    _exact_path(HERE, "here")
    _exact_path(RECORDS_PATH, "records path")
    _exact_path(REPO, "repo")
    _exact_list(RUSTC, "rustc")
    _exact_pinned(RUSTC, "rustc")
    _exact_list(SPECS, "specs")
    _exact_pinned(SPECS, "specs")
    _exact_str(TARGET_REL, "target rel")
    _exact_str(TARGET_SHA256, "target sha256")
    _exact_int(TARGET_SIZE, "target size", 1 << 512, -(1 << 512))

def parse_elf_sections(data: bytes) -> dict[str, tuple[int, int, int]]:
    _exact_image_data(data, "data")
    e_shoff = struct.unpack_from("<Q", data, 0x28)[0]
    e_shentsize, e_shnum, e_shstrndx = struct.unpack_from("<HHH", data, 0x3A)
    shstr_off = struct.unpack_from("<Q", data, e_shoff + e_shstrndx * e_shentsize + 24)[0]
    sections: dict[str, tuple[int, int, int]] = {}
    for i in range(e_shnum):
        off = e_shoff + i * e_shentsize
        sh_name, _sh_type, _sh_flags, sh_addr, sh_offset, sh_size = struct.unpack_from(
            "<IIQQQQ", data, off
        )
        end = data.index(b"\x00", shstr_off + sh_name)
        sections[data[shstr_off + sh_name : end].decode("ascii")] = (sh_addr, sh_offset, sh_size)
    return sections


def parse_obj_sections(obj: bytes) -> dict[str, tuple[bytes, list[int]]]:
    _exact_image_data(obj, "obj")
    o_shoff = struct.unpack_from("<Q", obj, 0x28)[0]
    o_shentsize, o_shnum, o_shstrndx = struct.unpack_from("<HHH", obj, 0x3A)
    o_shstr = struct.unpack_from("<Q", obj, o_shoff + o_shstrndx * o_shentsize + 24)[0]
    o_secs = []
    for i in range(o_shnum):
        off = o_shoff + i * o_shentsize
        sh_name, sh_type, _sh_flags, _sh_addr, sh_offset, sh_size, _sh_link, sh_info = (
            struct.unpack_from("<IIQQQQII", obj, off)
        )
        end = obj.index(b"\x00", o_shstr + sh_name)
        o_secs.append(
            (i, obj[o_shstr + sh_name : end].decode("utf-8", "replace"), sh_type, sh_offset, sh_size, sh_info)
        )

    relocs: dict[int, list[int]] = {}
    for _idx, _name, stype, soff, ssz, sinfo in o_secs:
        if stype == 4:  # SHT_RELA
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
    _exact_path(src_path, "src_path")
    if type(flags) not in (list, tuple):
        raise ValueError("flags must be an exact list or tuple")
    return parse_obj_sections(build_objects(src_path, flags)[0])


def extract_interval(w: dict, fdes: dict[int, int]) -> tuple[int, int] | None:
    _exact_dict(w, "w")
    _exact_dict(fdes, "fdes")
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
    for k in ("size", "size_bytes", "len", "byte_len", "bytes"):
        if w.get(k) is not None:
            return (si, si + int(w[k]))
    return (si, fdes[si]) if si in fdes else None


def check_disjointness(windows: list[dict], fdes: dict[int, int]) -> None:
    _exact_list(windows, "windows")
    _exact_dict(fdes, "fdes")
    own: list[tuple[int, int, str]] = []
    for w in windows:
        s = int(w["start_va"], 16)
        e = int(w["end_va"], 16)
        for ps, pe, plabel in own:
            if s < pe and ps < e:
                raise AssertionError(f"internal overlap {w['label']} vs {plabel}")
        own.append((s, e, w["label"]))

    # research/byte-windows.json: forbid ANY dependency overlap and ANY partial first-party overlap;
    # allow exact (s, e) == (es, ee) non-dependency first-party consolidation (Wave 4 safe).
    bw = json.loads(BYTE_WINDOWS_PATH.read_text(encoding="utf-8"))
    for ew in bw.get("windows", []):
        iv = extract_interval(ew, fdes)
        if not iv:
            continue
        es, ee = iv
        is_dep = "dependency" in ew
        for s, e, label in own:
            if s < ee and es < e:
                if is_dep or (s, e) != (es, ee):
                    raise AssertionError(
                        f"overlap with byte-windows.json ({'dep' if is_dep else 'fp'}): "
                        f"{label} 0x{s:x}..0x{e:x} vs 0x{es:x}..0x{ee:x}"
                    )

    # Sibling byte-match / gate-closure packets: forbid ANY overlap
    checked_peers = 0
    for p in sorted(
        glob.glob(str(REPO / "research" / "work-items" / "*byte-matches*" / "records.json"))
        + glob.glob(str(REPO / "research" / "work-items" / "*gate-closure*" / "records.json"))
    ):
        if Path(p).resolve() == RECORDS_PATH.resolve():
            continue
        checked_peers += 1
        d = json.loads(Path(p).read_text(encoding="utf-8"))
        entries = d.get("windows") or d.get("records") or (d if isinstance(d, list) else [])
        for ew in entries:
            if not isinstance(ew, dict):
                continue
            iv = extract_interval(ew, fdes)
            if not iv:
                continue
            es, ee = iv
            for s, e, label in own:
                if s < ee and es < e:
                    raise AssertionError(
                        f"overlap with sibling packet {Path(p).parent.name}: "
                        f"{label} 0x{s:x}..0x{e:x} vs 0x{es:x}..0x{ee:x}"
                    )
    if checked_peers == 0:
        raise AssertionError("expected sibling byte-match packets to check")


def check_rodata_strings_in_fde(
    data115: bytes,
    sections115: dict[str, tuple[int, int, int]],
    s: int,
    e: int,
    expected: list[str],
) -> None:
    """Verify every expected ASCII string is directly targeted by a RIP-relative LEA in [s, e)."""
    _exact_image_data(data115, "data115")
    _exact_dict(sections115, "sections115")
    _exact_int(s, "s", 1 << 512, -(1 << 512))
    _exact_int(e, "e", 1 << 512, -(1 << 512))
    if type(expected) not in (list, tuple):
        raise ValueError("expected must be an exact list or tuple")
    text_va, text_off, _ = sections115[".text"]
    ro_va, ro_off, ro_sz = sections115[".rodata"]
    chunk = data115[text_off + (s - text_va) : text_off + (e - text_va)]
    ro_vas: set[int] = set()
    for i in range(len(chunk) - 7):
        if chunk[i] in (0x48, 0x4C) and chunk[i + 1] == 0x8D and (chunk[i + 2] & 0xC7) == 0x05:
            disp = struct.unpack_from("<i", chunk, i + 3)[0]
            va = s + i + 7 + disp
            if ro_va <= va < ro_va + ro_sz:
                ro_vas.add(va)
    for exp in expected:
        eb = exp.encode("ascii")
        if not any(
            va + len(eb) <= ro_va + ro_sz
            and data115[ro_off + (va - ro_va) : ro_off + (va - ro_va) + len(eb)] == eb
            for va in ro_vas
        ):
            raise AssertionError(f"FDE 0x{s:x}..0x{e:x} missing RIP-relative .rodata target for {exp!r}")


def build_records(
    data115: bytes,
    sections115: dict[str, tuple[int, int, int]],
    fdes: dict[int, int],
    compiled: dict[str, tuple[bytes, list[int]]],
) -> dict:
    _exact_image_data(data115, "data115")
    _exact_dict(sections115, "sections115")
    _exact_dict(fdes, "fdes")
    _exact_dict(compiled, "compiled")
    text_va, text_off, _ = sections115[".text"]
    rustc_ver = subprocess.check_output([*RUSTC, "--version"], text=True).strip()
    src_bytes = (HERE / "main.rs").read_bytes()

    windows = []
    tot_bytes = 0
    tot_raw = 0
    comp_counts = {"consensus": [0, 0], "staking": [0, 0]}

    for comp, label, hint, start_va, exp_strs in SPECS:
        end_va = fdes[start_va]
        sz = end_va - start_va
        tbytes = data115[text_off + (start_va - text_va) : text_off + (end_va - text_va)]

        best = None
        for sec, (cbytes, ro_list) in sorted(compiled.items()):
            if len(cbytes) != sz:
                continue
            ro_set = set(ro_list)
            mism = [i for i in range(sz) if cbytes[i] != tbytes[i] and i not in ro_set]
            if not mism:
                raw_eq = sum(1 for i in range(sz) if cbytes[i] == tbytes[i])
                if best is None or raw_eq > best[0]:
                    best = (raw_eq, sec, cbytes, ro_list)
        if best is None:
            raise AssertionError(f"no 0-mismatch ThinLTO compiled symbol found for {label} (0x{start_va:x}, {sz} B)")
        raw_eq, sec, cbytes, ro_list = best

        check_rodata_strings_in_fde(data115, sections115, start_va, end_va, exp_strs)

        windows.append(
            {
                "component": comp,
                "label": label,
                "symbol_hint": hint,
                "start_va": f"0x{start_va:x}",
                "end_va": f"0x{end_va:x}",
                "size": sz,
                "target_sha256": hashlib.sha256(tbytes).hexdigest(),
                "compiled_section": sec,
                "compiled_sha256": hashlib.sha256(cbytes).hexdigest(),
                "relocation_offsets": ro_list,
                "raw_equal_bytes": raw_eq,
                "expected_rodata_strings": exp_strs,
            }
        )
        tot_bytes += sz
        tot_raw += raw_eq
        comp_counts[comp][0] += 1
        comp_counts[comp][1] += sz

    return {
        "schema_version": 1,
        "work_item": "RE-008-node115-consensus-staking-debug-byte-matches",
        "target_binary": {
            "path": TARGET_REL,
            "size": TARGET_SIZE,
            "sha256": TARGET_SHA256,
        },
        "rustc_version": rustc_ver,
        "compile_flags": COMPILE_FLAGS,
        "source_file": "main.rs",
        "source_sha256": hashlib.sha256(src_bytes).hexdigest(),
        "summary": {
            "windows": len(windows),
            "total_bytes": tot_bytes,
            "raw_equal_bytes": tot_raw,
            "consensus_windows": comp_counts["consensus"][0],
            "consensus_bytes": comp_counts["consensus"][1],
            "staking_windows": comp_counts["staking"][0],
            "staking_bytes": comp_counts["staking"][1],
        },
        "windows": windows,
    }


def verify_records(
    records: dict,
    data115: bytes,
    sections115: dict[str, tuple[int, int, int]],
    fdes: dict[int, int],
    compiled: dict[str, tuple[bytes, list[int]]],
) -> None:
    _exact_dict(records, "records")
    _exact_image_data(data115, "data115")
    _exact_dict(sections115, "sections115")
    _exact_dict(fdes, "fdes")
    _exact_dict(compiled, "compiled")
    tb = records["target_binary"]
    if len(data115) != tb["size"]:
        raise AssertionError("target binary size mismatch")
    if hashlib.sha256(data115).hexdigest() != tb["sha256"]:
        raise AssertionError("target binary sha256 mismatch")

    src_bytes = (HERE / records["source_file"]).read_bytes()
    if hashlib.sha256(src_bytes).hexdigest() != records["source_sha256"]:
        raise AssertionError("source_sha256 mismatch")

    text_va, text_off, text_sz = sections115[".text"]
    windows = records["windows"]
    check_disjointness(windows, fdes)

    tot_bytes = 0
    tot_raw = 0
    comp_counts = {"consensus": [0, 0], "staking": [0, 0]}

    for w in windows:
        s = int(w["start_va"], 16)
        e = int(w["end_va"], 16)
        sz = int(w["size"])
        if e - s != sz:
            raise AssertionError(f"size math mismatch for {w['label']}")
        if fdes.get(s) != e:
            raise AssertionError(f"FDE mismatch for {w['label']}: {fdes.get(s)} != 0x{e:x}")
        if not (text_va <= s and e <= text_va + text_sz):
            raise AssertionError(f"out of .text: {w['label']}")

        tbytes = data115[text_off + (s - text_va) : text_off + (e - text_va)]
        if hashlib.sha256(tbytes).hexdigest() != w["target_sha256"]:
            raise AssertionError(f"target_sha256 mismatch for {w['label']}")

        sec = w["compiled_section"]
        if sec not in compiled:
            raise AssertionError(f"missing compiled section {sec} for {w['label']}")
        cbytes, ro_list = compiled[sec]
        if len(cbytes) != sz:
            raise AssertionError(f"compiled size mismatch for {w['label']}: {len(cbytes)} != {sz}")
        if hashlib.sha256(cbytes).hexdigest() != w["compiled_sha256"]:
            raise AssertionError(f"compiled_sha256 mismatch for {w['label']}")
        if ro_list != w["relocation_offsets"]:
            raise AssertionError(f"relocation_offsets mismatch for {w['label']}")

        ro_set = set(ro_list)
        non_reloc = [i for i in range(sz) if cbytes[i] != tbytes[i] and i not in ro_set]
        if non_reloc:
            raise AssertionError(f"non-reloc byte diffs for {w['label']}: {non_reloc[:6]}")
        raw_eq = sum(1 for i in range(sz) if cbytes[i] == tbytes[i])
        if raw_eq != w["raw_equal_bytes"]:
            raise AssertionError(f"raw_equal_bytes mismatch for {w['label']}: {raw_eq} != {w['raw_equal_bytes']}")

        check_rodata_strings_in_fde(data115, sections115, s, e, w["expected_rodata_strings"])

        tot_bytes += sz
        tot_raw += raw_eq
        comp = w["component"]
        comp_counts[comp][0] += 1
        comp_counts[comp][1] += sz

    sm = records["summary"]
    if (
        sm["windows"] != len(windows)
        or sm["total_bytes"] != tot_bytes
        or sm["raw_equal_bytes"] != tot_raw
        or sm["consensus_windows"] != comp_counts["consensus"][0]
        or sm["consensus_bytes"] != comp_counts["consensus"][1]
        or sm["staking_windows"] != comp_counts["staking"][0]
        or sm["staking_bytes"] != comp_counts["staking"][1]
    ):
        raise AssertionError("summary totals mismatch")


def run_negative_controls(
    records: dict,
    data115: bytes,
    sections115: dict[str, tuple[int, int, int]],
    fdes: dict[int, int],
    compiled: dict[str, tuple[bytes, list[int]]],
) -> int:
    _exact_dict(records, "records")
    _exact_image_data(data115, "data115")
    _exact_dict(sections115, "sections115")
    _exact_dict(fdes, "fdes")
    _exact_dict(compiled, "compiled")
    def mut_drop_reloc(r: dict) -> None:
        r["windows"][0]["relocation_offsets"] = r["windows"][0]["relocation_offsets"][1:]

    def mut_bad_fde(r: dict) -> None:
        s = int(r["windows"][0]["start_va"], 16)
        sz = int(r["windows"][0]["size"]) + 1
        r["windows"][0]["end_va"] = f"0x{s + sz:x}"
        r["windows"][0]["size"] = sz

    def mut_overlap(r: dict) -> None:
        r["windows"].append(copy.deepcopy(r["windows"][0]))

    def mut_bad_sha(r: dict) -> None:
        r["windows"][0]["target_sha256"] = "0" * 64

    rejected = 0
    for name, fn in [
        ("drop_reloc", mut_drop_reloc),
        ("bad_fde", mut_bad_fde),
        ("internal_overlap", mut_overlap),
        ("bad_target_sha", mut_bad_sha),
    ]:
        mutated = copy.deepcopy(records)
        fn(mutated)
        try:
            verify_records(mutated, data115, sections115, fdes, compiled)
        except AssertionError:
            rejected += 1
        else:
            raise AssertionError(f"negative control {name} was NOT rejected")
    return rejected


def main() -> int:
    _exact_tables()
    ap = argparse.ArgumentParser()
    ap.add_argument("--write", action="store_true", help="regenerate records.json from live ThinLTO build")
    ap.add_argument("--self-test", action="store_true", help="also run negative controls")
    args = ap.parse_args()

    data115 = (REPO / TARGET_REL).read_bytes()
    sections115 = parse_elf_sections(data115)
    fdes = load_fde_map()
    compiled = compile_source(HERE / "main.rs", COMPILE_FLAGS)

    if args.write:
        records = build_records(data115, sections115, fdes, compiled)
        RECORDS_PATH.write_text(json.dumps(records, indent=2) + "\n", encoding="utf-8")
    else:
        records = json.loads(RECORDS_PATH.read_text(encoding="utf-8"))

    verify_records(records, data115, sections115, fdes, compiled)
    sm = records["summary"]
    msg = (
        f"PASS: {sm['windows']}/{sm['windows']} relocation-qualified, "
        f"{sm['total_bytes']} B ({sm['raw_equal_bytes']} raw-equal; "
        f"consensus {sm['consensus_windows']}w/{sm['consensus_bytes']}B, "
        f"staking {sm['staking_windows']}w/{sm['staking_bytes']}B)"
    )
    if args.self_test:
        neg = run_negative_controls(records, data115, sections115, fdes, compiled)
        msg += f", {neg}/{neg} negative controls rejected"
    print(msg)
    return 0


if __name__ == "__main__":
    sys.exit(main())
