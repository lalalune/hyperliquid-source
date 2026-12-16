#!/usr/bin/env python3
"""Live-compiled byte-match verifier for node #115 base/src/l1_map/entry.rs FDEs."""

from __future__ import annotations

import argparse
import bisect
import hashlib
import json
import re
import struct
import subprocess
import sys
import tempfile
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.path.insert(0, str(ROOT / "tools"))
import byte_progress  # noqa: E402

TARGET_REL = "artifacts/node/115/hl-node"
TARGET_SIZE = 105896032
TARGET_SHA256 = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
RUSTC_FLAGS = [
    "rustc",
    "+1.95.0",
    "--edition=2021",
    "--crate-type=lib",
    "--crate-name=foundation_l1_map",
    "-C",
    "opt-level=3",
    "-C",
    "overflow-checks=on",
    "-C",
    "relocation-model=pic",
    "-C",
    "lto=off",
    "--emit=obj",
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
    _exact_path(HERE, "here")
    _exact_path(ROOT, "root")
    _exact_list(RUSTC_FLAGS, "rustc flags")
    _exact_pinned(RUSTC_FLAGS, "rustc flags")
    _exact_str(TARGET_REL, "target rel")
    _exact_str(TARGET_SHA256, "target sha256")
    _exact_int(TARGET_SIZE, "target size", 1 << 512, -(1 << 512))

def parse_elf_sections(data: bytes) -> dict[str, tuple[int, int, int]]:
    _exact_image_data(data, "data")
    (e_shoff,) = struct.unpack_from("<Q", data, 40)
    e_shentsize, e_shnum, e_shstrndx = struct.unpack_from("<HHH", data, 58)
    (shstr_off,) = struct.unpack_from("<Q", data, e_shoff + e_shstrndx * e_shentsize + 24)
    secs: dict[str, tuple[int, int, int]] = {}
    for i in range(e_shnum):
        base = e_shoff + i * e_shentsize
        sh_name, _sh_type, _sh_flags, sh_addr, sh_offset, sh_size = struct.unpack_from(
            "<IIQQQQ", data, base
        )
        end = data.index(b"\x00", shstr_off + sh_name)
        secs[data[shstr_off + sh_name : end].decode()] = (sh_addr, sh_offset, sh_size)
    return secs


def load_fde_extents(bin_path: Path) -> dict[int, int]:
    _exact_path(bin_path, "bin_path")
    tsv = ROOT / "work/index/node-115-fde.tsv"
    extents: dict[int, int] = {}
    if tsv.is_file():
        for line in tsv.read_text().splitlines()[1:]:
            parts = line.split("\t")
            if len(parts) >= 2:
                s = int(parts[0], 16)
                e = int(parts[1], 16)
                extents[s] = e
        if extents:
            return extents
    out = subprocess.check_output(["readelf", "-wF", str(bin_path)], text=True)
    for m in re.finditer(r"FDE cie=\S+ pc=([0-9a-f]+)\.\.([0-9a-f]+)", out):
        extents[int(m.group(1), 16)] = int(m.group(2), 16)
    return extents


def find_l1_map_location_fdes(
    data: bytes, secs: dict[str, tuple[int, int, int]], fde_extents: dict[int, int]
) -> dict[int, list[str]]:
    _exact_image_data(data, "data")
    _exact_dict(secs, "secs")
    _exact_dict(fde_extents, "fde_extents")
    ro_va, ro_off, ro_sz = secs[".rodata"]
    drr_va, drr_off, drr_sz = secs[".data.rel.ro"]
    _rela_va, rela_off, rela_sz = secs[".rela.dyn"]
    text_va, text_off, text_sz = secs[".text"]
    ro_bytes = data[ro_off : ro_off + ro_sz]
    drr_bytes = data[drr_off : drr_off + drr_sz]
    text_bytes = data[text_off : text_off + text_sz]

    needle = b"base/src/l1_map/entry.rs"
    va_set = {ro_va + m.start() for m in re.finditer(re.escape(needle), ro_bytes)}
    locs: dict[int, str] = {}
    for off in range(rela_off, rela_off + rela_sz, 24):
        r_offset, r_info, r_addend = struct.unpack_from("<QQq", data, off)
        if (r_info & 0xFFFFFFFF) == 8 and r_addend in va_set and drr_va <= r_offset < drr_va + drr_sz - 24:
            ln, line, col = struct.unpack_from("<QII", drr_bytes, r_offset - drr_va + 8)
            if ln == len(needle):
                locs[r_offset] = f"base/src/l1_map/entry.rs:{line}:{col}"

    sorted_fdes = sorted(fde_extents.items())
    starts = [s for s, _ in sorted_fdes]
    fde_locs: dict[int, set[str]] = {}
    for i in range(0, len(text_bytes) - 7):
        if text_bytes[i] in (0x48, 0x4C) and text_bytes[i + 1] == 0x8D and (text_bytes[i + 2] & 0xC7) == 0x05:
            (disp,) = struct.unpack_from("<i", text_bytes, i + 3)
            target = text_va + i + 7 + disp
            if target in locs:
                va = text_va + i
                idx = bisect.bisect_right(starts, va) - 1
                if idx >= 0 and sorted_fdes[idx][0] <= va < sorted_fdes[idx][1]:
                    fde_locs.setdefault(sorted_fdes[idx][0], set()).add(locs[target])
    return {s: sorted(v) for s, v in fde_locs.items()}


def compile_l1_map_symbols(lib_rs: Path) -> dict[str, tuple[bytes, list[dict[str, int]]]]:
    _exact_path(lib_rs, "lib_rs")
    with tempfile.TemporaryDirectory() as td:
        obj = Path(td) / "foundation_l1_map.o"
        subprocess.check_call(RUSTC_FLAGS + ["-o", str(obj), str(lib_rs)])
        obj_data = obj.read_bytes()
        (oe_shoff,) = struct.unpack_from("<Q", obj_data, 40)
        oe_shent, oe_shnum, oe_shstrndx = struct.unpack_from("<HHH", obj_data, 58)
        (oshstr_off,) = struct.unpack_from("<Q", obj_data, oe_shoff + oe_shstrndx * oe_shent + 24)
        osecs: list[tuple[str, int, int, int, int]] = []
        rela_by_sec: dict[int, list[dict[str, int]]] = {}
        for i in range(oe_shnum):
            b = oe_shoff + i * oe_shent
            sh_name, sh_type, _sh_flags, _sh_addr, sh_offset, sh_size, _sh_link, sh_info = (
                struct.unpack_from("<IIQQQQII", obj_data, b)
            )
            name = obj_data[oshstr_off + sh_name : obj_data.index(b"\x00", oshstr_off + sh_name)].decode()
            osecs.append((name, sh_type, sh_offset, sh_size, sh_info))
            if sh_type == 4:
                rels = []
                for ro in range(sh_offset, sh_offset + sh_size, 24):
                    r_off, r_info, r_add = struct.unpack_from("<QQq", obj_data, ro)
                    rels.append(
                        {"offset": r_off, "width": 4, "kind": r_info & 0xFFFFFFFF, "addend": r_add}
                    )
                rela_by_sec[sh_info] = rels

        syms_out = subprocess.check_output(["readelf", "-sW", str(obj)], text=True)
        compiled: dict[str, tuple[bytes, list[dict[str, int]]]] = {}
        for line in syms_out.splitlines():
            parts = line.split()
            if len(parts) < 8 or parts[3] != "FUNC" or not parts[7].startswith("_ZN"):
                continue
            sym = parts[7]
            if not any(tok in sym for tok in ("OccupiedEntry", "Entry$LT$")):
                continue
            shndx, sval, ssz = int(parts[6]), int(parts[1], 16), int(parts[2], 0)
            if ssz == 0:
                continue
            _, _, sh_off, _, _ = osecs[shndx]
            cbytes = obj_data[sh_off + sval : sh_off + sval + ssz]
            rels = [
                {
                    "offset": r["offset"] - sval,
                    "width": 4,
                    "kind": r["kind"],
                    "addend": r["addend"],
                }
                for r in rela_by_sec.get(shndx, [])
                if sval <= r["offset"] < sval + ssz
            ]
            if all(r["kind"] in (2, 4, 9, 41, 42) for r in rels):
                compiled[sym] = (cbytes, rels)
        return compiled


def check_no_internal_overlaps(intervals: list[tuple[int, int]]) -> None:
    if type(intervals) not in (list, tuple):
        raise ValueError("intervals must be an exact list or tuple")
    ordered = sorted(intervals)
    for (s1, e1), (s2, _e2) in zip(ordered, ordered[1:]):
        if s2 < e1:
            raise ValueError(f"Overlapping windows: [{hex(s1)}, {hex(e1)}) and {hex(s2)}")


def check_target_digest(data: bytes, expected_sha: str) -> None:
    _exact_image_data(data, "data")
    _exact_str(expected_sha, "expected_sha")
    if len(data) != TARGET_SIZE:
        raise ValueError(f"Unexpected target size: {len(data)} != {TARGET_SIZE}")
    actual = hashlib.sha256(data).hexdigest()
    if actual != expected_sha:
        raise ValueError(f"Target SHA-256 mismatch: {actual} != {expected_sha}")


def method_name(sym: str) -> str:
    _exact_str(sym, "sym")
    for m in ("or_default", "or_insert", "remove_entry", "get_mut", "get"):
        if m in sym:
            return m
    return "entry"


def generate_records() -> dict:
    _exact_tables()
    bin_path = ROOT / TARGET_REL
    data = bin_path.read_bytes()
    check_target_digest(data, TARGET_SHA256)
    secs = parse_elf_sections(data)
    text_va, text_off, _ = secs[".text"]
    fde_extents = load_fde_extents(bin_path)
    fde_locs = find_l1_map_location_fdes(data, secs, fde_extents)

    used: list[tuple[int, int]] = []
    bw = json.loads((ROOT / "research/byte-windows.json").read_text())
    for w in bw["windows"]:
        used.append((w["start"], w["end"]))
    for p in list((ROOT / "research/work-items").glob("*/records.json")) + list(
        (ROOT / "research/work-items").glob("*/census.json")
    ):
        if p.parent == HERE:
            continue
        try:
            j = json.loads(p.read_text())
            for w in j.get("windows", j.get("records", [])):
                if not isinstance(w, dict):
                    continue
                s = w.get("start_va", w.get("start"))
                e = w.get("end_va", w.get("end"))
                if s is None or e is None:
                    continue
                s = int(s, 16) if isinstance(s, str) else int(s)
                e = int(e, 16) if isinstance(e, str) else int(e)
                used.append((s, e))
        except Exception:
            pass
    used.sort()

    def is_used(s: int, e: int) -> bool:
        for us, ue in used:
            if us >= e:
                return False
            if ue > s:
                return True
        return False

    by_size: dict[int, list[tuple[int, int, bytes]]] = {}
    for s in sorted(fde_locs):
        e = fde_extents[s]
        if is_used(s, e):
            continue
        by_size.setdefault(e - s, []).append(
            (s, e, data[text_off + (s - text_va) : text_off + (e - text_va)])
        )

    compiled = compile_l1_map_symbols(HERE / "lib.rs")
    matched: dict[int, dict] = {}
    for sym in sorted(compiled):
        cbytes, rels = compiled[sym]
        for s, e, tbytes in by_size.get(len(cbytes), []):
            if s in matched:
                continue
            res = byte_progress.compare(cbytes, tbytes, rels)
            if res["relocation_qualified"]:
                mname = method_name(sym)
                matched[s] = {
                    "id": f"foundation-l1-map-{mname}-{s:x}",
                    "component": "foundation",
                    "attribution": f"base/src/l1_map/entry.rs::{mname}",
                    "locations": fde_locs[s],
                    "symbol": sym,
                    "start": s,
                    "end": e,
                    "start_va": hex(s),
                    "end_va": hex(e),
                    "bytes": e - s,
                    "raw_equal_bytes": (e - s) - res["relocation_bytes"],
                    "relocation_bytes": res["relocation_bytes"],
                    "relocation_qualified": True,
                    "target_body_sha256": hashlib.sha256(tbytes).hexdigest(),
                    "compiled_body_sha256": hashlib.sha256(cbytes).hexdigest(),
                    "relocations": rels,
                }

    windows = [matched[s] for s in sorted(matched)]
    check_no_internal_overlaps([(w["start"], w["end"]) for w in windows])
    rustc_ver = subprocess.check_output(["rustc", "+1.95.0", "--version"], text=True).strip()
    total_bytes = sum(w["bytes"] for w in windows)
    total_raw = sum(w["raw_equal_bytes"] for w in windows)
    return {
        "schema_version": 1,
        "work_item": "RE-001-node115-foundation-l1-map-byte-matches",
        "component": "foundation",
        "components": ["foundation"],
        "target": {
            "path": TARGET_REL,
            "size_bytes": TARGET_SIZE,
            "sha256": TARGET_SHA256,
        },
        "toolchain": {
            "rustc_version": rustc_ver,
            "profile": "opt-level = 3, overflow-checks = true, relocation-model = pic, lto = off",
        },
        "summary": {
            "window_count": len(windows),
            "total_bytes": total_bytes,
            "raw_equal_bytes": total_raw,
            "relocation_bytes": total_bytes - total_raw,
            "distinct_symbols": len({w["symbol"] for w in windows}),
            "by_method": {
                m: {
                    "windows": sum(1 for w in windows if w["attribution"].endswith(f"::{m}")),
                    "bytes": sum(w["bytes"] for w in windows if w["attribution"].endswith(f"::{m}")),
                }
                for m in sorted({w["attribution"].split("::")[-1] for w in windows})
            },
        },
        "windows": windows,
    }


def verify(self_test: bool = False) -> None:
    _exact_bool(self_test, "self_test")
    _exact_tables()
    records = json.loads((HERE / "records.json").read_text())
    bin_path = ROOT / TARGET_REL
    data = bin_path.read_bytes()
    check_target_digest(data, records["target"]["sha256"])

    secs = parse_elf_sections(data)
    text_va, text_off, _ = secs[".text"]
    fde_extents = load_fde_extents(bin_path)
    fde_locs = find_l1_map_location_fdes(data, secs, fde_extents)
    compiled = compile_l1_map_symbols(HERE / "lib.rs")

    windows = records["windows"]
    check_no_internal_overlaps([(w["start"], w["end"]) for w in windows])

    bw = json.loads((ROOT / "research/byte-windows.json").read_text())
    bw_intervals = [
        (w["start"], w["end"], "dependency" in w)
        for w in bw["windows"]
        if not str(w.get("id", "")).startswith("foundation-l1-map-")
    ]

    first_sample = None
    for w in windows:
        s, e = w["start"], w["end"]
        if fde_extents.get(s) != e:
            raise ValueError(f"FDE mismatch for {hex(s)}: expected end {hex(e)}, got {fde_extents.get(s)}")
        if s not in fde_locs:
            raise ValueError(f"Window {hex(s)} does not reference base/src/l1_map/entry.rs Location")
        for bs, be, is_dep in bw_intervals:
            if bs < e and be > s:
                if is_dep or (bs, be) != (s, e):
                    raise ValueError(f"Window {hex(s)}..{hex(e)} overlaps byte-windows {hex(bs)}..{hex(be)}")

        sym = w["symbol"]
        if sym not in compiled:
            raise ValueError(f"Missing compiled symbol {sym}")
        cbytes, rels = compiled[sym]
        tbytes = data[text_off + (s - text_va) : text_off + (e - text_va)]
        if hashlib.sha256(tbytes).hexdigest() != w["target_body_sha256"]:
            raise ValueError(f"Target body digest mismatch at {hex(s)}")
        if hashlib.sha256(cbytes).hexdigest() != w["compiled_body_sha256"]:
            raise ValueError(f"Compiled body digest mismatch for {sym}")
        if rels != w["relocations"]:
            raise ValueError(f"Relocation list mismatch for {sym}")
        res = byte_progress.compare(cbytes, tbytes, rels)
        if not res["relocation_qualified"]:
            raise ValueError(f"Relocation-qualified comparison failed at {hex(s)}")
        if res["relocation_bytes"] != w["relocation_bytes"]:
            raise ValueError(f"Relocation byte count mismatch at {hex(s)}")
        if first_sample is None:
            first_sample = (cbytes, tbytes, rels)

    assert first_sample is not None
    nc_passed = 0
    if self_test:
        # NC1: tampered target digest rejected
        try:
            check_target_digest(data, "0" * 64)
            raise AssertionError("NC1 failed")
        except ValueError:
            nc_passed += 1

        # NC2: 1-byte non-relocation mutation rejected
        c0, t0, r0 = first_sample
        reloc_set = {o for r in r0 for o in range(r["offset"], r["offset"] + r["width"])}
        mut_idx = next(i for i in range(len(t0)) if i not in reloc_set)
        mutated = bytearray(t0)
        mutated[mut_idx] ^= 0x01
        if byte_progress.compare(c0, bytes(mutated), r0)["relocation_qualified"]:
            raise AssertionError("NC2 failed")
        nc_passed += 1

        # NC3: overlapping relocation field rejected
        bad_rels = r0 + [dict(r0[0], offset=r0[0]["offset"] + 1)]
        try:
            byte_progress.compare(c0, t0, bad_rels)
            raise AssertionError("NC3 failed")
        except ValueError:
            nc_passed += 1

        # NC4: overlapping window pair rejected
        try:
            check_no_internal_overlaps([(0x1000, 0x1080), (0x1040, 0x10A0)])
            raise AssertionError("NC4 failed")
        except ValueError:
            nc_passed += 1

    total_b = sum(w["bytes"] for w in windows)
    raw_b = sum(w["raw_equal_bytes"] for w in windows)
    print(
        f"PASS: {len(windows)}/{len(windows)} relocation-qualified base/src/l1_map/entry.rs FDEs, "
        f"{total_b} B ({raw_b}/{total_b} = {100.0 * raw_b / total_b:.2f}% raw-equal), "
        f"0 overlaps, {nc_passed}/4 negative controls rejected"
    )


def main() -> None:
    _exact_tables()
    ap = argparse.ArgumentParser()
    ap.add_argument("--generate", action="store_true")
    ap.add_argument("--self-test", action="store_true")
    args = ap.parse_args()
    if args.generate:
        rec = generate_records()
        (HERE / "records.json").write_text(json.dumps(rec, indent=2) + "\n")
        print(
            f"Generated {rec['summary']['window_count']} windows "
            f"({rec['summary']['total_bytes']} B, {rec['summary']['raw_equal_bytes']} raw-equal)"
        )
    else:
        verify(self_test=args.self_test)


if __name__ == "__main__":
    main()
