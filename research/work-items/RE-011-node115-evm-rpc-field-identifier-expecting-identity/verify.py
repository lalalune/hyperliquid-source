#!/usr/bin/env python3
"""Rebuild, byte-compare and authenticate this packet's node #115 windows.

Reads spec.json (hand-written claims) and records.json/bodies.bin (generated).
  --generate   compile the sources, compare against the target and write records.json/bodies.bin
  (default)    authenticate target + committed records, recompile and require identical bodies
  --self-test  additionally require every negative control to be rejected
  --no-build   skip the live recompile (static comparison of committed bodies only)
"""
from __future__ import annotations

import argparse
import copy
import hashlib
import json
import os
import struct
import subprocess
import sys
import tempfile
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.path.insert(0, str(ROOT / "tools"))
sys.path.insert(0, str(ROOT / "research" / "work-items" / "RE-002-node115-std-census"))
from byte_progress import compare  # noqa: E402
from census import object_functions  # noqa: E402
from elf_index import sections  # noqa: E402
from fde_extents import eh_frame_records  # noqa: E402

SPEC = json.loads((HERE / "spec.json").read_text(encoding="utf-8"))
TARGET_REL = "artifacts/node/115/hl-node"
TARGET_SHA256 = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
TARGET_SIZE = 105_896_032
RECORDS = HERE / "records.json"
BODIES = HERE / "bodies.bin"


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
    _exact_path(BODIES, "bodies")
    _exact_path(HERE, "here")
    _exact_path(RECORDS, "records")
    _exact_path(ROOT, "root")
    _exact_dict(SPEC, "spec")
    _exact_pinned(SPEC, "spec")
    _exact_str(TARGET_REL, "target rel")
    _exact_str(TARGET_SHA256, "target sha256")
    _exact_int(TARGET_SIZE, "target size", 1 << 512, -(1 << 512))

def sha(data: bytes) -> str:
    _exact_image_data(data, "data")
    return hashlib.sha256(data).hexdigest()


class Target:
    def __init__(self) -> None:
        self.data = (ROOT / TARGET_REL).read_bytes()
        if len(self.data) != TARGET_SIZE or sha(self.data) != TARGET_SHA256:
            raise AssertionError("node #115 target identity mismatch")
        self.secs = sections(self.data)
        self._fdes = None
        self._rela = None

    def off(self, va: int) -> int:
        _exact_int(va, "va", 1 << 512, -(1 << 512))
        for s in self.secs:
            if s["address"] and s["type"] != 8 and s["address"] <= va < s["address"] + s["size"]:
                return s["offset"] + va - s["address"]
        raise AssertionError(f"VA {va:#x} is not file-backed")

    def read(self, va: int, n: int) -> bytes:
        _exact_int(va, "va", 1 << 512, -(1 << 512))
        _exact_int(n, "n", 1 << 512, -(1 << 512))
        o = self.off(va)
        return self.data[o:o + n]

    def rela_addend(self, slot: int):
        """Addend of the R_X86_64_RELATIVE entry applied at `slot`, or None."""
        _exact_int(slot, "slot", 1 << 512, -(1 << 512))
        if self._rela is None:
            sec = next(s for s in self.secs if s["name"] == ".rela.dyn")
            self._rela = {}
            for o in range(sec["offset"], sec["offset"] + sec["size"], 24):
                r_offset, r_info, r_addend = struct.unpack_from("<QQq", self.data, o)
                if r_info & 0xFFFFFFFF == 8:
                    self._rela[r_offset] = r_addend
        return self._rela.get(slot)

    def fde_end(self, start: int) -> int:
        _exact_int(start, "start", 1 << 512, -(1 << 512))
        if self._fdes is None:
            _, fdes = eh_frame_records(self.data, self.secs)
            self._fdes = {}
            for f in fdes:
                if f["start"] in self._fdes:
                    raise AssertionError(f"duplicate FDE start {f['start']:#x}")
                self._fdes[f["start"]] = f["end"]
        if start not in self._fdes:
            raise AssertionError(f"no .eh_frame FDE starts at {start:#x}")
        return self._fdes[start]


def compile_objects() -> tuple[list[tuple[str, bytes, list]], str]:
    """Compile every spec source with the pinned rustc and return FUNC bodies."""
    build = SPEC["build"]
    version = subprocess.check_output(["rustc", build["toolchain"], "--version"], text=True).strip()
    if version != build["rustc_version"]:
        raise AssertionError(f"unexpected rustc: {version}")
    out = []
    with tempfile.TemporaryDirectory(prefix="cl-evm-verify-") as td:
        for i, src in enumerate(build["sources"]):
            obj = Path(td) / f"u{i}.o"
            subprocess.run(
                ["rustc", build["toolchain"], *build["flags"], f"--crate-name={src['crate_name']}",
                 "--emit=obj", "-o", str(obj), str(ROOT / src["path"])],
                check=True, cwd=td,
            )
            for syms, body, rels in object_functions(obj.read_bytes()):
                out.append((syms[0], body, rels))
    return out, version


def reloc_rows(body: bytes, target: bytes, rels: list) -> list[dict]:
    _exact_image_data(body, "body")
    _exact_image_data(target, "target")
    if type(rels) not in (list, tuple):
        raise ValueError("rels must be an exact list or tuple")
    rows = []
    for off, kind, addend in rels:
        row = {"offset": off, "type": kind, "addend": addend, "width": 4}
        if kind in (41, 42) and body[off - 2] == 0x8B and target[off - 2] == 0x8D:
            row["relaxation"] = "gotpcrelx-mov-lea"
        elif kind == 41 and body[off - 2:off] == b"\xff\x15" and target[off - 2:off] == b"\x67\xe8":
            row["relaxation"] = "gotpcrelx-call"
        rows.append(row)
    return rows


def check_data(t: Target, window: dict) -> list[dict]:
    """Authenticate target data the reconstructed source depends on."""
    if type(t) is bool or type(t) is float or (isinstance(t, (str, bytes, bytearray, list, tuple, dict, set, frozenset, int)) and type(t) not in (str, bytes, bytearray, list, tuple, dict, set, frozenset, int)):
        raise ValueError("t must be exact")
    _exact_dict(window, "window")
    done = []
    for chk in window.get("data_checks", []):
        va = int(chk["va"], 16)
        want = bytes.fromhex(chk["hex"]) if "hex" in chk else chk["text"].encode("utf-8")
        got = t.read(va, len(want))
        if got != want:
            raise AssertionError(f"{window['id']}: target data at {va:#x} is {got.hex()}, expected {want.hex()}")
        done.append({"va": chk["va"], "bytes": len(want), "sha256": sha(got), "what": chk["what"]})
    for chk in window.get("rip_checks", []):
        # A RIP-relative disp32 at body offset `at` must resolve to `va`.
        start = int(window["start"], 16)
        body = t.read(start, int(window["size"]))
        disp = struct.unpack_from("<i", body, chk["at"])[0]
        resolved = start + chk["at"] + 4 + chk.get("trailing", 0) + disp
        if resolved != int(chk["va"], 16):
            raise AssertionError(f"{window['id']}: disp32 at +{chk['at']} resolves to {resolved:#x}, expected {chk['va']}")
        done.append({"rip_at": chk["at"], "va": chk["va"], "what": chk["what"]})
    for chk in window.get("rela_checks", []):
        # A relative relocation at `slot` must point at `va` (vtable slots, record pointers).
        slot, want_va = int(chk["slot"], 16), int(chk["va"], 16)
        if t.rela_addend(slot) != want_va:
            raise AssertionError(f"{window['id']}: .rela.dyn slot {slot:#x} does not name {want_va:#x}")
        done.append({"slot": chk["slot"], "va": chk["va"], "what": chk["what"]})
    return done


def build_records(t: Target) -> tuple[dict, bytes]:
    if type(t) is bool or type(t) is float or (isinstance(t, (str, bytes, bytearray, list, tuple, dict, set, frozenset, int)) and type(t) not in (str, bytes, bytearray, list, tuple, dict, set, frozenset, int)):
        raise ValueError("t must be exact")
    funcs, version = compile_objects()
    blob = bytearray()
    records = []
    for w in SPEC["windows"]:
        start = int(w["start"], 16)
        end = t.fde_end(start)
        if end - start != w["size"]:
            raise AssertionError(f"{w['id']}: FDE extent {end - start} != spec size {w['size']}")
        target = t.read(start, end - start)
        cands = [f for f in funcs if w["symbol_token"] in f[0]]
        if len(cands) != 1:
            raise AssertionError(f"{w['id']}: {len(cands)} compiled symbols match {w['symbol_token']!r}")
        sym, body, rels = cands[0]
        rec = {
            "id": w["id"], "component": SPEC["component"], "label": w["label"], "symbol": sym,
            "start": start, "end": end, "start_va": hex(start), "end_va": hex(end),
            "target_body_sha256": sha(target), "source_offset": len(blob),
            "source_length": len(body), "source_body_sha256": sha(body),
        }
        if len(body) != len(target):
            if w.get("expect") != "extent-mismatch":
                raise AssertionError(f"{w['id']}: built {len(body)} B != target {len(target)} B")
            rec.update({"status": "unmatched-extent", "relocations": None})
        else:
            rows = reloc_rows(body, target, rels)
            cmp = compare(body, target, rows)
            status = ("raw-equal" if cmp["raw_equal"] else
                      "relocation-qualified" if cmp["relocation_qualified"] else "unmatched")
            if status != w.get("expect", "relocation-qualified"):
                raise AssertionError(f"{w['id']}: status {status}, non-reloc diffs "
                                     f"{cmp['non_relocation_difference_offsets'][:16]}")
            rec.update({
                "status": status, "bytes": cmp["bytes"], "raw_equal_bytes": cmp["raw_equal_bytes"],
                "relocation_bytes": cmp["relocation_bytes"],
                "non_relocation_difference_offsets": cmp["non_relocation_difference_offsets"],
                "relocations": rows,
            })
        rec["data_checks"] = check_data(t, w)
        blob += body
        records.append(rec)
    spans = sorted((r["start"], r["end"]) for r in records)
    for (_, e1), (s2, _) in zip(spans, spans[1:]):
        if e1 > s2:
            raise AssertionError("internal window overlap")
    doc = {
        "schema_version": 1,
        "packet": SPEC["packet"],
        "task": SPEC["task"],
        "component": SPEC["component"],
        "target": {"path": TARGET_REL, "sha256": TARGET_SHA256, "size": TARGET_SIZE},
        "build": {**SPEC["build"], "rustc_version": version,
                  "source_sha256": {s["path"]: sha((ROOT / s["path"]).read_bytes()) for s in SPEC["build"]["sources"]}},
        "bodies": {"path": "bodies.bin", "sha256": sha(bytes(blob)), "bytes": len(blob)},
        "summary": summarize(records),
        "records": records,
    }
    return doc, bytes(blob)


def summarize(records: list[dict]) -> dict:
    if type(records) not in (list, tuple):
        raise ValueError("records must be an exact list or tuple")
    aligned = [r for r in records if r["status"] != "unmatched-extent"]
    return {
        "windows": len(records),
        "target_bytes": sum(r["end"] - r["start"] for r in records),
        "raw_equal_windows": sum(r["status"] == "raw-equal" for r in records),
        "relocation_qualified_windows": sum(r["status"] == "relocation-qualified" for r in records),
        "unmatched_windows": sum(r["status"] in ("unmatched", "unmatched-extent") for r in records),
        "raw_equal_bytes": sum(r["raw_equal_bytes"] for r in aligned),
        "relocation_bytes": sum(r["relocation_bytes"] for r in aligned),
    }


def verify(doc: dict, blob: bytes, t: Target, build: bool = True) -> None:
    _exact_dict(doc, "doc")
    _exact_image_data(blob, "blob")
    if type(t) is bool or type(t) is float or (isinstance(t, (str, bytes, bytearray, list, tuple, dict, set, frozenset, int)) and type(t) not in (str, bytes, bytearray, list, tuple, dict, set, frozenset, int)):
        raise ValueError("t must be exact")
    _exact_bool(build, "build")
    if doc["target"]["sha256"] != TARGET_SHA256 or doc["packet"] != SPEC["packet"]:
        raise AssertionError("records are bound to another target or packet")
    if sha(blob) != doc["bodies"]["sha256"] or len(blob) != doc["bodies"]["bytes"]:
        raise AssertionError("bodies.bin digest mismatch")
    for path, want in doc["build"]["source_sha256"].items():
        if sha((ROOT / path).read_bytes()) != want:
            raise AssertionError(f"source changed since generation: {path}")
    spec_by_id = {w["id"]: w for w in SPEC["windows"]}
    if [r["id"] for r in doc["records"]] != [w["id"] for w in SPEC["windows"]]:
        raise AssertionError("record list differs from spec")
    for r in doc["records"]:
        w = spec_by_id[r["id"]]
        if r["component"] != SPEC["component"]:
            raise AssertionError(f"{r['id']}: component mismatch")
        if not any(tok in r["symbol"] for tok in SPEC["first_party_symbol_tokens"]):
            raise AssertionError(f"{r['id']}: symbol {r['symbol']} is not from this packet's crates")
        if r["start"] != int(w["start"], 16) or t.fde_end(r["start"]) != r["end"]:
            raise AssertionError(f"{r['id']}: window is not one complete .eh_frame FDE")
        target = t.read(r["start"], r["end"] - r["start"])
        if sha(target) != r["target_body_sha256"]:
            raise AssertionError(f"{r['id']}: target body digest mismatch")
        body = blob[r["source_offset"]:r["source_offset"] + r["source_length"]]
        if sha(body) != r["source_body_sha256"]:
            raise AssertionError(f"{r['id']}: source body digest mismatch")
        if r["status"] == "unmatched-extent":
            if len(body) == len(target) or r["relocations"] is not None:
                raise AssertionError(f"{r['id']}: extent mismatch record is inconsistent")
        else:
            cmp = compare(body, target, r["relocations"])
            status = ("raw-equal" if cmp["raw_equal"] else
                      "relocation-qualified" if cmp["relocation_qualified"] else "unmatched")
            if (status != r["status"] or cmp["raw_equal_bytes"] != r["raw_equal_bytes"]
                    or cmp["relocation_bytes"] != r["relocation_bytes"]
                    or cmp["non_relocation_difference_offsets"] != r["non_relocation_difference_offsets"]):
                raise AssertionError(f"{r['id']}: recorded comparison does not reproduce")
        if check_data(t, w) != r["data_checks"]:
            raise AssertionError(f"{r['id']}: data checks do not reproduce")
    if summarize(doc["records"]) != doc["summary"]:
        raise AssertionError("summary mismatch")
    if build:
        fresh, fresh_blob = build_records(t)
        if fresh["records"] != doc["records"] or fresh_blob != blob:
            raise AssertionError("live rebuild differs from committed records")


def negative_controls(doc: dict, blob: bytes, t: Target) -> int:
    _exact_dict(doc, "doc")
    _exact_image_data(blob, "blob")
    if type(t) is bool or type(t) is float or (isinstance(t, (str, bytes, bytearray, list, tuple, dict, set, frozenset, int)) and type(t) not in (str, bytes, bytearray, list, tuple, dict, set, frozenset, int)):
        raise ValueError("t must be exact")
    def rejected(d, b) -> bool:
        try:
            verify(d, b, t, build=False)
        except (AssertionError, ValueError):
            return True
        return False

    count = 0
    bad = copy.deepcopy(doc); bad["target"]["sha256"] = "0" * 64
    count += rejected(bad, blob)
    bad = copy.deepcopy(doc); bad["records"][0]["target_body_sha256"] = "f" * 64
    count += rejected(bad, blob)
    # Flip one non-relocation byte of the first compiled body.
    r0 = doc["records"][0]
    masked = {o + i for row in (r0["relocations"] or []) for o in [row["offset"]] for i in range(4)}
    idx = next(i for i in range(r0["source_length"]) if i not in masked)
    tampered = bytearray(blob); tampered[r0["source_offset"] + idx] ^= 0x01
    bad = copy.deepcopy(doc); bad["bodies"]["sha256"] = sha(bytes(tampered))
    bad["records"][0]["source_body_sha256"] = sha(bytes(tampered[r0["source_offset"]:r0["source_offset"] + r0["source_length"]]))
    count += rejected(bad, bytes(tampered))
    # Shift a window by one byte: no longer an FDE.
    bad = copy.deepcopy(doc); bad["records"][0]["start"] += 1
    count += rejected(bad, blob)
    # Foreign (dependency) symbol attribution.
    bad = copy.deepcopy(doc); bad["records"][0]["symbol"] = "_ZN4core3ptr13drop_in_place17h0000000000000000E"
    count += rejected(bad, blob)
    return count


def main() -> int:
    _exact_tables()
    ap = argparse.ArgumentParser()
    ap.add_argument("--generate", action="store_true")
    ap.add_argument("--self-test", action="store_true")
    ap.add_argument("--no-build", action="store_true")
    args = ap.parse_args()
    t = Target()
    if args.generate:
        doc, blob = build_records(t)
        BODIES.write_bytes(blob)
        RECORDS.write_text(json.dumps(doc, indent=1) + "\n", encoding="utf-8")
        lines = []
        for r in doc["records"]:
            body = blob[r["source_offset"]:r["source_offset"] + r["source_length"]]
            target = t.read(r["start"], r["end"] - r["start"])
            lines += [f"== {r['id']} {r['start_va']}..{r['end_va']} status={r['status']} symbol={r['symbol']}",
                      f"target {target.hex()}", f"built  {body.hex()}"]
            if r["status"] != "unmatched-extent":
                diffs = [i for i, (a, b) in enumerate(zip(body, target)) if a != b]
                lines += [f"raw difference offsets ({len(diffs)}): {diffs}",
                          f"relocations: {json.dumps(r['relocations'])}",
                          f"non-relocation difference offsets: {r['non_relocation_difference_offsets']}"]
            else:
                lines += [f"extent: target {len(target)} B, built {len(body)} B; no aligned comparison"]
        (HERE / "comparison.txt").write_text("\n".join(lines) + "\n", encoding="utf-8")
        print("generated", json.dumps(doc["summary"]))
        return 0
    doc = json.loads(RECORDS.read_text(encoding="utf-8"))
    blob = BODIES.read_bytes()
    verify(doc, blob, t, build=not args.no_build)
    if args.self_test:
        n = negative_controls(doc, blob, t)
        if n != 5:
            raise AssertionError(f"only {n}/5 negative controls rejected")
    print("PASS", SPEC["packet"], json.dumps(doc["summary"]),
          "live-rebuild=" + ("no" if args.no_build else "yes"),
          "negative-controls=5/5" if args.self_test else "")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
