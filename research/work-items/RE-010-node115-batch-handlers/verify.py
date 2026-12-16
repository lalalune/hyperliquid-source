#!/usr/bin/env python3
"""RE-010. Central batch handlers and downstream conversion and account state."""
import struct
import argparse
import re
import importlib.util
import json
import os
from pathlib import Path
import subprocess
import tempfile

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
SWITCH = HERE.parent / "RE-010-node115-dispatch-switches"
BASE = HERE.parent / "RE-010-node115-action-dispatch-logic-byte-matches/harness"
SPEC = importlib.util.spec_from_file_location("dispatch_switches_115", SWITCH / "verify.py")
d = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(d)
require = d.require
SRC = ROOT / "src/action-dispatch/src"
SELECTORS = {2: 0x2784740, 3: 0x27852b0, 4: 0x2785a10}
SINKS = {2: 0x2cf02c0, 3: 0x2c2c470, 4: 0x2c2f7d0}
NAMES = {2: "batch_modify", 3: "cancel", 4: "cancel_by_cloid"}
FAMILIES = {f"route_{i}": i for i in SELECTORS}
INNER = ["--edition", "2021", "-Copt-level=3", "-Coverflow-checks=yes",
         "--crate-name", "inner", "--crate-type", "rlib", "inner.rs"]
FLAGS = ["--crate-type", "bin", "--crate-name", "ad_val_ref", "--edition", "2021",
         "--emit=obj", "-Copt-level=3", "-Coverflow-checks=yes", "-Ccodegen-units=16", "-Clto=thin"]
CARGO = ["cargo", "+1.95.0", "build", "--locked", "--release", "--offline", "-p", "ad_val_ref"]
INPUTS = ["Cargo.toml", "Cargo.lock", "ad_val_ref/Cargo.toml", "ad_val_ref/src/main.rs",
          "ad_val_ref/src/other.rs", "eq_lib/Cargo.toml", "eq_lib/src/lib.rs"]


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
    _exact_path(BASE, "base")
    _exact_list(CARGO, "cargo")
    _exact_pinned(CARGO, "cargo")
    _exact_dict(FAMILIES, "families")
    _exact_pinned(FAMILIES, "families")
    _exact_list(FLAGS, "flags")
    _exact_pinned(FLAGS, "flags")
    _exact_path(HERE, "here")
    _exact_list(INNER, "inner")
    _exact_pinned(INNER, "inner")
    _exact_list(INPUTS, "inputs")
    _exact_pinned(INPUTS, "inputs")
    _exact_dict(NAMES, "names")
    _exact_pinned(NAMES, "names")
    _exact_path(ROOT, "root")
    _exact_dict(SELECTORS, "selectors")
    _exact_pinned(SELECTORS, "selectors")
    _exact_dict(SINKS, "sinks")
    _exact_pinned(SINKS, "sinks")
    _exact_dict(SITES, "sites")
    _exact_pinned(SITES, "sites")
    _exact_path(SRC, "src")
    _exact_path(SWITCH, "switch")

def inputs():
    return {name: (HERE / name).read_bytes() for name in ("main.rs", "inner.rs")} | {
        name: (SRC / name).read_bytes() for name in ("dispatch.rs",)
    } | {"other.rs": (BASE / "ad_val_ref/src/other.rs").read_bytes()}


def compile_handlers(deps):
    if deps is not None:
        _exact_path(deps, "deps")
    work = ROOT / "work"
    work.mkdir(exist_ok=True)
    if deps is None:
        target = work / HERE.name / "target"
        env = dict(os.environ, CARGO_TARGET_DIR=str(target))
        env.setdefault("CARGO_BUILD_JOBS", "2")
        subprocess.run(CARGO, cwd=BASE, env=env, check=True)
        deps = target / "release/deps"
    deps = deps.resolve()
    args = ["rustc", "+1.95.0", *FLAGS, "-L", f"dependency={deps}"]
    for crate in ("eq_lib", "indexmap", "tikv_jemallocator"):
        lib, = deps.glob(f"lib{crate}-*.rlib")
        args.extend(["--extern", f"{crate}={lib}"])
    args.extend(["--extern", "inner=libinner.rlib"])
    with tempfile.TemporaryDirectory(dir=work) as temp:
        out = Path(temp)
        for name, blob in inputs().items():
            (out / name).write_bytes(blob)
        subprocess.run(["rustc", "+1.95.0", *INNER], cwd=out, check=True)
        subprocess.run([*args, "main.rs"], cwd=out, check=True)
        found = {}
        for path in sorted(out.glob("ad_val_ref.ad_val_ref.*.rcgu.o")):
            obj = d.Object(path.read_bytes())
            for symbol, idx, value, size in obj.functions:
                for name in FAMILIES:
                    if not symbol.startswith(f"_ZN10ad_val_ref{len(name)}{name}17h"):
                        continue
                    section = obj.sections[idx]["name"]
                    body = obj.data[section]
                    require(section == ".text." + symbol and value == 0 and size == len(body),
                            "function extent")
                    rel = [dict(offset=off, width=4, kind=kind, addend=addend, symbol=label)
                           for off, kind, label, addend in obj.relocations(section)]
                    require(name not in found, "duplicate root")
                    found[name] = symbol, body, rel
        require(found.keys() == FAMILIES.keys(), "missing Rust root")
        return found


def expected(index):
    if index is not None:
        _exact_int(index, "index", 1 << 512, -(1 << 512))
    common = [("alias_override", 4, 0x2a8ab70), ("4hash17h", 4, 0x4717440),
              ("get_index_of", 4, 0x3ed25b0)]
    if index == 2:
        common.extend([("7discard17h", 4, 0x42320d0), ("memcmp", 9, 0x64dfb50),
                       ("memcmp", 9, 0x64dfb50)])
    common.extend([("12collect_keys17h", 4, SELECTORS[index]), ("6check117h", 4, 0x2c202b0),
                   ("6check217h", 4, 0x2c206b0)])
    cleanup = ("dying_next", 4, 0x2443a40)
    if index == 2:
        common.extend([("5apply17h", 4, SINKS[index]), cleanup])
    else:
        common.extend([("_rjem_malloc", 9, 0x64df480), ("memcpy", 9, 0x64df508),
                       cleanup, ("6cancel17h", 4, SINKS[index])])
    common.extend([("anon.", 2, 0x6493b30), ("panic_bounds_check", 9, 0x64df620)])
    if index != 2:
        common.append(("handle_error", 9, 0x64df498))
    return common + [("4drop17h", 4, 0x2474630), ("_Unwind_Resume", 4, 0x63f0a50),
                     ("panic_in_cleanup", 9, 0x64df4c0)]


def prior_branch(body, target):
    """Compare branch destinations by instruction number across the 1-byte shift."""
    _exact_image_data(body, "body")
    _exact_image_data(target, "target")
    def sequence(data):
        ops = d.decode(data, 0)
        positions = {offset: pos for pos, offset in enumerate(ops)}
        parsed = []
        for at, ins in ops.items():
            op = ins.mnemonic
            if op.startswith("j"):
                dest = int(ins.op_str, 0)
                require(dest in positions, "invalid branch")
                parsed.append((op, positions[dest]))
            elif op == "call" or (op == "lea" and "rip" in ins.op_str):
                parsed.append((op, bytes(ins.bytes[:-4])))
            elif op == "nop":
                parsed.append((op,))
            else:
                parsed.append((op, bytes(ins.bytes)))
        return parsed, positions

    left, source = sequence(body)
    right, native = sequence(target)
    pos = native[0x227]
    require(pos == source[0x227] and left[pos-1] == ("test", bytes.fromhex("85c0")),
            "prior comparison")
    require(right[pos:pos+2] == [("je", native[0x4be]), ("jmp", native[0x237])] and
            left[pos:pos+2] == [("jne", source[0x236]), ("jmp", source[0x4be])] and
            native[0x4be] == source[0x4be] and native[0x237] == source[0x236],
            "unequal prior-key edges")
    require(left[:pos] == right[:pos] and left[pos+2:] == right[pos+2:], "other instruction")
    return dict(instructions=len(left), equal_edge=0x4be, unequal_edge=0x237,
                rebuilt_unequal_edge=0x236, changed_pair=0x227)


def check(index, start, body, target, rel, bindings):
    _exact_int(index, "index", 1 << 512, -(1 << 512))
    _exact_int(start, "start", 1 << 512, -(1 << 512))
    _exact_image_data(body, "body")
    _exact_image_data(target, "target")
    if type(rel) not in (list, tuple):
        raise ValueError("rel must be an exact list or tuple")
    _exact_dict(bindings, "bindings")
    require(len(body) == len(target), "wrong extent")
    linked = {}
    for ins in d.decode(target, start).values():
        if ins.mnemonic == "call" or (ins.mnemonic == "lea" and "rip" in ins.op_str):
            kind = 2 if ins.mnemonic == "lea" else 9 if ins.bytes[:2] == b"\xff\x15" else 4
            linked[ins.address + ins.size - 4 - start] = (kind, d.dest(ins))
    wanted = expected(index)
    require(len(linked) == len(wanted) == len(rel), "operand count")
    for field, (marker, kind, address) in zip(rel, wanted, strict=True):
        pos, label = field["offset"], field["symbol"]
        require(marker in label and field["width"] == 4 and field["kind"] == kind
                and field["addend"] == -4 and body[pos:pos+4] == bytes(4), "object relocation")
        require(linked.get(pos) == (kind, address), "linked operand")
        require(bindings.setdefault(label, address) == address, f"inconsistent symbol {label}")
    metrics = d.compare(body, target, rel)
    if index == 2:
        require(len(metrics["non_relocation_difference_offsets"]) == 77, "difference count")
        prior_branch(body, target)
    else:
        require(metrics["relocation_qualified"], "non-relocation difference")
    return metrics


def slots(image):
    _exact_obj(image, "image")
    relative = image.relative()
    resolved = {0x64df620: 0x1680cbf, 0x64df4c0: 0x1680cab, 0x64df480: 0x6355830,
                0x64df498: 0x141e264, 0x64e5ae8: 0x421a520, 0x64e6a80: 0x421a3c0}
    for slot, target in resolved.items():
        require(relative.get(slot) == target, "wrong relative slot")
    imports = {0x64dfb50: "memcmp", 0x64df508: "memcpy"}
    seen = set()
    for pos, kind, addend, symbol in image.relocations():
        if pos in imports:
            require(kind == 6 and addend == 0, "GLOB_DAT")
            sym = image.named[".dynsym"]["offset"] + symbol*24
            name = image.named[".dynstr"]["offset"] + struct.unpack_from("<I", image.blob, sym)[0]
            require(image.blob[name:name+7] == imports[pos].encode() + bytes(1), "wrong import")
            seen.add(pos)
    require(seen == imports.keys(), "missing import")
    return {hex(k): hex(v) for k, v in resolved.items()} | {hex(k): v for k, v in imports.items()}


# Selected instructions beyond the three complete comparisons.
SITES = {
    0x2cf02c0: {
        0x2cf034d: "cmp rbp, 0x2711",
        0x2cf038c: "movzx ecx, byte ptr [r12 + 0x18]",
        0x2cf03da: "call 0x231cae0",
        0x2cf040e: "xor eax, eax",
    },
    0x231cae0: {
        0x231cbb1: "call 0x2702b60",
    },
    0x2702b60: {
        0x2702bb0: "mov rax, qword ptr [r12 + 0x10]",
        0x2702bc4: "movups xmm0, xmmword ptr [r12 + 0x18]",
        0x2702be8: "mov rax, qword ptr [r12 + 0x48]",
        0x2702c05: "movzx r9d, byte ptr [rbx]",
        0x2702c23: "call 0x2c26ca0",
        0x2702c86: "add r13, 0x70",
        0x2702c8a: "add r12, 0x50",
    },
    0x2c2c470: {
        0x2c2c491: "cmp r13, 0x2711",
        0x2c2c4e3: "call 0x231c580",
        0x2c2c4e8: "movzx eax, byte ptr [r12 + 0x18]",
        0x2c2c4fb: "mov rax, qword ptr [r15 + 0xb50]",
        0x2c2c502: "add rax, r13",
        0x2c2c505: "mov rcx, 0xffffffffffffffff",
        0x2c2c50c: "cmovae rcx, rax",
        0x2c2c510: "mov byte ptr [rsp + 6], 2",
        0x2c2c515: "cmovae rcx, rax",
        0x2c2c519: "mov qword ptr [r15 + 0xb50], rcx",
        0x2c2c523: "call qword ptr [rip + 0x38b95bf]",
        0x2c2c52b: "jne 0x2c2c53a",
        0x2c2c530: "call qword ptr [rip + 0x38ba54a]",
        0x2c2c538: "je 0x2c2c550",
        0x2c2c53a: "mov eax, dword ptr [r15 + 0x68]",
        0x2c2c53e: "mov dword ptr [r15 + 0x4290], eax",
        0x2c2c545: "mov rax, qword ptr [r15 + 0x60]",
        0x2c2c549: "mov qword ptr [r15 + 0x4288], rax",
        0x2c2c59b: "call 0x231d1c0",
    },
    0x2c2f7d0: {
        0x2c2f7ee: "cmp r13, 0x2711",
        0x2c2f84f: "call 0x231aec0",
        0x2c2f854: "movzx eax, byte ptr [r12 + 0x18]",
        0x2c2f867: "mov rax, qword ptr [r15 + 0xb50]",
        0x2c2f86e: "add rax, r13",
        0x2c2f871: "mov rcx, 0xffffffffffffffff",
        0x2c2f878: "cmovae rcx, rax",
        0x2c2f87c: "mov byte ptr [rsp + 6], 3",
        0x2c2f881: "cmovae rcx, rax",
        0x2c2f885: "mov qword ptr [r15 + 0xb50], rcx",
        0x2c2f88f: "call qword ptr [rip + 0x38b6253]",
        0x2c2f897: "jne 0x2c2f8a6",
        0x2c2f89c: "call qword ptr [rip + 0x38b71de]",
        0x2c2f8a4: "je 0x2c2f8bc",
        0x2c2f8a6: "mov eax, dword ptr [r15 + 0x68]",
        0x2c2f8aa: "mov dword ptr [r15 + 0x4290], eax",
        0x2c2f8b1: "mov rax, qword ptr [r15 + 0x60]",
        0x2c2f8b5: "mov qword ptr [r15 + 0x4288], rax",
        0x2c2f907: "call 0x231d1c0",
    },
    0x231c580: {
        0x231c620: "mov rcx, qword ptr [r13 + rax]",
        0x231c625: "mov edx, dword ptr [r13 + rax + 8]",
        0x231c62a: "mov dword ptr [r15 + rax*2], edx",
        0x231c62e: "mov byte ptr [r15 + rax*2 + 8], 0",
        0x231c634: "mov qword ptr [r15 + rax*2 + 0x10], rcx",
        0x231c644: "add rax, 0x10",
    },
    0x231aec0: {
        0x231af5f: "lea rcx, [r14 + 9]",
        0x231af70: "movups xmm0, xmmword ptr [r13]",
        0x231af75: "movaps xmmword ptr [rsp + 0x10], xmm0",
        0x231af7a: "mov edx, dword ptr [r13 + 0x10]",
        0x231af7e: "mov dword ptr [rcx - 9], edx",
        0x231af81: "mov byte ptr [rcx - 1], 1",
        0x231af85: "movaps xmm0, xmmword ptr [rsp + 0x10]",
        0x231af8a: "movups xmmword ptr [rcx], xmm0",
        0x231af90: "add rcx, 0x20",
        0x231af94: "add r13, 0x14",
    },
    0x231d1c0: {
        0x231d1dd: "imul rsi, r15, 0x70",
        0x231d27c: "call 0x2704e50",
    },
    0x2704e50: {
        0x2704f13: "add r14, 0x70",
        0x2704f17: "add rbx, 0x20",
        0x2704f26: "mov eax, dword ptr [rbx]",
        0x2704f38: "movups xmm0, xmmword ptr [rbx + 8]",
        0x2704f87: "call 0x2c6ad70",
    },
    0x42320d0: {
        0x42320d5: "movzx eax, word ptr [rdi]",
        0x423210b: "cmp eax, 0x15f",
        0x4232112: "add eax, 0xffffff10",
        0x4232117: "cmp eax, 0x19",
        0x423211a: "ja 0x423228a",
        0x423228a: "pop rbx",
    },
}


def check_sites(start, body):
    _exact_int(start, "start", 1 << 512, -(1 << 512))
    _exact_image_data(body, "body")
    ops = d.decode(body, start)
    for va, expected_op in SITES[start].items():
        require(va in ops and ops[va].mnemonic + " " + ops[va].op_str == expected_op,
                f"downstream instruction {va:#x}")


def caller_set(image, start, body):
    _exact_obj(image, "image")
    _exact_int(start, "start", 1 << 512, -(1 << 512))
    _exact_image_data(body, "body")
    compares = [i for i in d.decode(body, start).values() if i.mnemonic == "pcmpeqb"]
    require(len(compares) == 16, "comparison count")
    records = []
    for i in range(0, 16, 2):
        address = []
        for ins, register in zip(compares[i:i+2], ("xmm1", "xmm0"), strict=True):
            require(ins.op_str.startswith(register + ", xmmword ptr [rip "), "constant reference")
            address.append(ins.address + ins.size + struct.unpack_from("<i", ins.bytes, ins.size-4)[0])
        tail, head = map(image.offset, address)
        require(image.blob[tail+4:tail+16] == bytes(12), "comparison padding")
        key = image.blob[head:head+16] + image.blob[tail:tail+4]
        records.append(dict(va=start, head=address[1], tail=address[0], key=key.hex()))
    return records


def verify_sets(keys, source):
    if type(keys) not in (list, tuple):
        raise ValueError("keys must be an exact list or tuple")
    _exact_str(source, "source")
    rows = source.split("pub const EXPANDED_WINDOW_ADDRESSES:", 1)[1].split("];", 1)[0]
    data = bytes(int(v, 16) for v in re.findall(r"0x([0-9a-f]{2})\b", rows))
    require(len(data) == 19*20, "nonce set size")
    # Each source group is sorted. Keep the two target comparison orders explicit.
    order = [0, 2, 3, 6, 1, 4, 5, 7, 8, 13, 11, 9, 12, 15, 14, 10]
    require(len(set(keys)) == 16 and keys == [data[i*20:i*20+20] for i in order],
            "two caller sets")


def check_downstream(image):
    _exact_obj(image, "image")
    bodies = {}
    users = []
    for start in (*SITES, 0x421a520, 0x421a3c0):
        _, end = image.exact_fde(start)
        body = image.blob[image.offset(start):image.offset(end)]
        if start in SITES:
            check_sites(start, body)
        else:
            users.extend(caller_set(image, start, body))
        bodies[hex(start)] = dict(end=end, sha256=d.digest(body))
    verify_sets([bytes.fromhex(u["key"]) for u in users],
                (ROOT / "src/l1-shared/src/nonce_set.rs").read_text())
    return dict(bodies=bodies, tracked_users=users, sites=SITES,
                conversion_sha256=d.digest((SRC / "batches.rs").read_bytes()))


def verify(write=False, rebuild=False, deps=None):
    _exact_bool(write, "write")
    _exact_bool(rebuild, "rebuild")
    if deps is not None:
        _exact_path(deps, "deps")
    _exact_tables()
    image = d.read_target(d.NODE.read_bytes())
    dynamic = slots(image)
    central = d.previous("router")
    downstream = check_downstream(image)
    record_path, raw_path = HERE / "records.json", HERE / "rebuilt.hex"
    if write or rebuild or deps:
        objects = compile_handlers(deps)
    else:
        stored = json.loads(record_path.read_text())["records"]
        blob = bytes.fromhex(raw_path.read_text())
        objects = {}
        for r in stored:
            pos = r["source_offset"]
            objects[r["root"]] = (r["source_symbol"], blob[pos:pos+r["end"]-r["start"]],
                                  r["relocations"])
    raw, records, bindings = bytearray(), [], {}
    for root, index in FAMILIES.items():
        symbol, body, rel = objects[root]
        va = int(central[index]["handler_va"], 0)
        _, end = image.exact_fde(va)
        name, sink = NAMES[index], SINKS[index]
        image.exact_fde(sink)
        image.exact_fde(SELECTORS[index])
        target = image.blob[image.offset(va):image.offset(va)+end-va]
        metrics = check(index, va, body, target, rel, bindings)
        records.append(dict(index=index, name=name, root=root, start=va, end=end,
                            file_offset=image.offset(va), target_body_sha256=d.digest(target),
                            source_symbol=symbol, source_body_sha256=d.digest(body),
                            source_offset=len(raw), relocations=rel,
                            linked_operands=[a for _, _, a in expected(index)],
                            comparison=metrics))
        print(f"{name:29} {va:#x} -> {sink:#x}  raw {metrics['raw_equal_bytes']}/{len(body)}, "
              f"non-relocation {metrics['equal_non_relocation_bytes']}/{len(body)-4*len(rel)}")
        if index == 2:
            records[-1]["branch_check"] = prior_branch(body, target)
        raw.extend(body)
    qualified = [r for r in records if r["comparison"]["relocation_qualified"]]
    totals = {k: sum(r["comparison"][k] for r in qualified) for k in
              ("bytes", "raw_equal_bytes", "non_relocation_bytes", "relocation_bytes")}
    print(len(qualified), "qualified bodies", totals)
    packet = dict(target_sha256=d.SHA, flags=FLAGS, inner_flags=INNER, cargo=CARGO,
                  harness_sha256={p: d.digest((BASE/p).read_bytes()) for p in INPUTS},
                  source_sha256={p: d.digest(b) for p, b in inputs().items()},
                  capstone=d.capstone.__version__, dynamic=dynamic, downstream=downstream,
                  totals=totals, records=records)
    for path, text in [(record_path, json.dumps(packet, indent=2) + "\n"),
                       (raw_path, "\n".join(raw[i:i+64].hex() for i in range(0, len(raw), 64)) + "\n")]:
        if write:
            path.write_text(text)
        else:
            require(path.read_text() == text, f"{path.name} differs")


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--write", action="store_true")
    parser.add_argument("--rebuild", action="store_true")
    parser.add_argument("--deps", type=Path, help="reuse a locked release/deps build")
    args = parser.parse_args()
    verify(args.write, args.rebuild, args.deps)
