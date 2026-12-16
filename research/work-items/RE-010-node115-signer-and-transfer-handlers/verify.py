#!/usr/bin/env python3
"""RE-010. Sub-account spot, signer conversion and builder fee handlers across the three #115 switches."""
import struct
import argparse
import csv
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

ARMS = (33, 53, 54, 70)
CRATES = ("ad_val_ref", "timed_ref")
RATE_ARGS = ["--crate-name", "rates", "--edition", "2021", "--crate-type", "rlib",
             "-Copt-level=3", "-Coverflow-checks=yes", "rates.rs", "-o", "librates.rlib"]
FLAGS = ["--crate-type", "bin", "--edition", "2021",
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
    _exact_tuple(ARMS, "arms")
    _exact_pinned(ARMS, "arms")
    _exact_path(BASE, "base")
    _exact_list(CARGO, "cargo")
    _exact_pinned(CARGO, "cargo")
    _exact_tuple(CRATES, "crates")
    _exact_pinned(CRATES, "crates")
    _exact_list(FLAGS, "flags")
    _exact_pinned(FLAGS, "flags")
    _exact_path(HERE, "here")
    _exact_list(INPUTS, "inputs")
    _exact_pinned(INPUTS, "inputs")
    _exact_list(RATE_ARGS, "rate args")
    _exact_pinned(RATE_ARGS, "rate args")
    _exact_path(ROOT, "root")
    _exact_path(SWITCH, "switch")

def inputs():
    return {"rates.rs": (HERE / "rates.rs").read_bytes(),
            "main.rs": (HERE / "main.rs").read_bytes(),
            "other.rs": (BASE / "ad_val_ref/src/other.rs").read_bytes()}


def roots():
    for crate in CRATES:
        for index in ARMS:
            if crate == "ad_val_ref":
                yield crate, "central", index, f"route_{index}"
                yield crate, "direct", index, f"inner_{index}"
            elif index != 33:
                yield crate, "timed", index, f"inner_{index}"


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

    found = {}
    for crate in CRATES:
        families = [name for c, _, _, name in roots() if c == crate]
        with tempfile.TemporaryDirectory(dir=work) as temp:
            out = Path(temp)
            for name, blob in inputs().items():
                (out / name).write_bytes(blob)
            subprocess.run(["rustc", "+1.95.0", *RATE_ARGS], cwd=out, check=True)
            subprocess.run([*args, "--extern", "rates=librates.rlib", "--crate-name", crate, "main.rs"],
                           cwd=out, check=True)
            for path in sorted(out.glob(f"{crate}.{crate}.*.rcgu.o")):
                obj = d.Object(path.read_bytes())
                for symbol, idx, value, size in obj.functions:
                    for name in families:
                        if not symbol.startswith(f"_ZN{len(crate)}{crate}{len(name)}{name}17h"):
                            continue
                        section = obj.sections[idx]["name"]
                        body = obj.data[section]
                        require(section == ".text." + symbol and value == 0 and size == len(body),
                                "function extent")
                        rel = [dict(offset=off, width=4, kind=kind, addend=addend, symbol=label)
                               for off, kind, label, addend in obj.relocations(section)]
                        require((crate, name) not in found, "duplicate root")
                        found[crate, name] = symbol, body, rel
    require(found.keys() == {(c, n) for c, _, _, n in roots()}, "missing Rust root")
    return found


def expected(crate, family, index):
    _exact_str(crate, "crate")
    _exact_str(family, "family")
    _exact_int(index, "index", 1 << 512, -(1 << 512))
    prefix = f".text._ZN{len(crate)}{crate}"
    def local(name, direct, timed=None):
        addr = timed if family == "timed" else direct
        return (f"{prefix}{len(name)}{name}17h", 4, addr)

    approve = local("approve", 0x2c69040, 0x55f43a0)
    calls = {
        33: [local("summary", 0x2a8a770)] * 2 + [local("linked", 0x2c032c0)],
        53: [local("decode", 0x1d73960, 0x5258e50), local("convert", 0x2c77bb0, 0x5610f90)],
        54: [("_ZN5rates9parse_fee17h", 9, 0x64e50c8), approve],
        70: [approve],
    }[index]
    if family != "central":
        return calls
    lookup = [("alias_override", 4, 0x2a8ab70), ("4hash17h", 4, 0x4717440),
              ("get_index_of", 4, 0x3ed25b0)]
    prior = [("memcmp", 9, 0x64dfb50)] * 2
    check = [("6check117h", 4, 0x2c202b0), ("6check217h", 4, 0x2c206b0)]
    cleanup = [("dying_next", 4, 0x2443a40)]
    body = calls + cleanup if index == 70 else cleanup + calls
    return (lookup + prior + check + body +
            [("anon.", 2, 0x6493b30), ("panic_bounds_check", 9, 0x64df620),
             ("4drop17h", 4, 0x2474630), ("_Unwind_Resume", 4, 0x63f0a50),
             ("panic_in_cleanup", 9, 0x64df4c0)])


def operands(code, base):
    _exact_image_data(code, "code")
    _exact_int(base, "base", 1 << 512, -(1 << 512))
    fields = {}
    for ins in d.decode(code, base).values():
        if ins.mnemonic == "call" or (ins.mnemonic == "lea" and "rip" in ins.op_str):
            kind = 2 if ins.mnemonic == "lea" else 9 if ins.bytes[:2] == b"\xff\x15" else 4
            fields[ins.address + ins.size - 4 - base] = (kind, d.dest(ins))
    return fields


def compare_transfer_graph(body, target):
    _exact_image_data(body, "body")
    _exact_image_data(target, "target")
    # Check a bijection between all instructions. Traverse conditional edges
    # in flag order, including fallthrough, so block layout may differ.
    def step(ops, at):
        ins = ops[at]
        op, following = ins.mnemonic, at + ins.size
        if op == "jmp":
            return op, [int(ins.op_str, 0)]
        if op in ("je", "jne"):
            pair = [int(ins.op_str, 0), following]
            return "zero/nonzero", pair if op == "je" else pair[::-1]
        if op == "call":
            return bytes(ins.bytes[:-4]), [following]
        return bytes(ins.bytes), [] if op == "ret" else [following]

    src, dst = d.decode(body, 0), d.decode(target, 0)
    mapping, work = {}, [(0, 0)]
    while work:
        a, b = work.pop()
        if a in mapping:
            require(mapping[a] == b, "branch destination")
            continue
        require(a in src and b in dst and b not in mapping.values(), "branch map")
        mapping[a] = b
        left, next_a = step(src, a)
        right, next_b = step(dst, b)
        require(left == right, "transfer instruction")
        work.extend(zip(next_a, next_b, strict=True))
    require(len(mapping) == len(src) == len(dst), "transfer coverage")
    return sorted(mapping.items())


def check(crate, family, index, start, body, target, rel, bindings):
    _exact_str(crate, "crate")
    _exact_str(family, "family")
    _exact_int(index, "index", 1 << 512, -(1 << 512))
    _exact_int(start, "start", 1 << 512, -(1 << 512))
    _exact_image_data(body, "body")
    _exact_image_data(target, "target")
    if type(rel) not in (list, tuple):
        raise ValueError("rel must be an exact list or tuple")
    _exact_dict(bindings, "bindings")
    differs = family == "direct" and index == 33
    if differs:
        require((len(body), len(target)) == (283, 280), "transfer extent")
    else:
        require(len(body) == len(target), "wrong extent")
    linked = operands(target, start)
    source = operands(body, 0)
    wanted = expected(crate, family, index)
    require(len(linked) == len(wanted) == len(rel) == len(source), "operand count")
    for (at, linked_value), field, (marker, kind, address) in zip(
            linked.items(), rel, wanted, strict=True):
        pos, label = field["offset"], field["symbol"]
        require(marker in label and field["width"] == 4 and field["kind"] == kind
                and field["addend"] == -4 and body[pos:pos+4] == bytes(4)
                and source[pos][0] == kind, "object relocation")
        require(linked_value == (kind, address), "linked operand")
        require(bindings.setdefault(label, address) == address, f"inconsistent symbol {label}")
        if not differs:
            require(pos == at, "relocation offset")
    if differs:
        mapping = compare_transfer_graph(body, target)
        return dict(relocation_qualified=False, status="extent-mismatch",
                    instruction_offsets=mapping)
    metrics = d.compare(body, target, rel)
    require(metrics["relocation_qualified"], "non-relocation difference")
    return metrics


def slots(image, relative):
    _exact_obj(image, "image")
    _exact_dict(relative, "relative")
    resolved = {0x64df620: 0x1680cbf, 0x64df4c0: 0x1680cab, 0x64e50c8: 0x421e240,
                0x64e50f8: 0x46dbba0, 0x64e4e60: 0x43099f0, 0x64e6468: 0x421e9d0,
                0x64e08f8: 0x5c56b60, 0x64e0bd0: 0x2eabce0, 0x64df9f0: 0x5c87d50}
    for slot, target in resolved.items():
        require(relative.get(slot) == target, "wrong relative slot")
    imports = {0x64dfb50: "memcmp"}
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



def function(image, start):
    _exact_obj(image, "image")
    _exact_int(start, "start", 1 << 512, -(1 << 512))
    _, end = image.exact_fde(start)
    return image.blob[image.offset(start):image.offset(start)+end-start]


def signer_fields(image, relative):
    _exact_obj(image, "image")
    _exact_dict(relative, "relative")
    fields = {}
    # Compare the complete 16-byte value used by pcmpeqb in the object parser.
    off = image.offset(0x1ee0b44)
    disp, = struct.unpack_from("<i", image.blob, off+4)
    pos = image.offset(0x1ee0b4c + disp)
    require(image.blob[pos:pos+16] == b"authorized_users", "snake case comparison")
    for start in (0x22a9d50, 0x4d42480):
        ops = d.decode(function(image, start), start)
        name, table = (d.dest(ops[start + offset]) for offset in (0xf2, 0xf9))
        pos = image.offset(name)
        require(image.blob[pos:pos+15] == b"MultiSigSigners", "signer type")
        names = []
        for row in range(4):
            slot = table + row * 16
            length, = struct.unpack_from("<Q", image.blob, image.offset(slot + 8))
            pos = image.offset(relative[slot])
            names.append(image.blob[pos:pos+length].decode("ascii"))
        require(names == ["au", "authorizedUsers", "authorized_users", "threshold"], "fields")
        fields[hex(start)] = dict(name_address=name, table_address=table, names=names)
    return fields


def paired(image, start, timed, changes):
    _exact_obj(image, "image")
    _exact_int(start, "start", 1 << 512, -(1 << 512))
    _exact_int(timed, "timed", 1 << 512, -(1 << 512))
    _exact_dict(changes, "changes")
    # Compare two native bodies, including unchanged import and data destinations.
    a, b = function(image, start), function(image, timed)
    left, right = operands(a, start), operands(b, timed)
    require(len(a) == len(b) and left.keys() == right.keys(), "paired extents")
    require(set(changes) <= {dst for _, dst in left.values()}, "unused binding")
    mask = set()
    for at, (kind, dst) in left.items():
        require(right[at] == (kind, changes.get(dst, dst)), "timed destination")
        mask.update(range(at, at+4))
    require(all(x == y or i in mask for i, (x, y) in enumerate(zip(a, b, strict=True))),
            "paired instructions")
    return dict(start=start, timed=timed, direct_operands=left, timed_operands=right)


def check_sites(image, entry):
    _exact_obj(image, "image")
    _exact_dict(entry, "entry")
    tables, wanted = {}, {}
    with (HERE / "sites.tsv").open() as handle:
        for row in csv.DictReader(handle, delimiter="\t"):
            start, at = int(row["fde"], 0), int(row["address"], 0)
            sites = wanted.setdefault(start, {})
            require(at not in sites, "duplicate site")
            sites[at] = row["instruction"]
    starts = {va for va, _, _ in entry.values()}
    starts.update([0x2a8a770, 0x4ef4480, 0x54f34a0, 0x54ec710, 0x5258e50, 0x4d42480,
                   0x526c4b0, 0x5610f90, 0x421e240, 0x2c69040, 0x55f43a0, 0x2eabce0])
    for start in sorted(starts | wanted.keys()):
        body = function(image, start)
        ops = d.decode(body, start)
        sites = wanted.get(start, {})
        for at, text in sites.items():
            ins = ops[at]
            require(f"{ins.mnemonic} {ins.op_str}".strip() == text, f"site {at:#x}")
        tables[hex(start)] = dict(end=start+len(body), sha256=d.digest(body), site_count=len(sites))
    return tables


def entries(image):
    _exact_obj(image, "image")
    arms = (SWITCH / "arms.tsv").read_text().splitlines()
    rows = {}
    for row in csv.DictReader(arms, delimiter="\t"):
        kind, index = row["switch"], int(row["index"])
        if index not in ARMS:
            continue
        call, va = int(row["call_va"], 0), int(row["callee_va"], 0)
        off = image.offset(call)
        ins = d.decode(image.blob[off:off+5], call)[call]
        require(ins.mnemonic == "call" and d.dest(ins) == va, "switch handler")
        rows[kind, index] = va, call, row["variant"]
    return rows


def verify(write=False, rebuild=False, deps=None):
    _exact_bool(write, "write")
    _exact_bool(rebuild, "rebuild")
    if deps is not None:
        _exact_path(deps, "deps")
    _exact_tables()
    image = d.read_target(d.NODE.read_bytes())
    relative = image.relative()
    dynamic = slots(image, relative)
    fields = signer_fields(image, relative)
    entry = entries(image)
    require(set(entry) == {(f, i) for f in ("central", "direct", "timed") for i in ARMS}, "arms")
    sites = check_sites(image, entry)
    pairs = [paired(image, 0x2c032c0, 0x54f34a0, {0x2c00460: 0x54ec710}),
             paired(image, 0x2c00460, 0x54ec710, {0x2bfd360: 0x54e9610}),
             paired(image, 0x1d73960, 0x5258e50, {0x22a9d50: 0x4d42480, 0x1d75420: 0x5259050,
                                                0x2447f90: 0x51dc470, 0x246e3a0: 0x5242510}),
             paired(image, 0x22a9d50, 0x4d42480, {0x5f6edd: 0x91f309, 0x643b280: 0x64a3498,
                                                0x1ee08e0: 0x526c4b0, 0x1d77b20: 0x525a6a0,
                                                0x642d958: 0x649ce38})]
    record_path, raw_path = HERE / "records.json", HERE / "rebuilt.hex"
    if write or rebuild or deps:
        objects = compile_handlers(deps)
    else:
        stored = json.loads(record_path.read_text())["records"]
        blob = bytes.fromhex(raw_path.read_text())
        objects = {}
        for r in stored:
            pos = r["source_offset"]
            objects[r["crate"], r["root"]] = (r["source_symbol"],
                                               blob[pos:pos+r["source_bytes"]], r["relocations"])
    raw, records, bindings = bytearray(), [], {}
    for crate, family, index, root in roots():
        symbol, body, rel = objects[crate, root]
        va, call, variant = entry[family, index]
        name = family + "_" + variant
        _, end = image.exact_fde(va)
        target = image.blob[image.offset(va):image.offset(va)+end-va]
        metrics = check(crate, family, index, va, body, target, rel, bindings)
        records.append(dict(crate=crate, family=family, index=index, name=name, root=root,
                            switch_call=call, start=va, end=end, file_offset=image.offset(va),
                            target_body_sha256=d.digest(target), source_symbol=symbol,
                            source_body_sha256=d.digest(body), source_offset=len(raw),
                            source_bytes=len(body), relocations=rel,
                            linked_operands=[a for _, _, a in expected(crate, family, index)],
                            target_offsets=list(operands(target, va)),
                            comparison=metrics))
        if metrics["relocation_qualified"]:
            print(f"{name:46} {va:#x} raw {metrics['raw_equal_bytes']}/{len(body)}, "
                  f"non-relocation {metrics['equal_non_relocation_bytes']}/{len(body)-4*len(rel)}")
        else:
            print(name, hex(va), len(body), len(target), len(metrics["instruction_offsets"]),
                  "paired instructions, no credit")
        raw.extend(body)
    qualified = [r["comparison"] for r in records if r["comparison"]["relocation_qualified"]]
    totals = {k: sum(r[k] for r in qualified) for k in
              ("bytes", "raw_equal_bytes", "non_relocation_bytes", "relocation_bytes")}
    print(len(qualified), "qualified bodies", totals)
    packet = dict(target_sha256=d.SHA, flags=FLAGS, rate_args=RATE_ARGS, crate_names=list(CRATES), cargo=CARGO,
                  harness_sha256={p: d.digest((BASE/p).read_bytes()) for p in INPUTS},
                  source_sha256={p: d.digest(b) for p, b in inputs().items()},
                  capstone=d.capstone.__version__, dynamic=dynamic, checked_sites=sites,
                  sites_sha256=d.digest((HERE / "sites.tsv").read_bytes()),
                  signer_fields=fields, paired_helpers=pairs, totals=totals, records=records)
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
