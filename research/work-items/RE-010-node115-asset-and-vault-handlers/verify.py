#!/usr/bin/env python3
"""#115 asset selection and error forwarding. Keep unequal byte comparisons visible."""
import re
import argparse
import csv
import importlib.util
import json
import os
from pathlib import Path
import shutil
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
KEYS = HERE.parent / "RE-010-node115-single-key-handlers" / "handlers.rs"
FAMILIES = {"isolated_margin": [37], "top_up": [38], "leverage": [39], "trailing_stop": [89],
            "vault_modify": [43], "outcome_deploy": [90]}
ASSETS = {37: 8, 38: 24, 39: 4, 89: 80}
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
    _exact_dict(ASSETS, "assets")
    _exact_pinned(ASSETS, "assets")
    _exact_path(BASE, "base")
    _exact_list(CARGO, "cargo")
    _exact_pinned(CARGO, "cargo")
    _exact_dict(FAMILIES, "families")
    _exact_pinned(FAMILIES, "families")
    _exact_list(FLAGS, "flags")
    _exact_pinned(FLAGS, "flags")
    _exact_path(HERE, "here")
    _exact_list(INPUTS, "inputs")
    _exact_pinned(INPUTS, "inputs")
    _exact_path(KEYS, "keys")
    _exact_path(ROOT, "root")
    _exact_path(SWITCH, "switch")

def sources():
    # Reuse the workspace's MIT harness types, allocator, key equality,
    # original alias/check boundaries and sink signatures. Replace the
    # previous zero-key entry points and use a real set of admission keys.
    main = (BASE / "ad_val_ref/src/main.rs").read_text()
    prefix, _ = main.split("#[inline(never)]\npub fn e2b_1087(")
    old = "pub type AuxMap = BTreeMap<(u64, u64), u8>;"
    require(prefix.count(old) == 1, "changed base harness")
    prefix = prefix.replace(old, "type AuxMap = BTreeSet<Key>;")
    prefix = prefix.replace("{BTreeMap, BTreeSet}", "BTreeSet")
    prefix = prefix.replace("Act(pub [u64; 4])", "Act(pub [u32; 22])")
    prefix = prefix.replace("Ok([u128; 7]) = 14,", "Unit = 14, Ok([u128; 7]) = 16,")
    keys, _ = KEYS.read_text().split("macro_rules! handler")
    return prefix + keys + (HERE / "handlers.rs").read_text()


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
    with tempfile.TemporaryDirectory(dir=work) as temp:
        out = Path(temp)
        (out / "main.rs").write_text(sources())
        shutil.copy(BASE / "ad_val_ref/src/other.rs", out / "other.rs")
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


def error_copy(block):
    if type(block) not in (list, tuple):
        raise ValueError("block must be an exact list or tuple")
    # Propagate byte origins, including the two overlapping 16-byte transfers.
    # No external instructions, conditional paths or implicit writes are allowed.
    stack = {i: i for i in range(0x40, 0xb0)}
    output, regs = {}, {}
    for ins in block:
        require(ins.mnemonic in ("movups", "movaps", "movdqa", "movdqu"), "unexpected copy opcode")
        mem, vec = ins.op_str.split(", ")
        load = mem.startswith("xmm") and "ptr" not in mem
        if load:
            mem, vec = vec, mem
        op = re.fullmatch(r"xmmword ptr \[(rsp|rbx) \+ (0x[0-9a-f]+)\]", mem)
        require(op and vec in {"xmm0", "xmm1", "xmm2", "xmm3"}, "unknown transfer")
        base, pos = op[1], int(op[2], 0)
        if ins.mnemonic in ("movdqa", "movaps"):
            require(pos % 16 == 0, "unaligned vector copy")
        if load:
            require(base == "rsp" and all(i in stack for i in range(pos, pos+16)), "undefined vector input")
            regs[vec] = [stack[i] for i in range(pos, pos+16)]
        else:
            require(vec in regs, "undefined register")
            if base == "rsp":
                require(0x100 <= pos <= 0x10e, "wrong scratch destination")
            dest = output if base == "rbx" else stack
            for i, origin in enumerate(regs[vec], pos):
                require(i not in dest or dest[i] == origin, "inconsistent overlapping copy")
                dest[i] = origin
    require(output == {i: i + 0x30 for i in range(0x12, 0x80)}, "wrong error byte origin")


def asset_path(code, index, rel):
    _exact_image_data(code, "code")
    _exact_int(index, "index", 1 << 512, -(1 << 512))
    if type(rel) not in (list, tuple):
        raise ValueError("rel must be an exact list or tuple")
    # Compare all non-copy instructions in order. Resolve jumps to instruction
    # numbers because the schedules differ in length before the loop alignment.
    insns = list(d.decode(code, 0).values())
    offsets = {i.address: n for n, i in enumerate(insns)}
    choose = offsets[rel[5]["offset"] - 1]
    ops = [i.mnemonic + " " + i.op_str for i in insns]
    field = hex(ASSETS[index]) if ASSETS[index] >= 10 else str(ASSETS[index])
    require(ops[choose-7:choose] == [
        f"mov eax, dword ptr [rbp + {field}]", "mov qword ptr [rsp + 0x28], 0",
        "mov qword ptr [rsp + 0x30], 1", "mov dword ptr [rsp + 0x38], eax",
        "mov qword ptr [rsp + 0x20], r14", "lea rdi, [rsp + 0x40]", "lea rsi, [rsp + 0x20]"],
        "wrong asset iterator")
    require(ops[choose+1:choose+3] == ["movzx eax, word ptr [rsp + 0x40]", "cmp eax, 0x1a2"]
            and insns[choose+3].mnemonic == "jne", "selector result test")
    first = offsets[int(insns[choose+3].op_str, 0)]
    last = first + 18
    error_copy(insns[first:last])
    require(ops[last:last+2] == ["mov word ptr [rbx + 0x10], ax", "mov byte ptr [rbx], 0xf"],
            "wrong forwarded tag")
    end = insns[last+2]
    require(end.mnemonic == "jmp" and ops[offsets[int(end.op_str, 0)]] == "add rsp, 0x128",
            "error path does not exit")
    path = []
    for n, ins in enumerate(insns):
        if first <= n < last:
            continue
        if ins.mnemonic.startswith("j"):
            dest = offsets.get(int(ins.op_str, 0))
            require(dest is not None and not first < dest < last, "invalid branch destination")
            path.append((ins.mnemonic, dest))
        elif ins.mnemonic == "nop":
            path.append("nop")
        else:
            path.append(bytes(ins.bytes))
    return path


def compare_forwarding(index, body, target, rel):
    _exact_int(index, "index", 1 << 512, -(1 << 512))
    _exact_image_data(body, "body")
    _exact_image_data(target, "target")
    if type(rel) not in (list, tuple):
        raise ValueError("rel must be an exact list or tuple")
    # This separate structural check never changes the registered byte metrics.
    linked = bytearray(target)
    for item in rel:
        pos = item["offset"]
        linked[pos:pos+4] = bytes(4)
    if index in ASSETS:
        require(asset_path(body, index, rel) == asset_path(bytes(linked), index, rel),
                "non-copy path differs")
    if index == 90:
        # Source writes the result tag locally. Node shares the identical store
        # and return edge with the rejection after the prior-key lookup.
        start = 0x438
        require(body[:start] == linked[:start] and body[start+5:] == linked[start+5:],
                "difference outside shared tail")
        src = d.decode(body, 0)
        dst = d.decode(bytes(linked), 0)
        jump = dst[start]
        require(jump.mnemonic == "jmp" and jump.op_str == "0x263", "wrong shared tail")
        for table, pos in ((src, start), (dst, 0x263)):
            store = table[pos]
            edge = table[pos + store.size]
            require(store.mnemonic == "mov" and store.op_str == "byte ptr [rbx], 0xf" and
                    edge.mnemonic == "jmp" and edge.op_str == "0x473", "wrong forwarded tag")
        require(dst[0x473].mnemonic == "mov" and dst[0x473].op_str == "rax, rbx", "return pointer")


def destinations(index, sink):
    _exact_int(index, "index", 1 << 512, -(1 << 512))
    _exact_int(sink, "sink", 1 << 512, -(1 << 512))
    scalar = index in ASSETS
    return [0x2a8ab70, 0x4717440, 0x3ed25b0, 0x64dfb50, 0x64dfb50,
            0x2785b80 if scalar else 0x243d590, 0x2c202b0, 0x2c206b0, sink, 0x2443a40,
            0x6493b30, 0x64df620, 0x2474630,
            *([] if scalar else [0x64df4c0, 0x2474630]), 0x63f0a50, 0x64df4c0]


def check(index, name, start, body, target, rel, sink):
    _exact_int(index, "index", 1 << 512, -(1 << 512))
    _exact_str(name, "name")
    _exact_int(start, "start", 1 << 512, -(1 << 512))
    _exact_image_data(body, "body")
    _exact_image_data(target, "target")
    if type(rel) not in (list, tuple):
        raise ValueError("rel must be an exact list or tuple")
    _exact_int(sink, "sink", 1 << 512, -(1 << 512))
    scalar = index in ASSETS
    require(len(body) == len(target), "wrong extent")
    marker = "5vault17h" if index == 43 else "sink_ref" if index in (37, 39) else "sink_val"
    markers = ["alias_override", "4hash17h", "get_index_of", "memcmp", "memcmp",
               "6choose17h" if scalar else "insert_key", "check1", "check2", marker,
               "dying_next", "anon.", "panic_bounds_check", "4drop17h",
               *([] if scalar else ["panic_in_cleanup", "4drop17h"]), "_Unwind_Resume", "panic_in_cleanup"]
    require([r["kind"] for r in rel] == [4, 4, 4, 9, 9, 4, 4, 4, 4, 4, 2, 9, 4,
                                       *([] if scalar else [9, 4]), 4, 9], "relocation sequence")
    decoded = d.decode(target, start)
    linked = {ins.address + ins.size - 4 - start: d.dest(ins) for ins in decoded.values()
              if ins.mnemonic == "call" or (ins.mnemonic == "lea" and "rip" in ins.op_str)}
    require(len(linked) == len(rel), "unexplained instruction operands")
    for r, marker, expected in zip(rel, markers, destinations(index, sink), strict=True):
        off = r["offset"]
        require(marker in r["symbol"] and r["width"] == 4 and r["addend"] == -4 and
                body[off:off+4] == bytes(4), "unexpected object relocation")
        require(linked.get(off) == expected, "wrong linked operand")
    metrics = d.compare(body, target, rel)
    require(metrics["relocation_qualified"] == (index == 43), "qualification changed")
    compare_forwarding(index, body, target, rel)
    return metrics


def verify(write=False, rebuild=False, deps=None):
    _exact_bool(write, "write")
    _exact_bool(rebuild, "rebuild")
    if deps is not None:
        _exact_path(deps, "deps")
    _exact_tables()
    image = d.read_target(d.NODE.read_bytes())
    arms = list(csv.DictReader((SWITCH / "arms.tsv").read_text().splitlines(), delimiter="\t"))
    direct = {int(r["index"]): r for r in arms if r["switch"] == "direct"}
    central = d.previous("router")
    record_path, raw_path = HERE / "records.json", HERE / "rebuilt.hex"
    if write or rebuild or deps:
        objects = compile_handlers(deps)
    else:
        stored = json.loads(record_path.read_text())["records"]
        blob = bytes.fromhex(raw_path.read_text())
        objects = {}
        for r in stored:
            pos = r["source_offset"]
            objects[r["name"]] = (r["source_symbol"], blob[pos:pos+r["end"]-r["start"]],
                                  r["relocations"])
    raw, records = bytearray(), []
    for name, indices in FAMILIES.items():
        symbol, body, rel = objects[name]
        for index in indices:
            va = int(central[index]["handler_va"], 0)
            _, end = image.exact_fde(va)
            sink = int(direct[index]["callee_va"], 0)
            image.exact_fde(sink)
            require(int(direct[index]["shared_wrapper_call_va"], 0) + 1 == va + rel[8]["offset"],
                    "sink site differs from direct-switch cross reference")
            target = image.blob[image.offset(va):image.offset(end)]
            metrics = check(index, name, va, body, target, rel, sink)
            records.append(dict(index=index, name=name, start=va, end=end, file_offset=image.offset(va),
                                target_body_sha256=d.digest(target), source_symbol=symbol,
                                source_body_sha256=d.digest(body), source_offset=len(raw),
                                relocations=rel, linked_operands=destinations(index, sink),
                                comparison=metrics))
            print(f"{index:2} {name:10} {va:#x} -> {sink:#x}  "
                  f"raw {metrics['raw_equal_bytes']}/{len(body)}, "
                  f"non-relocation {metrics['equal_non_relocation_bytes']}/{len(body)-4*len(rel)}")
        raw.extend(body)
    totals = {k: sum(r["comparison"][k] for r in records) for k in
              ("bytes", "raw_equal_bytes", "non_relocation_bytes", "relocation_bytes")}
    print(len(records), "compared bodies", totals)
    packet = dict(target_sha256=d.SHA, flags=FLAGS, cargo=CARGO,
                  harness_sha256={p: d.digest((BASE/p).read_bytes()) for p in INPUTS},
                  compiled_source_sha256=d.digest(sources().encode()), capstone=d.capstone.__version__,
                  key_source_sha256=d.digest(KEYS.read_bytes()), totals=totals, records=records)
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
    parser.add_argument("--deps", type=Path, help="reuse the locked workspace release/deps directory")
    args = parser.parse_args()
    verify(args.write, args.rebuild, args.deps)
