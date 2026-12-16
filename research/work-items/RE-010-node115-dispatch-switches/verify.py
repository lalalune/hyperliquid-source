#!/usr/bin/env python3
"""Rebuild three #115 switch bodies offline and check the table and call bindings."""
import argparse
import csv
from hashlib import sha256
import json
from pathlib import Path
import re
import struct
import subprocess
import sys
import tempfile

import capstone

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.path.insert(0, str(ROOT / "tools"))
from action_wire_signing_digest_115 import Image
from byte_progress import compare
from elf_index import sections

SHA = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
NODE = ROOT / "artifacts/node/115/hl-node"
SWITCHES = {
    "central": (0x2bda7c0, 0x609f00, 2661),
    "direct": (0x2bdbaa0, 0x60a360, 4293),
    "timed": (0x55f99b0, 0x927b08, 4297),
}
FLAGS = ["-Copt-level=3", "-Coverflow-checks=yes", "--edition", "2021"]
DECODER = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)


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
    _exact_list(FLAGS, "flags")
    _exact_pinned(FLAGS, "flags")
    _exact_path(HERE, "here")
    _exact_path(NODE, "node")
    _exact_path(ROOT, "root")
    _exact_str(SHA, "sha")
    _exact_dict(SWITCHES, "switches")
    _exact_pinned(SWITCHES, "switches")

def require(ok, message):
    _exact_bool(ok, "ok")
    _exact_str(message, "message")
    if not ok:
        raise ValueError(message)


def digest(blob):
    _exact_image_data(blob, "blob")
    return sha256(blob).hexdigest()


def read_target(blob):
    _exact_image_data(blob, "blob")
    require(digest(blob) == SHA, "wrong #115 digest")
    return Image(blob)


def compile_roots():
    work = ROOT / "work"
    work.mkdir(exist_ok=True)
    with tempfile.TemporaryDirectory(dir=work) as temp:
        lib = str(Path(temp) / "libslots.rlib")
        obj = str(Path(temp) / "roots.o")
        subprocess.run(["rustc", "--crate-type=rlib", *FLAGS, HERE.relative_to(ROOT) / "slots.rs",
                        "-o", lib], check=True, cwd=ROOT)
        args = ["rustc", "--extern", "slots=" + lib, *FLAGS, HERE.relative_to(ROOT) / "roots.rs"]
        subprocess.run([*args, "--crate-type=bin", "--emit=obj", "-o", obj], check=True, cwd=ROOT)
        tests = str(Path(temp) / "cases")
        subprocess.run([*args, "--test", "-o", tests], check=True, cwd=ROOT)
        subprocess.run([tests, "--test-threads=1"], check=True, cwd=ROOT)
        return Path(obj).read_bytes()


class Object:
    """ELF64 relocatable object. No copying target bytes into a link or build."""
    def __init__(self, blob):
        _exact_image_data(blob, "blob")
        require(struct.unpack_from("<HH", blob, 16) == (1, 62), "expected x86-64 ET_REL")
        self.sections = sections(blob)
        self.data = {s["name"]: blob[s["offset"]:s["offset"] + s["size"]] for s in self.sections}
        strings = self.data[".strtab"]
        self.symbols = []
        self.functions = []
        for n, info, _, index, value, size in struct.iter_unpack("<IBBHQQ", self.data[".symtab"]):
            name = strings[n:strings.index(0, n)].decode()
            if info & 15 == 3:
                name = self.sections[index]["name"]
            self.symbols.append((name, index, value, size))
            if info & 15 == 2:
                self.functions.append(self.symbols[-1])

    def relocations(self, section):
        if type(section) is bool or type(section) is float or (isinstance(section, (str, bytes, bytearray, list, tuple, dict, set, frozenset, int)) and type(section) not in (str, bytes, bytearray, list, tuple, dict, set, frozenset, int)):
            raise ValueError("section must be exact")
        for off, info, addend in struct.iter_unpack("<QQq", self.data[".rela" + section]):
            symbol, _, value, _ = self.symbols[info >> 32]
            require(value == 0, "nonzero symbol offset")
            yield off, info & 0xffffffff, symbol, addend

    def function(self, name):
        _exact_str(name, "name")
        prefix = "_ZN5roots8dispatch" + str(len(name)) + name + "17h"
        (symbol, index, value, size), = [s for s in self.functions if s[0].startswith(prefix)]
        text, rodata = ".text." + symbol, ".rodata." + symbol
        body = self.data[text]
        require(value == 0 and size == len(body) and self.sections[index]["name"] == text,
                "function extent differs from text section")
        arms = []
        require(self.data[rodata] == bytes(4 * 92), "unexpected jump table data")
        for off, kind, label, addend in self.relocations(rodata):
            require((off, kind, label) == (4 * len(arms), 2, text), "unexpected table relocation")
            arms.append(addend - off)
        require(len(arms) == 92, "incomplete jump table")
        relocations = []
        for off, kind, label, addend in self.relocations(text):
            require(kind in (2, 4, 9) and addend == -4 and body[off:off+4] == bytes(4),
                    "unexpected text relocation")
            if label == rodata:
                method = "jump_table"
            elif label.startswith(".rodata."):
                require(self.data[label] == struct.pack("<III", 0xf6401a, 0, 0), "wrong literal")
                method = "reassess_data"
            elif label == "_Unwind_Resume" or label.endswith("16panic_in_cleanup"):
                method = label.split("16")[-1]
            else:
                stem = label.removeprefix("_ZN5slots").removeprefix(".text._ZN5roots")
                method = re.search(r"\d+([a-z][a-z_0-9]*)17h[0-9a-f]{16}E$", stem)[1]
            relocations.append(dict(offset=off, kind=kind, width=4, addend=addend,
                                    symbol=label, method=method))
        return symbol, body, arms, relocations


def decode(code, base):
    _exact_image_data(code, "code")
    _exact_int(base, "base", 1 << 512, -(1 << 512))
    insns = {i.address: i for i in DECODER.disasm(code, base)}
    require(sum(i.size for i in insns.values()) == len(code), "incomplete disassembly")
    return insns


def dest(ins):
    _exact_obj(ins, "ins")
    require(ins.bytes.startswith((b"\xe8", b"\xff\x15")) or
            (ins.mnemonic == "lea" and "rip" in ins.op_str), "unexpected address operand")
    return ins.address + ins.size + struct.unpack_from("<i", ins.bytes, ins.size - 4)[0]


def walk(instructions, entry):
    """First calls on all arm paths, stopping before the optional end clock."""
    _exact_dict(instructions, "instructions")
    _exact_int(entry, "entry", 1 << 512, -(1 << 512))
    pending, seen, calls = [(entry, [])], set(), {}
    skip = []
    no_call = False
    while pending:
        pc, path = pending.pop()
        if pc in seen:
            continue
        seen.add(pc)
        require(pc in instructions, f"bad arm edge {pc:#x}")
        ins = instructions[pc]
        if ins.mnemonic == "call":
            calls[pc] = path
            continue
        if ins.mnemonic == "cmp" and ins.op_str == "ebp, 0x3b9aca00":
            skip = path
            no_call = True
            continue
        if ins.mnemonic.startswith("j"):
            pending.append((int(ins.op_str, 0), path + [ins]))
        if ins.mnemonic != "jmp":
            pending.append((pc + ins.size, path + [ins]))
    require(len(calls) <= 1, "ambiguous arm call")
    if not calls:
        return None, no_call, [], skip
    pc, path = next(iter(calls.items()))
    return instructions[pc], no_call, path, skip


def preparation(path, i, source):
    """Compare the instructions on paths to the first call, independently of byte credit."""
    if type(path) not in (list, tuple):
        raise ValueError("path must be an exact list or tuple")
    _exact_int(i, "i", 1 << 512, -(1 << 512))
    _exact_bool(source, "source")
    out = []
    for ins in path:
        arg = ins.op_str
        if ins.mnemonic.startswith("j"):
            # Control-flow destinations are followed by walk(), not compared by address.
            arg = ""
        elif "rip" in arg:
            require(i == 64 and ins.mnemonic == "lea" and arg.startswith("rsi,"), "unknown data")
            arg = "rsi, reassess_data"
        elif source:
            # Different stack coloring in the two inner rebuilds. Only rename the
            # 20-byte by-value user copies for these four arms, including the LEA.
            if i in (41, 47, 74):
                arg = arg.replace("[rsp + 0x80]", "[rsp + 0x100]").replace("[rsp + 0x70]", "[rsp + 0xf0]")
            if i == 63:
                arg = arg.replace("[rsp + 0x120]", "[rsp + 0x10]").replace("[rsp + 0x110]", "[rsp]")
                if ins.mnemonic == "lea" and arg == "rcx, [rsp]":
                    out.append(("mov", "rcx, rsp"))
                    continue
        out.append((ins.mnemonic, arg))
    return out


def wrapper_sites(node, start, destination):
    """Direct calls or identical RIP slots inside the corresponding central handler."""
    _exact_obj(node, "node")
    _exact_int(start, "start", 1 << 512, -(1 << 512))
    _exact_int(destination, "destination", 1 << 512, -(1 << 512))
    _, end = node.exact_fde(start)
    code = decode(node.blob[node.offset(start):node.offset(end)], start)
    return [hex(i.address) for i in code.values()
            if i.mnemonic == "call" and i.bytes.startswith((b"\xe8", b"\xff\x15"))
            and dest(i) == destination]


def previous(kind):
    _exact_str(kind, "kind")
    path = HERE.parent / f"action-dispatch-{kind}-115/arms.tsv"
    with path.open() as f:
        rows = list(csv.DictReader(f, delimiter="\t"))
    require([int(r["index"]) for r in rows] == list(range(92)), "prior arm order")
    return rows


def variants():
    text = (ROOT / "src/action-wire/src/variants.rs").read_text()
    names = re.findall(r'variant_name: "(.*?)"', text)
    require(len(names) == 92, "wire variant count")
    return [re.sub(r"(?<=[a-z0-9])(?=[A-Z])", "_", n).lower().replace("l1vote", "l1_vote")
            for n in names]


def switch(node, obj, name, source_offset):
    _exact_obj(node, "node")
    _exact_obj(obj, "obj")
    _exact_str(name, "name")
    _exact_int(source_offset, "source_offset", 1 << 512, -(1 << 512))
    base, table, size = SWITCHES[name]
    _, end = node.exact_fde(base)
    require(end - base == size, "changed FDE extent")
    file_offset = node.offset(base)
    target = node.blob[file_offset:file_offset+size]
    offsets = struct.unpack_from("<92i", node.blob, node.offset(table))
    symbol, body, jumps, relocs = obj.function(name)
    require(len(set(offsets)) == len(set(jumps)) == 92, "shared landing site")
    target_code, rebuilt = decode(target, base), decode(body, 0)
    source_refs = {r["offset"]: r for r in relocs}
    central, timed = previous("router"), previous("timed-router")
    rows = []
    bindings = {"feature": 0x64e1028, "clock": 0x5c842e0, "elapsed": 0x5c84210,
                "jump_table": table, "release": 0x5620aa0 if name == "timed" else 0x2c820a0,
                "_Unwind_Resume": 0x63f0a50, "panic_in_cleanup": 0x64df4c0}
    if name != "central":
        literal = 0x924f14 if name == "timed" else 0x5ff7b8
        bindings["reassess_data"] = literal
        require(struct.unpack_from("<III", node.blob, node.offset(literal)) == (0xf6401a, 0, 0),
                "reassess data differs")
    for i, variant in enumerate(variants()):
        arm = table + offsets[i]
        native, bypass, args, skip = walk(target_code, arm)
        src, src_bypass, src_args, src_skip = walk(rebuilt, jumps[i])
        require(src_bypass == bypass == (name != "central" and i in (0, 61, 63, 64, 75)),
                f"{name} {i} guard paths")
        require((src is None) == (native is None) == (i == 0 and name != "central"),
                f"{name} {i} missing call")
        require(preparation(args, i, False) == preparation(src_args, i, name != "central"),
                f"{name} {i} call preparation")
        if bypass:
            word = {0: 14, 61: 0x154, 63: 0x91, 64: 0x91, 75: 0x92}[i]
            for path in [skip, src_skip]:
                require(any(x.op_str.endswith(f"], {word:#x}") for x in path), f"arm {i} guard word")
                if i == 61:
                    require(any(x.op_str == "qword ptr [rsp + 0x88], rcx" for x in path), "amount")
        slot = result = method = None
        if native is not None:
            result = dest(native)
            if native.bytes[:2] == b"\xff\x15":
                slot = result
                result = node.relative()[slot]
            node.exact_fde(result)
            if name != "central" and i == 52:
                require(result == base and dest(src) == 0, "wrong recursion")
                method = name
            else:
                ref = source_refs[src.address + src.size - 4]
                method = ref["method"]
                expected = variant if name == "central" else {
                    16: "slot16", 28: "spot_user_byte" if name == "direct" else "spot_user",
                    41: "slot41", 63: "slot63", 91: "cdeposit",
                }.get(i, variant)
                require(method == expected and ref["kind"] == (9 if slot else 4),
                        f"{name} {i} expected {expected}, got {method}")
                require(bindings.setdefault(method, slot or result) == (slot or result),
                        f"{name} changed binding for {method}")
        if name == "central":
            require(result == int(central[i]["handler_va"], 0) and arm - base == jumps[i],
                    f"central arm {i} mismatch")
        if name == "timed":
            require(arm == int(timed[i]["arm"], 0) and
                    (hex(slot or result) if result else "-") == timed[i]["handler"],
                    f"timed arm {i} mismatch")
        sites = []
        if name == "direct" and result:
            sites = wrapper_sites(node, int(central[i]["handler_va"], 0), slot or result)
        rows.append([name, i, variant, hex(arm), hex(jumps[i]), int(bypass),
                     hex(native.address) if native else "-", hex(slot) if slot else "-",
                     hex(result) if result else "-", hex(src.address) if src else "-", method or "-",
                     ",".join(sites) or "-"])
    require(len({row[8] for row in rows if row[8] != "-"}) == (92 if name == "central" else 90),
            "unexpected number of distinct callees")
    if name == "direct":
        require(sum(r[-1] != "-" for r in rows) == 57, "direct-to-wrapper cross references")
    for ref in relocs:
        ref["target_va"] = hex(bindings[ref["method"]])
    record = dict(name=name, start=base, end=end, file_offset=file_offset,
                  target_body_sha256=digest(target), table_va=table, source_symbol=symbol,
                  source_body_sha256=digest(body), source_offset=source_offset, source_bytes=len(body),
                  relocations=relocs)
    if name == "central":
        check_central(target, relocs)
        metrics = compare(body, target, relocs)
        require(metrics["relocation_qualified"], "central non-relocation bytes")
        record["comparison"] = metrics
    else:
        # The source recursion is a local call to offset zero, without a relocation.
        # Check the entire multiset as well as each arm. This includes both clocks,
        # the data, and the cleanup tail outside the switch.
        targets = [dest(ins) for ins in target_code.values()
                   if ins.mnemonic == "call" or (ins.mnemonic == "lea" and "rip" in ins.op_str)]
        require(sorted(targets) == sorted([base] + [int(r["target_va"], 0) for r in relocs]),
                "inner reference set")
        require(len(body) != size, "review newly aligned candidate")
        record["comparison"] = "extent-mismatch"
    return record, body, rows


def check_central(target, relocs):
    _exact_image_data(target, "target")
    if type(relocs) not in (list, tuple):
        raise ValueError("relocs must be an exact list or tuple")
    base = SWITCHES["central"][0]
    refs = {i.address + i.size - 4 - base: dest(i) for i in decode(target, base).values()
            if i.mnemonic == "call" or (i.mnemonic == "lea" and "rip" in i.op_str)}
    require(len(refs) == len(relocs) == 100, "central relocation count")
    for r in relocs:
        require(refs[r["offset"]] == int(r["target_va"], 0), "central operand binding")


def run(write):
    _exact_bool(write, "write")
    _exact_tables()
    node = read_target(NODE.read_bytes())
    obj = Object(compile_roots())
    raw = bytearray()
    records = []
    arms = ["switch\tindex\tvariant\tarm_va\tsource_arm_offset\tcan_skip_call\tcall_va\t"
            "slot_va\tcallee_va\tsource_call_offset\tsource_method\tshared_wrapper_call_va"]
    for name in SWITCHES:
        record, body, rows = switch(node, obj, name, len(raw))
        raw.extend(body)
        records.append(record)
        arms.extend("\t".join(map(str, row)) for row in rows)
        print(name, "target", record["end"] - record["start"], "source", len(body),
              "arms", len(rows), "relocations", len(record["relocations"]))
    packet = dict(target_sha256=SHA, rustc=subprocess.check_output(["rustc", "-Vv"], text=True).splitlines(),
                  flags=FLAGS, capstone=capstone.__version__, records=records)
    for filename, content in {
        "records.json": json.dumps(packet, indent=2) + "\n",
        "arms.tsv": "\n".join(arms) + "\n",
        "rebuilt.hex": "\n".join(raw[i:i+64].hex() for i in range(0, len(raw), 64)) + "\n",
    }.items():
        if write:
            (HERE / filename).write_text(content)
        else:
            require((HERE / filename).read_text() == content, f"{filename} changed")


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--write", action="store_true")
    run(parser.parse_args().write)
