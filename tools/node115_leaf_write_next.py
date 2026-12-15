#!/usr/bin/env python3
"""Static verifier for RE-001-node115-lu-leaf-write-next (packet #259).

Byte reads only; the node binary is never executed. Checks: binary
identity, exhibit bytes + strict mnemonic counts, objdump regeneration
(header line stripped), rel32 call/jump targets, .rodata option strings,
.rela.dyn leaf-handler slots, single-pass E8/E9 direct-entry census,
disjointness against all prior packets, and MANIFEST hashes.
"""
import hashlib
import json
import os
import re
import struct
import subprocess
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if "--root" in sys.argv:
    ROOT = sys.argv[sys.argv.index("--root") + 1]
BIN = os.path.join(ROOT, "artifacts", "node", "115", "hl-node")
PACKET = os.path.join(ROOT, "research", "work-items",
                      "RE-001-node115-lu-leaf-write-next")
OWN_SLUG = "RE-001-node115-lu-leaf-write-next"
BASE_SHA = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
BASE_SIZE = 105896032
TEXT_OFF, TEXT_SIZE = 0x1418300, 0x4FD7700  # .text file range

ok = True
npass = 0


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
    _exact_str(BASE_SHA, "base sha")
    _exact_int(BASE_SIZE, "base size", 1 << 64, -(1 << 63))
    _exact_str(BIN, "bin")
    _exact_str(OWN_SLUG, "own slug")
    _exact_str(PACKET, "packet")
    _exact_str(ROOT, "root")
    _exact_int(TEXT_OFF, "text off", 1 << 64, -(1 << 63))
    _exact_int(TEXT_SIZE, "text size", 1 << 64, -(1 << 63))

def check(name, cond, detail=""):
    _exact_str(name, "name")
    _exact_bool(cond, "cond")
    _exact_str(detail, "detail")
    _exact_tables()
    global ok, npass
    if cond:
        npass += 1
        print(f"PASS {name}")
    else:
        ok = False
        print(f"FAIL {name} {detail}")


def normalize_objdump_label(text):
    """Ignore only the invoked filename, preserving format and instructions."""
    _exact_str(text, "text")
    _exact_tables()
    return re.sub(r"(?m)^.+(?=: +file format )", "<binary>", text)


def toff(va):
    _exact_int(va, "address", 1 << 128, -(1 << 128))
    _exact_tables()
    return va - 0x1000


def rel32_target(data, site):
    _exact_image_data(data)
    _exact_tables()
    _exact_int(site, "site", 1 << 128, -(1 << 128))
    off = toff(site)
    rel = struct.unpack("<i", data[off + 1: off + 5])[0]
    return site + 5 + rel


def strict_count(path):
    _exact_path_or_text(path, "path")
    _exact_tables()
    pat = re.compile(r"^\s*[0-9a-f]+:\t[0-9a-f ]+\t\S")
    n = 0
    with open(path) as f:
        for line in f:
            if pat.match(line):
                n += 1
    return n


def main():
    _exact_tables()
    global ok
    with open(BIN, "rb") as f:
        data = f.read()
    check("binary size", len(data) == BASE_SIZE, f"got {len(data)}")
    check("binary sha256",
          hashlib.sha256(data).hexdigest() == BASE_SHA)
    with open(os.path.join(PACKET, "records.json")) as f:
        rec = json.load(f)
    check("records packet slug", rec["packet"] == OWN_SLUG)

    # Exhibit bytes + strict counts + objdump regeneration.
    for e in rec["exhibits"]:
        name = e["name"]
        s, en = int(e["range"][0], 16), int(e["range"][1], 16)
        with open(os.path.join(PACKET, name + ".hex"), "rb") as f:
            raw = f.read()
        check(f"{name} bytes", raw == data[toff(s):toff(en)] and
              len(raw) == e["bytes"] == en - s,
              f"len {len(raw)} want {en - s}")
        check(f"{name} strict count",
              strict_count(os.path.join(PACKET, name + ".objdump.txt"))
              == e["strict"])
        out = subprocess.run(
            ["objdump", "-d", f"--start-address={hex(s)}",
             f"--stop-address={hex(en)}", BIN],
            capture_output=True, text=True).stdout
        with open(os.path.join(PACKET, name + ".objdump.txt")) as f:
            saved = f.read()
        # Ignore the filename header; objdump starts with a blank line.
        check(f"{name} objdump regeneration",
              normalize_objdump_label(out) == normalize_objdump_label(saved))

    # rel32 call/jump target spot checks.
    spots = [
        (0x63A5757, 0x63A5550), (0x63A57C5, 0x63BF680),
        (0x636DFA9, 0x63C3C90), (0x636E02F, 0x63C3D50),
        (0x636D3D6, 0x63C40F0), (0x636D420, 0x63C40E0),
        (0x636D192, 0x63C4110), (0x636D1F4, 0x63C4100),
        (0x636DA4E, 0x63C3B90), (0x636DA93, 0x63C3C10),
        (0x636D94C, 0x63C4060), (0x636D974, 0x63C3FE0),
        (0x636E29C, 0x63ED090), (0x636E2F8, 0x63ED070),
        (0x636E2A9, 0x63EF5E0), (0x63EF7C5, 0x63BF680),
        (0x63EF7B1, 0x63EEC10), (0x63ED881, 0x63EF5E0),
        (0x63ED89B, 0x63ED090), (0x634BFF8, 0x63F1500),
        (0x634C028, 0x63F1500), (0x634D07F, 0x63F1500),
        (0x634C305, 0x63F1500), (0x634D0CB, 0x63F1500),
        (0x634E5BF, 0x63F1500),
    ]
    for site, want in spots:
        got = rel32_target(data, site)
        check(f"call target {hex(site)}", got == want,
              f"got {hex(got)} want {hex(want)}")

    # .rodata option strings (VA as-is).
    def cstr(va):
        end = data.index(b"\x00", va)
        return data[va:end].decode()
    check("rodata prof", cstr(0x4343E3) == "prof", cstr(0x4343E3))
    check("rodata true", cstr(0x43F883) == "true", cstr(0x43F883))
    check("rodata false", cstr(0x430E89) == "false", cstr(0x430E89))
    check("rodata prof_leak_error", cstr(0x44C4AA) == "prof_leak_error",
          cstr(0x44C4AA))
    check("rodata log format",
          cstr(0x967C70).startswith("<jemalloc>: -- Set conf value: "))

    # .rela.dyn leaf-handler slots.
    rela = subprocess.run(["readelf", "-r", BIN],
                          capture_output=True, text=True).stdout
    rela_map = {}
    for line in rela.splitlines():
        m = re.match(r"^\s*([0-9a-f]+)\s+[0-9a-f]+\s+R_X86_64_RELATIVE\s+"
                     r"([0-9a-f]+)", line)
        if m:
            rela_map[int(m.group(1), 16)] = int(m.group(2), 16)
    for leaf, info in rec["census"]["leaf_nodes"].items():
        slot = int(info["rela_slot"], 16)
        want = int(info["handler"], 16)
        check(f"rela slot {leaf}", rela_map.get(slot) == want,
              f"got {rela_map.get(slot)} want {hex(want)}")

    # Single-pass E8/E9 census over .text.
    targets = {}
    for leaf, info in rec["census"]["leaf_nodes"].items():
        targets[leaf] = int(info["handler"], 16)
    targets["tls_helper"] = 0x63EF640
    targets["fn_eec10"] = 0x63EEC10
    targets["fn_ed870"] = 0x63ED870
    inv = {v: k for k, v in targets.items()}
    found = {k: {"E8": [], "E9": []} for k in targets}
    text = data[TEXT_OFF:TEXT_OFF + TEXT_SIZE]
    for off in range(len(text) - 5):
        byte = text[off]
        if byte in (0xE8, 0xE9):
            rel = struct.unpack_from("<i", text, off + 1)[0]
            tgt = TEXT_OFF + off + 0x1000 + 5 + rel
            if tgt in inv:
                found[inv[tgt]]["E8" if byte == 0xE8 else "E9"].append(
                    TEXT_OFF + off + 0x1000)
    for leaf, entry in rec["census"]["leaf_handler_direct_entries"].items():
        got = found[leaf]
        check(f"{leaf} direct entries",
              got["E8"] == entry["E8"] and got["E9"] == entry["E9"],
              f"E8={got['E8']} E9={got['E9']}")
    for key, entry in [("tls_helper", rec["census"]["tls_helper_callers"]),
                       ("fn_eec10", rec["census"]["fn_eec10_callers"]),
                       ("fn_ed870", rec["census"]["fn_ed870_callers"])]:
        got = found[key]
        want_e8 = [int(x, 16) for x in entry["E8"]]
        want_e9 = [int(x, 16) for x in entry["E9"]]
        check(f"{key} census", got["E8"] == want_e8 and got["E9"] == want_e9,
              f"E8={got['E8']} E9={got['E9']}")

    # Disjointness: recursive range collector, census/cited subtrees
    # excluded, deduplicated by packet slug, own slug excluded.
    # Only "range" fields are claims (the exhibited byte windows).
    # "fde" fields are enclosing-function annotations, NOT claims:
    # packet #258's exhibits annotate the whole option-parser FDE
    # 0x6349be0..0x634eb7c while claiming only the small prof-byte
    # store windows inside it, so collecting "fde" would falsely
    # block this packet's disjoint parser windows.
    def collect(obj, skip):
        ranges = []
        if isinstance(obj, dict):
            for k, v in obj.items():
                if k in ("census", "cited_only_not_claimed"):
                    continue
                if k == "range" and isinstance(v, list) and len(v) == 2 \
                        and all(isinstance(x, str) and x.startswith("0x")
                                for x in v):
                    ranges.append((int(v[0], 16), int(v[1], 16)))
                else:
                    ranges.extend(collect(v, skip))
        elif isinstance(obj, list):
            for v in obj:
                ranges.extend(collect(v, skip))
        return ranges

    roots = [os.path.join(ROOT, "research", "work-items")]
    for wt in ("hl-wt-calls255-115", "hl-wt-calls256-115",
               "hl-wt-calls257-115", "hl-wt-calls258-115"):
        roots.append(os.path.join(os.path.expanduser("~"), "workspace",
                                  wt, "research", "work-items"))
    seen_slugs = set()
    others = []
    for root in roots:
        if not os.path.isdir(root):
            continue
        for slug in sorted(os.listdir(root)):
            if slug == OWN_SLUG or slug in seen_slugs:
                continue
            rp = os.path.join(root, slug, "records.json")
            if not os.path.isfile(rp):
                continue
            try:
                with open(rp) as f:
                    other = json.load(f)
            except (ValueError, OSError):
                continue
            seen_slugs.add(slug)
            others.extend(collect(other, None))
    mine = [(int(e["range"][0], 16), int(e["range"][1], 16))
            for e in rec["exhibits"]]
    overlap = []
    for s, e in mine:
        for os_, oe in others:
            if s < oe and os_ < e:
                overlap.append(((hex(s), hex(e)), (hex(os_), hex(oe))))
    check("disjointness vs prior packets", not overlap,
          f"overlaps: {overlap[:5]}")
    print(f"INFO prior claimed ranges scanned: {len(others)}")

    # MANIFEST: every entry hashes OK, and no unlisted packet file.
    man = {}
    with open(os.path.join(PACKET, "MANIFEST.sha256")) as f:
        for line in f:
            line = line.strip()
            if not line:
                continue
            h, p = line.split(None, 1)
            man[p] = h
    for rel, want in man.items():
        full = os.path.normpath(os.path.join(PACKET, rel))
        with open(full, "rb") as f:
            got = hashlib.sha256(f.read()).hexdigest()
        check(f"MANIFEST {rel}", got == want)
    listed = set(man) | {"MANIFEST.sha256"}
    actual = set()
    for fn in os.listdir(PACKET):
        actual.add(fn)
    actual.add("../../../tools/node115_leaf_write_next.py")
    actual.add("../../../tests/test_node115_leaf_write_next.py")
    check("MANIFEST coverage", actual == listed,
          f"unlisted={actual - listed} missing={listed - actual}")

    print(f"{'ALL CHECKS PASSED' if ok else 'FAILURES PRESENT'} "
          f"({npass} PASS)")
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main())
