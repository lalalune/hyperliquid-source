#!/usr/bin/env python3
"""RE-005 packet checker: the node #115 rmp_signable .rodata window.

Packet: research/work-items/RE-005-node115-rmp-signable-window/

Bounded question: which action-signing source-path run does the pinned node
#115 image carry in .rodata, at which virtual address, and what are the
distinct printable-run counts for the l1/, bincode and rmp_signable needles?

Every value is re-derived from artifacts/node/115/hl-node in place:

* SHA-256 and size before and after the analysis;
* .rodata and .data.rel.ro coordinates from the real ELF section headers;
* the printable-run census over both data sections;
* the 29-byte string l1/src/action/rmp_signable.rs at .rodata 0x4470c4.

The target is never executed and no copy of it is written. Corruption
controls mutate an in-memory byte image only. MANIFEST.sha256 is written by
the host, never by this checker.

Exit status: 0 when every recorded value matches the saved packet evidence,
1 with an AssertionError otherwise (including a not-yet-written packet file).
"""
import hashlib
import json
import struct
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
TARGET = ROOT / "artifacts" / "node" / "115" / "hl-node"
PACKET = ROOT / "research" / "work-items" / "RE-005-node115-rmp-signable-window"
EVIDENCE = PACKET / "evidence.json"

TARGET_SHA256 = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
TARGET_BYTES = 105896032

RODATA = {"name": ".rodata", "addr": 0x430400, "offset": 0x430400, "size": 7792192}
DATAREL = {"name": ".data.rel.ro", "addr": 0x63F3C20, "offset": 0x63F1C20, "size": 964136}

PATH_VA = 0x4470C4
PATH_TEXT = b"l1/src/action/rmp_signable.rs"
PATH_LENGTH = 29

NEEDLES = (b"l1/", b"bincode", b"rmp_signable")
EXPECTED_COUNTS = {b"l1/": 77, b"bincode": 6, b"rmp_signable": 1}
EXPECTED_RUNS = {".rodata": 1536525, ".data.rel.ro": 18683}
EXPECTED_TOTAL_RUNS = 1555208

ELF_MAGIC = b"\x7fELF"
SHDR = struct.Struct("<IIQQQQIIQQ")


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
    _exact_dict(DATAREL, "datarel")
    _exact_pinned(DATAREL, "datarel")
    _exact_bytes(ELF_MAGIC, "elf magic")
    _exact_path(EVIDENCE, "evidence")
    _exact_dict(EXPECTED_COUNTS, "expected counts")
    _exact_pinned(EXPECTED_COUNTS, "expected counts")
    _exact_dict(EXPECTED_RUNS, "expected runs")
    _exact_pinned(EXPECTED_RUNS, "expected runs")
    _exact_int(EXPECTED_TOTAL_RUNS, "expected total runs", 1 << 512, -(1 << 512))
    _exact_tuple(NEEDLES, "needles")
    _exact_pinned(NEEDLES, "needles")
    _exact_path(PACKET, "packet")
    _exact_int(PATH_LENGTH, "path length", 1 << 512, -(1 << 512))
    _exact_bytes(PATH_TEXT, "path text")
    _exact_int(PATH_VA, "path va", 1 << 512, -(1 << 512))
    _exact_dict(RODATA, "rodata")
    _exact_pinned(RODATA, "rodata")
    _exact_path(ROOT, "root")
    _exact_path(TARGET, "target")
    _exact_int(TARGET_BYTES, "target bytes", 1 << 512, -(1 << 512))
    _exact_str(TARGET_SHA256, "target sha256")

def sha256_file(path):
    _exact_path(path, "path")
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(1 << 20), b""):
            digest.update(chunk)
    return digest.hexdigest()


def authenticate(stage, expected_sha256=TARGET_SHA256, expected_bytes=TARGET_BYTES):
    _exact_str(stage, "stage")
    _exact_str(expected_sha256, "expected_sha256")
    _exact_int(expected_bytes, "expected_bytes", 1 << 512, -(1 << 512))
    if not TARGET.is_file():
        raise AssertionError("missing pinned target: " + str(TARGET))
    size = TARGET.stat().st_size
    digest = sha256_file(TARGET)
    print("AUTH " + stage + " sha256=" + digest + " bytes=" + str(size))
    if digest != expected_sha256:
        raise AssertionError("digest mismatch at " + stage + ": " + digest)
    if size != expected_bytes:
        raise AssertionError("size mismatch at " + stage + ": " + str(size))
    return digest


def section_table(blob):
    _exact_image_data(blob, "blob")
    if len(blob) < 0x40 or blob[:4] != ELF_MAGIC:
        raise AssertionError("not an ELF file")
    shoff = struct.unpack_from("<Q", blob, 0x28)[0]
    shentsize, shnum, shstrndx = struct.unpack_from("<HHH", blob, 0x3A)
    if shoff == 0 or shnum == 0 or shstrndx >= shnum:
        raise AssertionError("missing ELF section table")
    if shentsize != SHDR.size:
        raise AssertionError("unexpected section header size: " + str(shentsize))
    if shoff + shnum * shentsize > len(blob):
        raise AssertionError("section table extends past end of file")
    rows = [SHDR.unpack_from(blob, shoff + index * shentsize) for index in range(shnum)]
    name_off = rows[shstrndx][4]
    name_size = rows[shstrndx][5]
    if name_off + name_size > len(blob):
        raise AssertionError("section name table extends past end of file")
    names = blob[name_off:name_off + name_size]
    table = {}
    for row in rows:
        stop = names.find(b"\x00", row[0])
        if stop < 0:
            continue
        label = names[row[0]:stop].decode("utf-8", "replace")
        if not label:
            continue
        if label in table:
            raise AssertionError("duplicate section name: " + label)
        table[label] = {"addr": row[3], "offset": row[4], "size": row[5]}
    print("SECTIONS count=" + str(shnum) + " shstrndx=" + str(shstrndx))
    return table


def section_bytes(blob, table, name):
    _exact_image_data(blob, "blob")
    _exact_dict(table, "table")
    _exact_str(name, "name")
    sec = table.get(name)
    if sec is None:
        raise AssertionError("missing section " + name)
    if sec["offset"] + sec["size"] > len(blob):
        raise AssertionError("section " + name + " extends past end of file")
    return sec, blob[sec["offset"]:sec["offset"] + sec["size"]]


def printable_runs(body):
    _exact_image_data(body, "body")
    runs = []
    pos = 0
    size = len(body)
    while pos < size:
        if 0x20 <= body[pos] <= 0x7E:
            begin = pos
            while pos < size and 0x20 <= body[pos] <= 0x7E:
                pos += 1
            runs.append((begin, pos))
            continue
        pos += 1
    return runs


def run_counts(blob, table):
    _exact_image_data(blob, "blob")
    _exact_dict(table, "table")
    counts = dict((needle, 0) for needle in NEEDLES)
    rmp_vas = []
    per_section = {}
    total = 0
    for spec in (RODATA, DATAREL):
        sec, body = section_bytes(blob, table, spec["name"])
        if (sec["addr"], sec["offset"], sec["size"]) != (spec["addr"], spec["offset"], spec["size"]):
            raise AssertionError(spec["name"] + " coordinates differ: " + repr(sec))
        runs = printable_runs(body)
        per_section[spec["name"]] = len(runs)
        total += len(runs)
        print("SECTION " + spec["name"] + " addr=0x{:x} offset=0x{:x} size={}".format(sec["addr"], sec["offset"], sec["size"]))
        print("RUNS " + spec["name"] + " printable=" + str(len(runs)))
        for begin, stop in runs:
            text = body[begin:stop]
            for needle in NEEDLES:
                if needle in text:
                    counts[needle] += 1
            if b"rmp_signable" in text:
                rmp_vas.append(sec["addr"] + begin)
    print("TOTAL printable_runs=" + str(total))
    for needle in NEEDLES:
        print("COUNT " + needle.decode("ascii") + " distinct_runs=" + str(counts[needle]))
    for needle in NEEDLES:
        want = EXPECTED_COUNTS[needle]
        if counts[needle] != want:
            raise AssertionError("run count for " + needle.decode("ascii") + " is " + str(counts[needle]) + ", recorded " + str(want))
    for name in sorted(EXPECTED_RUNS):
        if per_section[name] != EXPECTED_RUNS[name]:
            raise AssertionError("printable runs in " + name + " is " + str(per_section[name]) + ", recorded " + str(EXPECTED_RUNS[name]))
    if total != EXPECTED_TOTAL_RUNS:
        raise AssertionError("total printable runs is " + str(total) + ", recorded " + str(EXPECTED_TOTAL_RUNS))
    if rmp_vas != [PATH_VA]:
        raise AssertionError("rmp_signable runs at " + repr([hex(va) for va in rmp_vas]) + ", recorded [0x4470c4]")
    print("RMP_RUNS va=" + ",".join("0x{:x}".format(va) for va in rmp_vas))
    return counts, per_section, total


def path_record(body, base_va, base_offset):
    _exact_image_data(body, "body")
    _exact_int(base_va, "base_va", 1 << 512, -(1 << 512))
    _exact_int(base_offset, "base_offset", 1 << 512, -(1 << 512))
    rel = PATH_VA - base_va
    if not 0 <= rel < len(body):
        raise AssertionError("path va lies outside .rodata")
    stop = body.find(b"\x00", rel)
    if stop < 0:
        raise AssertionError("path record is not NUL terminated")
    text = bytes(body[rel:stop])
    print("PATH va=0x{:x} file_offset=0x{:x} length={} text={}".format(PATH_VA, base_offset + rel, len(text), text.decode("utf-8", "replace")))
    if text != PATH_TEXT:
        raise AssertionError("path bytes differ: " + text.decode("utf-8", "replace"))
    if len(text) != PATH_LENGTH:
        raise AssertionError("path length is " + str(len(text)) + ", recorded " + str(PATH_LENGTH))
    if rel > 0 and 0x20 <= body[rel - 1] <= 0x7E:
        raise AssertionError("path does not start a printable run")
    return {"va": hex(PATH_VA), "file_offset": hex(base_offset + rel), "length": len(text), "text": text.decode("ascii")}


def derive(blob, table):
    _exact_image_data(blob, "blob")
    _exact_dict(table, "table")
    _exact_tables()
    counts, per_section, total = run_counts(blob, table)
    rodata_sec, rodata_body = section_bytes(blob, table, ".rodata")
    record = path_record(rodata_body, rodata_sec["addr"], rodata_sec["offset"])
    observed = {
        "target": {"sha256": TARGET_SHA256, "bytes": TARGET_BYTES},
        "sections": {
            ".rodata": {"addr": hex(RODATA["addr"]), "offset": hex(RODATA["offset"]), "size": RODATA["size"]},
            ".data.rel.ro": {"addr": hex(DATAREL["addr"]), "offset": hex(DATAREL["offset"]), "size": DATAREL["size"]},
        },
        "printable_runs": {
            ".rodata": per_section[".rodata"],
            ".data.rel.ro": per_section[".data.rel.ro"],
            "total": total,
        },
        "run_counts": dict((needle.decode("ascii"), counts[needle]) for needle in NEEDLES),
        "path_record": record,
    }
    return observed


def expect_error(label, func, needle):
    _exact_str(label, "label")
    _exact_callable(func, "func")
    _exact_str(needle, "needle")
    try:
        func()
    except AssertionError as exc:
        message = str(exc)
        print("CONTROL " + label + " rejected: " + message[:120])
        if needle not in message:
            raise AssertionError("control " + label + " raised unexpected message: " + message[:200])
        return
    raise AssertionError("control " + label + " was accepted")


def controls(blob, table):
    _exact_image_data(blob, "blob")
    _exact_dict(table, "table")
    expect_error(
        "wrong digest",
        lambda: authenticate("control", expected_sha256="00" * 32),
        "digest mismatch",
    )
    expect_error("truncated image", lambda: section_table(blob[:0x800]), "extends past end of file")
    sec, body = section_bytes(blob, table, ".rodata")
    mutated = bytearray(body)
    mutated[PATH_VA - sec["addr"]] = 0x6D
    expect_error("altered path byte", lambda: path_record(mutated, sec["addr"], sec["offset"]), "path bytes differ")
    del mutated
    print("CONTROLS rejected=3")


def flatten(node, prefix, out):
    _exact_dict(node, "node")
    _exact_tuple(prefix, "prefix")
    _exact_list(out, "out")
    for key in sorted(node):
        value = node[key]
        path = prefix + (key,)
        if isinstance(value, dict):
            flatten(value, path, out)
        else:
            out.append((path, value))


def compare_evidence(observed):
    _exact_dict(observed, "observed")
    if not EVIDENCE.is_file():
        raise AssertionError("missing packet evidence file: " + str(EVIDENCE))
    data = json.loads(EVIDENCE.read_text(encoding="utf-8"))
    if data.get("schema_version") != 1:
        raise AssertionError("unexpected evidence schema_version: " + repr(data.get("schema_version")))
    if data.get("task") != "RE-005":
        raise AssertionError("unexpected evidence task: " + repr(data.get("task")))
    flat = []
    flatten(observed, (), flat)
    for path, value in flat:
        node = data
        for key in path:
            if not isinstance(node, dict) or key not in node:
                raise AssertionError("evidence missing field " + ".".join(path))
            node = node[key]
        if node != value:
            raise AssertionError("evidence " + ".".join(path) + " mismatch: recorded=" + repr(node) + " observed=" + repr(value))
        print("EVIDENCE " + ".".join(path) + " = " + repr(value))


def main():
    _exact_tables()
    authenticate("before")
    blob = TARGET.read_bytes()
    table = section_table(blob)
    observed = derive(blob, table)
    controls(blob, table)
    del blob
    authenticate("after")
    compare_evidence(observed)
    print("RESULT question=RE-005 node115 rmp_signable .rodata window")
    print("RESULT packet=RE-005-node115-rmp-signable-window")
    print("RESULT path_va=0x4470c4 length=29")
    print("RESULT target_executed=false target_copied=false")
    return 0


if __name__ == "__main__":
    sys.exit(main())
