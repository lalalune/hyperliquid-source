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


def _exact_json_read_object(pairs):
    obj = {}
    for key, value in pairs:
        if key in obj:
            raise ValueError('json read requires unique object keys')
        obj[key] = value
    return obj


def _exact_json_read_constant(name):
    raise ValueError('json read refuses non-finite constant %s' % name)


def _exact_json_read_float(text):
    value = float(text)
    if value != value or value in (float('inf'), float('-inf')):
        raise ValueError('json read refuses non-finite numbers')
    return value


def _exact_json_read_check(value):
    if type(value) is str:
        try:
            value.encode('utf-8')
        except UnicodeEncodeError:
            raise ValueError('json read requires UTF-8 text') from None
    elif type(value) is dict:
        for key, item in value.items():
            _exact_json_read_check(key)
            _exact_json_read_check(item)
    elif type(value) is list:
        for item in value:
            _exact_json_read_check(item)
    return value


def _exact_json_read_text(text):
    if type(text) is bytes:
        text = text.decode('utf-8')
    if type(text) is not str:
        raise ValueError('json read requires exact str/bytes text')
    return text


def _exact_json_loads(text):
    return _exact_json_read_check(json.loads(
        _exact_json_read_text(text),
        object_pairs_hook=_exact_json_read_object,
        parse_constant=_exact_json_read_constant,
        parse_float=_exact_json_read_float))


def _exact_json_load(handle):
    return _exact_json_loads(handle.read())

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

# --- Validated identity reader -------------------------------------------
# One reader fronts every entry point below. Identity is exact: a bool
# is not a count or an offset, a float is not a schema version, a list
# of ints is not the captured bytes, a section whose name cannot be
# read is not silently dropped, and malformed input raises
# AssertionError (the checker's recorded failure type) instead of
# aliasing a recorded fact or dying with a bare TypeError deep inside
# a check. Spellings the packet actually uses are preserved: bytearray
# in-memory mutation images, the recorded evidence.json shape, and the
# null section at index 0.

import re as _re

_DIGEST_RE = _re.compile(r"^[0-9a-f]{64}$")
_U64 = 1 << 64


def _fail(message):
    raise AssertionError(message)


def _int(value, what, lo=0, hi=_U64):
    if type(value) is not int or not lo <= value < hi:
        _fail("%s must be an exact int in range" % what)
    return value


def _data(value, what):
    if type(value) not in (bytes, bytearray):
        _fail("%s must be exact bytes: %r" % (what, type(value).__name__))
    return value


def _text(value, what):
    if type(value) is not str or not value:
        _fail("%s must be an exact non-empty string" % what)
    return value


def _digest(value, what):
    if type(value) is not str or not _DIGEST_RE.match(value):
        _fail("%s must be an exact sha256 digest" % what)
    return value


def _section_row(row, what):
    if type(row) is not dict or set(row) != {"addr", "offset", "size"}:
        _fail("%s must be an exact section row" % what)
    _int(row["addr"], what + " addr")
    _int(row["offset"], what + " offset")
    _int(row["size"], what + " size")
    return row


def _table(table):
    if type(table) is not dict or not table:
        _fail("section table must be an exact non-empty dict")
    for name, row in table.items():
        _text(name, "section name")
        _section_row(row, "section " + name)
    return table


def _validate_tables():
    _digest(TARGET_SHA256, "target digest constant")
    _int(TARGET_BYTES, "target size constant", 1)
    for spec in (RODATA, DATAREL):
        if type(spec) is not dict or set(spec) != {"name", "addr",
                                                   "offset", "size"}:
            _fail("section spec constant is not exact: %r" % (spec,))
        _text(spec["name"], "section spec name")
        _section_row({k: spec[k] for k in ("addr", "offset", "size")},
                     "section spec " + spec["name"])
        if spec["size"] < 1:
            _fail("section spec size is not exact")
    _int(PATH_VA, "path va constant", 1)
    if type(PATH_TEXT) is not bytes or len(PATH_TEXT) != PATH_LENGTH \
            or not RODATA["addr"] <= PATH_VA \
            or PATH_VA + PATH_LENGTH > RODATA["addr"] + RODATA["size"]:
        _fail("path constants are not exact")
    if type(NEEDLES) is not tuple or len(set(NEEDLES)) != len(NEEDLES) \
            or any(type(n) is not bytes or not n for n in NEEDLES):
        _fail("needle table is not exact")
    if set(EXPECTED_COUNTS) != set(NEEDLES) or any(
            type(v) is not int or v < 0 for v in EXPECTED_COUNTS.values()):
        _fail("expected counts table is not exact")
    if set(EXPECTED_RUNS) != {RODATA["name"], DATAREL["name"]} or any(
            type(v) is not int or v < 0 for v in EXPECTED_RUNS.values()) \
            or sum(EXPECTED_RUNS.values()) != EXPECTED_TOTAL_RUNS:
        _fail("expected runs table is not exact")


_validate_tables()



def sha256_file(path):
    if not isinstance(path, Path):
        _fail("sha256 path must be an exact Path")
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(1 << 20), b""):
            digest.update(chunk)
    return digest.hexdigest()


def authenticate(stage, expected_sha256=TARGET_SHA256, expected_bytes=TARGET_BYTES):
    _text(stage, "authenticate stage")
    _digest(expected_sha256, "expected sha256")
    _int(expected_bytes, "expected bytes", 1)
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
    _data(blob, "ELF image")
    if len(blob) < 0x40 or blob[:4] != ELF_MAGIC:
        raise AssertionError("not an ELF file")
    # Exact ELF identity: 64-bit, little-endian, current version,
    # x86-64, 64-byte header -- a 32-bit/big-endian/other-machine
    # image must not alias the pinned section coordinates.
    if blob[4] != 2 or blob[5] != 1 or blob[6] != 1:
        raise AssertionError("not a 64-bit little-endian ELF v1 file")
    e_machine, e_version = struct.unpack_from("<HI", blob, 0x12)
    e_ehsize = struct.unpack_from("<H", blob, 0x34)[0]
    if e_machine != 0x3E or e_version != 1 or e_ehsize != 0x40:
        raise AssertionError("unexpected ELF machine/version/header size")
    shoff = struct.unpack_from("<Q", blob, 0x28)[0]
    shentsize, shnum, shstrndx = struct.unpack_from("<HHH", blob, 0x3A)
    if shoff == 0 or shnum == 0 or shstrndx == 0 or shstrndx >= shnum:
        raise AssertionError("missing ELF section table")
    if shentsize != SHDR.size:
        raise AssertionError("unexpected section header size: " + str(shentsize))
    if shoff + shnum * shentsize > len(blob):
        raise AssertionError("section table extends past end of file")
    rows = [SHDR.unpack_from(blob, shoff + index * shentsize) for index in range(shnum)]
    name_off = rows[shstrndx][4]
    name_size = rows[shstrndx][5]
    if rows[shstrndx][1] != 3 or name_off + name_size > len(blob):
        raise AssertionError("section name table extends past end of file")
    names = bytes(blob[name_off:name_off + name_size])
    if not names.startswith(b"\x00") or not names.endswith(b"\x00"):
        raise AssertionError("section name table is not NUL framed")
    table = {}
    for index, row in enumerate(rows):
        # A name that cannot be read exactly is a defect, never a
        # silently dropped section; only the null section (index 0)
        # carries the empty name.
        if row[0] >= len(names):
            raise AssertionError("section name offset out of range")
        stop = names.find(b"\x00", row[0])
        if stop < 0:
            raise AssertionError("section name is not NUL terminated")
        raw = names[row[0]:stop]
        try:
            label = raw.decode("ascii")
        except UnicodeDecodeError:
            raise AssertionError("section name is not exact ASCII: %r" % raw)
        if index == 0:
            if label or any(row[1:]):
                raise AssertionError("null section is not exact")
            continue
        if not label:
            raise AssertionError("section %d has an empty name" % index)
        if label in table:
            raise AssertionError("duplicate section name: " + label)
        # File-backed sections must lie inside the image; SHT_NOBITS
        # (type 8) occupies no file bytes.
        if row[1] != 8 and row[5] and row[4] + row[5] > len(blob):
            raise AssertionError("section " + label + " extends past end of file")
        table[label] = {"addr": row[3], "offset": row[4], "size": row[5]}
    print("SECTIONS count=" + str(shnum) + " shstrndx=" + str(shstrndx))
    return table


def section_bytes(blob, table, name):
    _data(blob, "ELF image")
    _table(table)
    _text(name, "section name")
    sec = table.get(name)
    if sec is None:
        raise AssertionError("missing section " + name)
    if sec["offset"] + sec["size"] > len(blob):
        raise AssertionError("section " + name + " extends past end of file")
    return sec, blob[sec["offset"]:sec["offset"] + sec["size"]]


def printable_runs(body):
    _data(body, "section body")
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
    _data(blob, "ELF image")
    _table(table)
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
    _data(body, ".rodata body")
    _int(base_va, "path base va")
    _int(base_offset, "path base offset")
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
    _data(blob, "ELF image")
    _table(table)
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
    _text(label, "control label")
    if not callable(func):
        _fail("control %r func must be callable" % label)
    # An empty needle is contained in every message, so it would
    # accept any rejection as the recorded one.
    _text(needle, "control needle")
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
    _data(blob, "ELF image")
    _table(table)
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
    if type(node) is not dict:
        _fail("flatten node must be an exact dict")
    if type(prefix) is not tuple or any(type(k) is not str or not k
                                        for k in prefix):
        _fail("flatten prefix must be exact string keys")
    if type(out) is not list:
        _fail("flatten out sink must be an exact list")
    for key in node:
        _text(key, "flatten key")
    for key in sorted(node):
        value = node[key]
        path = prefix + (key,)
        if type(value) is dict:
            flatten(value, path, out)
        elif type(value) in (str, int):
            out.append((path, value))
        else:
            # bool/float/null/list leaves alias recorded counts and
            # digests; the packet evidence carries only str/int.
            _fail("flatten leaf %s must be exact str/int"
                  % ".".join(path))


def _parse_evidence(text):
    def no_duplicates(pairs):
        obj = {}
        for key, value in pairs:
            if key in obj:
                _fail("evidence has a duplicate key: %r" % key)
            obj[key] = value
        return obj

    def no_constant(name):
        _fail("evidence carries a non-JSON constant: %s" % name)

    try:
        return _exact_json_read_check(json.loads(_exact_json_read_text(text), object_pairs_hook=no_duplicates, parse_constant=no_constant, parse_float=_exact_json_read_float))
    except AssertionError:
        raise
    except (ValueError, RecursionError) as exc:
        _fail("evidence is not exact JSON: %s" % exc)


def compare_evidence(observed):
    if type(observed) is not dict:
        _fail("observed evidence must be an exact dict")
    if not EVIDENCE.is_file():
        raise AssertionError("missing packet evidence file: " + str(EVIDENCE))
    data = _parse_evidence(EVIDENCE.read_text(encoding="utf-8"))
    if type(data) is not dict:
        _fail("evidence must be an exact dict")
    # Exact identity: 1.0/True must not alias schema_version 1, and
    # unrecorded extra fields must not ride along unchecked.
    if type(data.get("schema_version")) is not int \
            or data.get("schema_version") != 1:
        raise AssertionError("unexpected evidence schema_version: " + repr(data.get("schema_version")))
    if data.get("task") != "RE-005":
        raise AssertionError("unexpected evidence task: " + repr(data.get("task")))
    if set(data) != set(observed) | {"schema_version", "task"}:
        _fail("evidence fields are not exact: %r" % sorted(data))
    flat = []
    flatten(observed, (), flat)
    recorded = []
    flatten({k: v for k, v in data.items()
             if k not in ("schema_version", "task")}, (), recorded)
    if [path for path, _ in recorded] != [path for path, _ in flat]:
        _fail("evidence field paths are not exact")
    for path, value in flat:
        node = data
        for key in path:
            if not isinstance(node, dict) or key not in node:
                raise AssertionError("evidence missing field " + ".".join(path))
            node = node[key]
        if type(node) is not type(value) or node != value:
            raise AssertionError("evidence " + ".".join(path) + " mismatch: recorded=" + repr(node) + " observed=" + repr(value))
        print("EVIDENCE " + ".".join(path) + " = " + repr(value))


def main(argv=None):
    if argv is None:
        argv = sys.argv[1:]
    if type(argv) not in (list, tuple) or any(type(a) is not str
                                              for a in argv):
        _fail("argv must be exact strings")
    if argv:
        print("usage: rmp_signable_window.py", file=sys.stderr)
        return 2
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
