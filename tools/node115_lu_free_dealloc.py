#!/usr/bin/env python3
"""Static verifier for RE-001-node115-lu-free-dealloc.

Reads bytes only; never executes the node binary. Verifies:
- binary identity (size + SHA-256)
- shipped hex excerpts equal the binary bytes at their ranges
- strict mnemonic-line counts of the shipped objdump excerpts
- the whole-binary census: 0 direct E8 / 0 E9 / 0 LEA / 0 absolute
  references for the free target and both sibling field drops;
  exactly 46 / 27 / 141 FF 15 call sites through their RELATIVE
  .got slots; 98,976 FF 15 sites through the shared deallocator slot
- the RELATIVE relocation entries for all four slots
- spot-checked GOT site bytes resolving to their slots
- key instruction bytes: buffer-free call, field-drop calls,
  dealloc sizes, lock-dec tails, deallocator guards, free-list
  push, body rets, slow-path jump
- the claimed ranges are disjoint from prior packets' claimed FDEs
Exit 0 on success, nonzero with a message on the first failure.
"""
import hashlib
import re
import struct
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / "research" / "work-items" / "RE-001-node115-lu-free-dealloc"
BIN = ROOT / "artifacts" / "node" / "115" / "hl-node"

BIN_SIZE = 105896032
BIN_SHA256 = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"

FREE = 0x5A8E3C0
DROP9F0 = 0x5A8C9F0
DROP110 = 0x5A8C110
DEALLOC = 0x635DE30
FREE_SLOT = 0x64E7278
SLOT9F0 = 0x64E7270
SLOT110 = 0x64E7208
DEALLOC_SLOT = 0x64DF4A0
SLOW_PATH = 0x635C6D0

EXCERPTS = [
    # (hex file, objdump file, start VA, end VA, strict count)
    ("free.hex", "free.objdump.txt", 0x5A8E3C0, 0x5A8E493, 59),
    ("drop9f0.hex", "drop9f0.objdump.txt", 0x5A8C9F0, 0x5A8CA2C, 21),
    ("drop110.hex", "drop110.objdump.txt", 0x5A8C110, 0x5A8C14C, 21),
    ("dealloc.hex", "dealloc.objdump.txt", 0x635DE30, 0x635DEC6, 29),
]

# Prior packets' claimed FDE ranges; this packet must not overlap them.
PRIOR_RANGES = [
    (0x4FAC710, 0x4FAC7E0),  # #200 acquire
    (0x4FB52E0, 0x4FB5440),  # #194 gate-release
    (0x4DA86A0, 0x4DA8860),  # #195 completion
    (0x4DA6C80, 0x4DA6D70),  # #200 cell resolver
    (0x2AC0F60, 0x2AC0FB0),  # #201 wrapper
    (0x2ACE08B, 0x2ACE0EC),  # #201 acquire excerpt
    (0x2ACEB52, 0x2ACEBA0),  # #201 release excerpt
]

# Spot GOT sites: (site VA, expected 6 bytes, slot VA, name)
GOT_SPOTS = [
    (0x2A9E182, bytes.fromhex("ff15f090a403"), FREE_SLOT, "free"),
    (0x2AA5A8F, bytes.fromhex("ff15e317a403"), FREE_SLOT, "free"),
    (0x5A4C137, bytes.fromhex("ff153bb1a900"), FREE_SLOT, "free"),
    (0x5A621EC, bytes.fromhex("ff158650a800"), FREE_SLOT, "free"),
    (0x2A9E163, bytes.fromhex("ff150791a403"), SLOT9F0, "drop9f0"),
    (0x2AA1799, bytes.fromhex("ff15d15aa403"), SLOT9F0, "drop9f0"),
    (0x5A39828, bytes.fromhex("ff1542daaa00"), SLOT9F0, "drop9f0"),
    (0x5A6CF93, bytes.fromhex("ff15d7a2a700"), SLOT9F0, "drop9f0"),
    (0x2A94D88, bytes.fromhex("ff157a24a503"), SLOT110, "drop110"),
    (0x2A9E1B6, bytes.fromhex("ff154c90a403"), SLOT110, "drop110"),
    (0x5A3D9D3, bytes.fromhex("ff152f98aa00"), SLOT110, "drop110"),
    (0x5A62200, bytes.fromhex("ff150250a800"), SLOT110, "drop110"),
    (0x141960A, bytes.fromhex("ff15905e0c05"), DEALLOC_SLOT, "dealloc"),
    (0x14198EA, bytes.fromhex("ff15b05b0c05"), DEALLOC_SLOT, "dealloc"),
    (0x14218E3, bytes.fromhex("ff15b7db0b05"), DEALLOC_SLOT, "dealloc"),
    (0x143A5A0, bytes.fromhex("ff15fa4e0a05"), DEALLOC_SLOT, "dealloc"),
]

# Key instruction bytes: (VA, expected bytes, label)
KEY_BYTES = [
    (0x5A8E426, bytes.fromhex("ff157410a500"), "free buffer-free call"),
    (0x5A8E469, bytes.fromhex("f048ff4b08"), "free lock dec"),
    (0x5A8E470, bytes.fromhex("be38000000"), "free dealloc size 0x38"),
    (0x5A8E483, bytes.fromhex("ff251710a500"), "free tail jmp to dealloc"),
    (0x5A8E492, b"\xc3", "free body ret"),
    (0x5A8C9FB, bytes.fromhex("e81040fcff"), "drop9f0 field call"),
    (0x5A8CA0D, bytes.fromhex("be800b0000"), "drop9f0 dealloc size 0xb80"),
    (0x5A8CA1E, bytes.fromhex("ff257c2aa500"), "drop9f0 tail jmp to dealloc"),
    (0x5A8CA2B, b"\xc3", "drop9f0 body ret"),
    (0x5A8C11B, bytes.fromhex("e8e010fcff"), "drop110 field call"),
    (0x5A8C12D, bytes.fromhex("bec8000000"), "drop110 dealloc size 0xc8"),
    (0x5A8C13E, bytes.fromhex("ff255c33a500"), "drop110 tail jmp to dealloc"),
    (0x5A8C14B, b"\xc3", "drop110 body ret"),
    (0x635DE30, bytes.fromhex("f30f1efa"), "dealloc endbr64"),
    (0x635DE34, bytes.fromhex("4881fe00100000"), "dealloc size guard"),
    (0x635DE41, bytes.fromhex("85d2"), "dealloc third-arg guard"),
    (0x635DE49, bytes.fromhex("f7c7ff0f0000"), "dealloc alignment guard"),
    (0x635DEAE, bytes.fromhex("498d51f8"), "dealloc head decrement"),
    (0x635DEB9, bytes.fromhex("498979f8"), "dealloc free-list push"),
    (0x635DEC5, b"\xc3", "dealloc body ret"),
    (0x635DED0, bytes.fromhex("e9fbe7ffff"), "dealloc slow-path jump"),
]

STRICT_RE = re.compile(r"^\s*[0-9a-f]+:\t[0-9a-f ]+\t\S")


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
    _exact_path(BIN, "bin")
    _exact_str(BIN_SHA256, "bin sha256")
    _exact_int(BIN_SIZE, "bin size", 1 << 64, -(1 << 63))
    _exact_int(DEALLOC, "dealloc", 1 << 64, -(1 << 63))
    _exact_int(DEALLOC_SLOT, "dealloc slot", 1 << 64, -(1 << 63))
    _exact_int(DROP110, "drop110", 1 << 64, -(1 << 63))
    _exact_int(DROP9F0, "drop9f0", 1 << 64, -(1 << 63))
    _exact_list(EXCERPTS, "excerpts")
    _exact_pinned(EXCERPTS, "excerpts")
    _exact_int(FREE, "free", 1 << 64, -(1 << 63))
    _exact_int(FREE_SLOT, "free slot", 1 << 64, -(1 << 63))
    _exact_list(GOT_SPOTS, "got spots")
    _exact_pinned(GOT_SPOTS, "got spots")
    _exact_list(KEY_BYTES, "key bytes")
    _exact_pinned(KEY_BYTES, "key bytes")
    _exact_path(PACKET, "packet")
    _exact_list(PRIOR_RANGES, "prior ranges")
    _exact_pinned(PRIOR_RANGES, "prior ranges")
    _exact_path(ROOT, "root")
    _exact_int(SLOT110, "slot110", 1 << 64, -(1 << 63))
    _exact_int(SLOT9F0, "slot9f0", 1 << 64, -(1 << 63))
    _exact_int(SLOW_PATH, "slow path", 1 << 64, -(1 << 63))
    if type(STRICT_RE).__name__ != "Pattern":
        raise ValueError("strict re must be an exact pattern")

def fail(msg):
    _exact_str(msg, "message")
    print(f"FAIL: {msg}", file=sys.stderr)
    sys.exit(1)


def text_bytes(data, va, n):
    _exact_image_data(data)
    _exact_int(va, "va", 1 << 128, -(1 << 128))
    _exact_int(n, "length", 1 << 128, -(1 << 128))
    _exact_tables()
    # .text file offset = VA - 0x1000
    off = va - 0x1000
    return data[off:off + n]


def main():
    _exact_tables()
    data = BIN.read_bytes()
    if len(data) != BIN_SIZE:
        fail(f"binary size {len(data)} != {BIN_SIZE}")
    if hashlib.sha256(data).hexdigest() != BIN_SHA256:
        fail("binary SHA-256 mismatch")
    print(f"binary OK: {BIN_SIZE} bytes, sha256 {BIN_SHA256[:16]}...")

    # Excerpts: hex bytes + strict objdump counts.
    for hex_name, dump_name, start, end, want_count in EXCERPTS:
        raw = bytes.fromhex((PACKET / hex_name).read_text().strip())
        if raw != text_bytes(data, start, end - start):
            fail(f"{hex_name} bytes differ from binary at {start:#x}")
        lines = (PACKET / dump_name).read_text().splitlines()
        count = sum(1 for ln in lines if STRICT_RE.match(ln))
        if count != want_count:
            fail(f"{dump_name} strict count {count} != {want_count}")
        print(f"{hex_name}: {len(raw)} bytes at {start:#x}..{end:#x}, "
              f"strict {count} OK")
    for _, _, start, end, _ in EXCERPTS:
        for p0, p1 in PRIOR_RANGES:
            if start < p1 and p0 < end:
                fail(f"excerpt {start:#x}..{end:#x} overlaps prior {p0:#x}..{p1:#x}")
    print("excerpts disjoint from prior claimed FDEs OK")

    # Key instruction bytes.
    for va, want, label in KEY_BYTES:
        if text_bytes(data, va, len(want)) != want:
            fail(f"{label} at {va:#x} mismatch")
    # Slow-path jump target.
    disp = struct.unpack_from("<i", text_bytes(data, 0x635DED0, 5), 1)[0]
    if 0x635DED0 + 5 + disp != SLOW_PATH:
        fail("slow-path jump target mismatch")
    print(f"key instruction bytes OK: {len(KEY_BYTES)} checks")

    # Spot GOT sites resolve to their slots.
    for site, want, slot, name in GOT_SPOTS:
        got = text_bytes(data, site, 6)
        if got != want:
            fail(f"GOT spot {site:#x} bytes {got.hex()} != {want.hex()}")
        disp = struct.unpack_from("<i", got, 2)[0]
        if site + 6 + disp != slot:
            fail(f"GOT spot {site:#x} resolves wrong")
    print(f"GOT spot sites OK: {len(GOT_SPOTS)}")

    # ELF sections for the relocation / data scans.
    e_shoff = struct.unpack_from("<Q", data, 0x28)[0]
    e_shentsize = struct.unpack_from("<H", data, 0x3A)[0]
    e_shnum = struct.unpack_from("<H", data, 0x3C)[0]
    e_shstrndx = struct.unpack_from("<H", data, 0x3E)[0]
    secs = [struct.unpack_from("<IIQQQQ", data, e_shoff + i * e_shentsize)
            for i in range(e_shnum)]
    shstr_off = secs[e_shstrndx][4]

    def secname(n):
        end = data.index(b"\x00", shstr_off + n)
        return data[shstr_off + n:end].decode()

    S = {}
    for s in secs:
        S[secname(s[0])] = s
    text = S[".text"]
    taddr, toff, tsize = text[3], text[4], text[5]
    t = data[toff:toff + tsize]

    def va_of(i):
        return taddr + i

    # RELATIVE relocations for all four slots.
    rela = S[".rela.dyn"]
    found = {}
    for j in range(0, rela[5], 24):
        roff, info, add = struct.unpack_from("<QQq", data, rela[4] + j)
        if roff in (FREE_SLOT, SLOT9F0, SLOT110, DEALLOC_SLOT):
            found[roff] = (info & 0xFFFFFFFF, add)
    want_rela = {FREE_SLOT: (8, FREE), SLOT9F0: (8, DROP9F0),
                 SLOT110: (8, DROP110), DEALLOC_SLOT: (8, DEALLOC)}
    if found != want_rela:
        fail(f"RELATIVE relocations mismatch: {found}")
    print("RELATIVE relocations OK: free/drop9f0/drop110/dealloc slots")

    # Whole-binary negative census for the three drops.
    def scan_e(e8_not_e9, target):
        pat = b"\xe8" if e8_not_e9 else b"\xe9"
        hits, i = [], t.find(pat)
        while i != -1:
            if i + 5 <= len(t):
                rel = struct.unpack_from("<i", t, i + 1)[0]
                if va_of(i) + 5 + rel == target:
                    hits.append(va_of(i))
            i = t.find(pat, i + 1)
        return hits

    def scan_lea(target):
        hits = []
        for rex in (0x48, 0x4C):
            i = t.find(bytes([rex, 0x8D]))
            while i != -1:
                if i + 7 <= len(t) and (t[i + 2] & 0xC7) == 0x05:
                    disp = struct.unpack_from("<i", t, i + 3)[0]
                    if va_of(i) + 7 + disp == target:
                        hits.append(va_of(i))
                i = t.find(bytes([rex, 0x8D]), i + 1)
        return hits

    def scan_ff15(slot):
        hits, i = [], t.find(b"\xff\x15")
        while i != -1:
            if i + 6 <= len(t):
                disp = struct.unpack_from("<i", t, i + 2)[0]
                if va_of(i) + 6 + disp == slot:
                    hits.append(va_of(i))
            i = t.find(b"\xff\x15", i + 2)
        return hits

    for target, name in ((FREE, "free"), (DROP9F0, "drop9f0"),
                         (DROP110, "drop110")):
        e8, e9, lea = scan_e(True, target), scan_e(False, target), scan_lea(target)
        if e8 or e9 or lea:
            fail(f"{name} direct census not zero: E8={e8} E9={e9} LEA={lea}")
        abs_hits = []
        for dname in (".data.rel.ro", ".rodata", ".data", ".got", ".got.plt",
                      ".gcc_except_table", ".eh_frame", ".eh_frame_hdr"):
            s = S[dname]
            blob = data[s[4]:s[4] + s[5]]
            pat = struct.pack("<Q", target)
            j = blob.find(pat)
            while j != -1:
                abs_hits.append((dname, hex(s[3] + j)))
                j = blob.find(pat, j + 1)
        if abs_hits:
            fail(f"{name} absolute data refs not zero: {abs_hits}")
        print(f"{name}: 0 E8, 0 E9, 0 LEA, 0 absolute refs OK")

    want_ff15 = {FREE_SLOT: 46, SLOT9F0: 27, SLOT110: 141,
                 DEALLOC_SLOT: 98976}
    for slot, want in want_ff15.items():
        got = scan_ff15(slot)
        if len(got) != want:
            fail(f"FF 15 count for slot {slot:#x}: {len(got)} != {want}")
        print(f"FF 15 sites via slot {slot:#x}: {len(got)} OK")

    print("VERIFIER OK")
    return 0


if __name__ == "__main__":
    sys.exit(main())
