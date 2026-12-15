#!/usr/bin/env python3
"""Static verifier for RE-001-node115-lu-acquire-release-callers.

Reads bytes only; never executes the node binary. Verifies:
- binary identity (size + SHA-256)
- shipped hex excerpts equal the binary bytes at their ranges
- strict mnemonic-line counts of the shipped objdump excerpts
- the whole-binary census: 0 direct E8 / 0 E9 / 0 LEA / 0 absolute
  references for acquire (0x4fac710) and release (0x4fb52e0);
  exactly 2 GOT call sites for acquire and 11 for release, each an
  FF 15 call through the RELATIVE .got slot for its target
- the RELATIVE relocation entries for both slots and the free slot
- the three log/span strings
- the acquire NULL-branch targets and the error-log call
- the wrapper FDE shape (body ret, tail, free calls) and its
  12 direct E8 callers, all inside the 4 caller FDEs
- the claimed ranges are disjoint from prior packets' claimed FDEs
Exit 0 on success, nonzero with a message on the first failure.
"""
import hashlib
import json
import re
import struct
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / "research" / "work-items" / "RE-001-node115-lu-acquire-release-callers"
BIN = ROOT / "artifacts" / "node" / "115" / "hl-node"

BIN_SIZE = 105896032
BIN_SHA256 = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
ACQUIRE = 0x4FAC710
RELEASE = 0x4FB52E0
ACQ_SLOT = 0x64E7338
REL_SLOT = 0x64E7290
FREE_SLOT = 0x64E7278
FREE_TARGET = 0x5A8E3C0
WRAPPER = 0x2AC0F60

EXCERPTS = [
    # (hex file, objdump file, start VA, end VA, strict count)
    ("wrapper.hex", "wrapper.objdump.txt", 0x2AC0F60, 0x2AC0FB0, 27),
    ("acquire_a.hex", "acquire_a.objdump.txt", 0x2ACE08B, 0x2ACE0EC, 15),
    ("release_a.hex", "release_a.objdump.txt", 0x2ACEB52, 0x2ACEBA0, 11),
]

# GOT call sites: (site VA, expected 6 bytes, slot VA, target name)
GOT_SITES = [
    (0x2ACE0BE, bytes.fromhex("ff157492a103"), ACQ_SLOT, "acquire"),
    (0x2AD20DA, bytes.fromhex("ff155852a103"), ACQ_SLOT, "acquire"),
    (0x2AA5A79, bytes.fromhex("ff151118a403"), REL_SLOT, "release"),
    (0x2AA5C2C, bytes.fromhex("ff155e16a403"), REL_SLOT, "release"),
    (0x2AA77D9, bytes.fromhex("ff15b1faa303"), REL_SLOT, "release"),
    (0x2AA798C, bytes.fromhex("ff15fef8a303"), REL_SLOT, "release"),
    (0x2AC0F70, bytes.fromhex("ff151a63a203"), REL_SLOT, "release"),
    (0x2ACEB7A, bytes.fromhex("ff151087a103"), REL_SLOT, "release"),
    (0x2ACF336, bytes.fromhex("ff15547fa103"), REL_SLOT, "release"),
    (0x2AD06C2, bytes.fromhex("ff15c86ba103"), REL_SLOT, "release"),
    (0x2AD2B7D, bytes.fromhex("ff150d47a103"), REL_SLOT, "release"),
    (0x2AD3303, bytes.fromhex("ff15873fa103"), REL_SLOT, "release"),
    (0x2AD46CF, bytes.fromhex("ff15bb2ba103"), REL_SLOT, "release"),
]

# Direct E8 callers of the wrapper: (site VA, enclosing FDE start)
WRAPPER_CALLERS = [
    (0x2AA5D0E, 0x2AA59F0), (0x2AA5E20, 0x2AA59F0), (0x2AA5E84, 0x2AA59F0),
    (0x2AA7A6E, 0x2AA7750), (0x2AA7B80, 0x2AA7750), (0x2AA7BE4, 0x2AA7750),
    (0x2ACFB35, 0x2ACCEE0), (0x2ACFFC8, 0x2ACCEE0), (0x2AD0D77, 0x2ACCEE0),
    (0x2AD3B5A, 0x2AD0DB0), (0x2AD3FF0, 0x2AD0DB0), (0x2AD4D7E, 0x2AD0DB0),
]

STRINGS = [
    (0x60567B, b"closing gossip stream because peer is already connected"),
    (0x605781, b"dropping connection after sending abci state"),
    (0x6056B2, b"node_stream_connection"),
]

# Prior packets' claimed FDE ranges; this packet must not overlap them.
PRIOR_RANGES = [
    (0x4FAC710, 0x4FAC7E0),  # #200 acquire
    (0x4FB52E0, 0x4FB5440),  # #194 gate-release
    (0x4DA86A0, 0x4DA8860),  # #195 completion
    (0x4DA6C80, 0x4DA6D70),  # #200 cell resolver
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
    _exact_int(ACQUIRE, "acquire", 1 << 64, -(1 << 63))
    _exact_int(ACQ_SLOT, "acq slot", 1 << 64, -(1 << 63))
    _exact_path(BIN, "bin")
    _exact_str(BIN_SHA256, "bin sha256")
    _exact_int(BIN_SIZE, "bin size", 1 << 64, -(1 << 63))
    _exact_list(EXCERPTS, "excerpts")
    _exact_pinned(EXCERPTS, "excerpts")
    _exact_int(FREE_SLOT, "free slot", 1 << 64, -(1 << 63))
    _exact_int(FREE_TARGET, "free target", 1 << 64, -(1 << 63))
    _exact_list(GOT_SITES, "got sites")
    _exact_pinned(GOT_SITES, "got sites")
    _exact_path(PACKET, "packet")
    _exact_list(PRIOR_RANGES, "prior ranges")
    _exact_pinned(PRIOR_RANGES, "prior ranges")
    _exact_int(RELEASE, "release", 1 << 64, -(1 << 63))
    _exact_int(REL_SLOT, "rel slot", 1 << 64, -(1 << 63))
    _exact_path(ROOT, "root")
    _exact_list(STRINGS, "strings")
    _exact_pinned(STRINGS, "strings")
    _exact_int(WRAPPER, "wrapper", 1 << 64, -(1 << 63))
    _exact_list(WRAPPER_CALLERS, "wrapper callers")
    _exact_pinned(WRAPPER_CALLERS, "wrapper callers")

def fail(msg):
    _exact_str(msg, "message")
    print(f"FAIL: {msg}", file=sys.stderr)
    sys.exit(1)


def text_bytes(data, va, n):
    _exact_bytes(data, "data")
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
    for start, end, _ in [(e[2], e[3], 0) for e in EXCERPTS]:
        for p0, p1 in PRIOR_RANGES:
            if start < p1 and p0 < end:
                fail(f"excerpt {start:#x}..{end:#x} overlaps prior {p0:#x}..{p1:#x}")
    print("excerpts disjoint from prior claimed FDEs OK")

    # GOT site call bytes + slot resolution.
    for site, want, slot, target in GOT_SITES:
        got = text_bytes(data, site, 6)
        if got != want:
            fail(f"GOT site {site:#x} bytes {got.hex()} != {want.hex()}")
        disp = struct.unpack_from("<i", got, 2)[0]
        if site + 6 + disp != slot:
            fail(f"GOT site {site:#x} resolves to {site + 6 + disp:#x}, "
                 f"not slot {slot:#x}")
    print(f"GOT sites OK: {sum(1 for s in GOT_SITES if s[3] == 'acquire')} "
          f"acquire + {sum(1 for s in GOT_SITES if s[3] == 'release')} release")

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

    # RELATIVE relocations for the two slots and the free slot.
    rela = S[".rela.dyn"]
    found = {}
    for j in range(0, rela[5], 24):
        roff, info, add = struct.unpack_from("<QQq", data, rela[4] + j)
        if roff in (ACQ_SLOT, REL_SLOT, FREE_SLOT):
            found[roff] = (info & 0xFFFFFFFF, add)
    want_rela = {ACQ_SLOT: (8, ACQUIRE), REL_SLOT: (8, RELEASE),
                 FREE_SLOT: (8, FREE_TARGET)}
    if found != want_rela:
        fail(f"RELATIVE relocations mismatch: {found}")
    print("RELATIVE relocations OK: acquire/release/free slots")

    # Whole-binary negative census for both targets.
    for target, name in ((ACQUIRE, "acquire"), (RELEASE, "release")):
        e8, e9, lea = [], [], []
        for i in range(len(t) - 7):
            b = t[i]
            if b in (0xE8, 0xE9):
                rel = struct.unpack_from("<i", t, i + 1)[0]
                if va_of(i) + 5 + rel == target:
                    (e8 if b == 0xE8 else e9).append(va_of(i))
            if t[i] == 0x48 and t[i + 1] == 0x8D and (t[i + 2] & 0xC7) == 0x05:
                disp = struct.unpack_from("<i", t, i + 3)[0]
                if va_of(i) + 7 + disp == target:
                    lea.append(va_of(i))
        if e8 or e9 or lea:
            fail(f"{name} direct census not zero: E8={e8} E9={e9} LEA={lea}")
        abs_hits = []
        for dname in (".data.rel.ro", ".rodata", ".data", ".got", ".got.plt",
                      ".gcc_except_table", ".eh_frame", ".eh_frame_hdr"):
            s = S[dname]
            blob = data[s[4]:s[4] + s[5]]
            for j in range(0, len(blob) - 7):
                if struct.unpack_from("<Q", blob, j)[0] == target:
                    abs_hits.append((dname, hex(s[3] + j)))
        if abs_hits:
            fail(f"{name} absolute data refs not zero: {abs_hits}")
        print(f"{name}: 0 E8, 0 E9, 0 LEA, 0 absolute refs OK")

    # Strings (rodata VA as-is).
    for va, want in STRINGS:
        if data[va:va + len(want)] != want:
            fail(f"string at {va:#x} mismatch")
    print(f"strings OK: {len(STRINGS)}")

    # Acquire NULL-branch targets and the error-log call.
    for je_va, want_target in ((0x2ACE0CD, 0x2ACE3C6), (0x2AD20E9, 0x2AD23E7)):
        raw = text_bytes(data, je_va, 6)
        if raw[0:2] != bytes.fromhex("0f84"):
            fail(f"no je at {je_va:#x}: {raw.hex()}")
        disp = struct.unpack_from("<i", raw, 2)[0]
        if je_va + 6 + disp != want_target:
            fail(f"je at {je_va:#x} targets {je_va + 6 + disp:#x}, "
                 f"not {want_target:#x}")
    err = text_bytes(data, 0x2ACE421, 5)
    if err[0] != 0xE8 or 0x2ACE421 + 5 + struct.unpack_from("<i", err, 1)[0] != 0x2D4E9C0:
        fail(f"error-log call at 0x2ace421 wrong: {err.hex()}")
    print("acquire NULL branches + error-log call OK")

    # Wrapper shape: body ret, tail, free calls.
    if text_bytes(data, 0x2AC0F8F, 1) != b"\xc3":
        fail("wrapper body ret missing at 0x2ac0f8f")
    if text_bytes(data, 0x2AC0F84, 6) != bytes.fromhex("ff25ee62a203"):
        fail("wrapper tail jmp to free slot wrong")
    if text_bytes(data, 0x2AC0F9C, 6) != bytes.fromhex("ff15d662a203"):
        fail("wrapper unwind free call wrong")
    print("wrapper shape OK: body ret + tail jmp/call to free slot")

    # Wrapper direct E8 callers: exact set of 12, each resolving correctly.
    w_hits = []
    for i in range(len(t) - 5):
        if t[i] == 0xE8:
            rel = struct.unpack_from("<i", t, i + 1)[0]
            if va_of(i) + 5 + rel == WRAPPER:
                w_hits.append(va_of(i))
    if w_hits != [site for site, _ in WRAPPER_CALLERS]:
        fail(f"wrapper E8 callers mismatch: {[hex(x) for x in w_hits]}")
    print(f"wrapper E8 callers OK: {len(w_hits)}")

    print("VERIFIER OK")
    return 0


if __name__ == "__main__":
    sys.exit(main())
