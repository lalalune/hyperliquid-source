"""Static verifier for the node #115 lu grant-wake callers packet.

Answers hyperliquid-source packet #193's (PR #2258) next question: which
caller path grants explicitly (esi = 1), and what unlock or timeout
operation does it belong to. The answer is that no static caller grants
explicitly: all 66 grant-wake GOT sites pass esi = 0, and the 58
mov esi,0x1 sites inside the same 26 caller FDEs all feed other callees.

The worked example is FDE 0x4fb52e0..0x4fb5435: a gate-release operation
(acquire slot 0 -> 8, indexed payload, release 8 -> 0, grant-wake fallback
with esi = 0 on release failure, on both the normal and unwind paths).

This verifier reads bytes only. It never executes the node binary. It
checks the binary digest, the exact FDE bytes, opcode spot checks, ELF
relocation addends for the GOT slots the census uses, the panic Location,
the packet hex reference, the packet records, the 66-site esi census
(every site's xor bytes and rdi-writer bytes, with the site set re-derived
by an every-position byte scan over .text), and the 58-site mov esi,1
census (byte scan inside the 26 caller FDE ranges, each site's next
indirect call resolving to a non-grant GOT slot).

Usage: python3 tools/node115_lu_grant_callers.py [binary-path]
"""

import hashlib
import json
import struct
import sys
from pathlib import Path

REPO = Path(__file__).resolve().parents[1]
PACKET = REPO / "research" / "work-items" / "RE-001-node115-lu-grant-callers"
DEFAULT_BINARY = REPO / "artifacts" / "node" / "115" / "hl-node"

BINARY_SIZE = 105896032
BINARY_SHA256 = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"

FDE_START = 0x4FB52E0
FDE_END = 0x4FB5435
FDE_BYTES = 341
BODY_SHA256 = "11531754ab1dd77cf9c351f947de43c62bf03221a5a328cb5ab8b23349e96705"
RET_ADDR = 0x4FB53BA
BODY_BYTES = 219
TAIL_BYTES = 122

GRANT_FDE = 0x5BB35F0
GRANT_SLOT = 0x64E1000

# file offset = VA - 0x1000 for .text
TEXT_OFF = lambda va: va - 0x1000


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
    _exact_str(BINARY_SHA256, "binary sha256")
    _exact_int(BINARY_SIZE, "binary size", 1 << 64, -(1 << 63))
    _exact_int(BODY_BYTES, "body bytes", 1 << 64, -(1 << 63))
    _exact_str(BODY_SHA256, "body sha256")
    _exact_path(DEFAULT_BINARY, "default binary")
    _exact_int(FDE_BYTES, "fde bytes", 1 << 64, -(1 << 63))
    _exact_int(FDE_END, "fde end", 1 << 64, -(1 << 63))
    _exact_int(FDE_START, "fde start", 1 << 64, -(1 << 63))
    _exact_int(GRANT_FDE, "grant fde", 1 << 64, -(1 << 63))
    _exact_int(GRANT_SLOT, "grant slot", 1 << 64, -(1 << 63))
    _exact_path(PACKET, "packet")
    _exact_path(REPO, "repo")
    _exact_int(RET_ADDR, "ret addr", 1 << 64, -(1 << 63))
    _exact_int(TAIL_BYTES, "tail bytes", 1 << 64, -(1 << 63))

def _expect(data, va, want, message):
    _exact_image_data(data)
    _exact_int(va, "va", 1 << 128, -(1 << 128))
    _exact_bytes(want, "want")
    _exact_str(message, "message")
    off = TEXT_OFF(va)
    got = data[off:off + len(want)]
    if got != want:
        raise ValueError("%s: %#x has %s, want %s" % (message, va, got.hex(), want.hex()))


def parse_sections(data):
    """Return (sections, rela) where sections maps name -> (addr, offset, size)
    and rela maps r_offset -> addend for R_X86_64_RELATIVE entries."""
    _exact_image_data(data)
    _exact_tables()
    if data[:4] != b"\x7fELF" or data[4] != 2 or data[5] != 1:
        raise ValueError("not a 64-bit little-endian ELF file")
    (e_shoff,) = struct.unpack_from("<Q", data, 0x28)
    (e_shentsize, e_shnum, e_shstrndx) = struct.unpack_from("<HHH", data, 0x3A)
    sections = []
    for i in range(e_shnum):
        off = e_shoff + i * e_shentsize
        (name, stype, _flags, addr, offset, size) = struct.unpack_from("<IIQQQQ", data, off)
        sections.append((name, stype, addr, offset, size))
    str_off = e_shoff + e_shstrndx * e_shentsize
    (_n, _t, _f, _str_addr, shstr_off, _s) = struct.unpack_from("<IIQQQQ", data, str_off)

    def get_str(name_off):
        end = data.index(b"\x00", shstr_off + name_off)
        return data[shstr_off + name_off:end].decode()

    by_name = {}
    for (name_off, stype, addr, offset, size) in sections:
        by_name[get_str(name_off)] = (addr, offset, size, stype)
    rela = {}
    for (addr, offset, size, stype) in by_name.values():
        if stype == 4:  # SHT_RELA
            for j in range(0, size, 24):
                (r_offset, r_info, r_addend) = struct.unpack_from("<QQq", data, offset + j)
                r_type = r_info & 0xFFFFFFFF
                if r_type == 8:  # R_X86_64_RELATIVE
                    rela[r_offset] = r_addend
    return by_name, rela


def va_to_off(by_name, va):
    _exact_dict(by_name, "sections")
    for _k, _v in by_name.items():
        _exact_str(_k, "section name")
        _exact_tuple(_v, "section")
        for _x in _v:
            _exact_int(_x, "section field", 1 << 128, -(1 << 128))
    _exact_int(va, "va", 1 << 128, -(1 << 128))
    for (addr, offset, size, _stype) in by_name.values():
        if addr <= va < addr + size:
            return offset + (va - addr)
    raise ValueError("VA %#x not in any section" % va)


def census(data, by_name):
    """Every-position scan over .text: 0 direct E8 callers of the grant FDE
    and 66 GOT-indirect (call/jmp [rip+disp]) sites resolving to 0x64e1000.
    Returns (e8, got_sites, got_calls, got_jmps, site_set)."""
    _exact_image_data(data)
    _exact_dict(by_name, "sections")
    for _k, _v in by_name.items():
        _exact_str(_k, "section name")
        _exact_tuple(_v, "section")
        for _x in _v:
            _exact_int(_x, "section field", 1 << 128, -(1 << 128))
    _exact_tables()
    (t_addr, t_off, t_size, _t) = by_name[".text"]
    text = data[t_off:t_off + t_size]
    base = t_addr
    e8 = 0
    got = 0
    got_calls = 0
    got_jmps = 0
    site_set = set()
    for i in range(len(text) - 6):
        b0 = text[i]
        b1 = text[i + 1]
        if b0 == 0xE8:
            (rel,) = struct.unpack_from("<i", text, i + 1)
            if base + i + 5 + rel == GRANT_FDE:
                e8 += 1
        elif b0 == 0xFF and b1 in (0x15, 0x25):
            (disp,) = struct.unpack_from("<i", text, i + 2)
            if base + i + 6 + disp == GRANT_SLOT:
                got += 1
                site_set.add(base + i)
                if b1 == 0x15:
                    got_calls += 1
                else:
                    got_jmps += 1
    return e8, got, got_calls, got_jmps, site_set


def verify(data=None):
    if data is not None:
        _exact_image_data(data)
    _exact_tables()
    if data is None:
        data = DEFAULT_BINARY.read_bytes()
    digest = hashlib.sha256(data).hexdigest()
    if digest != BINARY_SHA256:
        raise ValueError("digest mismatch: %s" % digest)
    if len(data) != BINARY_SIZE:
        raise ValueError("size mismatch: %d, want %d" % (len(data), BINARY_SIZE))

    fde = data[TEXT_OFF(FDE_START):TEXT_OFF(FDE_START) + FDE_BYTES]
    if len(fde) != FDE_BYTES or FDE_END - FDE_START != FDE_BYTES:
        raise ValueError("Exact FDE changed: range is not 341 bytes")
    if hashlib.sha256(fde).hexdigest() != BODY_SHA256:
        raise ValueError("Exact FDE changed: body digest mismatch")
    if data[TEXT_OFF(RET_ADDR)] != 0xC3:
        raise ValueError("ret opcode changed: %#x" % RET_ADDR)
    if RET_ADDR + 1 - FDE_START != BODY_BYTES or FDE_END - (RET_ADDR + 1) != TAIL_BYTES:
        raise ValueError("body/tail split changed")

    # opcode spot checks (checked before the slow census so corruption fails fast)
    _expect(data, 0x4FB52F7, bytes.fromhex("f0480fb14e10"), "gate acquire cmpxchg changed")
    _expect(data, 0x4FB53AA, bytes.fromhex("f0480fb10b"), "gate release cmpxchg changed")
    _expect(data, 0x4FB5413, bytes.fromhex("f0480fb10b"), "unwind release cmpxchg changed")
    _expect(data, 0x4FB53C9, bytes.fromhex("ff1521bc5201"), "timed-wait call changed")
    _expect(data, 0x4FB53E8, bytes.fromhex("ff2512bc5201"), "grant jmp changed")
    _expect(data, 0x4FB5427, bytes.fromhex("ff15d3bb5201"), "grant call changed")
    _expect(data, 0x4FB53DD, bytes.fromhex("31f6"), "jmp-site xor changed")
    _expect(data, 0x4FB5425, bytes.fromhex("31f6"), "unwind grant xor changed")
    _expect(data, 0x4FB530F, bytes.fromhex("e80c7ce1ff"), "flag helper call changed")
    _expect(data, 0x4FB539E, bytes.fromhex("e8fd32dfff"), "completion helper call changed")
    _expect(data, 0x4FB5407, bytes.fromhex("0f0b"), "unwind ud2 changed")

    # relocation addends for the census GOT slots
    by_name, rela = parse_sections(data)
    want_addends = {
        0x64E1000: 0x5BB35F0,  # grant-wake (#193)
        0x64E0FF0: 0x5BB2440,  # timed wait (#190)
        0x64DF9F0: 0x5C87D50,  # shared esi=1 helper
        0x64E0FF8: 0x1557260,  # esi=1 callee
        0x64E1070: 0x155A430,  # esi=1 callee
        0x64E1080: 0x1559E80,  # esi=1 callee
    }
    for slot, want in want_addends.items():
        if rela.get(slot) != want:
            raise ValueError("relocation changed: slot %#x" % slot)

    # panic Location struct (file, line, col) in .data.rel.ro
    loc_off = va_to_off(by_name, 0x649CC08)
    (_ptr, _len, line, col) = struct.unpack_from("<QQII", data, loc_off)
    if (line, col) != (64, 17):
        raise ValueError("panic location changed: 0x649cc08")
    msg_off = va_to_off(by_name, 0x9171A2)
    if data[msg_off:msg_off + 20] != b"Out of bounds access":
        raise ValueError("panic message changed")
    file_off = va_to_off(by_name, 0x4402CD)
    if data[file_off:file_off + 24] != b"base/src/l1_map/entry.rs":
        raise ValueError("panic file string changed")

    # packet references
    hex_text = (PACKET / "fde52e0.hex").read_text()
    if bytes.fromhex("".join(hex_text.split())) != fde:
        raise ValueError("Body reference changed")
    record = json.loads((PACKET / "records.json").read_text())
    fde_rec = record["fde"]
    if (fde_rec["start"] != "0x4fb52e0" or fde_rec["end"] != "0x4fb5435"
            or fde_rec["bytes"] != FDE_BYTES or fde_rec["body_sha256"] != BODY_SHA256
            or fde_rec["ret"] != "0x4fb53ba" or fde_rec["body_bytes"] != BODY_BYTES
            or fde_rec["tail_bytes"] != TAIL_BYTES):
        raise ValueError("Exact FDE changed: records.json disagrees with binary")

    # 66-site esi census: xor bytes, rdi-writer bytes, and the site set
    rec_sites = record["sites"]
    if len(rec_sites) != 66:
        raise ValueError("site count changed: %d" % len(rec_sites))
    for entry in rec_sites:
        site = int(entry["site"], 16)
        xor_addr = int(entry["xor_addr"], 16)
        if data[TEXT_OFF(xor_addr):TEXT_OFF(xor_addr) + 2] != bytes.fromhex("31f6"):
            raise ValueError("site xor changed: %s" % entry["site"])
        w = int(entry["rdi_writer"], 16)
        want = bytes.fromhex(entry["rdi_writer_bytes"])
        if data[TEXT_OFF(w):TEXT_OFF(w) + len(want)] != want:
            raise ValueError("rdi writer changed: %s" % entry["site"])
        if entry["kind"] == "jmp" and entry["site"] != "0x4fb53e8":
            raise ValueError("unexpected jmp site: %s" % entry["site"])

    # caller census (slow pass)
    e8, got, got_calls, got_jmps, site_set = census(data, by_name)
    if e8 != 0 or got != 66 or got_calls != 65 or got_jmps != 1:
        raise ValueError("GOT census changed: e8=%d got=%d calls=%d jmps=%d" % (e8, got, got_calls, got_jmps))
    if site_set != set(int(e["site"], 16) for e in rec_sites):
        raise ValueError("GOT site set changed vs records.json")

    # 58-site mov esi,1 census inside the 26 caller FDE ranges
    fde_ends = record["census"]["fde_ends"]
    mov_sites = []
    for fde_s in record["census"]["caller_fdes"]:
        start = int(fde_s, 16)
        end = int(fde_ends[fde_s], 16)
        blob = data[TEXT_OFF(start):TEXT_OFF(end)]
        i = 0
        while True:
            j = blob.find(b"\xbe\x01\x00\x00\x00", i)
            if j < 0:
                break
            mov_sites.append(start + j)
            i = j + 1
    rec_mov = record["mov_esi_1_census"]["sites"]
    if len(mov_sites) != 58 or len(rec_mov) != 58:
        raise ValueError("mov esi,1 count changed: scan=%d records=%d" % (len(mov_sites), len(rec_mov)))
    if set(mov_sites) != set(int(e["mov_site"], 16) for e in rec_mov):
        raise ValueError("mov esi,1 site set changed vs records.json")
    resolutions = record["mov_esi_1_census"]["got_resolutions"]
    for entry in rec_mov:
        nxt = int(entry["next_addr"], 16)
        got_slot = int(entry["next_got"], 16)
        if got_slot == GRANT_SLOT:
            raise ValueError("mov esi,1 feeds grant slot: %s" % entry["mov_site"])
        raw = data[TEXT_OFF(nxt):TEXT_OFF(nxt) + 6]
        if raw[0] != 0xFF or raw[1] != 0x15:
            raise ValueError("mov esi,1 next call changed: %s" % entry["mov_site"])
        (disp,) = struct.unpack_from("<i", raw, 2)
        if nxt + 6 + disp != got_slot:
            raise ValueError("mov esi,1 next GOT changed: %s" % entry["mov_site"])
        if rela.get(got_slot) != int(resolutions[entry["next_got"]], 16):
            raise ValueError("mov esi,1 GOT resolution changed: %s" % entry["next_got"])

    return {
        "fde": {"start": hex(FDE_START), "end": hex(FDE_END), "bytes": FDE_BYTES,
                "body_sha256": BODY_SHA256, "ret": hex(RET_ADDR),
                "body_bytes": BODY_BYTES, "tail_bytes": TAIL_BYTES},
        "census": {"e8_callers": e8, "got_sites": got, "got_calls": got_calls,
                   "got_jmps": got_jmps, "got_slot": "0x64e1000"},
        "esi_census": {"sites_with_esi_0": 66, "sites_with_esi_1": 0},
        "mov_esi_1_census": {"count": 58, "feeding_grant": 0},
    }


def main(argv):
    _exact_argv(argv)
    _exact_tables()
    path = Path(argv[1]) if len(argv) > 1 else DEFAULT_BINARY
    record = verify(path.read_bytes())
    print(json.dumps(record, indent=2))
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
