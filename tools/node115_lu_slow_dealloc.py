#!/usr/bin/env python3
"""Static verifier for RE-001-node115-lu-slow-dealloc.

Reads bytes only; never executes the node binary. Verifies:
- binary identity (size + SHA-256)
- shipped hex excerpts equal the binary bytes at their ranges
- strict mnemonic-line counts of the shipped objdump excerpts
- the slow-path FDE byte length and the absence of any 0f 05
  (syscall) pair inside it
- the whole-binary census for the slow path: 0 direct E8 calls,
  exactly 1 E9 tail jump (the fast path's 0x635ded0 stub),
  0 rip-relative LEA sites, 0 RELATIVE .got slots
- the RELATIVE relocation entries for the poison slot and the
  fast-path deallocator slot
- key instruction bytes: dispatch branches, TLS push, budget
  store, body ret, list-full central-flush call, page-path call,
  poison GOT call and memset stub, fast-path stub jump, central
  mutex/atomic bytes, huge-class marker
- MANIFEST.sha256 hashes
- the claimed ranges are disjoint from prior packets' claimed
  FDEs and excerpts
Exit 0 on success, nonzero with a message on the first failure.
"""
import hashlib
import re
import struct
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / "research" / "work-items" / "RE-001-node115-lu-slow-dealloc"
BIN = ROOT / "artifacts" / "node" / "115" / "hl-node"

BIN_SIZE = 105896032
BIN_SHA256 = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"

SLOW = 0x635C6D0
SLOW_END = 0x635DE25
FAST = 0x635DE30
STUB = 0x635DED0
POISON_SLOT = 0x64FFB30
POISON_STUB = 0x6349380
DEALLOC_SLOT = 0x64DF4A0

TEXT_VA = 0x1419300
TEXT_OFF = 0x1418300
TEXT_SIZE = 0x4FD7700

EXCERPTS = [
    # (hex file, objdump file, start VA, end VA, strict count)
    ("dispatch.hex", "dispatch.objdump.txt", 0x635C6D0, 0x635C886, 95),
    ("full.hex", "full.objdump.txt", 0x635CDF8, 0x635CE47, 19),
    ("page.hex", "page.objdump.txt", 0x635CCE8, 0x635CD7F, 32),
]

# Prior packets' claimed FDE/excerpt ranges; this packet must not
# overlap them. (From #202's verifier plus #202's own exhibits.)
PRIOR_RANGES = [
    (0x4FAC710, 0x4FAC7E0),  # #200 acquire
    (0x4FB52E0, 0x4FB5440),  # #194 gate-release
    (0x4DA86A0, 0x4DA8860),  # #195 completion
    (0x4DA6C80, 0x4DA6D70),  # #200 cell resolver
    (0x2AC0F60, 0x2AC0FB0),  # #201 wrapper
    (0x2ACE08B, 0x2ACE0EC),  # #201 acquire excerpt
    (0x2ACEB52, 0x2ACEBA0),  # #201 release excerpt
    (0x5A8E3C0, 0x5A8E493),  # #202 free target
    (0x5A8C9F0, 0x5A8CA2C),  # #202 field drop 9f0
    (0x5A8C110, 0x5A8C14C),  # #202 field drop 110
    (0x635DE30, 0x635DEC6),  # #202 fast-path deallocator
]

# Key instruction bytes: (VA, expected bytes, label)
KEY_BYTES = [
    (0x635C6D0, bytes.fromhex("f30f1efa"), "slow endbr64"),
    (0x635C730, bytes.fromhex("0f855a010000"), "slow align branch"),
    (0x635C73D, bytes.fromhex("0f8715050000"), "slow oversized branch"),
    (0x635C794, bytes.fromhex("0f844e050000"), "slow page-aligned branch"),
    (0x635C7FD, bytes.fromhex("0f84f5050000"), "slow list-full branch"),
    (0x635C85B, bytes.fromhex("0f836f040000"), "slow budget branch"),
    (0x635C7F4, bytes.fromhex("498b4d08"), "slow list head load"),
    (0x635C80B, bytes.fromhex("4c8961f8"), "slow list push"),
    (0x635C851, bytes.fromhex("4c89b348030000"), "slow budget store"),
    (0x635C886, b"\xc3", "slow mainline ret"),
    (0x635CE27, bytes.fromhex("e824df0800"), "list-full central call"),
    (0x635CD7A, bytes.fromhex("e841090600"), "page-path call"),
    (0x635CE82, bytes.fromhex("ff15a82c1a00"), "poison GOT call"),
    (0x635CBA0, bytes.fromhex("803da24b1b0000"), "poison guard"),
    (0x6349380, bytes.fromhex("f30f1efa4889f2be5a000000e9ff760a00"),
     "poison memset stub"),
    (0x635DED0, bytes.fromhex("e9fbe7ffff"), "fast-path slow jump"),
    (0x635DE3B, bytes.fromhex("0f878f000000"), "fast size guard exit"),
    (0x635DEAC, bytes.fromhex("7422"), "fast list-full guard exit"),
    (0x63EAF51, bytes.fromhex("e85a680000"), "central trylock call"),
    (0x63EBA30, bytes.fromhex("f0480111"), "central lock add"),
    (0x63EBA3B, bytes.fromhex("f049830101"), "central lock addq"),
    (0x635D3E0, bytes.fromhex("41bee8000000"), "huge class 0xe8"),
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
    _exact_int(DEALLOC_SLOT, "dealloc slot", 1 << 64, -(1 << 63))
    _exact_list(EXCERPTS, "excerpts")
    _exact_pinned(EXCERPTS, "excerpts")
    _exact_int(FAST, "fast", 1 << 64, -(1 << 63))
    _exact_list(KEY_BYTES, "key bytes")
    _exact_pinned(KEY_BYTES, "key bytes")
    _exact_path(PACKET, "packet")
    _exact_int(POISON_SLOT, "poison slot", 1 << 64, -(1 << 63))
    _exact_int(POISON_STUB, "poison stub", 1 << 64, -(1 << 63))
    _exact_list(PRIOR_RANGES, "prior ranges")
    _exact_pinned(PRIOR_RANGES, "prior ranges")
    _exact_path(ROOT, "root")
    _exact_int(SLOW, "slow", 1 << 64, -(1 << 63))
    _exact_int(SLOW_END, "slow end", 1 << 64, -(1 << 63))
    if type(STRICT_RE).__name__ != "Pattern":
        raise ValueError("strict re must be an exact pattern")
    _exact_int(STUB, "stub", 1 << 64, -(1 << 63))
    _exact_int(TEXT_OFF, "text off", 1 << 64, -(1 << 63))
    _exact_int(TEXT_SIZE, "text size", 1 << 64, -(1 << 63))
    _exact_int(TEXT_VA, "text va", 1 << 64, -(1 << 63))

def fail(msg):
    _exact_str(msg, "message")
    print(f"FAIL: {msg}", file=sys.stderr)
    sys.exit(1)


def text_bytes(data, va, n):
    _exact_image_data(data)
    _exact_int(va, "va", 1 << 128, -(1 << 128))
    _exact_int(n, "n", 1 << 128, -(1 << 128))
    # .text file offset = VA - 0x1000
    off = va - 0x1000
    return data[off:off + n]


def parse_rela_relative(data):
    """Return {r_offset: r_addend} for R_X86_64_RELATIVE entries."""
    _exact_image_data(data)
    if data[0:4] != b"\x7fELF":
        fail("not an ELF file")
    e_shoff = struct.unpack_from("<Q", data, 0x28)[0]
    e_shentsize = struct.unpack_from("<H", data, 0x3A)[0]
    e_shnum = struct.unpack_from("<H", data, 0x3C)[0]
    e_shstrndx = struct.unpack_from("<H", data, 0x3E)[0]
    sections = []
    for i in range(e_shnum):
        off = e_shoff + i * e_shentsize
        sh_name, sh_type, _flags, _addr, sh_off, sh_size = struct.unpack_from(
            "<IIQQQQ", data, off)
        sections.append((sh_name, sh_type, sh_off, sh_size))
    str_off = sections[e_shstrndx][2]
    out = {}
    for sh_name, sh_type, sh_off, sh_size in sections:
        name_end = data.index(b"\x00", str_off + sh_name)
        name = data[str_off + sh_name:name_end].decode()
        if name == ".rela.dyn" and sh_type == 4:
            for j in range(sh_size // 24):
                r_off, r_info, r_add = struct.unpack_from(
                    "<QQq", data, sh_off + j * 24)
                if r_info & 0xFFFFFFFF == 8:  # R_X86_64_RELATIVE
                    out[r_off] = r_add
    return out


def main():
    _exact_tables()
    data = BIN.read_bytes()
    if len(data) != BIN_SIZE:
        fail(f"binary size {len(data)} != {BIN_SIZE}")
    if hashlib.sha256(data).hexdigest() != BIN_SHA256:
        fail("binary SHA-256 mismatch")
    for hex_name, obj_name, start, end, want in EXCERPTS:
        raw = bytes.fromhex((PACKET / hex_name).read_text().strip())
        if raw != text_bytes(data, start, end - start):
            fail(f"{hex_name} bytes differ from binary")
        lines = (PACKET / obj_name).read_text().splitlines()
        count = sum(1 for ln in lines if STRICT_RE.match(ln))
        if count != want:
            fail(f"{obj_name} strict count {count} != {want}")
    fde = text_bytes(data, SLOW, SLOW_END - SLOW)
    if len(fde) != 5973:
        fail(f"slow FDE length {len(fde)} != 5973")
    if b"\x0f\x05" in fde:
        fail("slow FDE contains a syscall opcode pair")
    for va, want, label in KEY_BYTES:
        if text_bytes(data, va, len(want)) != want:
            fail(f"key bytes differ: {label} at {va:#x}")
    rela = parse_rela_relative(data)
    if rela.get(POISON_SLOT) != POISON_STUB:
        fail("poison slot relocation mismatch")
    if rela.get(DEALLOC_SLOT) != FAST:
        fail("dealloc slot relocation mismatch")
    # Whole-.text census for the slow path.
    text = data[TEXT_OFF:TEXT_OFF + TEXT_SIZE]
    e8 = []
    e9 = []
    lea = []
    for i in range(len(text) - 6):
        b = text[i]
        if b in (0xE8, 0xE9):
            rel = struct.unpack_from("<i", text, i + 1)[0]
            if TEXT_VA + i + 5 + rel == SLOW:
                (e8 if b == 0xE8 else e9).append(TEXT_VA + i)
        elif b in (0x48, 0x49, 0x4C, 0x4D) and text[i + 1] == 0x8D:
            if text[i + 2] & 0xC7 == 0x05:
                disp = struct.unpack_from("<i", text, i + 3)[0]
                if TEXT_VA + i + 7 + disp == SLOW:
                    lea.append(TEXT_VA + i)
    if e8:
        fail(f"unexpected direct calls to slow path: {e8}")
    if e9 != [STUB]:
        fail(f"tail jumps to slow path {e9} != [{STUB:#x}]")
    if lea:
        fail(f"unexpected LEA sites to slow path: {lea}")
    if SLOW in rela.values():
        fail("GOT slot resolves to slow path")
    mine = [(SLOW, SLOW_END), (POISON_STUB, POISON_STUB + 17)]
    mine += [(s, e) for _, _, s, e, _ in EXCERPTS]
    for s, e in mine:
        for ps, pe in PRIOR_RANGES:
            if s < pe and ps < e:
                fail(f"claimed range {s:#x}..{e:#x} overlaps prior "
                     f"{ps:#x}..{pe:#x}")
    # MANIFEST hashes.
    man = (PACKET / "MANIFEST.sha256").read_text().splitlines()
    if len(man) != 11:
        fail(f"MANIFEST entry count {len(man)} != 11")
    for line in man:
        digest, path = line.split("  ", 1)
        blob = (PACKET / path).read_bytes()
        if hashlib.sha256(blob).hexdigest() != digest:
            fail(f"MANIFEST hash mismatch: {path}")
    print("verifier: all checks passed")


if __name__ == "__main__":
    main()
