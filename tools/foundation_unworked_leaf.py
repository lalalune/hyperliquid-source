#!/usr/bin/env python3
"""Offline checker for the node #115 .eh_frame window census packet.

Reads artifacts/node/115/hl-node in place; the captured binary is never
executed, copied or relocated. The ELF section table and every .eh_frame
CIE/FDE record are parsed from the pinned bytes without binutils. The FDE
census of the declared .text window, the smallest complete function in that
window and its body digest are re-derived from those bytes, and the recorded
evidence.json block must equal the derived block exactly. window.txt objdump
bytes are checked against the target bytes as well.

One validated identity reader covers the whole family: the ELF header and
section table, the CIE/FDE record stream (canonical LEB128, DW_EH_PE
encodings, augmentation data), the objdump excerpt and the saved packet
(strict JSON, exact frames.txt, MANIFEST.sha256) are all read through the
exact grammars below, never token-scraped, substring-matched or
type-aliased.
"""
import argparse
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

import os
import re
import struct

TARGET_REL = os.path.join("artifacts", "node", "115", "hl-node")
TARGET_SHA256 = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
TARGET_BYTES = 105896032
PACKET_REL = os.path.join("research", "work-items", "RE-001-node115-unworked-leaf")
WINDOW_LO = 0x1A00000
WINDOW_HI = 0x1A40000
LEAF_LIMIT = 120
FORMAT_SIZE = {0x00: 8, 0x02: 2, 0x03: 4, 0x04: 8, 0x0A: 2, 0x0B: 4, 0x0C: 8}
# GNU objdump continues an instruction longer than seven bytes on a row that holds
# only its remaining bytes, each followed by one space.
ADDR_LINE = re.compile(
    r"^\s*([0-9a-f]+):\t((?:[0-9a-f]{2} )*[0-9a-f]{2})(?: *\t(\S.*)| )$")

_MASK64 = (1 << 64) - 1
_EM_X86_64 = 62
_SHT_PROGBITS = 1
_SHT_STRTAB = 3
_SHF_WRITE = 0x1
_SHF_ALLOC = 0x2
_SHF_EXECINSTR = 0x4
# name -> (type, exact flags) for the sections this checker attests.
_SECTION_IDENTITY = {
    ".text": (_SHT_PROGBITS, _SHF_ALLOC | _SHF_EXECINSTR),
    ".eh_frame": (_SHT_PROGBITS, _SHF_ALLOC),
}
_RAW_CODES = {0x02: "<H", 0x0A: "<h", 0x03: "<I", 0x0B: "<i",
              0x00: "<Q", 0x04: "<Q", 0x0C: "<q"}
_AUGMENTATION = re.compile(r"^(?:|z[PLRS]+)$")
_MANIFEST_LINE = re.compile(r"^([0-9a-f]{64})  ([A-Za-z0-9._-]+)$")
_PACKET_FILES = ("README.md", "evidence.json", "frames.txt", "window.txt")
_EVIDENCE_KEYS = {"task", "component", "question", "coordinates", "target",
                  "target_sha256", "target_bytes", "derived_note", "limits",
                  "derived"}


def blob_sha256(data):
    if type(data) is not bytes:
        raise ValueError("digest input is not exact bytes")
    return hashlib.sha256(data).hexdigest()


def _exact_int(value, what):
    if type(value) is not int:
        raise ValueError(what + " is not an exact integer")
    return value


def _encode_uleb(value):
    out = bytearray()
    while True:
        byte = value & 0x7F
        value >>= 7
        if value:
            out.append(byte | 0x80)
        else:
            out.append(byte)
            return bytes(out)


def _encode_sleb(value):
    out = bytearray()
    while True:
        byte = value & 0x7F
        value >>= 7
        if (value == 0 and not byte & 0x40) or (value == -1 and byte & 0x40):
            out.append(byte)
            return bytes(out)
        out.append(byte | 0x80)


def _leb(data, pos, signed, what):
    if type(data) is not bytes:
        raise ValueError(what + " input is not exact bytes")
    _exact_int(pos, what + " offset")
    if not 0 <= pos < len(data):
        raise ValueError("truncated " + what)
    value = 0
    shift = 0
    cursor = pos
    while True:
        if cursor >= len(data):
            raise ValueError("truncated " + what)
        byte = data[cursor]
        cursor += 1
        if cursor - pos > 10:
            raise ValueError(what + " too long")
        value |= (byte & 0x7F) << shift
        shift += 7
        if not byte & 0x80:
            break
    if signed and byte & 0x40:
        value -= 1 << shift
    if not -_MASK64 - 1 <= value <= _MASK64:
        raise ValueError(what + " overflows 64 bits")
    canonical = _encode_sleb(value) if signed else _encode_uleb(value)
    if data[pos:cursor] != canonical:
        raise ValueError("non-canonical " + what)
    return value, cursor


def uleb(data, pos):
    return _leb(data, pos, False, "uleb128")


def sleb(data, pos):
    return _leb(data, pos, True, "sleb128")


def _check_encoding(encoding, what, allow_indirect, applications):
    _exact_int(encoding, what + " encoding")
    if not 0 <= encoding <= 0xFF:
        raise ValueError(what + " encoding is not a byte")
    if encoding == 0xFF:
        raise ValueError(what + " encoding is DW_EH_PE_omit")
    if (encoding & 0x0F) not in FORMAT_SIZE and (encoding & 0x0F) not in (0x01, 0x09):
        raise ValueError("unsupported %s format 0x%02x" % (what, encoding & 0x0F))
    if (encoding & 0x70) not in applications:
        raise ValueError(
            "unsupported %s application 0x%02x" % (what, encoding & 0x70))
    if not allow_indirect and encoding & 0x80:
        raise ValueError(what + " encoding is indirect")
    return encoding


def _read_raw(data, pos, fmt):
    if fmt == 0x01:
        return uleb(data, pos)
    if fmt == 0x09:
        return sleb(data, pos)
    if fmt not in FORMAT_SIZE:
        raise ValueError("unsupported pointer format 0x%02x" % fmt)
    width = FORMAT_SIZE[fmt]
    if type(data) is not bytes or not 0 <= pos or pos + width > len(data):
        raise ValueError("truncated encoded pointer")
    return struct.unpack_from(_RAW_CODES[fmt], data, pos)[0], pos + width


def read_encoded(data, pos, encoding, field_va):
    """Decode one encoded pointer: absolute or pc-relative, never indirect."""
    _exact_int(field_va, "encoded pointer field address")
    _check_encoding(encoding, "DW_EH_PE", allow_indirect=False,
                    applications=(0x00, 0x10))
    value, pos = _read_raw(data, pos, encoding & 0x0F)
    if encoding & 0x70 == 0x10:
        value += field_va
    if not 0 <= value <= _MASK64:
        raise ValueError("encoded pointer outside the address space")
    return value, pos


def _read_stored(data, pos, encoding, field_va):
    """Decode a stored pointer that may carry the indirect flag (personality
    and LSDA slots): the flag is recorded in the encoding, the stored value
    itself is what is attested, never dereferenced."""
    _check_encoding(encoding, "DW_EH_PE", allow_indirect=True,
                    applications=(0x00, 0x10))
    value, pos = _read_raw(data, pos, encoding & 0x0F)
    # A stored zero is the null pointer: the unwinder never rebases it.
    if value != 0 and encoding & 0x70 == 0x10:
        value += field_va
    if not 0 <= value <= _MASK64:
        raise ValueError("stored pointer outside the address space")
    return value, pos


def read_range(data, pos, encoding):
    _check_encoding(encoding, "FDE range", allow_indirect=False,
                    applications=(0x00, 0x10))
    return _read_raw(data, pos, encoding & 0x0F)


def _validate_section(data, section, name):
    want_type, want_flags = _SECTION_IDENTITY[name]
    if section.get("name") != name:
        raise ValueError("section is not " + name)
    if section.get("type") != want_type:
        raise ValueError(name + " has an unexpected section type")
    if section.get("flags") != want_flags:
        raise ValueError(name + " has unexpected section flags")
    if section.get("entsize") != 0:
        raise ValueError(name + " carries a stray entry size")
    if section.get("link") != 0 or section.get("info") != 0:
        raise ValueError(name + " carries a stray link/info")
    align = section.get("addralign")
    if type(align) is not int or align <= 0 or align & (align - 1):
        raise ValueError(name + " alignment is not a power of two")
    for field in ("addr", "offset", "size"):
        _exact_int(section.get(field), name + " " + field)
    if section["size"] <= 0:
        raise ValueError(name + " is empty")
    if section["addr"] <= 0:
        raise ValueError(name + " has a null address")
    if (section["addr"] - section["offset"]) % 4096 != 0:
        raise ValueError(name + " address and offset are not page-congruent")
    if section["offset"] + section["size"] > len(data):
        raise ValueError(name + " extent overruns the target file")
    return section


def elf_sections(data):
    if type(data) is not bytes:
        raise ValueError("target bytes are not exact bytes")
    if len(data) < 64:
        raise ValueError("truncated ELF header")
    if data[:16] != b"\x7fELF\x02\x01\x01\x00\x00" + bytes(7):
        raise ValueError(
            "not an exact ELFCLASS64 little-endian System V identity")
    e_type, e_machine, e_version = struct.unpack_from("<HHI", data, 16)
    if e_type not in (2, 3):
        raise ValueError("not an ET_EXEC/ET_DYN executable")
    if e_machine != _EM_X86_64:
        raise ValueError("not EM_X86_64")
    if e_version != 1:
        raise ValueError("not EV_CURRENT")
    e_flags, = struct.unpack_from("<I", data, 48)
    if e_flags != 0:
        raise ValueError("unexpected e_flags")
    ehsize, phentsize, _phnum, shentsize, shnum, shstrndx = \
        struct.unpack_from("<HHHHHH", data, 52)
    if ehsize != 64:
        raise ValueError("unexpected ELF header size")
    if phentsize not in (0, 56):
        raise ValueError("unexpected program header entry size")
    if shentsize != 64:
        raise ValueError("unexpected section header size")
    shoff, = struct.unpack_from("<Q", data, 0x28)
    if shoff <= 0 or shoff % 8 != 0 or shoff + 64 > len(data):
        raise ValueError("unexpected section table offset")

    def raw_entry(index):
        base = shoff + index * 64
        if base + 64 > len(data):
            raise ValueError("section table past end of file")
        return struct.unpack_from("<IIQQQQIIQQ", data, base)

    first = raw_entry(0)
    if shnum == 0:
        shnum = first[5]
    if shstrndx == 0xFFFF:
        shstrndx = first[6]
    if shnum <= 0:
        raise ValueError("no sections")
    if shoff + shnum * 64 > len(data):
        raise ValueError("section table past end of file")
    if not 0 < shstrndx < shnum:
        raise ValueError("section name table index out of range")
    raw = []
    for index in range(shnum):
        fields = raw_entry(index)
        raw.append({"index": index, "name_off": fields[0], "type": fields[1],
                    "flags": fields[2], "addr": fields[3],
                    "offset": fields[4], "size": fields[5],
                    "link": fields[6], "info": fields[7],
                    "addralign": fields[8], "entsize": fields[9]})
    null = raw[0]
    if (null["name_off"] or null["type"] or null["flags"] or null["addr"]
            or null["offset"] or null["info"] or null["addralign"]
            or null["entsize"]):
        raise ValueError("section 0 is not the null section")
    strings = raw[shstrndx]
    if (strings["type"] != _SHT_STRTAB or strings["flags"] or strings["addr"]
            or strings["link"] or strings["info"]
            or strings["addralign"] != 1 or strings["entsize"]):
        raise ValueError("section name table has an unexpected identity")
    if strings["size"] <= 0 or strings["offset"] + strings["size"] > len(data):
        raise ValueError("section name table past end of file")
    table = data[strings["offset"]:strings["offset"] + strings["size"]]
    if table[:1] != b"\x00" or table[-1:] != b"\x00":
        raise ValueError("section name table is not NUL-framed")
    seen = set()
    for section in raw:
        if section["name_off"] >= len(table):
            raise ValueError("section name past name table")
        zero = table.find(b"\x00", section["name_off"])
        if zero < 0:
            raise ValueError("unterminated section name")
        raw_name = table[section["name_off"]:zero]
        if not all(0x20 <= byte < 0x7F for byte in raw_name):
            raise ValueError("section name is not printable ASCII")
        name = raw_name.decode("ascii")
        if section["index"] > 0 and not name:
            raise ValueError("unnamed section past section 0")
        if name in seen:
            raise ValueError("duplicate section name " + name)
        seen.add(name)
        section["name"] = name
    for section in raw:
        if section["name"] in _SECTION_IDENTITY:
            _validate_section(data, section, section["name"])
    return raw


def section_named(sections, name):
    matches = [section for section in sections if section.get("name") == name]
    if len(matches) != 1:
        raise ValueError(
            "required section %s appears %d times" % (name, len(matches)))
    return matches[0]


def section_for_va(sections, va):
    _exact_int(va, "virtual address")
    matches = [section for section in sections
               if section.get("type") == _SHT_PROGBITS
               and section.get("flags", 0) & _SHF_ALLOC
               and section.get("size", 0) > 0
               and section.get("addr", 0) <= va
               < section.get("addr", 0) + section.get("size", 0)]
    if len(matches) != 1:
        raise ValueError(
            "VA 0x%x maps through %d sections" % (va, len(matches)))
    return matches[0]


def va_to_offset(sections, va, size=1):
    _exact_int(size, "extent size")
    if size <= 0:
        raise ValueError("extent size is not positive")
    section = section_for_va(sections, va)
    if va + size > section["addr"] + section["size"]:
        raise ValueError("extent at VA 0x%x overruns its section" % va)
    return section, section["offset"] + (va - section["addr"])


def parse_cie(data, id_pos, record_end, eh_off, eh_addr):
    if type(data) is not bytes:
        raise ValueError("CIE input is not exact bytes")
    for value, what in ((id_pos, "CIE id offset"),
                        (record_end, "CIE record end"),
                        (eh_off, ".eh_frame offset"),
                        (eh_addr, ".eh_frame address")):
        _exact_int(value, what)
    if not 0 <= id_pos < record_end <= len(data):
        raise ValueError("CIE record outside its stream")
    if data[id_pos:id_pos + 4] != bytes(4):
        raise ValueError("CIE id field is not zero")
    pos = id_pos + 4
    if pos >= record_end:
        raise ValueError("truncated CIE")
    version = data[pos]
    pos += 1
    if version not in (1, 3):
        raise ValueError("unsupported CIE version %d" % version)
    zero = data.find(b"\x00", pos, record_end)
    if zero < 0:
        raise ValueError("unterminated CIE augmentation")
    raw_augmentation = data[pos:zero]
    if not all(0x20 <= byte < 0x7F for byte in raw_augmentation):
        raise ValueError("CIE augmentation is not printable ASCII")
    augmentation = raw_augmentation.decode("ascii")
    if not _AUGMENTATION.match(augmentation):
        raise ValueError("unsupported CIE augmentation %r" % augmentation)
    if len(set(augmentation[1:])) != len(augmentation[1:]):
        raise ValueError("duplicate CIE augmentation %r" % augmentation)
    pos = zero + 1
    code_align, pos = uleb(data, pos)
    if code_align <= 0:
        raise ValueError("CIE code alignment factor is zero")
    data_align, pos = sleb(data, pos)
    if data_align == 0:
        raise ValueError("CIE data alignment factor is zero")
    if version == 1:
        if pos >= record_end:
            raise ValueError("truncated CIE return register")
        return_reg = data[pos]
        pos += 1
    else:
        return_reg, pos = uleb(data, pos)
    if pos > record_end:
        raise ValueError("CIE header overruns its record")
    fde_encoding = 0x00
    lsda_encoding = None
    personality = None
    if augmentation.startswith("z"):
        aug_len, pos = uleb(data, pos)
        aug_end = pos + aug_len
        if aug_end > record_end:
            raise ValueError("CIE augmentation overruns its record")
        for marker in augmentation[1:]:
            if marker == "R":
                if pos >= aug_end:
                    raise ValueError("truncated CIE FDE encoding")
                fde_encoding = _check_encoding(
                    data[pos], "FDE", allow_indirect=False,
                    applications=(0x00, 0x10))
                pos += 1
            elif marker == "P":
                if pos >= aug_end:
                    raise ValueError("truncated CIE personality encoding")
                encoding = _check_encoding(
                    data[pos], "personality", allow_indirect=True,
                    applications=(0x00, 0x10))
                pos += 1
                personality, pos = _read_stored(
                    data, pos, encoding, eh_addr + (pos - eh_off))
            elif marker == "L":
                if pos >= aug_end:
                    raise ValueError("truncated CIE LSDA encoding")
                lsda_encoding = _check_encoding(
                    data[pos], "LSDA", allow_indirect=True,
                    applications=(0x00, 0x10))
                pos += 1
            elif marker == "S":
                continue
        if pos != aug_end:
            raise ValueError("CIE augmentation length mismatch")
    return {"version": version, "augmentation": augmentation,
            "code_align": code_align, "data_align": data_align,
            "return_reg": return_reg, "fde_encoding": fde_encoding,
            "lsda_encoding": lsda_encoding, "personality": personality}


def parse_eh_frame(data, eh_off, eh_addr, eh_size):
    if type(data) is not bytes:
        raise ValueError(".eh_frame input is not exact bytes")
    for value, what in ((eh_off, ".eh_frame offset"),
                        (eh_addr, ".eh_frame address"),
                        (eh_size, ".eh_frame size")):
        _exact_int(value, what)
    if eh_off < 0 or eh_size < 0 or eh_off + eh_size > len(data):
        raise ValueError(".eh_frame extent outside the target file")
    end = eh_off + eh_size
    cies = {}
    fdes = []
    pos = eh_off
    while pos < end:
        if end - pos < 4:
            raise ValueError("trailing bytes in .eh_frame")
        if (pos - eh_off) % 4 != 0:
            raise ValueError(".eh_frame record is not 4-byte aligned")
        length32, = struct.unpack_from("<I", data, pos)
        if length32 == 0:
            if any(data[pos:end]):
                raise ValueError("non-zero bytes after the .eh_frame terminator")
            pos = end
            break
        if length32 == 0xFFFFFFFF:
            raise ValueError("DWARF64 .eh_frame record is unsupported")
        if length32 < 4 or length32 % 4 != 0:
            raise ValueError(
                "unsupported .eh_frame record length %d" % length32)
        id_pos = pos + 4
        record_end = id_pos + length32
        if record_end > end:
            raise ValueError("truncated .eh_frame record at 0x%x" % pos)
        ident, = struct.unpack_from("<I", data, id_pos)
        if ident == 0:
            if pos in cies:
                raise ValueError("duplicate CIE record")
            cies[pos] = parse_cie(data, id_pos, record_end, eh_off, eh_addr)
        else:
            cie_pos = id_pos - ident
            if not eh_off <= cie_pos < pos or cie_pos not in cies:
                raise ValueError(
                    "FDE at 0x%x names an unparsed CIE 0x%x" % (id_pos, cie_pos))
            cie = cies[cie_pos]
            cursor = id_pos + 4
            field_va = eh_addr + (cursor - eh_off)
            start, cursor = read_encoded(
                data, cursor, cie["fde_encoding"], field_va)
            length, cursor = read_range(data, cursor, cie["fde_encoding"])
            if length <= 0:
                raise ValueError("FDE extent is empty or negative")
            if start <= 0 or start + length > _MASK64 + 1:
                raise ValueError("FDE extent outside the address space")
            if cursor > record_end:
                raise ValueError("FDE at 0x%x overruns its record" % id_pos)
            lsda = None
            if cie["augmentation"].startswith("z"):
                aug_len, cursor = uleb(data, cursor)
                aug_end = cursor + aug_len
                if aug_end > record_end:
                    raise ValueError("FDE augmentation overruns its record")
                if cie["lsda_encoding"] is None:
                    if aug_len != 0:
                        raise ValueError(
                            "FDE augmentation data without an LSDA encoding")
                else:
                    lsda, used = _read_stored(
                        data, cursor, cie["lsda_encoding"],
                        eh_addr + (cursor - eh_off))
                    lsda = lsda or None  # null pointer: no LSDA
                    if used != aug_end:
                        raise ValueError(
                            "FDE augmentation data is not exactly the LSDA pointer")
                cursor = aug_end
            fdes.append({"start": start, "end": start + length,
                         "cie": cie_pos, "lsda": lsda})
        pos = record_end
    fdes.sort(key=lambda item: (item["start"], item["end"]))
    return cies, fdes


def window_fdes(fdes, lo, hi):
    return [item for item in fdes if lo <= item["start"] and item["end"] <= hi]


def smallest_fde(fdes):
    if not fdes:
        raise ValueError("no FDE in the selected window")
    return min(fdes, key=lambda item: (item["end"] - item["start"], item["start"]))


def read_target(root):
    path = os.path.join(root, TARGET_REL)
    with open(path, "rb") as handle:
        data = handle.read()
    digest = blob_sha256(data)
    if digest != TARGET_SHA256:
        raise AssertionError("target digest mismatch: " + digest)
    if len(data) != TARGET_BYTES:
        raise AssertionError("target size mismatch: %d" % len(data))
    return data


def derive(root):
    data = read_target(root)
    sections = elf_sections(data)
    eh = section_named(sections, ".eh_frame")
    text = section_named(sections, ".text")
    cies, fdes = parse_eh_frame(data, eh["offset"], eh["addr"], eh["size"])
    inside = window_fdes(fdes, WINDOW_LO, WINDOW_HI)
    previous_end = None
    for item in inside:
        if previous_end is not None and item["start"] < previous_end:
            raise ValueError("window FDEs overlap")
        previous_end = item["end"]
        section, _offset = va_to_offset(
            sections, item["start"], item["end"] - item["start"])
        if section["name"] != ".text":
            raise ValueError("window FDE is not inside .text")
    leaves = [item for item in inside if item["end"] - item["start"] <= LEAF_LIMIT]
    chosen = smallest_fde(inside)
    chosen_size = chosen["end"] - chosen["start"]
    _, body_off = va_to_offset(sections, chosen["start"], chosen_size)
    body = data[body_off:body_off + chosen_size]
    if len(body) != chosen_size:
        raise ValueError("smallest FDE body overruns the target file")
    entries = []
    for item in inside:
        size = item["end"] - item["start"]
        _, offset = va_to_offset(sections, item["start"], size)
        chunk = data[offset:offset + size]
        if len(chunk) != size:
            raise ValueError("window FDE body overruns the target file")
        entries.append({"start": "0x%x" % item["start"],
                        "end": "0x%x" % item["end"],
                        "bytes": size,
                        "sha256": blob_sha256(chunk)})
    return {
        "target_sha256": blob_sha256(data),
        "target_bytes": len(data),
        "eh_frame": {"addr": "0x%x" % eh["addr"], "size": eh["size"]},
        "text": {"addr": "0x%x" % text["addr"], "size": text["size"]},
        "cie_count": len(cies),
        "fde_total": len(fdes),
        "cie_augmentations": sorted({cie["augmentation"] for cie in cies.values()}),
        "fde_encodings": ["0x%02x" % value
                          for value in sorted({cie["fde_encoding"]
                                               for cie in cies.values()})],
        "window": {"start": "0x%x" % WINDOW_LO, "end": "0x%x" % WINDOW_HI,
                   "fde_count": len(inside), "leaf_limit_bytes": LEAF_LIMIT,
                   "leaf_count": len(leaves)},
        "smallest": {"start": "0x%x" % chosen["start"],
                     "end": "0x%x" % chosen["end"],
                     "bytes": chosen_size,
                     "sha256": blob_sha256(body),
                     "at_or_below_leaf_limit": chosen_size <= LEAF_LIMIT},
        "window_fdes": entries,
    }


def verify_objdump(text, data, sections):
    if type(text) is not str:
        raise ValueError("window.txt is not exact text")
    if type(data) is not bytes:
        raise ValueError("target bytes are not exact bytes")
    checked = 0
    previous_end = None
    for line in text.splitlines():
        match = ADDR_LINE.match(line)
        if match is None:
            raise ValueError("window.txt line is not an objdump row: %r" % line)
        va = int(match.group(1), 16)
        if match.group(1) != "%x" % va:
            raise ValueError("window.txt address is not canonical: %r" % line)
        raw = bytes.fromhex(match.group(2))
        if previous_end is not None and va != previous_end:
            raise ValueError(
                "window.txt rows are not contiguous at 0x%x" % va)
        section, offset = va_to_offset(sections, va, len(raw))
        if section["name"] != ".text":
            raise ValueError("window.txt row is not inside .text")
        if data[offset:offset + len(raw)] != raw:
            raise AssertionError("window.txt bytes disagree at 0x%x" % va)
        previous_end = va + len(raw)
        checked += 1
    if checked == 0:
        raise ValueError("window.txt carries no instruction bytes")
    return checked


def _strict_equal(actual, expected, path="derived"):
    if type(actual) is not type(expected):
        raise AssertionError(
            "%s type mismatch: %r != %r" % (path, actual, expected))
    if isinstance(expected, dict):
        if set(actual) != set(expected):
            raise AssertionError(
                "%s keys mismatch: %r != %r"
                % (path, sorted(actual), sorted(expected)))
        for key in expected:
            _strict_equal(actual[key], expected[key], "%s.%s" % (path, key))
    elif isinstance(expected, list):
        if len(actual) != len(expected):
            raise AssertionError(path + " length mismatch")
        for index, (saved, derived) in enumerate(zip(actual, expected)):
            _strict_equal(saved, derived, "%s[%d]" % (path, index))
    elif actual != expected:
        raise AssertionError(
            "%s mismatch: %r != %r" % (path, actual, expected))
    return True


def _load_evidence(path):
    with open(path, "rb") as handle:
        raw = handle.read()
    try:
        text = raw.decode("utf-8")
    except UnicodeDecodeError as error:
        raise AssertionError("evidence.json is not UTF-8: %s" % error)

    def no_duplicates(pairs):
        out = {}
        for key, value in pairs:
            if key in out:
                raise AssertionError("evidence.json duplicate key %r" % key)
            out[key] = value
        return out

    def no_constants(value):
        raise AssertionError("evidence.json non-JSON constant " + value)

    try:
        evidence = _exact_json_read_check(json.loads(_exact_json_read_text(text), object_pairs_hook=no_duplicates, parse_constant=no_constants, parse_float=_exact_json_read_float))
    except ValueError as error:
        raise AssertionError("evidence.json is not strict JSON: %s" % error)
    if type(evidence) is not dict or set(evidence) != _EVIDENCE_KEYS:
        raise AssertionError("evidence.json top-level keys mismatch")
    if evidence["target_sha256"] != TARGET_SHA256:
        raise AssertionError("evidence.json target_sha256 mismatch")
    if type(evidence["target_bytes"]) is not int \
            or evidence["target_bytes"] != TARGET_BYTES:
        raise AssertionError("evidence.json target_bytes mismatch")
    return evidence


def _verify_manifest(packet):
    manifest_path = os.path.join(packet, "MANIFEST.sha256")
    if not os.path.isfile(manifest_path):
        return
    with open(manifest_path, "rb") as handle:
        raw = handle.read()
    try:
        lines = raw.decode("utf-8").splitlines()
    except UnicodeDecodeError as error:
        raise AssertionError("MANIFEST.sha256 is not UTF-8: %s" % error)
    listed = []
    for line in lines:
        match = _MANIFEST_LINE.match(line)
        if match is None:
            raise AssertionError("MANIFEST.sha256 line mismatch: %r" % line)
        digest, name = match.groups()
        listed.append(name)
        path = os.path.join(packet, name)
        if not os.path.isfile(path):
            raise AssertionError("MANIFEST.sha256 lists missing file " + name)
        with open(path, "rb") as handle:
            actual = blob_sha256(handle.read())
        if actual != digest:
            raise AssertionError("MANIFEST.sha256 digest mismatch for " + name)
    if sorted(listed) != sorted(_PACKET_FILES) or len(listed) != len(set(listed)):
        raise AssertionError("MANIFEST.sha256 file set mismatch")


def verify_packet(root):
    derived = derive(root)
    packet = os.path.join(root, PACKET_REL) \
        if not os.path.isabs(PACKET_REL) else PACKET_REL
    _verify_manifest(packet)
    evidence = _load_evidence(os.path.join(packet, "evidence.json"))
    recorded = evidence.get("derived")
    try:
        _strict_equal(recorded, derived)
    except AssertionError:
        for key in sorted(set(derived) | set(recorded or {})):
            if type(recorded) is not dict or recorded.get(key) != derived.get(key) \
                    or type(recorded.get(key)) is not type(derived.get(key)):
                print("mismatch field: %s" % key)
        raise AssertionError("evidence.json derived block disagrees with target bytes")
    expected_frames = "".join(
        "0x%x..0x%x bytes=%d sha256=%s\n"
        % (int(entry["start"], 16), int(entry["end"], 16),
           entry["bytes"], entry["sha256"])
        for entry in derived["window_fdes"])
    frames_path = os.path.join(packet, "frames.txt")
    if not os.path.isfile(frames_path):
        raise AssertionError("frames.txt is missing from the packet")
    with open(frames_path, "rb") as handle:
        saved_frames = handle.read()
    if saved_frames != expected_frames.encode("ascii"):
        saved_lines = saved_frames.decode("utf-8", "replace").splitlines()
        expected_lines = expected_frames.splitlines()
        shown = False
        for index in range(min(len(saved_lines), len(expected_lines))):
            if saved_lines[index] != expected_lines[index]:
                print("frames.txt first mismatch at line %d" % (index + 1))
                print("recorded: " + saved_lines[index])
                print("derived:  " + expected_lines[index])
                shown = True
                break
        if not shown:
            print("frames.txt lines recorded=%d derived=%d"
                  % (len(saved_lines), len(expected_lines)))
        raise AssertionError("frames.txt disagrees with the re-derived FDE lines")
    print("frames_txt_lines=%d" % len(derived["window_fdes"]))
    checked = 0
    window_path = os.path.join(packet, "window.txt")
    if os.path.isfile(window_path):
        data = read_target(root)
        with open(window_path, "r", encoding="utf-8") as handle:
            checked = verify_objdump(handle.read(), data, elf_sections(data))
    return derived, checked


def main(argv=None):
    parser = argparse.ArgumentParser(description="node #115 .eh_frame window census checker")
    parser.add_argument("--root", default=".")
    parser.add_argument("--emit", action="store_true")
    args = parser.parse_args(argv)
    if args.emit:
        print(json.dumps(derive(args.root), indent=2, sort_keys=True))
        return 0
    derived, checked = verify_packet(args.root)
    print("target_sha256=" + derived["target_sha256"])
    print("fde_total=%d" % derived["fde_total"])
    print("window_fde_count=%d" % derived["window"]["fde_count"])
    print("leaf_count=%d" % derived["window"]["leaf_count"])
    print("smallest=%s..%s bytes=%d" % (derived["smallest"]["start"],
                                         derived["smallest"]["end"],
                                         derived["smallest"]["bytes"]))
    print("window_txt_lines=%d" % checked)
    print("checker: OK")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
