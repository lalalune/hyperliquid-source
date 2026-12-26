#!/usr/bin/env python3
"""Checker for RE-001-node115-ehframe-hdr-index.

Reads artifacts/node/115/hl-node in place (read-only; never copied, never
executed) and re-derives every value recorded in the packet:

- the .eh_frame_hdr and .eh_frame section geometry (VA, file offset, size);
- the four .eh_frame_hdr header bytes (version, eh_frame_ptr encoding,
  fde_count encoding, binary-search table encoding);
- the resolved eh_frame pointer, the FDE count, and the table address and
  first-slice table bytes;
- the FDE start/size comparison for the first eight index entries.

Each derived value is compared with the packet record
research/work-items/RE-001-node115-ehframe-hdr-index/evidence.json and with
the recorded excerpts header.txt and index.txt. A corrupted copy of the
derived record must be rejected by the same comparison.

Every fact above is read through one validated identity reader: the ELF
header and section table, the two attested sections, the DW_EH_PE encoded
values, the .eh_frame_hdr header and binary-search table, the CIE/FDE
record stream and the saved packet each carry an exact identity, so a
decoy section, a re-spelled encoding, a gapped record stream or an
aliased packet value cannot attest the index.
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

import os
import struct
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
TARGET = os.path.join(ROOT, "artifacts", "node", "115", "hl-node")
TARGET_SHA256 = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
PACKET = os.path.join(ROOT, "research", "work-items", "RE-001-node115-ehframe-hdr-index")
PACKET_FILES = ("evidence.json", "header.txt", "index.txt")
SLICE = 8
SECTIONS = ("target", "eh_frame_hdr", "eh_frame", "index", "ends_from_fde")

# The one identity each attested section carries: a plain allocated
# PROGBITS section with no entry size, link or info spelling.
_SECTION_IDENTITY = {
    ".eh_frame_hdr": (1, 2, 0, 0, 0),
    ".eh_frame": (1, 2, 0, 0, 0),
}
# version, eh_frame_ptr_enc (pcrel|sdata4), fde_count_enc (udata4),
# table_enc (datarel|sdata4): the exact header tuple the packet records.
_HEADER_IDENTITY = (1, 0x1B, 0x03, 0x3B)
_SHDR = struct.Struct("<IIQQQQIIQQ")
_SHT_NOBITS = 8


class DerivationError(AssertionError):
    """Raised when the bytes violate an identity the packet attests."""


def need(condition, message):
    if not condition:
        raise DerivationError(message)


def _exact_bytes(data, what="target bytes"):
    need(type(data) is bytes, "%s must be exact bytes" % what)
    return data


def _fixed(buf, off, fmt):
    _exact_bytes(buf, "encoded buffer")
    size = struct.calcsize(fmt)
    need(type(off) is int and 0 <= off and off + size <= len(buf),
         "truncated %s read at offset %r" % (fmt, off))
    return struct.unpack_from(fmt, buf, off)[0]


def u16(buf, off):
    return _fixed(buf, off, "<H")


def u32(buf, off):
    return _fixed(buf, off, "<I")


def u64(buf, off):
    return _fixed(buf, off, "<Q")


def i16(buf, off):
    return _fixed(buf, off, "<h")


def i32(buf, off):
    return _fixed(buf, off, "<i")


def i64(buf, off):
    return _fixed(buf, off, "<q")


def uleb(buf, pos):
    _exact_bytes(buf, "encoded buffer")
    need(type(pos) is int and 0 <= pos <= len(buf),
         "ULEB128 read outside the buffer at %r" % (pos,))
    value = 0
    shift = 0
    start = pos
    while True:
        need(pos < len(buf), "unterminated ULEB128 at offset %d" % start)
        need(pos - start < 10, "ULEB128 at offset %d is longer than 64 bits" % start)
        byte = buf[pos]
        pos += 1
        value |= (byte & 0x7F) << shift
        shift += 7
        if byte < 0x80:
            break
    need(value < 1 << 64, "ULEB128 at offset %d overflows 64 bits" % start)
    canonical = bytearray()
    rest = value
    while True:
        canonical.append(rest & 0x7F)
        rest >>= 7
        if not rest:
            break
        canonical[-1] |= 0x80
    need(bytes(canonical) == buf[start:pos],
         "ULEB128 at offset %d is not canonically spelled" % start)
    return value, pos


def sleb(buf, pos):
    _exact_bytes(buf, "encoded buffer")
    need(type(pos) is int and 0 <= pos <= len(buf),
         "SLEB128 read outside the buffer at %r" % (pos,))
    value = 0
    shift = 0
    start = pos
    while True:
        need(pos < len(buf), "unterminated SLEB128 at offset %d" % start)
        need(pos - start < 10, "SLEB128 at offset %d is longer than 64 bits" % start)
        byte = buf[pos]
        pos += 1
        value |= (byte & 0x7F) << shift
        shift += 7
        if byte < 0x80:
            if byte & 0x40:
                value -= 1 << shift
            break
    need(-(1 << 63) <= value < 1 << 63,
         "SLEB128 at offset %d overflows 64 bits" % start)
    canonical = bytearray()
    rest = value
    while True:
        byte = rest & 0x7F
        rest >>= 7
        if (rest == 0 and not byte & 0x40) or (rest == -1 and byte & 0x40):
            canonical.append(byte)
            break
        canonical.append(byte | 0x80)
    need(bytes(canonical) == buf[start:pos],
         "SLEB128 at offset %d is not canonically spelled" % start)
    return value, pos


def _check_encoding(enc):
    need(type(enc) is int and 0 <= enc <= 0xFF, "encoding %r is not a byte" % (enc,))
    need(not enc & 0x80, "indirect DW_EH_PE encoding 0x%02x is not attested" % enc)
    need(enc & 0x0F in (0x00, 0x01, 0x02, 0x03, 0x04, 0x09, 0x0A, 0x0B, 0x0C),
         "unsupported DW_EH_PE format in 0x%02x" % enc)
    need(enc & 0x70 in (0x00, 0x10, 0x30),
         "unsupported DW_EH_PE application in 0x%02x" % enc)
    return enc


def _exact_va(value, what):
    need(type(value) is int and 0 <= value < 1 << 64,
         "%s is not an exact qword address" % (what,))
    return value


def encoded(buf, pos, enc, field_va, section_va):
    _exact_bytes(buf, "encoded buffer")
    _check_encoding(enc)
    _exact_va(field_va, "encoded field address")
    _exact_va(section_va, "encoded section address")
    need(type(pos) is int and 0 <= pos <= len(buf),
         "encoded read outside the buffer at %r" % (pos,))
    fmt = enc & 0x0F
    base = enc & 0x70
    if fmt == 0x00:
        value = u64(buf, pos)
        pos += 8
    elif fmt == 0x01:
        value, pos = uleb(buf, pos)
    elif fmt == 0x02:
        value = u16(buf, pos)
        pos += 2
    elif fmt == 0x03:
        value = u32(buf, pos)
        pos += 4
    elif fmt == 0x04:
        value = u64(buf, pos)
        pos += 8
    elif fmt == 0x09:
        value, pos = sleb(buf, pos)
    elif fmt == 0x0A:
        value = i16(buf, pos)
        pos += 2
    elif fmt == 0x0B:
        value = i32(buf, pos)
        pos += 4
    else:
        value = i64(buf, pos)
        pos += 8
    if base == 0x00:
        need(0 <= value < 1 << 64,
             "absolute encoded address %r is outside the qword range" % (value,))
        return value, pos
    resolved = value + (field_va if base == 0x10 else section_va)
    need(0 <= resolved < 1 << 64,
         "encoded address 0x%x is outside the qword range" % resolved)
    return resolved, pos


def read_sections(data):
    _exact_bytes(data)
    need(len(data) >= 64, "file is shorter than the ELF header")
    need(data[:4] == b"\x7fELF", "not an ELF file")
    need(data[4] == 2, "not ELFCLASS64")
    need(data[5] == 1, "not little-endian")
    need(data[6] == 1, "not an EV_CURRENT identification")
    e_type, e_machine, e_version = struct.unpack_from("<HHI", data, 16)
    need(e_type in (2, 3), "not an executable or shared object")
    need(e_machine == 62, "not an x86-64 image")
    need(e_version == 1, "not an EV_CURRENT image")
    need(u16(data, 0x34) == 64, "unexpected ELF header size %d" % u16(data, 0x34))
    shoff = u64(data, 0x28)
    shentsize = u16(data, 0x3A)
    shnum = u16(data, 0x3C)
    shstrndx = u16(data, 0x3E)
    need(shentsize == _SHDR.size, "unexpected section header size %d" % shentsize)
    need(0 < shoff and shoff + shentsize <= len(data),
         "section header table is outside the file")
    first = _SHDR.unpack_from(data, shoff)
    if shnum == 0:
        shnum = first[5]
    if shstrndx == 0xFFFF:
        shstrndx = first[6]
    need(shnum >= 1, "empty section header table")
    need(shstrndx < shnum, "section name table index %d is out of range" % shstrndx)
    need(shoff + shnum * shentsize <= len(data),
         "section header table is outside the file")
    headers = [_SHDR.unpack_from(data, shoff + index * shentsize)
               for index in range(shnum)]
    null = headers[0]
    need(null[0] == 0 and null[1] == 0 and null[2] == 0 and null[3] == 0
         and null[4] == 0 and null[7] == 0 and null[8] == 0 and null[9] == 0,
         "section header zero is not the null section")
    name_header = headers[shstrndx]
    need(name_header[1] == 3 and name_header[2] == 0 and name_header[3] == 0
         and name_header[6] == 0 and name_header[7] == 0 and name_header[9] == 0,
         "section name table is not a plain non-allocated string table")
    need(name_header[4] + name_header[5] <= len(data),
         "section name table is outside the file")
    names = data[name_header[4]:name_header[4] + name_header[5]]
    need(names[:1] == b"\x00", "section name table does not start with a NUL byte")
    sections = []
    for index, values in enumerate(headers):
        need(values[0] < len(names), "section name offset is outside the name table")
        end = names.find(b"\x00", values[0])
        need(end >= 0, "unterminated section name")
        raw = names[values[0]:end]
        need(all(0x21 <= byte <= 0x7E for byte in raw),
             "section name is not printable ASCII")
        section = {
            "index": index, "name_off": values[0], "name": raw.decode("ascii"),
            "type": values[1], "flags": values[2], "addr": values[3],
            "offset": values[4], "size": values[5], "link": values[6],
            "info": values[7], "align": values[8], "entsize": values[9],
        }
        if section["type"] != _SHT_NOBITS:
            need(section["offset"] + section["size"] <= len(data),
                 "section %r is outside the file" % section["name"])
        else:
            need(section["offset"] <= len(data),
                 "section %r starts outside the file" % section["name"])
        sections.append(section)
    return sections


def find_section(sections, name):
    found = [item for item in sections if item["name"] == name]
    need(len(found) == 1, "expected exactly one %s section, found %d"
         % (name, len(found)))
    return found[0]


def _section_identity(sections, name):
    section = find_section(sections, name)
    want = _SECTION_IDENTITY[name]
    got = (section["type"], section["flags"], section["entsize"],
           section["link"], section["info"])
    need(got == want, "%s identity %r is not %r" % (name, got, want))
    need(section["addr"] != 0 and section["size"] > 0,
         "%s is empty or unaddressed" % name)
    align = section["align"]
    need(align >= 1 and align & (align - 1) == 0,
         "%s alignment %d is not a power of two" % (name, align))
    need(section["addr"] % align == 0 and section["offset"] % align == 0,
         "%s address/offset is not aligned to %d" % (name, align))
    return section


def parse_cie(buf, pos, section_va, end=None):
    _exact_bytes(buf, ".eh_frame buffer")
    if end is None:
        end = len(buf)
    need(type(pos) is int and 0 <= pos < end <= len(buf),
         "CIE read outside its record at %r" % (pos,))
    record = buf[:end]
    version = record[pos]
    need(version in (1, 3), "CIE version %d is not attested" % version)
    pos += 1
    stop = record.find(b"\x00", pos)
    need(stop >= 0, "unterminated CIE augmentation string")
    raw = record[pos:stop]
    need(all(0x21 <= byte <= 0x7E for byte in raw),
         "CIE augmentation is not printable ASCII")
    augmentation = raw.decode("ascii")
    pos = stop + 1
    code_align, pos = uleb(record, pos)
    need(code_align > 0, "CIE code alignment factor is zero")
    data_align, pos = sleb(record, pos)
    need(data_align < 0, "CIE data alignment factor %d is not negative" % data_align)
    if version == 1:
        need(pos < end, "truncated CIE return address register")
        pos += 1
    else:
        _, pos = uleb(record, pos)
    fde_enc = 0x00
    if augmentation:
        need(augmentation.startswith("z"),
             "CIE augmentation %r does not start with 'z'" % augmentation)
        letters = augmentation[1:]
        need(all(char in "PLRSBG" for char in letters)
             and len(set(letters)) == len(letters),
             "CIE augmentation %r carries an unattested letter" % augmentation)
        aug_len, pos = uleb(record, pos)
        aug_end = pos + aug_len
        need(aug_end <= end, "CIE augmentation data overruns its record")
        cursor = pos
        for char in letters:
            if char == "R":
                need(cursor < aug_end, "CIE 'R' augmentation is truncated")
                fde_enc = _check_encoding(record[cursor])
                cursor += 1
            elif char == "P":
                need(cursor < aug_end, "CIE 'P' augmentation is truncated")
                pointer_enc = record[cursor]
                cursor += 1
                need(pointer_enc != 0xFF, "CIE personality encoding is omitted")
                # The two node 115 zPLR CIEs use an indirect, PC-relative
                # signed dword. Consume the slot displacement only. Nothing
                # here needs the function pointer stored in that slot.
                if pointer_enc == 0x9B:
                    pointer_enc = 0x1B
                _, cursor = encoded(record[:aug_end], cursor, pointer_enc,
                                    section_va + cursor, section_va)
            elif char == "L":
                need(cursor < aug_end, "CIE 'L' augmentation is truncated")
                lsda_enc = record[cursor]
                cursor += 1
                if lsda_enc != 0xFF:
                    _check_encoding(lsda_enc)
        need(cursor == aug_end, "CIE augmentation data is not exactly consumed")
        pos = aug_end
    need(pos <= end, "CIE header overruns its record")
    return {"version": version, "augmentation": augmentation, "fde_enc": fde_enc}


def parse_eh_frame(buf, section_va):
    _exact_bytes(buf, ".eh_frame buffer")
    need(type(section_va) is int and section_va >= 0,
         ".eh_frame address %r is not an address" % (section_va,))
    cies = {}
    fdes = []
    pos = 0
    total = len(buf)
    while pos < total:
        if total - pos < 4:
            need(buf[pos:] == b"\x00" * (total - pos),
                 "trailing non-zero bytes after the last .eh_frame record")
            break
        length = u32(buf, pos)
        body = pos + 4
        if length == 0:
            need(buf[body:] == b"\x00" * (total - body),
                 "records follow the .eh_frame terminator")
            break
        if length == 0xFFFFFFFF:
            length = u64(buf, pos + 4)
            body = pos + 12
        need(length >= 4, ".eh_frame record at 0x%x is shorter than its CIE pointer"
             % (section_va + pos))
        end = body + length
        need(end <= total, "record overruns .eh_frame at offset 0x%x" % pos)
        cie_pointer = u32(buf, body)
        if cie_pointer == 0:
            cies[section_va + pos] = parse_cie(buf, body + 4, section_va, end)
        else:
            cie_va = section_va + body - cie_pointer
            cie = cies.get(cie_va)
            need(cie is not None and cie_va < section_va + pos,
                 "FDE at 0x%x references unknown CIE 0x%x"
                 % (section_va + pos, cie_va))
            # Bound all three reads to this FDE. Copying the entire section
            # prefix for each field makes a full scan quadratic.
            payload = buf[body + 4:end]
            field_va = section_va + body + 4
            start, cursor = encoded(payload, 0, cie["fde_enc"], field_va, section_va)
            size, cursor = encoded(payload, cursor, cie["fde_enc"] & 0x0F,
                                   field_va + cursor, section_va)
            need(start != 0, "FDE at 0x%x has a zero initial location"
                 % (section_va + pos))
            need(size > 0, "FDE at 0x%x has a zero address range"
                 % (section_va + pos))
            if cie["augmentation"].startswith("z"):
                aug_len, cursor = uleb(payload, cursor)
                need(cursor + aug_len <= len(payload),
                     "FDE augmentation data overruns its record")
            fdes.append({"record_va": section_va + pos, "start": start, "size": size})
        pos = end
    need(cies, ".eh_frame carries no CIE")
    need(fdes, ".eh_frame carries no FDE")
    return fdes


def derive_identity(data):
    """Derive the index record from image bytes under the exact identities."""
    _exact_bytes(data)
    digest = hashlib.sha256(data).hexdigest()
    sections = read_sections(data)
    header = _section_identity(sections, ".eh_frame_hdr")
    ehframe = _section_identity(sections, ".eh_frame")
    need(header["offset"] + header["size"] <= ehframe["offset"]
         or ehframe["offset"] + ehframe["size"] <= header["offset"],
         ".eh_frame_hdr and .eh_frame overlap in the file")
    need(header["addr"] + header["size"] <= ehframe["addr"]
         or ehframe["addr"] + ehframe["size"] <= header["addr"],
         ".eh_frame_hdr and .eh_frame overlap in memory")
    need(header["size"] >= 12, ".eh_frame_hdr is shorter than its 12-byte header")
    header_buf = data[header["offset"]:header["offset"] + header["size"]]
    ehframe_buf = data[ehframe["offset"]:ehframe["offset"] + ehframe["size"]]
    version, pointer_enc, count_enc, table_enc = header_buf[:4]
    need((version, pointer_enc, count_enc, table_enc) == _HEADER_IDENTITY,
         ".eh_frame_hdr header tuple %r is not %r"
         % ((version, pointer_enc, count_enc, table_enc), _HEADER_IDENTITY))
    cursor = 4
    pointer, cursor = encoded(header_buf, cursor, pointer_enc, header["addr"] + 4, header["addr"])
    need(pointer == ehframe["addr"],
         "eh_frame_ptr 0x%x does not land on .eh_frame 0x%x"
         % (pointer, ehframe["addr"]))
    count, cursor = encoded(header_buf, cursor, count_enc, header["addr"] + cursor, header["addr"])
    need(count >= SLICE, "FDE count %d is shorter than the attested slice" % count)
    table_offset = cursor
    need(header["size"] == table_offset + 8 * count,
         ".eh_frame_hdr size %d does not exactly tile %d table entries"
         % (header["size"], count))
    entries = []
    offsets = []
    for _ in range(count):
        offsets.append(cursor)
        start, cursor = encoded(header_buf, cursor, table_enc, header["addr"] + cursor, header["addr"])
        fde, cursor = encoded(header_buf, cursor, table_enc, header["addr"] + cursor, header["addr"])
        entries.append({"start": start, "fde": fde})
    need(cursor == header["size"], "binary-search table does not end the section")
    starts = [item["start"] for item in entries]
    need(all(starts[i] < starts[i + 1] for i in range(len(starts) - 1)),
         "binary-search table starts are not strictly increasing")
    fdes = parse_eh_frame(ehframe_buf, ehframe["addr"])
    need(count == len(fdes),
         "FDE count %d does not match %d FDE records" % (count, len(fdes)))
    nonzero = sorted(item["start"] for item in fdes if item["start"] != 0)
    need(len(nonzero) == len(fdes), "an FDE carries a zero initial location")
    need(set(starts) == set(nonzero),
         "binary-search table does not exactly cover the FDE starts")
    by_record = dict((item["record_va"], item) for item in fdes)
    need(len(by_record) == len(fdes), "duplicate FDE record addresses")
    for entry in entries:
        record = by_record.get(entry["fde"])
        need(record is not None,
             "index entry 0x%x points outside the FDE records" % entry["fde"])
        need(record["start"] == entry["start"],
             "index start 0x%x disagrees with its FDE start 0x%x"
             % (entry["start"], record["start"]))
    slice_entries = entries[:SLICE]
    slice_end = offsets[SLICE] if len(offsets) > SLICE else cursor
    slice_bytes = header_buf[table_offset:slice_end]
    checked = positive = start_mismatches = end_differs = 0
    for index, entry in enumerate(slice_entries):
        record = by_record[entry["fde"]]
        checked += 1
        if record["start"] != entry["start"]:
            start_mismatches += 1
        if record["size"] > 0:
            positive += 1
        if index + 1 < len(slice_entries):
            if record["start"] + record["size"] != slice_entries[index + 1]["start"]:
                end_differs += 1
    return {
        "target": {"release": "node115", "path": "artifacts/node/115/hl-node",
                   "size": len(data), "sha256": digest},
        "eh_frame_hdr": {
            "va": hex(header["addr"]), "file_offset": hex(header["offset"]),
            "size": header["size"], "version": version,
            "eh_frame_ptr_enc": "0x%02x" % pointer_enc,
            "fde_count_enc": "0x%02x" % count_enc,
            "table_enc": "0x%02x" % table_enc,
            "eh_frame_ptr": hex(pointer),
            "eh_frame_ptr_matches_section": pointer == ehframe["addr"],
            "fde_count": count, "table_va": hex(header["addr"] + table_offset),
            "header_hex": header_buf[:32].hex(),
            "header_sha256": hashlib.sha256(header_buf[:32]).hexdigest(),
        },
        "eh_frame": {"va": hex(ehframe["addr"]), "file_offset": hex(ehframe["offset"]),
                     "size": ehframe["size"], "fde_records": len(fdes),
                     "nonzero_start_records": len(nonzero)},
        "index": {
            "entries": count,
            "first_start": hex(starts[0]), "last_start": hex(starts[-1]),
            "monotonic_strict": all(starts[i] < starts[i + 1] for i in range(len(starts) - 1)),
            "duplicate_starts": len(starts) - len(set(starts)),
            "missing_fde_starts": len(set(nonzero) - set(starts)),
            "index_only_starts": len(set(starts) - set(nonzero)),
            "slice": [{"start": hex(i["start"]), "fde": hex(i["fde"])} for i in slice_entries],
            "slice_hex": slice_bytes.hex(),
            "slice_sha256": hashlib.sha256(slice_bytes).hexdigest(),
        },
        "ends_from_fde": {"records_checked": checked, "positive_ranges": positive,
                          "start_mismatches": start_mismatches,
                          "end_differs_from_next_index_start": end_differs},
    }


def derive_records(data):
    _exact_bytes(data)
    digest = hashlib.sha256(data).hexdigest()
    need(digest == TARGET_SHA256, "pinned target digest mismatch: %s" % digest)
    return derive_identity(data)


def derive():
    need(os.path.isfile(TARGET), "pinned target %s is missing" % TARGET)
    with open(TARGET, "rb") as handle:
        data = handle.read()
    return derive_records(data)


def read_packet_text(name):
    with open(os.path.join(PACKET, name), "rb") as handle:
        return handle.read().decode("utf-8")


def _exact_equal(recorded, derived):
    if type(recorded) is not type(derived):
        return False
    if isinstance(derived, dict):
        return (set(recorded) == set(derived) and all(
            _exact_equal(recorded[key], derived[key]) for key in derived))
    if isinstance(derived, list):
        return (len(recorded) == len(derived) and all(
            _exact_equal(left, right) for left, right in zip(recorded, derived)))
    return recorded == derived


def compare(derived, recorded):
    need(isinstance(derived, dict) and set(derived) == set(SECTIONS),
         "derived record does not carry exactly the attested sections")
    need(isinstance(recorded, dict) and set(recorded) == set(SECTIONS),
         "recorded packet does not carry exactly the attested sections")
    for section in SECTIONS:
        need(isinstance(derived[section], dict) and isinstance(recorded[section], dict),
             "%s is not a record" % section)
        for key in sorted(derived[section]):
            need(key in recorded[section], "%s.%s is missing" % (section, key))
            need(_exact_equal(recorded[section][key], derived[section][key]),
                 "%s mismatch: derived %r recorded %r"
                 % (".".join([section, key]), derived[section][key], recorded[section][key]))
        need(set(recorded[section]) == set(derived[section]),
             "%s carries unattested keys %r"
             % (section, sorted(set(recorded[section]) - set(derived[section]))))


def check_excerpts(derived):
    header_text = read_packet_text("header.txt")
    need(header_text == derived["eh_frame_hdr"]["header_hex"] + "\n",
         "header.txt does not match the derived header bytes")
    index_text = read_packet_text("index.txt")
    expected = "".join("%s %s\n" % (i["start"], i["fde"]) for i in derived["index"]["slice"])
    need(index_text == expected, "index.txt does not match the derived index slice")


def corruption_control(derived, recorded):
    broken = json.loads(json.dumps(derived))
    broken["eh_frame_hdr"]["version"] = derived["eh_frame_hdr"]["version"] + 1
    try:
        compare(broken, recorded)
    except AssertionError:
        return
    raise AssertionError("corrupted derived header version was accepted")


def _strict_json(text):
    def no_duplicates(pairs):
        record = {}
        for key, value in pairs:
            need(key not in record, "duplicate JSON key %r in the packet" % key)
            record[key] = value
        return record

    def no_constant(name):
        raise DerivationError("non-JSON constant %s in the packet" % name)

    return _exact_json_read_check(json.loads(_exact_json_read_text(text), object_pairs_hook=no_duplicates, parse_constant=no_constant, parse_float=_exact_json_read_float))


def main(argv=None):
    argv = list(sys.argv[1:] if argv is None else argv)
    need(argv in ([], ["--derive-json"]),
         "usage: foundation_ehframe_hdr_index.py [--derive-json]")
    derived = derive()
    if "--derive-json" in argv:
        print(json.dumps(derived, indent=2, sort_keys=True))
        return 0
    need(os.path.isdir(PACKET), "packet directory %s is missing" % PACKET)
    for name in PACKET_FILES:
        need(os.path.isfile(os.path.join(PACKET, name)), "packet file %s is missing" % name)
    recorded = _strict_json(read_packet_text("evidence.json"))
    compare(derived, recorded)
    check_excerpts(derived)
    corruption_control(derived, recorded)
    print("packet=%s OK" % os.path.basename(PACKET))
    return 0


if __name__ == "__main__":
    sys.exit(main())
