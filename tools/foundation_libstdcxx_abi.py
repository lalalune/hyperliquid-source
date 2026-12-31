#!/usr/bin/env python3
"""Derive the node #115 dynamic symbol-version requirements from pinned bytes.

Static analysis only. The pinned capture in artifacts/node/115/hl-node is read
in place and never executed, copied or written. Every value printed or compared
here is computed from those bytes. The committed packet under
research/work-items/RE-002-node115-libstdcxx-abi/ records the same values.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import struct
import sys
def _get_strict(value, key, *args):
    """mapping .get(key[, default]) refusing an empty computed key.

    A computed key that silently collapsed to "" (a missing field
    name, a stripped config entry, an empty marker) never fails:
    {"a": 1}.get("") returns None and {"a": 1}.get("", 0) returns
    the default, indistinguishable from a legitimately absent key,
    so the defect surfaces far downstream as a missing value
    instead of where the key was produced. Reject an empty
    str/bytes key; every other call (non-empty key, non-text keys
    such as int/None/tuple, and the optional default) delegates
    unchanged.
    """
    if isinstance(key, (str, bytes)) and not key:
        raise ValueError(
            "get key is empty; refusing silent default lookup on %r"
            % (value,))
    return value.get(key, *args)



TARGET_RELATIVE = os.path.join("artifacts", "node", "115", "hl-node")
TARGET_SHA256 = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
TARGET_SIZE = 105896032

SECTION_NAMES = (".dynsym", ".dynstr", ".dynamic", ".gnu.version", ".gnu.version_r", ".text")
SHT_NOBITS = 8
SH_SIZE_OFFSET = 32
DT_NULL = 0
DT_NEEDED = 1
DT_VERSYM = 0x6FFFFFF0
DT_VERNEED = 0x6FFFFFFE
DT_VERNEEDNUM = 0x6FFFFFFF
DT_STRTAB = 5
DT_SYMTAB = 6
DT_STRSZ = 10
DT_SYMENT = 11
SHDR = struct.Struct("<IIQQQQIIQQ")
SYM = struct.Struct("<IBBHQQ")
VERNEED = struct.Struct("<HHIII")
VERNAUX = struct.Struct("<IHHII")


class DerivationError(AssertionError):
    """Raised when the pinned bytes violate an invariant recorded by the packet."""


def need(condition, message):
    if not condition:
        raise DerivationError(message)


# One validated identity reader for every fact this module attests.
# Sections, the .dynamic cross-pointers, the version-need chain, the
# dynamic symbols and the saved packet were each read ad hoc: any
# machine/type ELF attested, a PROGBITS or non-allocated decoy answered
# for .dynsym/.dynstr/.gnu.version_r, a NOBITS .text attested geometry
# from bytes it does not carry, section link/info/entsize spellings
# were dropped on the floor, DT_STRTAB/DT_SYMTAB could point anywhere,
# entries after DT_NULL and duplicate or empty DT_NEEDED names were
# silently folded, version-need records of any revision with a hidden
# index, a wrong name hash, stray flags, gaps in the chain or a
# DT_VERNEED landing mid-section attested the requirements, symbol
# names could point outside .dynstr, a nonzero symbol zero attested,
# and float/bool spellings or duplicate JSON keys aliased the packet
# comparison. Everything below goes through the exact readers here, so
# a fact is only attested under the identity it claims.
# name -> (type, flags, entsize, link target or None, info rule)
_SECTION_IDENTITY = {
    ".dynsym": (11, 2, SYM.size, ".dynstr", "first-nonlocal"),
    ".dynstr": (3, 2, 0, None, 0),
    ".dynamic": (6, 3, 16, ".dynstr", 0),
    ".gnu.version": (0x6FFFFFFF, 2, 2, ".dynsym", 0),
    ".gnu.version_r": (0x6FFFFFFE, 2, 0, ".dynstr", "verneed-count"),
    ".text": (1, 6, 0, None, 0),
}


def _exact_bytes(data):
    need(type(data) is bytes, "target bytes must be exact bytes")
    return data


def _elf_hash(name):
    value = 0
    for byte in name.encode("ascii"):
        value = (value << 4) + byte
        high = value & 0xF0000000
        if high:
            value ^= high >> 24
        value &= ~high
    return value & 0xFFFFFFFF


def _section_identity(sections, name):
    """The one section attested under ``name``, identity-checked."""
    section = single_section(sections, name)
    want_type, want_flags, want_entsize, link_name, info_rule = \
        _SECTION_IDENTITY[name]
    need(section["type"] == want_type,
         "%s has type 0x%x, not 0x%x" % (name, section["type"], want_type))
    need(section["flags"] == want_flags,
         "%s has flags 0x%x, not 0x%x" % (name, section["flags"], want_flags))
    need(section["entsize"] == want_entsize,
         "%s has entry size %d, not %d" % (name, section["entsize"], want_entsize))
    need(section["addr"] != 0 and section["size"] > 0,
         "%s is empty or unaddressed" % name)
    align = section["align"]
    need(align >= 1 and align & (align - 1) == 0,
         "%s alignment %d is not a power of two" % (name, align))
    if link_name is None:
        need(section["link"] == 0, "%s link %d is not zero" % (name, section["link"]))
    else:
        target = single_section(sections, link_name)
        need(section["link"] == target["index"],
             "%s links section %d, not %s" % (name, section["link"], link_name))
    if info_rule == 0:
        need(section["info"] == 0, "%s info %d is not zero" % (name, section["info"]))
    return section


def _exact_equal(recorded, derived):
    if type(recorded) is not type(derived):
        return False
    if isinstance(derived, dict):
        return (set(recorded) == set(derived) and all(
            _exact_equal(recorded[key], derived[key]) for key in derived))
    if isinstance(derived, list):
        return (len(recorded) == len(derived) and all(
            _exact_equal(left, right)
            for left, right in zip(recorded, derived)))
    return recorded == derived


def read_elf_sections(data):
    _exact_bytes(data)
    need(len(data) >= 64, "file is shorter than the ELF header")
    need(data[:4] == b"\x7fELF", "missing ELF magic")
    need(data[4] == 2, "not an ELFCLASS64 file")
    need(data[5] == 1, "not an ELFDATA2LSB file")
    need(data[6] == 1, "not an EV_CURRENT identification")
    e_type, e_machine, e_version = struct.unpack_from("<HHI", data, 16)
    need(e_type in (2, 3), "not an executable or shared object")
    need(e_machine == 62, "not an x86-64 image")
    need(e_version == 1, "not an EV_CURRENT image")
    (ehsize,) = struct.unpack_from("<H", data, 0x34)
    need(ehsize == 64, "unexpected ELF header size %d" % ehsize)
    (shoff,) = struct.unpack_from("<Q", data, 0x28)
    (shentsize,) = struct.unpack_from("<H", data, 0x3A)
    (shnum,) = struct.unpack_from("<H", data, 0x3C)
    (shstrndx,) = struct.unpack_from("<H", data, 0x3E)
    need(shentsize == SHDR.size, "unexpected section header size %d" % shentsize)
    need(shoff > 0, "no section header table")
    need(shoff + shentsize <= len(data), "section header table is outside the file")
    first = SHDR.unpack_from(data, shoff)
    if shnum == 0:
        shnum = first[5]
    if shstrndx == 0xFFFF:
        shstrndx = first[6]
    need(shnum >= 1, "no section header table")
    need(shstrndx < shnum, "section name table index %d is out of range" % shstrndx)
    need(shoff + shnum * shentsize <= len(data), "section header table is outside the file")
    headers = []
    for index in range(shnum):
        header_offset = shoff + index * shentsize
        headers.append((header_offset, SHDR.unpack_from(data, header_offset)))
    name_header = headers[shstrndx][1]
    need(name_header[1] == 3 and name_header[2] == 0 and name_header[3] == 0
         and name_header[6] == 0 and name_header[7] == 0
         and name_header[9] == 0,
         "section name table is not a plain non-allocated string table")
    need(name_header[4] + name_header[5] <= len(data), "section name table is outside the file")
    name_blob = data[name_header[4]:name_header[4] + name_header[5]]
    need(name_blob[:1] == b"\x00", "section name table does not start with a NUL byte")
    sections = {}
    for index, (header_offset, values) in enumerate(headers):
        need(values[0] < len(name_blob), "section name offset is outside the name table")
        end = name_blob.find(b"\x00", values[0])
        need(end >= 0, "unterminated section name")
        raw_label = name_blob[values[0]:end]
        need(all(0x21 <= byte <= 0x7E for byte in raw_label),
             "section name is not printable ASCII")
        label = raw_label.decode("ascii")
        entry = {
            "index": index,
            "header_offset": header_offset,
            "type": values[1],
            "flags": values[2],
            "addr": values[3],
            "offset": values[4],
            "size": values[5],
            "link": values[6],
            "info": values[7],
            "align": values[8],
            "entsize": values[9],
        }
        if entry["type"] != SHT_NOBITS:
            need(entry["offset"] + entry["size"] <= len(data), "section %r is outside the file" % label)
        else:
            need(entry["offset"] <= len(data), "section %r starts outside the file" % label)
        sections.setdefault(label, []).append(entry)
    return sections


def single_section(sections, name):
    found = _get_strict(sections, name, [])
    need(len(found) == 1, "expected exactly one %s section, found %d" % (name, len(found)))
    return found[0]


def read_dynamic(data, sections):
    _exact_bytes(data)
    section = _section_identity(sections, ".dynamic")
    need(section["size"] % 16 == 0, ".dynamic size is not a multiple of 16")
    needed = []
    values = {}
    offsets = {}
    terminated = False
    for index in range(section["size"] // 16):
        entry_offset = section["offset"] + index * 16
        need(entry_offset + 16 <= len(data), ".dynamic entry is outside the file")
        tag, value = struct.unpack_from("<qQ", data, entry_offset)
        if terminated:
            need(tag == DT_NULL and value == 0,
                 "entry after the .dynamic DT_NULL terminator")
            continue
        if tag == DT_NULL:
            need(value == 0, "DT_NULL carries a nonzero value")
            terminated = True
            continue
        if tag == DT_NEEDED:
            needed.append((entry_offset, value))
            continue
        need(tag not in values, "duplicate .dynamic tag 0x%x" % tag)
        values[tag] = value
        offsets[tag] = entry_offset
    need(terminated, ".dynamic table is not DT_NULL-terminated")
    need(needed, ".dynamic has no DT_NEEDED entry")
    dynstr = _section_identity(sections, ".dynstr")
    dynsym = _section_identity(sections, ".dynsym")
    for tag, want in ((DT_STRTAB, dynstr["addr"]), (DT_STRSZ, dynstr["size"]),
                      (DT_SYMTAB, dynsym["addr"]), (DT_SYMENT, SYM.size)):
        need(_get_strict(values, tag) == want,
             ".dynamic tag 0x%x does not name its section" % tag)
    return {"needed": needed, "values": values, "offsets": offsets}


def read_version_need(data, sections, dynamic, dynstr):
    _exact_bytes(data)
    section = _section_identity(sections, ".gnu.version_r")
    values = dynamic["values"]
    need(DT_VERNEED in values, ".dynamic has no DT_VERNEED")
    need(DT_VERNEEDNUM in values, ".dynamic has no DT_VERNEEDNUM")
    addr = values[DT_VERNEED]
    count = values[DT_VERNEEDNUM]
    need(count >= 1, "DT_VERNEEDNUM is zero")
    need(addr == section["addr"], "DT_VERNEED does not name .gnu.version_r")
    need(section["info"] == count,
         ".gnu.version_r info %d is not DT_VERNEEDNUM %d" % (section["info"], count))
    cursor = section["offset"]
    limit = section["offset"] + section["size"]
    records = []
    indices = {}
    files = set()
    pairs = set()
    spans = []
    # #115 lays out every record header first and all aux entries after them.
    for position in range(count):
        need(cursor + VERNEED.size <= limit, "version-need record %d is outside .gnu.version_r" % position)
        spans.append((cursor, cursor + VERNEED.size))
        revision, entry_count, file_offset, aux_offset, next_offset = VERNEED.unpack_from(data, cursor)
        need(revision == 1, "version-need record %d revision is not 1" % position)
        need(entry_count >= 1, "version-need record %d has no entries" % position)
        file_name = dynstr(file_offset)
        need(file_name != "", "version-need record %d has an empty file name" % position)
        need(file_name not in files, "duplicate version-need file %r" % file_name)
        files.add(file_name)
        need((next_offset == 0) == (position == count - 1),
             "version-need record %d does not end the chain with its count" % position)
        aux = cursor + aux_offset
        entries = []
        for entry in range(entry_count):
            need(aux + VERNAUX.size <= limit, "version-need aux record is outside .gnu.version_r")
            spans.append((aux, aux + VERNAUX.size))
            entry_hash, entry_flags, other, entry_name_offset, entry_next = VERNAUX.unpack_from(data, aux)
            need(entry_flags in (0, 2),
                 "version-need flags 0x%x are not plain or weak" % entry_flags)
            index = other
            need(index <= 0x7FFF, "hidden version-need index 0x%x" % index)
            need(index >= 2, "version-need index %d is reserved" % index)
            need(index not in indices, "duplicate version-need index %d" % index)
            name = dynstr(entry_name_offset)
            need(name != "", "empty version-need name at index %d" % index)
            need(entry_hash == _elf_hash(name),
                 "version-need hash does not name %r" % name)
            need((file_name, name) not in pairs,
                 "duplicate version-need entry %r in %r" % (name, file_name))
            pairs.add((file_name, name))
            indices[index] = (file_name, name)
            entries.append({"index": index, "name": name})
            want_aux_next = VERNAUX.size if entry + 1 < entry_count else 0
            need(entry_next == want_aux_next,
                 "version-need aux chain does not tile its record")
            aux += entry_next
        records.append({"file": file_name, "revision": revision, "entries": entries})
        cursor += next_offset
    end = section["offset"]
    for low, high in sorted(spans):
        need(low == end, ".gnu.version_r is not exactly tiled by its records")
        end = high
    need(end == limit, ".gnu.version_r is not exactly tiled by its records")
    return {"addr": "0x%x" % addr, "count": count, "records": records, "indices": indices}


def read_symbols(data, sections, dynamic, indices, dynstr=None):
    _exact_bytes(data)
    version = _section_identity(sections, ".gnu.version")
    symbols = _section_identity(sections, ".dynsym")
    values = dynamic["values"]
    need(DT_VERSYM in values, ".dynamic has no DT_VERSYM")
    need(values[DT_VERSYM] == version["addr"],
         "DT_VERSYM 0x%x does not match .gnu.version 0x%x" % (values[DT_VERSYM], version["addr"]))
    need(version["size"] % 2 == 0, ".gnu.version size is odd")
    need(symbols["size"] % SYM.size == 0, ".dynsym size is not a multiple of %d" % SYM.size)
    count = version["size"] // 2
    symbol_count = symbols["size"] // SYM.size
    need(1 <= symbols["info"] <= symbol_count,
         ".dynsym info %d is not a first-nonlocal index" % symbols["info"])
    section_total = 1 + max(
        entry["index"] for found in sections.values() for entry in found)
    need(count == symbol_count,
         "version index count %d does not match %d dynamic symbols" % (count, symbol_count))
    table = struct.unpack_from("<%dH" % count, data, version["offset"])
    carriers = 0
    defined = 0
    for index in range(symbol_count):
        raw = table[index]
        need((raw & 0x8000) == 0, "hidden version index at dynamic symbol %d" % index)
        name_offset, info, other, section_index, _value, size = SYM.unpack_from(
            data, symbols["offset"] + index * SYM.size)
        if index == 0:
            need((name_offset, info, other, section_index, _value, size)
                 == (0, 0, 0, 0, 0, 0), "dynamic symbol zero is not the null symbol")
        bind = info >> 4
        if index < symbols["info"]:
            need(bind == 0, "local dynamic symbol %d is not STB_LOCAL" % index)
        else:
            need(bind in (1, 2, 10),
                 "dynamic symbol %d bind %d is not global, weak or unique"
                 % (index, bind))
        need(other & ~3 == 0, "dynamic symbol %d visibility is malformed" % index)
        need(section_index == 0 or section_index < section_total
             or section_index >= 0xFF00,
             "dynamic symbol %d section index is out of range" % index)
        if dynstr is not None and name_offset != 0:
            dynstr(name_offset)
        if raw < 2:
            continue
        need(raw in indices, "version index %d has no version-need record" % raw)
        carriers += 1
        if section_index != 0 and size > 0:
            defined += 1
    return {
        "symbols": symbol_count,
        "version_indices": count,
        "version_carriers": carriers,
        "defined_nonempty_versioned": defined,
    }


def derive(data):
    sections = read_elf_sections(data)
    geometry = {}
    for name in SECTION_NAMES:
        section = _section_identity(sections, name)
        geometry[name] = {
            "addr": "0x%x" % section["addr"],
            "offset": "0x%x" % section["offset"],
            "size": "0x%x" % section["size"],
        }
    dynstr_section = _section_identity(sections, ".dynstr")
    dynstr_blob = data[dynstr_section["offset"]:dynstr_section["offset"] + dynstr_section["size"]]
    need(dynstr_blob.startswith(b"\x00"), ".dynstr does not start with a NUL byte")
    need(dynstr_blob.endswith(b"\x00"), ".dynstr does not end with a NUL byte")

    def dynstr(offset):
        need(type(offset) is int and 0 <= offset < len(dynstr_blob),
             "string offset %r is outside .dynstr" % (offset,))
        end = dynstr_blob.find(b"\x00", offset)
        need(end >= 0, "unterminated .dynstr string at 0x%x" % offset)
        raw = dynstr_blob[offset:end]
        need(all(0x21 <= byte <= 0x7E for byte in raw),
             ".dynstr string at 0x%x is not printable ASCII" % offset)
        return raw.decode("ascii")

    dynamic = read_dynamic(data, sections)
    needed = [dynstr(value) for _offset, value in dynamic["needed"]]
    need(all(needed), "DT_NEEDED names an empty file")
    need(len(set(needed)) == len(needed), "duplicate DT_NEEDED entry")
    version_need = read_version_need(data, sections, dynamic, dynstr)
    symbols = read_symbols(data, sections, dynamic, version_need["indices"], dynstr)
    return {
        "sections": geometry,
        "needed": needed,
        "version_need": {
            "addr": version_need["addr"],
            "num": version_need["count"],
            "records": version_need["records"],
            "indices": len(version_need["indices"]),
        },
        "dynsym": symbols,
    }


def corruption_controls(data):
    base = derive(data)
    sections = read_elf_sections(data)
    dynamic = read_dynamic(data, sections)
    dynstr_section = _section_identity(sections, ".dynstr")
    version_need_section = _section_identity(sections, ".gnu.version_r")
    start = version_need_section["offset"] + (dynamic["values"][DT_VERNEED] - version_need_section["addr"])
    _revision, _entries, file_offset, aux_offset, _next = VERNEED.unpack_from(data, start)
    aux = start + aux_offset
    _hash, _flags, _other, name_offset, _entry_next = VERNAUX.unpack_from(data, aux)
    first_file_byte = dynstr_section["offset"] + file_offset
    first_name_byte = dynstr_section["offset"] + name_offset
    need(data[first_name_byte:first_name_byte + 8] == b"GLIBCXX_",
         "first version-need name is not GLIBCXX_*")
    version_header = _section_identity(sections, ".gnu.version")["header_offset"]
    dynsym_header = _section_identity(sections, ".dynsym")["header_offset"]

    def mutate(offset, replacement):
        copy = bytearray(data)
        copy[offset:offset + len(replacement)] = replacement
        return bytes(copy)

    controls = []

    def expect_rejected(label, blob):
        try:
            derive(blob)
        except DerivationError as error:
            controls.append({"control": label, "outcome": "rejected", "detail": str(error)})
            return
        raise DerivationError("corruption control %r was accepted" % label)

    def expect_changed(label, blob, field):
        mutated = derive(blob)
        if mutated[field] == base[field]:
            raise DerivationError("corruption control %r did not change %s" % (label, field))
        controls.append({"control": label, "outcome": "changed", "detail": field})

    expect_rejected("truncated file", data[:len(data) // 2])
    expect_rejected("broken ELF magic", mutate(1, b"X"))
    expect_rejected("zero DT_VERNEED", mutate(dynamic["offsets"][DT_VERNEED], struct.pack("<Q", 0)))
    expect_rejected("zero DT_VERNEEDNUM", mutate(dynamic["offsets"][DT_VERNEEDNUM], struct.pack("<Q", 0)))
    expect_rejected(
        "short .gnu.version",
        mutate(version_header + SH_SIZE_OFFSET,
               struct.pack("<Q", _section_identity(sections, ".gnu.version")["size"] - 2)),
    )
    expect_rejected(
        "short .dynsym",
        mutate(dynsym_header + SH_SIZE_OFFSET,
               struct.pack("<Q", _section_identity(sections, ".dynsym")["size"] - SYM.size)),
    )
    expect_changed("altered needed-file name", mutate(first_file_byte, b"X"), "needed")
    expect_changed("altered version name", mutate(first_name_byte, b"X"), "version_need")
    return controls


def repo_root():
    return os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


def target_path(root=None):
    return os.path.join(root or repo_root(), TARGET_RELATIVE)


def read_bytes(path):
    need(type(path) is str or hasattr(path, "__fspath__"),
         "path must be an exact path spelling")
    need(os.path.isfile(path), "not a regular file: %s" % path)
    with open(path, "rb") as handle:
        return handle.read()


def authenticate(data):
    _exact_bytes(data)
    need(len(data) == TARGET_SIZE, "target size %d does not match %d" % (len(data), TARGET_SIZE))
    digest = hashlib.sha256(data).hexdigest()
    need(digest == TARGET_SHA256, "target sha256 %s does not match %s" % (digest, TARGET_SHA256))
    return digest


def summary(path=None):
    data = read_bytes(path or target_path())
    digest = authenticate(data)
    result = {"target": {"sha256": digest, "size": len(data)}}
    result.update(derive(data))
    return result


def compare_packet(packet, derived):
    need(type(packet) is str or hasattr(packet, "__fspath__"),
         "packet must be an exact path spelling")
    need(type(derived) is dict, "derived record must be an exact object")
    evidence_path = os.path.join(packet, "evidence.json")
    need(os.path.isfile(evidence_path), "missing %s" % evidence_path)

    def exact_object(pairs):
        record = {}
        for key, value in pairs:
            need(key not in record, "duplicate evidence key %r" % key)
            record[key] = value
        return record

    def reject_constant(value):
        raise DerivationError("evidence constant %s is not exact JSON" % value)

    with open(evidence_path, "r", encoding="utf-8") as handle:
        try:
            evidence = json.load(handle, object_pairs_hook=exact_object,
                                 parse_constant=reject_constant)
        except DerivationError:
            raise
        except ValueError as error:
            raise DerivationError("evidence.json is not exact JSON: %s" % error)
    need(type(evidence) is dict, "evidence.json is not an object")
    recorded = evidence.get("derived")
    need(type(recorded) is dict, "evidence.json has no derived object")
    for key in sorted(set(recorded) | set(derived)):
        if key not in recorded or key not in derived or not _exact_equal(
                recorded[key], derived[key]):
            raise DerivationError("packet value %r differs from the pinned bytes" % (key,))
    return True


def print_summary(derived):
    print("target size %d" % derived["target"]["size"])
    print("target sha256 %s" % derived["target"]["sha256"])
    for name in SECTION_NAMES:
        entry = derived["sections"][name]
        print("section %-15s addr %s offset %s size %s" % (name, entry["addr"], entry["offset"], entry["size"]))
    for name in derived["needed"]:
        print("DT_NEEDED %s" % name)
    version = derived["version_need"]
    print("DT_VERNEED %s DT_VERNEEDNUM %d" % (version["addr"], version["num"]))
    for record in version["records"]:
        print("verneed file %s revision %d entries %d" %
              (record["file"], record["revision"], len(record["entries"])))
        for entry in record["entries"]:
            print("  index %d %s" % (entry["index"], entry["name"]))
    symbols = derived["dynsym"]
    print("dynsym symbols %d version indices %d" % (symbols["symbols"], symbols["version_indices"]))
    print("symbols carrying a version-need index %d" % symbols["version_carriers"])
    print("defined non-empty versioned symbols %d" % symbols["defined_nonempty_versioned"])


def main(argv=None):
    parser = argparse.ArgumentParser(description="Derive node #115 dynamic symbol-version requirements.")
    parser.add_argument("--target", default=None, help="path to the pinned hl-node capture")
    parser.add_argument("--packet", default=None, help="packet directory holding evidence.json")
    parser.add_argument("--format", choices=("json", "text"), default="json")
    parser.add_argument("--skip-controls", action="store_true")
    args = parser.parse_args(argv)
    data = read_bytes(args.target or target_path())
    digest = authenticate(data)
    derived = derive(data)
    if not args.skip_controls:
        corruption_controls(data)
    result = {"target": {"sha256": digest, "size": len(data)}}
    result.update(derived)
    if args.format == "text":
        print_summary(result)
    else:
        print(json.dumps(result, indent=2, sort_keys=True))
    if args.packet:
        compare_packet(args.packet, result)
        print("packet matches the pinned bytes")
    return 0


if __name__ == "__main__":
    sys.exit(main())
