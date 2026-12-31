#!/usr/bin/env python3
"""Offline, standard-library replay of two node #115 Result drop-glue windows.

This performs static ELF64 parsing only. It never executes the target, retained
objects, harnesses, or any other native code. ``--write`` is intended only for
initial deterministic regeneration of bodies.bin and replay.json.
"""

import argparse
import copy
import hashlib
import json
import re
import struct
from pathlib import Path, PurePosixPath
import sys

PACKET = Path(__file__).resolve().parent
ROOT = PACKET.parents[2]
PACKET_REL = "research/work-items/RE-002-node115-result-drop-glue"
sys.path.insert(0, str(ROOT / "tools"))
from packet_files import as_registered  # noqa: E402
TARGET_REL = "artifacts/node/115/hl-node"
TARGET_SHA256 = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
WRAPPER_SOURCE_SHA256 = "0507600f76104b1df483cd00f63c62d3f29eb78d5d614518c2180281357342af"
ORIGINAL_METHOD = (
    "offline compile-only fresh rustc 1.95.0 Linux x86-64 objects; "
    "static ELF parsing; no execution"
)
REPLAY_METHOD = (
    "offline Python standard-library ELF64 replay of retained Rust 1.95.0 "
    "Linux x86-64 objects; no code execution"
)
WRAPPER_RELOCATIONS = [
    {"offset": 5, "width": 4, "kind": 4, "addend": -4},
    {"offset": 22, "width": 4, "kind": 2, "addend": -4},
    {"offset": 40, "width": 4, "kind": 4, "addend": -4},
    {"offset": 61, "width": 4, "kind": 9, "addend": -4},
]
WRAPPER_MASKS = [[5, 9], [22, 26], [40, 44], [61, 65]]
EXPECTED_SWITCH_OFFSETS = [35, 35, 65, 65, 65, 44, 44]

CASE_SPECS = [
    {
        "harness": "bridge",
        "type": "Bridge2",
        "wrapper_id": "node115-i3929-hse3-18aaa40",
        "payload_id": "node115-alt-decode7-189d770",
        "wrapper_start": 0x18AAA40,
        "wrapper_target_sha256": "4e0e78c4dab5cba9cb071cb222e36b5a8213a441b72ded0f7d26d8de6cb62152",
        "wrapper_source_symbol": "_RINvNtCsgEmfK2I1SDS_4core3ptr13drop_in_placeINtNtB4_6result6ResultNtNtCs79g3eCKK1Vr_16alt_state_decode6bridge7Bridge2NtNtCs9z1YI1cDuZA_9rmp_serde6decode5ErrorEEB16_",
        "io_source_symbol": "_RINvNtCsgEmfK2I1SDS_4core3ptr13drop_in_placeNtNtNtCsjrHSEGnQ3l9_3std2io5error5ErrorECs79g3eCKK1Vr_16alt_state_decode.llvm.3877472781729916045",
        "object_sha256": "db52f2e356a4619e0d5fafe65e5dd949d016af95f1e73fa0ef714addcd77d12d",
        "payload_start": 0x189D770,
        "payload_length": 554,
        "payload_source_sha256": "4b1fa13104787a7fc5be11441de752bedd82cf5c936dfc787f540ee8436c363a",
        "payload_target_sha256": "71835e0064828af11581305339e812d890e1be5ce052661f79d4d0c5d4bd20a1",
        "payload_source_symbol": "_RINvNtCsgEmfK2I1SDS_4core3ptr13drop_in_placeNtNtCs79g3eCKK1Vr_16alt_state_decode6bridge7Bridge2EBK_",
        "census": "research/work-items/RE-008-alt-global-votes/census.json",
        "census_bodies": "research/work-items/RE-008-alt-global-votes/bodies.bin",
        "census_index": 36,
        "census_symbol": "core::ptr::drop_in_place::<alt_state_decode::bridge::Bridge2>",
        "census_source_offset": 19169,
        "switch_table": 0x4B0A48,
        "switch_entries": [20946971, 20946971, 20947001, 20947001, 20947001, 20946980, 20946980],
    },
    {
        "harness": "hyperevm",
        "type": "HyperEvm",
        "wrapper_id": "node115-i3929-hse3-18854b0",
        "payload_id": "node115-alt-decode4-18a8830",
        "wrapper_start": 0x18854B0,
        "wrapper_target_sha256": "86f01580e9296d52b9cb1187ffe8371cdf81c6feeb6cdf4592b28d0cb3026401",
        "wrapper_source_symbol": "_RINvNtCsgEmfK2I1SDS_4core3ptr13drop_in_placeINtNtB4_6result6ResultNtNtCshZBj6G6nD4G_14alt_evm_decode4node8HyperEvmNtNtCs9z1YI1cDuZA_9rmp_serde6decode5ErrorEEB16_",
        "io_source_symbol": "_RINvNtCsgEmfK2I1SDS_4core3ptr13drop_in_placeNtNtNtCsjrHSEGnQ3l9_3std2io5error5ErrorECshZBj6G6nD4G_14alt_evm_decode.llvm.10811325624260511971",
        "object_sha256": "3d7f08c515792a21fb666419b806dfe9afc5cfc0e0245294fdd639dbb43cc155",
        "payload_start": 0x18A8830,
        "payload_length": 995,
        "payload_source_sha256": "24a62b3af1e3ca1e7962e02f092fb49ac09994a31771a73dad6998bf49d58ed4",
        "payload_target_sha256": "1995fc0dc2929746b2cd7db0b457cc9ad6b99a17152138dc3a6c9351fd8290f7",
        "payload_source_symbol": "_RINvNtCsgEmfK2I1SDS_4core3ptr13drop_in_placeNtNtCshZBj6G6nD4G_14alt_evm_decode4node8HyperEvmEBK_",
        "census": "research/work-items/RE-011-alt-evm-decoders/census.json",
        "census_bodies": "research/work-items/RE-011-alt-evm-decoders/bodies.bin",
        "census_index": 40,
        "census_symbol": "core::ptr::drop_in_place::<alt_evm_decode::node::HyperEvm>",
        "census_source_offset": 19264,
        "switch_table": 0x4ADC84,
        "switch_entries": [20805711, 20805711, 20805741, 20805741, 20805741, 20805720, 20805720],
    },
]

SHN_UNDEF = 0
SHN_XINDEX = 0xFFFF
SHT_SYMTAB = 2
SHT_STRTAB = 3
SHT_RELA = 4
SHT_NOBITS = 8
SHT_DYNSYM = 11
SHT_SYMTAB_SHNDX = 18
SHF_ALLOC = 0x2
EM_X86_64 = 62
SECTION_HEADER = struct.Struct("<IIQQQQIIQQ")
SYMBOL = struct.Struct("<IBBHQQ")
RELA = struct.Struct("<QQq")


def require(condition, message):
    if not condition:
        raise ValueError(message)


def sha256(data):
    return hashlib.sha256(data).hexdigest()


def authenticate_digest(data, expected, label="data"):
    actual = sha256(data)
    require(actual == expected, f"{label}: SHA-256 mismatch: {actual} != {expected}")
    return actual


def authenticate_file(path, expected, label=None):
    return authenticate_digest(Path(path).read_bytes(), expected, label or str(path))


def load_json(path):
    return json.loads(Path(path).read_text(encoding="utf-8"))


def write_json(path, value):
    Path(path).write_text(json.dumps(value, indent=2, ensure_ascii=False, sort_keys=True) + "\n", encoding="utf-8")


def checked_slice(data, offset, size, label):
    require(isinstance(offset, int) and isinstance(size, int), f"{label}: non-integer range")
    require(offset >= 0 and size >= 0 and offset + size <= len(data), f"{label}: truncated range")
    return data[offset:offset + size]


def cstring(data, offset, label):
    require(0 <= offset < len(data), f"{label}: string offset outside string table")
    end = data.find(b"\0", offset)
    require(end >= 0, f"{label}: unterminated string")
    try:
        return data[offset:end].decode("utf-8")
    except UnicodeDecodeError as error:
        raise ValueError(f"{label}: non-UTF-8 string") from error


class Elf:
    """Strict ELF64 little-endian section, symbol, RELA, and VA reader."""

    def __init__(self, data):
        self.data = bytes(data)
        require(len(self.data) >= 64, "ELF: truncated header")
        require(self.data[:4] == b"\x7fELF", "ELF: bad magic")
        require(self.data[4] == 2, "ELF: not ELF64")
        require(self.data[5] == 1, "ELF: not little-endian")
        require(self.data[6] == 1, "ELF: unsupported identification version")
        self.e_type, self.machine = struct.unpack_from("<HH", self.data, 16)
        require(self.machine == EM_X86_64, "ELF: not x86-64")
        require(struct.unpack_from("<I", self.data, 20)[0] == 1, "ELF: unsupported version")
        self.section_offset = struct.unpack_from("<Q", self.data, 40)[0]
        self.section_entsize, encoded_count, encoded_names = struct.unpack_from("<HHH", self.data, 58)
        require(self.section_entsize == SECTION_HEADER.size, "ELF: unexpected section-header size")
        require(self.section_offset != 0, "ELF: missing section table")
        checked_slice(self.data, self.section_offset, SECTION_HEADER.size, "ELF section zero")
        zero = SECTION_HEADER.unpack_from(self.data, self.section_offset)
        count = zero[5] if encoded_count == 0 else encoded_count
        names_index = zero[6] if encoded_names == SHN_XINDEX else encoded_names
        require(0 < count <= 0x100000, "ELF: invalid extended section count")
        require(self.section_offset + count * SECTION_HEADER.size <= len(self.data),
                "ELF: truncated section table")
        self.sections = []
        for index in range(count):
            fields = SECTION_HEADER.unpack_from(
                self.data, self.section_offset + index * SECTION_HEADER.size
            )
            row = {
                "index": index,
                "name_offset": fields[0],
                "type": fields[1],
                "flags": fields[2],
                "address": fields[3],
                "offset": fields[4],
                "size": fields[5],
                "link": fields[6],
                "info": fields[7],
                "addralign": fields[8],
                "entsize": fields[9],
            }
            if row["type"] != SHT_NOBITS:
                checked_slice(self.data, row["offset"], row["size"], f"ELF section {index}")
            self.sections.append(row)
        require(0 < names_index < count, "ELF: invalid section-name string-table index")
        names = self.sections[names_index]
        require(names["type"] == SHT_STRTAB, "ELF: section names are not in a string table")
        name_data = self.section_data(names)
        for row in self.sections:
            row["name"] = cstring(name_data, row["name_offset"], f"ELF section {index} name")
        self._symbol_cache = {}
        self._dynamic_relocations = None

    def section_data(self, section):
        require(section["type"] != SHT_NOBITS, "ELF: cannot read NOBITS section data")
        return checked_slice(self.data, section["offset"], section["size"],
                             f"ELF section {section['index']}")

    def section_named(self, name):
        matches = [row for row in self.sections if row["name"] == name]
        require(len(matches) == 1, f"ELF: expected exactly one {name} section")
        return matches[0]

    def read_va(self, address, size):
        require(isinstance(address, int) and isinstance(size, int) and size > 0,
                "ELF VA: invalid read size")
        matches = [
            row for row in self.sections
            if row["type"] != SHT_NOBITS and row["flags"] & SHF_ALLOC
            and row["address"] <= address
            and address + size <= row["address"] + row["size"]
        ]
        require(len(matches) == 1, f"ELF VA: unmapped or ambiguous range {address:#x}+{size:#x}")
        row = matches[0]
        offset = row["offset"] + address - row["address"]
        return checked_slice(self.data, offset, size, "ELF VA read"), row["name"]

    def symbols(self, symtab_index=None):
        if symtab_index is None:
            tables = [row["index"] for row in self.sections if row["type"] == SHT_SYMTAB]
            require(len(tables) == 1, "ELF: expected exactly one static symbol table")
            symtab_index = tables[0]
        require(0 <= symtab_index < len(self.sections), "ELF: symbol-table index out of range")
        if symtab_index in self._symbol_cache:
            return self._symbol_cache[symtab_index]
        table = self.sections[symtab_index]
        require(table["type"] in (SHT_SYMTAB, SHT_DYNSYM), "ELF: not a symbol table")
        require(table["entsize"] == SYMBOL.size and table["size"] % SYMBOL.size == 0,
                "ELF: malformed symbol table")
        require(0 <= table["link"] < len(self.sections), "ELF: invalid symbol string-table link")
        strings = self.sections[table["link"]]
        require(strings["type"] == SHT_STRTAB, "ELF: symbol names are not in a string table")
        string_data = self.section_data(strings)
        extended_indexes = []
        if table["type"] == SHT_SYMTAB:
            extended = [row for row in self.sections
                        if row["type"] == SHT_SYMTAB_SHNDX and row["link"] == symtab_index]
            require(len(extended) <= 1, "ELF: duplicate extended symbol-index tables")
            if extended:
                row = extended[0]
                require(row["entsize"] in (0, 4) and row["size"] == table["size"] // SYMBOL.size * 4,
                        "ELF: malformed extended symbol-index table")
                raw = self.section_data(row)
                extended_indexes = [struct.unpack_from("<I", raw, pos)[0]
                                    for pos in range(0, len(raw), 4)]
        output = []
        table_data = self.section_data(table)
        for index in range(table["size"] // SYMBOL.size):
            name_offset, info, other, shndx, value, size = SYMBOL.unpack_from(
                table_data, index * SYMBOL.size
            )
            extended_index = shndx == SHN_XINDEX
            if extended_index:
                require(table["type"] == SHT_SYMTAB and extended_indexes,
                        "ELF: missing extended symbol-index table")
                shndx = extended_indexes[index]
            section_index = (
                shndx if 0 < shndx < len(self.sections)
                and (extended_index or shndx < 0xFF00) else None
            )
            section_name = self.sections[section_index]["name"] if section_index is not None else None
            output.append({
                "index": index,
                "symtab_index": symtab_index,
                "name": cstring(string_data, name_offset, f"ELF symbol {index}"),
                "info": info,
                "other": other,
                "shndx": shndx,
                "section_index": section_index,
                "section_name": section_name,
                "value": value,
                "size": size,
            })
        self._symbol_cache[symtab_index] = output
        return output

    def relocations_for_section(self, section_index):
        output = []
        for row in self.sections:
            if row["type"] != SHT_RELA or row["info"] != section_index:
                continue
            require(row["entsize"] == RELA.size and row["size"] % RELA.size == 0,
                    "ELF: malformed RELA section")
            symbols = self.symbols(row["link"])
            data = self.section_data(row)
            for position in range(0, len(data), RELA.size):
                offset, info, addend = RELA.unpack_from(data, position)
                symbol_index = info >> 32
                require(symbol_index < len(symbols), "ELF: RELA symbol index out of range")
                symbol = symbols[symbol_index]
                output.append({
                    "offset": offset,
                    "kind": info & 0xFFFFFFFF,
                    "addend": addend,
                    "target_symbol": symbol["name"],
                    "target_section": symbol["section_name"],
                    "symbol_index": symbol_index,
                })
        return sorted(output, key=lambda row: row["offset"])

    def dynamic_relocations(self):
        if self._dynamic_relocations is not None:
            return self._dynamic_relocations
        row = self.section_named(".rela.dyn")
        require(row["type"] == SHT_RELA and row["entsize"] == RELA.size
                and row["size"] % RELA.size == 0, "ELF: malformed .rela.dyn")
        symbols = self.symbols(row["link"])
        output = {}
        data = self.section_data(row)
        for position in range(0, len(data), RELA.size):
            address, info, addend = RELA.unpack_from(data, position)
            require(address not in output, f"ELF: duplicate dynamic relocation at {address:#x}")
            symbol_index = info >> 32
            require(symbol_index < len(symbols), "ELF: dynamic symbol index out of range")
            output[address] = {
                "kind": info & 0xFFFFFFFF,
                "addend": addend,
                "symbol": symbols[symbol_index]["name"],
            }
        self._dynamic_relocations = output
        return output


def function_from_symbol(elf, symbol):
    section_index = symbol["section_index"]
    require(section_index is not None, f"source symbol {symbol['name']}: undefined section")
    section = elf.sections[section_index]
    require(symbol["value"] == 0, "source function: expected a dedicated zero-based section")
    require(symbol["size"] <= section["size"], "source function: symbol exceeds section")
    body = checked_slice(elf.section_data(section), symbol["value"], symbol["size"],
                         "source function body")
    relocation_symbols = []
    for relocation in elf.relocations_for_section(section_index):
        require(relocation["offset"] + 4 <= len(body), "source function: relocation outside body")
        relocation_symbols.append(relocation)
    relocations = [
        {"offset": row["offset"], "width": 4, "kind": row["kind"], "addend": row["addend"]}
        for row in relocation_symbols
    ]
    return {
        "source_symbol": symbol["name"],
        "body": body,
        "body_sha256": sha256(body),
        "relocations": relocations,
        "relocation_symbols": relocation_symbols,
    }


def select_source_variant(elf, spec, kind):
    needle = spec["type"]
    if kind == "wrapper":
        expected_length = 66
        expected_symbol = spec["wrapper_source_symbol"]
    else:
        expected_length = spec["payload_length"]
        expected_symbol = spec["payload_source_symbol"]
    variants = []
    for table in elf.sections:
        if table["type"] != SHT_SYMTAB:
            continue
        for symbol in elf.symbols(table["index"]):
            name = symbol["name"]
            if "drop_in_place" not in name or needle not in name or symbol["size"] != expected_length:
                continue
            if kind == "wrapper" and "6Result" not in name:
                continue
            if kind == "payload" and "13drop_in_placeNtNt" not in name:
                continue
            variants.append(function_from_symbol(elf, symbol))
    require(variants, f"{spec['harness']} {kind}: no source function candidates")
    groups = {}
    for row in variants:
        key = (row["body"], json.dumps(row["relocations"], sort_keys=True))
        groups.setdefault(key, []).append(row)
    require(len(groups) == 1, f"{spec['harness']} {kind}: disagreeing source candidates")
    candidates = next(iter(groups.values()))
    selected = copy.deepcopy(min(candidates, key=lambda row: (
        ".llvm." in row["source_symbol"], len(row["source_symbol"]), row["source_symbol"]
    )))
    require(selected["source_symbol"] == expected_symbol,
            f"{spec['harness']} {kind}: unexpected selected source symbol")
    # The original compiler scan counted duplicates across its full target
    # directory. Only the selected object is retained here, so require one
    # local variant and preserve (rather than re-observe) the original count.
    require(len(candidates) == 1,
            f"{spec['harness']} {kind}: retained object has duplicate variants")
    original_duplicate_counts = {
        ("bridge", "wrapper"): 1,
        ("bridge", "payload"): 1,
        ("hyperevm", "wrapper"): 1,
        ("hyperevm", "payload"): 2,
    }
    selected["source_duplicate_sections"] = original_duplicate_counts[(spec["harness"], kind)]
    return selected


def validate_relocations(relocations, body_length, expected=None):
    require(isinstance(relocations, list), "relocations: not a list")
    masks = set()
    previous = -1
    required_keys = {"offset", "width", "kind", "addend"}
    for row in relocations:
        require(isinstance(row, dict) and set(row) == required_keys, "relocations: malformed record")
        require(all(type(row[key]) is int for key in required_keys), "relocations: non-integer field")
        require(row["width"] == 4 and row["kind"] in (2, 4, 9), "relocations: unsupported field")
        require(row["offset"] >= 0 and row["offset"] + 4 <= body_length,
                "relocations: field outside body")
        require(row["offset"] > previous, "relocations: unsorted or duplicate fields")
        previous = row["offset"]
        field = set(range(row["offset"], row["offset"] + 4))
        require(not masks & field, "relocations: overlapping fields")
        masks.update(field)
    normalized = copy.deepcopy(relocations)
    if expected is not None:
        require(normalized == expected, "relocations: definitions differ from expected fields")
    return masks


def compare_bytes(source, target, relocations):
    require(len(source) == len(target), "comparison: source/target lengths differ")
    masks = validate_relocations(relocations, len(source))
    raw_differences = [index for index, (left, right) in enumerate(zip(source, target)) if left != right]
    outside_differences = [index for index in raw_differences if index not in masks]
    return {
        "bytes": len(source),
        "raw_equal_bytes": len(source) - len(raw_differences),
        "relocation_bytes": len(masks),
        "non_relocation_bytes": len(source) - len(masks),
        "equal_non_relocation_bytes": len(source) - len(masks) - len(outside_differences),
        "raw_equal": not raw_differences,
        "relocation_qualified": not outside_differences,
        "raw_difference_offsets": raw_differences,
        "non_relocation_difference_offsets": outside_differences,
    }


def signed_i32(data, offset):
    checked_slice(data, offset, 4, "signed 32-bit field")
    return struct.unpack_from("<i", data, offset)[0]


def decode_switch(table_raw, table_address):
    require(len(table_raw) == 28, "switch table: expected seven 32-bit entries")
    entries = [signed_i32(table_raw, index * 4) for index in range(7)]
    destinations = [table_address + entry for entry in entries]
    return {"entries": entries, "destinations": destinations}


def check_switch(spec, table_address, table_section, decoded):
    require(table_address == spec["switch_table"], "switch table: redirected address")
    require(table_section == ".rodata", "switch table: wrong target section")
    require(decoded["entries"] == spec["switch_entries"], "switch table: entries differ")
    local = [destination - spec["wrapper_start"] for destination in decoded["destinations"]]
    require(local == EXPECTED_SWITCH_OFFSETS, "switch table: destinations differ")
    require(all(spec["wrapper_start"] <= destination < spec["wrapper_start"] + 66
                for destination in decoded["destinations"]), "switch table: destination outside wrapper")
    return local


def decode_got(slot, raw, slot_section, relocation):
    require(len(raw) == 8, "GOT: expected an eight-byte slot")
    raw_qword = struct.unpack("<Q", raw)[0]
    result = {
        "slot": slot,
        "slot_section": slot_section,
        "raw_qword": raw_qword,
        "relocation": copy.deepcopy(relocation),
        "destination": None,
    }
    if relocation is not None:
        if relocation["kind"] == 8:
            result["destination"] = relocation["addend"]
        elif raw_qword:
            result["destination"] = raw_qword
    else:
        result["destination"] = raw_qword
    return result


def check_got(got):
    require(got["slot"] == 0x64DF4A0 and got["slot_section"] == ".got", "GOT: redirected slot")
    require(got["raw_qword"] == 0, "GOT: raw slot is not zero")
    require(got["relocation"] == {"kind": 8, "addend": 0x635DE30, "symbol": ""},
            "GOT: missing or incorrect RELATIVE relocation")
    require(got["destination"] == 0x635DE30, "GOT: wrong resolved destination")


def resolve_wrapper(elf, spec, wrapper=None):
    start = spec["wrapper_start"]
    if wrapper is None:
        wrapper, section = elf.read_va(start, 66)
        require(section == ".text", "wrapper: wrong target section")
    require(len(wrapper) == 66, "wrapper: expected 66 bytes")
    payload = start + 9 + signed_i32(wrapper, 5)
    table = start + 26 + signed_i32(wrapper, 22)
    io_destination = start + 44 + signed_i32(wrapper, 40)
    got_slot = start + 65 + signed_i32(wrapper, 61)
    table_raw, table_section = elf.read_va(table, 28)
    decoded = decode_switch(table_raw, table)
    local = check_switch(spec, table, table_section, decoded)
    _, io_section = elf.read_va(io_destination, 1)
    require(io_section == ".text", "IO destructor: destination outside .text")
    got_raw, got_section = elf.read_va(got_slot, 8)
    got = decode_got(got_slot, got_raw, got_section, elf.dynamic_relocations().get(got_slot))
    check_got(got)
    elf.read_va(got["destination"], 1)
    resolved = {
        "payload_destructor": payload,
        "switch_table": table,
        "switch_table_section": table_section,
        "switch_entries_i32": decoded["entries"],
        "switch_destinations": decoded["destinations"],
        "switch_destination_local_offsets": local,
        "io_call_destination": io_destination,
        "got": got,
    }
    check_resolved(spec, resolved)
    return resolved


def check_resolved(spec, resolved):
    require(resolved["payload_destructor"] == spec["payload_start"],
            "wrapper: payload displacement resolves elsewhere")
    require(resolved["io_call_destination"] == 0x189E140,
            "wrapper: IO displacement resolves elsewhere")
    require(resolved["switch_destination_local_offsets"] == EXPECTED_SWITCH_OFFSETS,
            "wrapper: wrong switch destinations")
    check_got(resolved["got"])


def verify_target_wrapper(elf, spec, wrapper=None):
    if wrapper is None:
        wrapper, section = elf.read_va(spec["wrapper_start"], 66)
    else:
        section = elf.read_va(spec["wrapper_start"], 1)[1]
    authenticate_digest(wrapper, spec["wrapper_target_sha256"], f"{spec['type']} target wrapper")
    require(section == ".text" and len(wrapper) == 66 and wrapper[2] == 2,
            "wrapper: target length, section, or tag immediate differs")
    resolved = resolve_wrapper(elf, spec, wrapper)
    check_resolved(spec, resolved)
    return wrapper, resolved


def format_resolved(resolved):
    return {
        "payload_destructor": hex(resolved["payload_destructor"]),
        "switch_table": hex(resolved["switch_table"]),
        "switch_table_section": resolved["switch_table_section"],
        "switch_entries_i32": resolved["switch_entries_i32"],
        "switch_destinations": [hex(value) for value in resolved["switch_destinations"]],
        "switch_destination_local_offsets": resolved["switch_destination_local_offsets"],
        "io_call_destination": hex(resolved["io_call_destination"]),
        "got": {
            "slot": hex(resolved["got"]["slot"]),
            "slot_section": resolved["got"]["slot_section"],
            "raw_qword": hex(resolved["got"]["raw_qword"]),
            "relocation": copy.deepcopy(resolved["got"]["relocation"]),
            "destination": hex(resolved["got"]["destination"]),
        },
    }


def normalize_relocations(relocations):
    return [
        {
            "offset": row["offset"],
            "width": 4,
            "kind": row.get("kind", row.get("type")),
            "addend": row["addend"],
        }
        for row in relocations
    ]


def check_archive_record(record, spec, source_body, target_body, source_relocations):
    require(record["start"] == spec["payload_start"]
            and record["end"] == spec["payload_start"] + spec["payload_length"],
            "archive: payload extent differs")
    require(record["symbol"] == spec["census_symbol"], "archive: payload symbol differs")
    require(record["offset"] == spec["census_source_offset"], "archive: source offset differs")
    require(record["component"] == "foundation" and record["dependency"] == "rust-core",
            "archive: payload attribution differs")
    source_matches = record["body_sha256"] == spec["payload_source_sha256"] == sha256(source_body)
    target_matches = record["target_body_sha256"] == spec["payload_target_sha256"] == sha256(target_body)
    relocations = normalize_relocations(record["relocations"])
    relocations_match = relocations == source_relocations
    validate_relocations(relocations, len(source_body), source_relocations)
    require(source_matches and target_matches and relocations_match,
            "archive: source, target, or relocation authentication failed")
    require(record["raw_equal_bytes"] == sum(left == right for left, right in zip(source_body, target_body)),
            "archive: raw equal-byte count differs")
    return {
        "census": spec["census"],
        "window_index": spec["census_index"],
        "source_digest_matches": source_matches,
        "target_digest_matches": target_matches,
        "relocations_match": relocations_match,
        "symbol": record["symbol"],
        "source_offset": record["offset"],
    }


def load_all_windows(root, registry=None):
    root = Path(root)
    if registry is None:
        registry = load_json(root / "research/byte-windows.json")
    windows = copy.deepcopy(registry["windows"])
    shards = sorted((root / "research/byte-windows").glob("*.json"))
    require(shards, "registry: no shards found")
    for path in shards:
        shard = load_json(path)
        require(isinstance(shard.get("windows"), list), f"registry shard {path.name}: missing windows")
        windows.extend(copy.deepcopy(shard["windows"]))
    return windows


def check_window_uniqueness(windows):
    for spec in CASE_SPECS:
        for role, identifier, start, length in (
            ("wrapper", spec["wrapper_id"], spec["wrapper_start"], 66),
            ("payload", spec["payload_id"], spec["payload_start"], spec["payload_length"]),
        ):
            matches = [row for row in windows if row.get("id") == identifier]
            require(len(matches) == 1, f"registry: {identifier} occurs {len(matches)} times")
            row, = as_registered([matches[0]], Path(PACKET_REL).name)
            require(row.get("start") == start and row.get("end") == start + length,
                    f"registry: {identifier} has wrong extent")
            extent_matches = [item for item in windows
                              if item.get("start") == start and item.get("end") == start + length]
            require(len(extent_matches) == 1, f"registry: duplicate {role} target extent {start:#x}")
            if role == "wrapper":
                case_index = CASE_SPECS.index(spec)
                require(row.get("component") == "foundation" and row.get("dependency") == "rust-core",
                        f"registry: {identifier} attribution changed")
                require(row.get("source") == {
                    "path": PACKET_REL + "/bodies.bin",
                    "encoding": "binary",
                    "offset": 0,
                    "length": 66,
                    "body_sha256": WRAPPER_SOURCE_SHA256,
                }, f"registry: {identifier} source provenance differs")
                require(row.get("evidence") == PACKET_REL + "/comparison.json",
                        f"registry: {identifier} evidence differs")
                require(row.get("relocations") == {
                    "path": PACKET_REL + "/comparison.json",
                    "pointer": ["cases", case_index, "wrapper", "relocations"],
                }, f"registry: {identifier} relocation pointer differs")
                require(isinstance(row.get("prior_candidate"), dict),
                        f"registry: {identifier} prior candidate was removed")


def check_evidence_pins(root, registry=None):
    root = Path(root)
    if registry is None:
        registry = load_json(root / "research/byte-windows.json")
    require(registry["targets"]["node115"] == {"path": TARGET_REL, "sha256": TARGET_SHA256},
            "registry: node #115 identity differs")
    relatives = [PACKET_REL + "/bodies.bin", PACKET_REL + "/comparison.json"]
    for spec in CASE_SPECS:
        relatives.extend((spec["census"], spec["census_bodies"]))
    for relative in relatives:
        expected = registry["evidence_sha256"].get(relative)
        require(expected is not None, f"registry: missing evidence pin for {relative}")
        authenticate_file(root / relative, expected, relative)
    return registry


def manifest_entries(packet):
    packet = Path(packet)
    return sorted(
        path.relative_to(packet).as_posix()
        for path in packet.rglob("*")
        if path.is_file() and path.name != "MANIFEST.sha256" and "__pycache__" not in path.parts
    )


def verify_manifest(packet, manifest_text=None):
    packet = Path(packet)
    path = packet / "MANIFEST.sha256"
    if manifest_text is None:
        manifest_text = path.read_text(encoding="utf-8")
    parsed = {}
    for line in manifest_text.splitlines():
        match = re.fullmatch(r"([0-9a-f]{64})  (.+)", line)
        require(match, "manifest: malformed line")
        digest, relative = match.groups()
        pure = PurePosixPath(relative)
        require(not pure.is_absolute() and ".." not in pure.parts and relative not in parsed,
                "manifest: unsafe or duplicate path")
        parsed[relative] = digest
    require(sorted(parsed) == manifest_entries(packet), "manifest: packet file set differs")
    for relative, expected in parsed.items():
        authenticate_file(packet / relative, expected, f"manifest {relative}")
    return parsed


def write_manifest(packet):
    packet = Path(packet)
    lines = [f"{sha256((packet / relative).read_bytes())}  {relative}"
             for relative in manifest_entries(packet)]
    (packet / "MANIFEST.sha256").write_text("\n".join(lines) + "\n", encoding="utf-8")


def first_difference(left, right, path="$"):
    if type(left) is not type(right):
        return path, left, right
    if isinstance(left, dict):
        if set(left) != set(right):
            return path + " keys", sorted(left), sorted(right)
        for key in left:
            difference = first_difference(left[key], right[key], f"{path}.{key}")
            if difference is not None:
                return difference
        return None
    if isinstance(left, list):
        if len(left) != len(right):
            return path + " length", len(left), len(right)
        for index, (left_item, right_item) in enumerate(zip(left, right)):
            difference = first_difference(left_item, right_item, f"{path}[{index}]")
            if difference is not None:
                return difference
        return None
    return None if left == right else (path, left, right)


def cross_check_original(original, replay):
    projection = copy.deepcopy(replay)
    require(projection.pop("replay_method") == REPLAY_METHOD, "original: replay method differs")
    require(projection.pop("fresh_rebuild_performed") is False, "original: fresh rebuild state differs")
    for case in projection["cases"]:
        for relocation in case["wrapper"]["relocation_symbols"]:
            relocation.pop("target_section", None)
    difference = first_difference(projection, original)
    require(difference is None, f"original comparison does not match independent replay: {difference!r}")
    serialized = json.dumps(original, sort_keys=True)
    require("/Users/" not in serialized and "drop-glue-attribution." not in serialized,
            "original comparison contains non-portable paths")
    require(original["method"] == ORIGINAL_METHOD, "original compiler provenance differs")


def build_replay(root=ROOT, *, write=False, check_saved=False, check_manifest=False):
    root = Path(root).resolve()
    packet = root / PACKET_REL
    target_path = root / TARGET_REL
    target_data = target_path.read_bytes()
    authenticate_digest(target_data, TARGET_SHA256, TARGET_REL)
    target = Elf(target_data)
    registry = check_evidence_pins(root) if not write else load_json(root / "research/byte-windows.json")
    require(registry["targets"]["node115"] == {"path": TARGET_REL, "sha256": TARGET_SHA256},
            "registry: node #115 identity differs")
    check_window_uniqueness(load_all_windows(root, registry))

    extracted = {}
    shared_wrapper = None
    for spec in CASE_SPECS:
        retained_relative = f"{PACKET_REL}/retained/{spec['harness']}.rcgu.o"
        object_data = (root / retained_relative).read_bytes()
        authenticate_digest(object_data, spec["object_sha256"], retained_relative)
        object_elf = Elf(object_data)
        wrapper = select_source_variant(object_elf, spec, "wrapper")
        payload = select_source_variant(object_elf, spec, "payload")
        authenticate_digest(wrapper["body"], WRAPPER_SOURCE_SHA256,
                            f"{spec['type']} source wrapper")
        authenticate_digest(payload["body"], spec["payload_source_sha256"],
                            f"{spec['type']} source payload")
        validate_relocations(wrapper["relocations"], 66, WRAPPER_RELOCATIONS)
        validate_relocations(payload["relocations"], spec["payload_length"])
        if shared_wrapper is None:
            shared_wrapper = wrapper["body"]
        else:
            require(wrapper["body"] == shared_wrapper, "source wrappers do not share one body")
        extracted[spec["harness"]] = (wrapper, payload)
    if write:
        (packet / "bodies.bin").write_bytes(shared_wrapper)
    registry = check_evidence_pins(root, registry)

    output = {
        "target": TARGET_REL,
        "target_sha256": TARGET_SHA256,
        "method": ORIGINAL_METHOD,
        "replay_method": REPLAY_METHOD,
        "fresh_rebuild_performed": False,
        "wrapper_masks": copy.deepcopy(WRAPPER_MASKS),
        "cases": [],
    }
    for case_index, spec in enumerate(CASE_SPECS):
        wrapper, payload = extracted[spec["harness"]]
        target_wrapper, resolved = verify_target_wrapper(target, spec)
        target_payload, payload_section = target.read_va(spec["payload_start"], spec["payload_length"])
        require(payload_section == ".text", "payload: wrong target section")
        authenticate_digest(target_payload, spec["payload_target_sha256"],
                            f"{spec['type']} target payload")
        wrapper_comparison = compare_bytes(wrapper["body"], target_wrapper, wrapper["relocations"])
        payload_comparison = compare_bytes(payload["body"], target_payload, payload["relocations"])
        require(wrapper_comparison["relocation_qualified"] and payload_comparison["relocation_qualified"],
                f"{spec['type']}: non-relocation bytes differ")

        archive = load_json(root / spec["census"])
        require(archive["target_sha256"] == TARGET_SHA256, "archive: wrong target identity")
        require(0 <= spec["census_index"] < len(archive["windows"]), "archive: window index out of range")
        record = archive["windows"][spec["census_index"]]
        archive_verification = check_archive_record(
            record, spec, payload["body"], target_payload, payload["relocations"]
        )
        archive_bodies = (root / spec["census_bodies"]).read_bytes()
        archived_source = checked_slice(
            archive_bodies, record["offset"], spec["payload_length"], "archived payload body"
        )
        require(archived_source == payload["body"], "archive: pinned source body differs")

        relocation_symbols = []
        for row in wrapper["relocation_symbols"]:
            item = {key: row[key] for key in ("offset", "kind", "addend", "target_symbol", "target_section")}
            relocation_symbols.append(item)
        require([row["target_symbol"] for row in relocation_symbols[:2]] == ["", ""],
                "wrapper: first two relocations are not section symbols")
        require(all(row["target_section"] for row in relocation_symbols[:2]),
                "wrapper: source section-symbol destinations were not resolved")
        require(relocation_symbols[2]["target_symbol"] == spec["io_source_symbol"],
                "wrapper: unexpected IO destructor source symbol")
        require(relocation_symbols[3]["target_symbol"] == "_rjem_sdallocx",
                "wrapper: unexpected allocator source symbol")

        accepted = all((wrapper_comparison["relocation_qualified"],
                        payload_comparison["relocation_qualified"],
                        archive_verification["source_digest_matches"],
                        archive_verification["target_digest_matches"],
                        archive_verification["relocations_match"]))
        output["cases"].append({
            "harness": spec["harness"],
            "type": spec["type"],
            "accepted": accepted,
            "wrapper": {
                "target_start": hex(spec["wrapper_start"]),
                "target_end": hex(spec["wrapper_start"] + 66),
                "target_section": ".text",
                "target_body_sha256": sha256(target_wrapper),
                "source_body_sha256": wrapper["body_sha256"],
                "source_symbol": wrapper["source_symbol"],
                "source_object": f"retained/{spec['harness']}.rcgu.o",
                "source_duplicate_sections": wrapper["source_duplicate_sections"],
                "relocations": copy.deepcopy(wrapper["relocations"]),
                "relocation_symbols": relocation_symbols,
                "comparison": wrapper_comparison,
                "structure": {
                    "length": True,
                    "immediate_offset_2_equals_2": True,
                    "exact_relocation_fields": True,
                    "payload_destructor_resolves_to_expected": True,
                    "seven_switch_destinations": True,
                    "io_destination_file_mapped": True,
                    "got_slot_file_mapped": True,
                },
                "resolved": format_resolved(resolved),
            },
            "payload": {
                "target_start": hex(spec["payload_start"]),
                "target_end": hex(spec["payload_start"] + spec["payload_length"]),
                "target_section": payload_section,
                "target_body_sha256": sha256(target_payload),
                "source_body_sha256": payload["body_sha256"],
                "source_symbol": payload["source_symbol"],
                "source_object": f"retained/{spec['harness']}.rcgu.o",
                "source_duplicate_sections": payload["source_duplicate_sections"],
                "relocations": copy.deepcopy(payload["relocations"]),
                "comparison": payload_comparison,
                "archive_verification": archive_verification,
            },
        })
    output["accepted_count"] = sum(case["accepted"] for case in output["cases"])
    require(output["accepted_count"] == 2, "replay: not both cases accepted")
    output["prior_unsolved_tag2_payloads"] = 16
    output["remaining_unsolved_tag2_payloads"] = 14

    cross_check_original(load_json(packet / "comparison.json"), output)
    if not write:
        require((packet / "bodies.bin").read_bytes() == shared_wrapper,
                "bodies.bin differs from retained source wrapper")
    if write:
        write_json(packet / "replay.json", output)
    if check_saved:
        require((packet / "bodies.bin").read_bytes() == shared_wrapper,
                "bodies.bin differs from retained source wrapper")
        require(load_json(packet / "replay.json") == output,
                "replay.json is not the deterministic independent replay")
    if check_manifest:
        verify_manifest(packet)
    return output


def replay(root=ROOT):
    """Authenticate all pins and packet inputs, then return the deterministic replay."""
    return build_replay(root, check_saved=True, check_manifest=True)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--write", action="store_true",
                        help="regenerate bodies.bin and replay.json (packet inputs must already be pinned)")
    parser.add_argument("--write-manifest", action="store_true",
                        help="verify the replay, then regenerate MANIFEST.sha256")
    args = parser.parse_args()
    require(not (args.write and args.write_manifest), "choose only one write mode")
    if args.write_manifest:
        result = build_replay(check_saved=True, check_manifest=False)
        write_manifest(PACKET)
        verify_manifest(PACKET)
    else:
        result = build_replay(write=args.write, check_saved=not args.write,
                              check_manifest=not args.write)
    summary = {
        "target_sha256": result["target_sha256"],
        "accepted_count": result["accepted_count"],
        "remaining_unsolved_tag2_payloads": result["remaining_unsolved_tag2_payloads"],
        "cases": [
            {
                "type": case["type"],
                "wrapper": case["wrapper"]["comparison"],
                "payload": case["payload"]["comparison"],
                "resolved": case["wrapper"]["resolved"],
            }
            for case in result["cases"]
        ],
    }
    print(json.dumps(summary, indent=2, sort_keys=True))


if __name__ == "__main__":
    main()
