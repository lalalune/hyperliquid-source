"""RE-005 #3912. Rebuild or replay the Order.t and Trigger call chains in node #115."""
import argparse
import json
from pathlib import Path
import re
import struct
import sys

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.path.insert(0, str(ROOT / "tools"))
sys.path.insert(0, str(HERE.parent / "RE-010-alt-action-serializers"))
from byte_progress import compare, digest, loads_evidence, require
from elf_index import sections
from fde_extents import eh_frame_records
from packet_files import replaced
from rebuild import read_object, short

SHA = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
NODE = ROOT / "artifacts/node/115/hl-node"
TIF = ["Alo", "Ioc", "Gtc", "FrontendMarket", "LiquidationMarket"]
NEW = {
    0x25120E0: "Serde buffered Order.t (OrderTypeWire, pointer error)",
    0x25125D0: "Serde buffered Order.t (OrderTypeWire, MessagePack error)",
    0x25B9E40: "Serde SerializeMap::serialize_entry for OrderTypeWire in compact JSON",
    0x2762A10: "Trigger::serialize for compact JSON over a borrowed byte vector",
    0x27634A0: "Trigger::serialize for pretty JSON over a borrowed byte vector",
}
VENDOR = {0x25120E0, 0x25125D0, 0x25B9E40, 0x2940140}
# (source VA, ET_REL field offset, destination VA, expected instruction)
LINKS = [
    (0x2893090, 554, 0x25120E0, 0xE8),
    (0x28926D0, 713, 0x25125D0, 0xE8),
    (0x25120E0, 234, 0x2762B80, 0xE8),
    (0x25125D0, 237, 0x27631C0, 0xE8),
    (0x25B9E40, 616, 0x2762A10, 0xE8),
    (0x2893510, 677, 0x2940140, 0xE8),
    (0x2940140, 61, 0x25DB0D0, 0xE9),
    (0x25DB0D0, 69, 0x2278880, 0xE8),
    (0x25DB0D0, 134, 0x25DA920, 0xE8),
    (0x25DB0D0, 188, 0x227BBB0, 0xE8),
    (0x227BBB0, 75, 0x2763760, 0xE8),
]
# Operand destinations are observations from the pinned ELF. Do not fill source bytes.
DEST = {
    0x25120E0: [0x64DF480, 0x6433D50, 0x5F2648, 0x5F14A3, 0x5F17FB, 0x5F17FE,
                0x5F14F1, 0x2762B80, 0x64DF480, 0x5F17FE, 0x5F14F6, 0x64E5F98,
                0x64DF490, 0x64DF498, 0x25F9E80, 0x64DF4C0, 0x25F9E80, 0x63F0A50, 0x64DF4C0],
    0x2763760: [0x41C57F0, 0x25E7670, 0x25E7940, 0x459100, 0x25E8750, 0x25EAB50,
                0x5F7007, 0x25E8750, 0x25E8750, 0x45A054, 0x25E8750, 0x5ED23B,
                0x25E8750, 0x5ED239, 0x25E8750, 0x231DC90, 0x64DF4A0, 0x231E050,
                0x64DF4A0, 0x63F0A50],
    0x25DB0D0: [0x5F17FE, 0x5F14F1, 0x2278880, 0x5F14A3, 0x25E8750, 0x25DA920,
                0x5F17FE, 0x5F14F6, 0x227BBB0],
    0x2940140: [0x5FE98E, 0x25E8750, 0x25DB0D0],
    0x227BBB0: [0x25E7670, 0x25E8750, 0x2763760],
    0x2278880: [0x25E7670, 0x25E8750, 0x25E7670, 0x25E7940],
}
DEST[0x25125D0] = [0x27631C0 if a == 0x2762B80 else a for a in DEST[0x25120E0]]
SLOTS = {
    0x64DF480: (0x6355830, "_rjem_malloc"),
    0x64DF490: (0x141E251, "handle_alloc_error"),
    0x64DF498: (0x141E264, "handle_error"),
    0x64DF4A0: (0x635DE30, "_rjem_sdallocx"),
    0x64DF4C0: (0x1680CAB, "panic_in_cleanup"),
    0x64DF508: ("memcpy", "memcpy"),
    0x64DF520: (0x1681DA0, "panic_const_add_overflow"),
    0x64DF6B0: (0x141E280, "capacity_overflow"),
    0x64DF730: (0x1680E60, "panicking5panic"),
    0x64DF848: (0x1681E40, "panic_const_sub_overflow"),
    0x64E0B08: (0x5C54800, "Error6syntax"),
    0x64E5F98: (0x43BC0C0, "8grow_one"),
}
ROLES = {
    0x41C57F0: "7decimal", 0x25E8750: "9write_str", 0x25E8BF0: "9write_str",
    0x25E7670: "write_map_len", 0x25E7940: "write_array_len", 0x25EAB50: "to_u8",
    0x231DC90: "finish_grow", 0x231E050: "do_reserve_and_handle",
    0x25F9E80: "content..Content", 0x25BF330: "format_escaped_str_contents",
    0x2317660: "extend_from_slice", 0x26077C0: "13serialize_key",
    0x2402170: "..Tpsl$GT$9serialize", 0x2402020: "..Tpsl$", 0x2401F40: "..Tpsl$GT$9serialize",
    0x63F0A50: "_Unwind_Resume", 0x25DA920: "..Tif$GT$9serialize",
    0x227BBB0: "serialize_newtype_variant", 0x2278880: "serialize_struct_variant",
}
for va in (0x2762B80, 0x27631C0, 0x2763760, 0x2762A10, 0x27634A0, 0x2762E40):
    ROLES[va] = "..Trigger$GT$9serialize"
for va in (0x259EF80, 0x25A4A60, 0x25947D0, 0x25A2440, 0x25A0750, 0x25B9E40):
    ROLES[va] = "SerializeMap15serialize_entry"


def resolve(start, code, offset):
    return start + offset + 4 + struct.unpack_from("<i", code, offset)[0]


class Target:
    def __init__(self):
        self.blocked = []
        self.data = NODE.read_bytes()
        require(digest(self.data) == SHA, "wrong node #115")
        secs = sections(self.data)
        self.files = [s for s in secs if s["address"] and s["type"] != 8]
        self.byname = {s["name"]: s for s in secs}
        self.fdes = {}
        for row in eh_frame_records(self.data, secs)[1]:
            va = row["start"]
            self.fdes[va] = row if va not in self.fdes else None
        syms = self.section(".dynsym")
        strings = self.section(".dynstr")
        self.dynamic = {}
        for part in (".rela.dyn", ".rela.plt"):
            for va, info, value in struct.iter_unpack("<QQq", self.section(part)):
                kind = info & 0xFFFFFFFF
                if kind in (6, 7):
                    off = struct.unpack_from("<I", syms, (info >> 32) * 24)[0]
                    value = strings[off:strings.index(0, off)].decode()
                elif kind != 8:
                    continue
                self.dynamic[va] = (kind, value)
        require(self.at(0x63F0A50, 2) == b"\xff\x25" and
                resolve(0x63F0A50, self.at(0x63F0A50, 6), 2) == 0x64EE178 and
                self.dynamic[0x64EE178] == (7, "_Unwind_Resume"), "unwind PLT")

    def section(self, name):
        require(not self.blocked or name == ".rodata", "bulk target read during prediction")
        sec = self.byname[name]
        return self.data[sec["offset"]:sec["offset"] + sec["size"]]

    def at(self, va, count):
        require(all(va+count <= a or va >= z for a, z in self.blocked), "held-out .text access")
        for sec in self.files:
            delta = va - sec["address"]
            if 0 <= delta and delta + count <= sec["size"]:
                start = sec["offset"] + delta
                return self.data[start:start + count]
        raise ValueError(f"unmapped data at {va:#x}")

    def body(self, va):
        fde = self.fdes[va]
        text = self.byname[".text"]
        require(fde is not None and text["address"] <= va < fde["end"]
                <= text["address"] + text["size"], "complete .text FDE")
        return self.at(va, fde["end"] - va)

    def registration_data(self):
        items = []
        lengths = struct.unpack("<5Q", self.at(0x5F2648, 40))
        for i, (label, size) in enumerate(zip(TIF, lengths, strict=True)):
            slot = 0x6433D50 + 8*i
            kind, dest = self.dynamic[slot]
            require(kind == 8 and self.at(dest, size) == label.encode(), "Tif pointer/length")
            items.append(dict(slot=slot, pointer=dest, length=size, label=label))
        return items



def object_name(text):
    # Non-semantic symbol suffixes vary across checkout roots. Resolve full
    # names before shortening any label retained in the comparison report.
    return short(text)


class Objects:
    def __init__(self, directory):
        self.fs, self.shared = {}, {}
        for path in sorted(directory.glob("probe.*.rcgu.o")):
            funcs, shared = read_object(path)
            for name, code, refs in funcs:
                if name in self.fs and (self.fs[name] is None or self.fs[name][1] != code):
                    # Disambiguate by object before using local STB_LOCAL symbols.
                    self.fs[name] = None
                    continue
                self.fs[name] = (path, code, refs)
            for name, value in shared.items():
                self.shared[name] = path, value
        require(bool(self.fs), f"missing build in {directory}")

    def find(self, role, size):
        matches = [name for name, row in self.fs.items()
                   if row and role in name and len(row[1]) == size]
        require(len(matches) == 1, f"expected one {role} size {size}, got {len(matches)}")
        return matches[0]

    def child(self, name, offset):
        fields = self.fs[name][2]
        (sym,) = [v for m, (k, v) in fields if k == "symbol" and m["offset"] == offset
                  and m["kind"] == 4 and m["addend"] == -4]
        require(self.fs.get(sym) is not None, f"unresolved full PLT32 symbol at {offset}")
        return sym


def as_section(obj, sym):
    return obj.get_section(sym["st_shndx"])


def one_symbol(obj, name):
    (symbol,) = obj.get_section_by_name(".symtab").get_symbol_by_name(name)
    return symbol


def read_pointer_data(obj, sym):
    """The only indirect data here are the Tif switch and panic Locations."""
    data = as_section(obj, sym)
    raw = data.data()
    require(sym["st_value"] == 0 and len(raw) in (24, 40), "unrecognized pointer record")
    syms = obj.get_section_by_name(".symtab")
    targets = []
    for rel in obj.get_section_by_name(".rela" + data.name).iter_relocations():
        off = rel["r_offset"]
        require(rel["r_info_type"] == 1 and off == len(targets) * 8
                and raw[off:off+8] == bytes(8), "R_X86_64_64 table field")
        ref = syms.get_symbol(rel["r_info_sym"])
        begin = ref["st_value"] + rel["r_addend"]
        payload = as_section(obj, ref).data()
        targets.append(payload[begin:begin + (ref["st_size"] or len(payload))])
    if len(raw) == 40:
        require(targets == [s.encode() for s in TIF], "compiler Tif pointer table")
        return dict(table=TIF, relocation_kind=1, offsets=list(range(0, 40, 8)))
    (path,) = targets
    size, line, column = struct.unpack("<QII", raw[8:])
    require(path[:size].endswith(b"/src/ser.rs"), "serde_json panic source")
    return dict(location=[line, column], suffix="/src/ser.rs", relocation_kind=1)


def frame(target, va, obj, fn):
    """Compare CFI opcodes and LSDA. Do not compare placement-dependent pointers."""
    tab = obj.get_section_by_name(".symtab")
    frames = obj.get_section_by_name(".eh_frame")
    rels = list(obj.get_section_by_name(".rela.eh_frame").iter_relocations())
    (pc,) = [r for r in rels if tab.get_symbol(r["r_info_sym"])["st_shndx"] == fn["st_shndx"]]
    require(pc["r_info_type"] == 2 and pc["r_addend"] == 0, "FDE PC32")
    offset = pc["r_offset"] - 8
    body = frames.data()
    source_len = struct.unpack_from("<I", body, offset)[0] + 4
    source = body[offset:offset + source_len]
    fde = target.fdes[va]
    size = struct.unpack("<I", target.at(fde["fde"], 4))[0] + 4
    raw = target.at(fde["fde"], size)
    require(source[12:17] == raw[12:17] and source[16] in (0, 4), "FDE range/augmentation")
    start = 17 + source[16]
    # The last record may have additional DW_CFA_nop alignment bytes.
    require(source[start:].rstrip(b"\0") == raw[start:].rstrip(b"\0"), "CFI program")
    table = obj.get_section_by_name(".gcc_except_table." + fn.name)
    lsda = b""
    if fde["lsda"] is not None:
        require(table is not None and source[16] == 4 and
                obj.get_section_by_name(".rela" + table.name) is None, "exception table")
        (binding,) = [r for r in rels if r["r_offset"] == offset + 17]
        require(binding["r_info_type"] == 2 and binding["r_addend"] == 0 and
                as_section(obj, tab.get_symbol(binding["r_info_sym"])).name == table.name,
                "FDE to exception table")
        lsda = table.data()
        require(target.at(fde["lsda"], len(lsda)) == lsda, f"LSDA at {va:#x}")
    else:
        require(table is None and source[16] == 0, "unexpected compiler LSDA")
    return dict(source_fde=source.hex(), target_fde=raw.hex(), lsda=lsda.hex())


def inspect_object(fs, name, target, va, qualified):
    from elftools.elf.elffile import ELFFile

    path, code, fields = fs.fs[name]
    with path.open("rb") as f:
        obj = ELFFile(f)
        fn = one_symbol(obj, name)
        text = as_section(obj, fn)
        require(obj.header["e_type"] == "ET_REL" and obj.header["e_machine"] == "EM_X86_64"
                and fn["st_info"]["type"] == "STT_FUNC" and fn["st_value"] == 0 and
                fn["st_size"] == len(code) == text["sh_size"] and text.data() == code,
                f"whole function {va:#x}")
        rels = obj.get_section_by_name(".rela" + text.name)
        syms = obj.get_section_by_name(".symtab")
        refs = []
        for (m, (tag, value)), r in zip(fields, rels.iter_relocations() if rels else [], strict=True):
            off = r["r_offset"]
            require(m == dict(offset=off, kind=r["r_info_type"], width=4, addend=r["r_addend"])
                    and code[off:off+4] == bytes(4) and m["addend"] == -4
                    and m["kind"] in (2, 4, 9), "unmodified ET_REL field")
            ref = syms.get_symbol(r["r_info_sym"])
            if tag == "symbol" and m["kind"] == 2:
                path2, (tag, value) = fs.shared[value]
                if tag == "data":
                    with path2.open("rb") as fh:
                        obj2 = ELFFile(fh)
                        desc = read_pointer_data(obj2, one_symbol(obj2, ref.name))
                else:
                    desc = {tag: value}
            elif tag == "data":
                desc = read_pointer_data(obj, ref)
            elif tag == "symbol":
                desc = dict(symbol=object_name(value))
            else:
                desc = {tag: value}
            refs.append(desc)
        unwind = frame(target, va, obj, fn) if qualified else None
    return refs, unwind


def provenance(target, dest, edge):
    """Check the referent separately from the masked comparison."""
    if "bytes" in edge:
        value = bytes.fromhex(edge["bytes"])
        require(value != b"" and target.at(dest, len(value)) == value, f"literal at {dest:#x}")
    elif "table" in edge:
        if dest == 0x6433D50:
            require(edge["table"] == [r["label"] for r in target.registration_data()], "Tif data")
        else:
            raise ValueError("unexpected data table")
    elif "location" in edge:
        kind, path = target.dynamic[dest]
        length, line, column = struct.unpack("<QII", target.at(dest+8, 16))
        require(kind == 8 and [line, column] == edge["location"] and
                target.at(path, length).endswith(edge["suffix"].encode()), f"Location {dest:#x}")
    elif "symbol" in edge:
        name = edge["symbol"]
        if dest in (0x64E13D8, 0x64E13E0):
            kind, data = target.dynamic[dest]
            if dest == 0x64E13D8:
                value = bytearray(256)
                value[:32] = b"u"*8 + b"btnufr" + b"u"*18
                value[34], value[92] = 34, 92
                suffix = "6ESCAPE"
            else:
                value, suffix = b"0123456789abcdef", "10HEX_DIGITS"
            require(kind == 8 and suffix in name and target.at(data, len(value)) == value,
                    "serde_json escape table")
        elif dest in SLOTS:
            address, expected = SLOTS[dest]
            require(expected in name and target.dynamic[dest] ==
                    (6 if isinstance(address, str) else 8, address), f"GOT at {dest:#x}")
        else:
            require(dest not in ROLES or ROLES[dest] in name, f"wrong role for {dest:#x}, {name}")
            if dest != 0x63F0A50:
                target.body(dest)
    else:
        raise ValueError(f"unknown referent at {dest:#x}")


def referent(target, va, dest, edge):
    if isinstance(edge.get("table", [None])[0], int):
        offsets = edge["table"]
        entries = struct.unpack(f"<{len(offsets)}i", target.at(dest, 4*len(offsets)))
        require([dest + delta - va for delta in entries] == offsets and len(offsets) >= 2
                and all(0 <= i < len(target.body(va)) for i in offsets), "jump table")
        return
    provenance(target, dest, edge)


# The sources of these PLT32 edges are compiler symbols, before demangling.
EXTRA = [
    (0x25120E0, 647, 0x25F9E80, 0xE8),
    (0x25B9E40, 103, 0x25BF330, 0xE8),
    (0x2762A10, 99, 0x259EF80, 0xE8),
    (0x2762A10, 164, 0x25A4A60, 0xE8),
    (0x2762A10, 241, 0x25947D0, 0xE8),
    (0x25947D0, 187, 0x2401F40, 0xE9),
    (0x27634A0, 127, 0x25A2440, 0xE8),
    (0x27634A0, 189, 0x25A0750, 0xE8),
    (0x27634A0, 264, 0x26077C0, 0xE8),
    (0x27634A0, 333, 0x2402170, 0xE8),
    (0x27634A0, 401, 0x2317660, 0xE8),
    (0x27634A0, 495, 0x231E050, 0xE8),
    (0x2762E40, 422, 0x2402020, 0xE8),
    (0x2763760, 66, 0x25E7670, 0xE8),
    (0x2763760, 86, 0x25E7940, 0xE8),
    (0x2763760, 175, 0x25EAB50, 0xE8),
]
# Additional incoming edges from outside these rebuilds. Validate at named
# instruction starts within independent, complete caller FDEs.
INCOMING = [
    (0x293AEA0, 0x293AEB4, 0x25B9E40, 0xE9),
    (0x293AD50, 0x293AD64, 0x2598F40, 0xE9),
    (0x2598F40, 0x2599105, 0x27634A0, 0xE8),
    (0x25DAD80, 0x25DAEC7, 0x2762E40, 0xE8),
]
FAILED = {
    ("ordinary", 0x2763760): [282, 283],
    ("direct", 0x2940140): [14, 15],
    ("forced", 0x25120E0): [136, 140],
    ("forced", 0x25125D0): [142, 146],
}
BUFFERED = {0x2893090: "..Order$GT$", 0x28926D0: "..Order$GT$"}
PROFILES = {
    "buffered": BUFFERED,
    "json": {0x25B9E40: "serialize_entry", 0x27634A0: "..Trigger$GT$"},
    "ordinary": {0x2893510: "..Order$GT$"},
    "direct": {0x2893510: "..Order$GT$"},
    "owned": {0x2762E40: "..Trigger$GT$"},
    "forced": BUFFERED,
}
HELD_OUT = set(NEW) | {0x2762E40, 0x2940140}


def extent(im, va):
    return im.fdes[va]["end"] - va


def inputs():
    manifest = "research/work-items/RE-010-i3912-action-serializers-rmp0814/harness/"
    paths = [HERE / f for f in ("build.sh", "json.rs", "order.rs")]
    paths += [ROOT / path for path in (
        manifest+"Cargo.toml", manifest+"Cargo.lock",
        "research/work-items/RE-005-i3912-trigger-writers/trigger.rs",
        "src/node115-alt-trading-action-serialize/src/types.rs",
        "src/node-runtime/vendor/rmp-serde-1.3.0/src/encode.rs",
        "src/node-runtime/vendor/serde_json-1.0.154/src/ser.rs")]
    return {str(f.relative_to(ROOT)): digest(f.read_bytes()) for f in paths}


def capture(im, build):
    """Collect source code and metadata. Never use held-out target .text here."""
    data = bytearray()
    records = []
    prior = {}
    for profile, roots in PROFILES.items():
        fs = Objects(build / profile)
        names = {va: fs.find(role, extent(im, va)) for va, role in roots.items()}
        if profile == "buffered":
            names[0x141E264] = fs.find("alloc7raw_vec12handle_error", 21)
        for parent, off, dest, op in LINKS + EXTRA:
            if parent in names:
                name = fs.child(names[parent], off)
                require(dest not in names or name == names[dest], "inconsistent child")
                require(fs.fs[names[parent]][1][off - 1] == op, "compiler call opcode")
                names[dest] = name
        for va, n in names.items():
            _, code, refs = fs.fs[n]
            control = (profile, va) in FAILED
            require(len(code) == extent(im, va), f"symbol vs FDE at {va:#x}")
            fields = [m for m, _ in refs]
            symbol = object_name(n)
            if not control and va in prior:
                require(prior[va] == (code, fields, symbol), "inconsistent common body")
                continue
            if not control:
                prior[va] = code, fields, symbol
            edges, unwind = inspect_object(fs, n, im, va, not control)
            for (m, (kind, val)), edge in zip(refs, edges, strict=True):
                if kind == "symbol" and m["kind"] in (4, 9) and fs.fs.get(val):
                    child = fs.fs[val][1]
                    edge.update(local_size=len(child), local_sha256=digest(child))
            records.append(dict(start=va, symbol=symbol, profile=profile, control=control,
                                source_offset=len(data), source_body_sha256=digest(code),
                                size=len(code), relocations=fields, edges=edges, unwind=unwind))
            data += code
    return records, bytes(data)


def code_of(record, data):
    i = record["source_offset"]
    raw = data[i:i + record["size"]]
    require(record["source_body_sha256"] == digest(raw), "compiler archive")
    return raw


def edges_of(record):
    return zip(record["relocations"], record["edges"], strict=True)


def historical(im):
    """Check existing independent compiler captures of decimal and RMP helpers."""
    p = HERE.parent / "RE-004-node115-wire-qty-decimal-string"
    d = loads_evidence((p / "windows.json").read_bytes())
    b = (p / "bodies.bin").read_bytes()
    row = d["windows"][0]
    decimal = row["start"]
    require(d["target"]["sha256"] == SHA and digest(b) == row["source"]["body_sha256"]
            and decimal == 0x41C57F0 and compare(b, im.body(decimal), d["relocations"][0])
            ["relocation_qualified"], "independent signed decimal")
    p = HERE.parent / "RE-002-node115-rmp-encode-link"
    d = loads_evidence((p / "linked-comparison.json").read_bytes())
    require(d["target_sha256"] == SHA, "RMP target")
    raw = (p / "linked-code.bin").read_bytes()
    rmp = {}
    for a in (0x25E7670, 0x25E7940, 0x25E8750, 0x25E8BF0):
        (r,) = [r for r in d["records"] if r["id"].endswith(f"-{a:x}")]
        b = raw[r["offset"]:r["offset"] + r["length"]]
        require(digest(b) == r["sha256"] and b == im.body(a), f"linked RMP at {a:#x}")
        rmp[a] = short(r["symbol"])
    return decimal, rmp


def older_json_witnesses(im):
    p = HERE.parent / "RE-010-alt-action-serializers"
    d = loads_evidence((p / "comparison.json").read_bytes())
    require(d["target_sha256"] == SHA, "held-out JSON witness digest")
    source = (p / "bodies.bin").read_bytes()
    for va in (0x27693A0, 0x2769CC0):
        (r,) = [r for r in d["records"] if r["start"] == va]
        target = im.body(va)
        code = source[r["source_offset"]:r["source_offset"] + len(target)]
        require(digest(code) == r["source_body_sha256"] and
                compare(code, target, r["relocations"])["relocation_qualified"],
                "independent JSON witness function")
        for m, (tag, val) in zip(r["relocations"], r["refers"], strict=True):
            addr = resolve(va, target, m["offset"])
            if tag == "data":
                # Only a serde_json Location validated against the current ET_REL
                # record can participate as a witness.
                if addr not in im.dynamic or im.dynamic[addr][0] != 8:
                    continue
                path = im.dynamic[addr][1]
                size, line, col = struct.unpack("<QII", im.at(addr+8, 16))
                if size > 1024 or not im.at(path, size).endswith(b"/src/ser.rs"):
                    continue
                yield va, m["offset"], dict(location=[line, col]), addr
            elif tag == "bytes" or tag == "symbol":
                yield va, m["offset"], {tag: val}, addr


def key(edge):
    if "location" in edge:
        return "location", tuple(edge["location"])
    if "table" in edge:
        return "table", tuple(edge["table"])
    if "symbol" in edge:
        return "symbol", edge["symbol"]
    return "bytes", edge["bytes"]


def no_peek(im, yes):
    im.blocked = [(a, im.fdes[a]["end"]) for a in HELD_OUT] if yes else []


def fixed_match(code, raw, masks):
    if len(code) != len(raw):
        return False
    pos = 0
    for m in masks:
        end = m["offset"]
        if code[pos:end] != raw[pos:end]:
            return False
        pos = end + 4
    return code[pos:] == raw[pos:]


def helper_matches(im, row, source, sizes):
    """Identify disjoint whole helpers, never matching a subset of fixed bytes."""
    code = code_of(row, source)
    for va in sizes.get(len(code), []):
        raw = im.body(va)
        if fixed_match(code, raw, row["relocations"]):
            yield va


def diagnose(im, rows, source):
    """Predict operand destinations with all seven .text intervals held out.

    Existing ELF addresses give placement context. The experiment does not
    relink the node or infer its global layout from source.
    """
    from collections import defaultdict

    no_peek(im, True)
    decimal, rmp = historical(im)
    sizes, observed, by_source = defaultdict(list), defaultdict(set), defaultdict(list)
    live = {r["start"]: r for r in rows if not r["control"]}
    for a, fde in im.fdes.items():
        if fde and a not in HELD_OUT:
            sizes[fde["end"] - a].append(a)
    for r in live.values():
        va = r["start"]
        by_source[r["source_body_sha256"]].append(r)
        if va in HELD_OUT:
            continue
        b = im.body(va)
        require(compare(code_of(r, source), b, r["relocations"])["relocation_qualified"],
                "independent witness")
        for m, e in edges_of(r):
            dest = resolve(va, b, m["offset"])
            if dest in HELD_OUT:
                continue
            referent(im, va, dest, e)
            observed[key(e)].add((va, m["offset"], dest))
    for va, off, e, dest in older_json_witnesses(im):
        observed[key(e)].add((va, off, dest))

    rolo = im.byname[".rodata"]["address"]
    rodata = im.section(".rodata")

    def one(edge):
        (a,) = set(d for _, _, d in observed[key(edge)])
        return a

    def literal(raw):
        return one({"bytes": raw.hex()})

    def pick(start, candidates, rule):
        choices = sorted(set(candidates), key=lambda x: (abs(x-start), x))
        require(bool(choices), f"no placement for {rule}")
        return dict(rule=rule, destination=choices[0], alternatives=choices[1:])

    def predict(va, m, e):
        if "table" in e:
            if e["table"] == TIF:
                ptrs = [literal(s.encode()) for s in TIF]
                (dest,) = [a for a, v in im.dynamic.items() if v == (8, ptrs[0]) and
                           all(im.dynamic.get(a+8*i) == (8, ptr) for i, ptr in enumerate(ptrs))]
                return dict(rule="RELATIVE vector of witnessed Tif names", destination=dest)
            offsets = e["table"]
            require(len(offsets) == 5 and all(0 <= x < extent(im, va) for x in offsets),
                    "local compiler switch offsets")
            (dest,) = [rolo + i*4 for i, (x,) in enumerate(struct.iter_unpack("<i", rodata[:len(rodata)//4*4]))
                       if x + rolo + i*4 == va + offsets[0] and
                       all(y + rolo + i*4 == va + off for off, y in
                           zip(offsets, struct.unpack_from("<5i", rodata, i*4), strict=True))]
            return dict(rule="five PC-relative switch entries", destination=dest)
        if "bytes" in e:
            raw = bytes.fromhex(e["bytes"])
            if raw in (b"Tif", struct.pack("<5Q", *(len(s) for s in TIF))):
                # Select the duplicate string/length table nearest the witnessed
                # OrderTypeWire variant name in the same .rodata string cluster.
                hits = (rolo + x.start() for x in re.finditer(re.escape(raw), rodata))
                return pick(literal(b"OrderTypeWire"), hits, "nearest witnessed type name")
        if "symbol" in e and m["kind"] == 4:
            name = e["symbol"]
            if va == 0x2762E40 and name in rmp.values() and "9write_str" in name:
                # Four independently linked RMP helpers in this bank. The
                # FallibleWriter and Vec writers have different call ABIs.
                # Exclude the one witnessed by the borrowed fallible serializer.
                (a,) = [a for a, n in rmp.items() if n == name and a != one(e)]
                return dict(rule="other linked RMP writer in bank", destination=a)
            if "7decimal" in name:
                require(one(e) == decimal, "decimal witness conflict")
                return dict(rule="independent signed decimal and callers", destination=decimal)
            templates = by_source.get(e.get("local_sha256"), [])
            if templates:
                r = templates[0]
                require(r["symbol"] == name, "local helper symbol identity")
                if r["start"] in HELD_OUT:
                    require(len(templates) == 1, "ambiguous declared child")
                    return dict(rule="declared compiled child base", destination=r["start"])
                # For shared reserve helpers, caller evidence disambiguates
                # many identical copies of the allocator generic.
                if "reserve21do_reserve_and_handle" not in name and "extend_from_slice" not in name:
                    candidates = list(helper_matches(im, r, source, sizes))
                    if name.endswith("SerializeMap15serialize_entry") and r["size"] == 384:
                        # Tpsl payload specialization. Check that the out-of-line
                        # tail child itself has the expected full compiled body.
                        (tail,) = [x for x, edge in edges_of(r)
                                   if "..Tpsl$" in edge.get("symbol", "")]
                        child = live[0x2401F40]
                        accepts = set(helper_matches(im, child, source, sizes))
                        candidates = [a for a in candidates
                                      if resolve(a, im.body(a), tail["offset"]) in accepts]
                    return pick(va, candidates, "nearest complete helper")
        witnesses = observed[key(e)]
        require(len({d for _, _, d in witnesses}) == 1,
                f"witness conflict at {va:#x} + {m['offset']}: {e}")
        support, off, dest = min(witnesses)
        return dict(rule="witness", witness=support, field=off, destination=dest)

    plans = {}
    for va in sorted(HELD_OUT):
        row = live[va]
        code = code_of(row, source)
        predictions = []
        for m, e in edges_of(row):
            off = m["offset"]
            require(code[off:off+4] == bytes(4) and m["addend"] == -4 and
                    m["kind"] in (2, 4, 9) and m["width"] == 4, "unsupported relocation")
            pred = predict(va, m, e)
            pred["displacement"] = pred["destination"] + m["addend"] - (va+off)
            predictions.append(pred)
        plans[va] = dict(fields=predictions)
    no_peek(im, False)
    return plans


def check_unwind(im, record):
    va = record["start"]
    row = im.fdes[va]
    cap = record["unwind"]
    source, target, lsda = (bytes.fromhex(cap[k]) for k in ("source_fde", "target_fde", "lsda"))
    for raw in (source, target):
        require(len(raw) == 4 + struct.unpack_from("<I", raw)[0] and
                struct.unpack_from("<I", raw, 12)[0] == record["size"], "declared FDE extent")
    require(im.at(row["fde"], len(target)) == target and source[16] == target[16]
            == (4 if row["lsda"] is not None else 0), "FDE augmentation")
    pos = 17 + source[16]
    require(source[pos:].rstrip(b"\0") == target[pos:].rstrip(b"\0"), "CFI mismatch")
    require((row["lsda"] is None and not lsda) or
            (row["lsda"] is not None and lsda and im.at(row["lsda"], len(lsda)) == lsda),
            "LSDA mismatch")


def call(im, parent, ins, child, op):
    raw = im.body(parent)
    a = ins - parent
    require(0 <= a <= len(raw) - 5 and raw[a] == op and resolve(parent, raw, a+1) == child,
            f"incorrect caller at {ins:#x}")
    return dict(parent=parent, instruction=ins, child=child, bytes=raw[a:a+5].hex())


def call_graph(im, rows):
    calls = []
    live = {r["start"]: r for r in rows if not r["control"]}
    for parent, off, child, op in LINKS + EXTRA:
        r = live[parent]
        (e,) = [e for m, e in edges_of(r) if m["offset"] == off and m["kind"] == 4]
        require(e["symbol"] == live[child]["symbol"], "wrong compiler callee")
        # The two serializer configurations deliberately exchange one branch
        # spelling. Keep the direct parent and its ordinary Trigger child as
        # compiler controls, even when their symbol and length still agree.
        child_rows = [x for x in rows if x["start"] == child]
        require(any(x["source_body_sha256"] == e["local_sha256"] for x in child_rows),
                "callee not present among the unmodified builds")
        calls.append(call(im, parent, parent+off-1, child, op))
    return calls + [call(im, *args) for args in INCOMING]


def controls(row, source, target, proposal):
    """Treat every byte as significant, including every relocated operand."""
    va = row["start"]
    code = code_of(row, source)
    masks = row["relocations"]
    fields = proposal["fields"]

    def accepts(raw):
        return fixed_match(code, raw, masks) and all(
            resolve(va, raw, m["offset"]) == p["destination"]
            for m, p in zip(masks, fields, strict=True))

    require(accepts(target) and not accepts(target[:-1]) and not accepts(target + b"\0"),
            "extent control")
    altered = bytearray(target)
    for i in range(len(altered)):
        altered[i] ^= 1
        require(not accepts(altered), "bit flip accepted")
        altered[i] ^= 1
    for m in masks:
        off = m["offset"]
        shifted = altered.copy()
        struct.pack_into("<i", shifted, off, struct.unpack_from("<i", target, off)[0] + 8)
        require(not accepts(shifted), "destination shift accepted")

    return dict(flips_rejected=len(target), shifts_rejected=len(masks), bad_extents_rejected=2)


def verify(im, rows, source):
    plans = diagnose(im, rows, source)
    require(set(plans) == HELD_OUT, "missing diagnostics")
    document = []
    summaries = []
    offset = 0
    for row in rows:
        start = row["start"]
        code = code_of(row, source)
        target = im.body(start)
        require(offset == row["source_offset"] and len(code) == len(target), "archive extent")
        offset += len(code)
        stats = compare(code, target, row["relocations"])
        key_pair = row["profile"], start
        require(row["control"] == (key_pair in FAILED) and
                stats["non_relocation_difference_offsets"] == FAILED.get(key_pair, []),
                f"unexpected comparison at {start:#x}")
        destinations = []
        if not row["control"]:
            check_unwind(im, row)
            for m, e in edges_of(row):
                off = m["offset"]
                require(code[off:off+4] == bytes(4) and m["width"] == 4 and
                        m["kind"] in (2, 4, 9) and m["addend"] == -4, "invalid ET_REL field")
                dest = resolve(start, target, off)
                destinations.append(dest)
                referent(im, start, dest, e)
            if start in DEST:
                require(DEST[start] == destinations, f"call/data drift at {start:#x}")
        doc = dict(row, end=start+len(code), target_body_sha256=digest(target),
                   comparison=stats, destinations=destinations)
        if start in HELD_OUT and not row["control"]:
            p = plans[start]
            encoded = [struct.unpack_from("<i", target, m["offset"])[0] for m in row["relocations"]]
            require(encoded == [x["displacement"] for x in p["fields"]] and
                    destinations == [x["destination"] for x in p["fields"]],
                    f"placement diagnostic failed at {start:#x}")
            summaries.append(dict(start=start, **p, **controls(row, source, target, p)))
        document.append(doc)
    require(offset == len(source) and set(FAILED) ==
            {(x["profile"], x["start"]) for x in rows if x["control"]}, "archive coverage")
    return dict(target_sha256=SHA, compiler_inputs=inputs(), source_sha256=digest(source),
                records=document, calls=call_graph(im, rows), tif=im.registration_data(),
                diagnostics=dict(results=summaries))


def extract(doc):
    derived = {"end", "target_body_sha256", "comparison", "destinations"}
    return [{k: v for k, v in row.items() if k not in derived} for row in doc["records"]]


def candidate(doc, prior, helper=False):
    # Propose the actual ET_REL source only. Never use placed bytes as the
    # registry source. This command does not write any registry or gate.
    base = str(HERE.relative_to(ROOT))
    evidence = base + "/comparison.json"
    labels = {**NEW, 0x2762E40: "Trigger::serialize for owned MessagePack OrderTypeWire"}
    if helper:
        labels = {0x2940140: "rmp-serde SerializeStruct::serialize_field for Order.t (OrderTypeWire)"}
    windows = []
    for i, r in enumerate(doc["records"]):
        va = r["start"]
        if r["control"] or va not in labels:
            continue
        src = dict(path=base+"/bodies.bin", encoding="binary", offset=r["source_offset"],
                   length=r["size"], body_sha256=r["source_body_sha256"])
        w = dict(id=f"node115-aw-order-type-{va:x}", label=labels[va],
                 component="action-wire", target="node115", start=va, end=r["end"],
                 target_body_sha256=r["target_body_sha256"], source=src, evidence=evidence,
                 source_kind="first-party clean-room rebuild",
                 boundary_basis="Complete #115 .text FDE and Rust 1.95.0 ThinLTO STT_FUNC, "
                                "matched CFI and LSDA, caller and operand checks",
                 relocations=dict(path=evidence, pointer=["records", i, "relocations"]))
        if va in VENDOR:
            w.update(source_kind="published-crate rebuild", dependency="vendored-crates")
        if va in (0x2762E40, 0x2940140):
            require(prior["start"] == va and prior["end"] == w["end"] and
                    prior["target_body_sha256"] == w["target_body_sha256"], "wrong prior copy")
            w["prior_candidate"] = prior
        windows.append(w)
    require(len(windows) == len(labels), "candidate count")
    return dict(schema_version=1, windows=windows)


def summary(doc):
    print("Linux x86-64 node #115", doc["target_sha256"])
    print("Unlinked compiler archive", doc["source_sha256"])
    print("start      bytes raw-equal fixed-equal fields LSDA profile")
    good = []
    for r in doc["records"]:
        if r["start"] not in HELD_OUT or r["control"]:
            continue
        c = r["comparison"]
        good.append(c)
        print(f"{r['start']:#010x} {r['size']:5} {c['raw_equal_bytes']:9} "
              f"{c['equal_non_relocation_bytes']:11} {len(r['relocations']):6} "
              f"{len(r['unwind']['lsda'])//2:4} {r['profile']}")
    print("Totals (bytes, raw equal, fixed equal, field bytes)", *(sum(c[k] for c in good) for k in
          ("bytes", "raw_equal_bytes", "equal_non_relocation_bytes", "relocation_bytes")))
    print("Support", len(doc["records"])-len(good)-len(FAILED), "complete comparisons")
    print("Calls and tail jumps", len(doc["calls"]))
    for r in doc["records"]:
        if r["control"]:
            print("Rejected", r["profile"], hex(r["start"]),
                  r["comparison"]["non_relocation_difference_offsets"])
    results = doc["diagnostics"]["results"]
    print("Destination diagnostics only, no placed bytes in the source archive")
    for k in ("flips_rejected", "shifts_rejected", "bad_extents_rejected"):
        print(k, sum(r[k] for r in results))


def dump(obj):
    return (json.dumps(obj, indent=2, sort_keys=True) + "\n").encode()


def original_copy(path, ident):
    """Resolve the copy in an explicit shard or in retained registry history."""
    shards = [path] if path is not None else [
        ROOT / "research/byte-windows" / name for name in
        ("exact-copies.json", "exact-copies-differing-callees.json", "aw-3912-node115.json")
    ]
    found = []
    for shard in shards:
        if path is None and not shard.exists():
            continue
        for window in loads_evidence(shard.read_bytes())["windows"]:
            current = window
            while current:
                if (current["id"] == ident and not re.search(r"(-relocations-(final|wave\d+)/comparison|-relocation-fields/records)\.json$", current["evidence"])
                        and not current["evidence"].startswith(f"research/work-items/{HERE.name}/")):
                    require(all(current[key] == window[key] for key in
                                ("target", "start", "end", "target_body_sha256")),
                            "retained copy span differs")
                    found.append(current)
                current = replaced(current)
    require(len(found) == 1, "missing or duplicate copy " + ident)
    return found[0]


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--builds", type=Path, nargs=2)
    ap.add_argument("--record", action="store_true")
    ap.add_argument("--candidate", type=Path)
    ap.add_argument("--helper-candidate", type=Path)
    ap.add_argument("--helper-prior", type=Path)
    ap.add_argument("--previous", type=Path)
    args = ap.parse_args()
    im = Target()
    path = HERE / "comparison.json"
    blob = HERE / "bodies.bin"
    if args.builds:
        a, b = args.builds
        require(a.resolve() != b.resolve(), "expected two separate build directories")
        rows, source = capture(im, a)
        require((rows, source) == capture(im, b), "builds disagree")
        print("Two independent compiler captures agree", len(rows), "bodies", len(source), "bytes")
    else:
        require(not args.record, "--record requires two builds")
        rows = extract(loads_evidence(path.read_bytes()))
        source = blob.read_bytes()
    doc = verify(im, rows, source)
    if args.record:
        path.write_bytes(dump(doc))
        blob.write_bytes(source)
    require(source == blob.read_bytes() and dump(doc) == path.read_bytes(), "archive drift")
    if args.candidate:
        old = original_copy(args.previous, "node115-xcopy-2762e40")
        args.candidate.write_bytes(dump(candidate(doc, old)))
    if args.helper_candidate:
        old = original_copy(args.helper_prior, "node115-dcopy-2940140")
        args.helper_candidate.write_bytes(dump(candidate(doc, old, helper=True)))
    summary(doc)


if __name__ == "__main__":
    main()
