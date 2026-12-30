"""Reproduce complete RocksDB and Snappy census FDEs against node #115, without execution."""
import argparse
from collections import Counter, defaultdict
from hashlib import sha256
import io
import json
from pathlib import Path
import re
import runpy
import struct
import subprocess
import tempfile
import tomllib
from types import SimpleNamespace

from elftools.elf.elffile import ELFFile

PACKET = Path(__file__).resolve().parent
ROOT = PACKET.parents[2]
SOURCE = PACKET.parent / "RE-002-node115-zstd-source-link"
WAVE = PACKET.parent / "RE-002-node115-native-libs-wave2-census"
VENDOR = PACKET.parent / "RE-002-node115-vendor-census"
LOCK = "23f8a19897775de33c305bbb3e959223043059193b83da6642c1a35cbd78963c"
RDB = "4bdf7eda51d279cef81fb17920d4773352abf5efb440633d6872a7f512573a45"
SNAPPY = "9e2209344ec444814762d98895538b87f995bc5f167c9b0a6c0641f7e40ff5db"
LINK = "0d06b22022a5b3fd31fd5d530df41d8a18f8584304d8cf4d98839fb0c457ac58"
ZSTD = "e4914876a7f3f917cfc95a298152b49f6d18ab8d0fac8705fe90f535921eb435"


def checked(path, expected):
    raw = path.read_bytes()
    if sha256(raw).hexdigest() != expected:
        raise ValueError("unexpected SHA-256 for " + path.name)
    return raw


checked(SOURCE / "rebuild.py", LINK)
prior = SimpleNamespace(**runpy.run_path(str(SOURCE / "rebuild.py")))
require, digest, align = prior.require, prior.digest, prior.align


def check_lock():
    old = checked(WAVE / "rocksdb0210/Cargo.lock",
                  "00bd7568073f0d0a3845f06f47dfb9aa7339b3123284688253f0427ddbc5391a")
    new = checked(PACKET / "rocksdb-zlib131.lock", LOCK)
    old_packages = tomllib.loads(old.decode())["package"]
    new_packages = tomllib.loads(new.decode())["package"]
    (a, b), = [(a, b) for a, b in zip(old_packages, new_packages, strict=True) if a != b]
    require(a["name"] == b["name"] == "libz-sys" and a["version"] == "1.1.31" and
            b["version"] == "1.1.22" and b["checksum"] ==
            "8b70e7a7df205e92a1a4cd9aaae7898dac0aa555503cc0a649494d0d60e7651d",
            "expected one zlib dependency change")


def read_censuses():
    rows, helpers = {}, {}
    for name, expected in prior.CENSUSES.items():
        folder = VENDOR if name == "vendor-census" else WAVE
        for row in json.loads(checked(folder / "census.json", expected))["records"]:
            va = row["start"]
            if row["crate"] != "librocksdb-sys":
                if row["symbol"].startswith(("BZ2_", "LZ4_", "deflate", "inflate", "ZSTD_", "ZDICT_")):
                    helpers[row["symbol"]] = va
                continue
            row.setdefault("id", f"node115-vendor-{va:x}")
            require(va not in rows, "duplicate input FDE")
            rows[va] = row
    for item in json.loads(checked(SOURCE / "linked-comparison.json", ZSTD))["text_placements"]:
        if item["section"].startswith((".text.ZSTD_", ".text.ZDICT_")):
            helpers[item["section"][6:]] = item["va"]
    require(len(rows) == 7226 and sum(r["raw_equal"] for r in rows.values()) == 336, "input cohort")
    return rows, helpers


def cstring(data, offset):
    return data[offset:data.index(0, offset)].decode()


class Object:
    """Read the pinned GCC ELF64 objects. Keep section and symbol indices for COMDAT references."""
    def __init__(self, raw):
        require(raw[:6] == b"\x7fELF\x02\x01" and raw[18:20] == b"\x3e\x00", "x86-64 object")
        self.raw = raw
        start, = struct.unpack_from("<Q", raw, 40)
        size, count, shnames = struct.unpack_from("<HHH", raw, 58)
        require(size == 64 and count, "section header table")
        self.sec = list(struct.iter_unpack("<IIQQQQIIQQ", raw[start:start + count * size]))
        strings = self.data(shnames)
        self.names = [cstring(strings, s[0]) for s in self.sec]
        self.byname = {name: i for i, name in enumerate(self.names)}
        self.rels = {s[7]: i for i, s in enumerate(self.sec) if s[1] == 4}
        table = self.byname[".symtab"]
        names = self.data(self.sec[table][6])
        self.syms = [(cstring(names, name), info, idx, value)
                     for name, info, _, idx, value, _ in struct.iter_unpack("<IBBHQQ", self.data(table))]

    def data(self, index):
        s = self.sec[index]
        return self.raw[s[4]:s[4] + s[5]]

    def relocations(self, index):
        if index not in self.rels:
            return []
        records = struct.iter_unpack("<QQq", self.data(self.rels[index]))
        return sorted((off, entry & 0xffffffff, self.syms[entry >> 32], addend)
                      for off, entry, addend in records)


def members(raw):
    """Extract source objects from the two authenticated GNU archives."""
    require(raw[:8] == b"!<arch>\n", "archive magic")
    pos = 8
    while pos < len(raw):
        header = raw[pos:pos + 60]
        pos += 60
        size, key = int(header[48:58]), header[:16].strip()
        if key == b"//":
            names = raw[pos:pos + size]
        elif key.startswith(b"/") and key[1:].isdigit():
            offset = int(key[1:])
            name = names[offset:names.index(b"/\n", offset)].decode()
            yield name, Object(raw[pos:pos + size])
        elif not key.startswith(b"/"):
            yield key.removesuffix(b"/").decode(), Object(raw[pos:pos + size])
        pos += size + size % 2


def probe(directory, tmp):
    libs = [directory / "librocksdb.a", directory / "libsnappy.a"]
    objects = dict(members(checked(libs[0], RDB)))
    objects.update(members(checked(libs[1], SNAPPY)))
    require(len(objects) == 314, "archive member count")
    sysroot = subprocess.check_output(["rustc", "+1.95.0", "--print", "sysroot"], text=True).strip()
    linker = Path(sysroot) / "lib/rustlib/x86_64-unknown-linux-gnu/bin/rust-lld"
    roots = (PACKET / "roots.txt").read_text(encoding="utf-8").splitlines()
    require(len(roots) == len(set(roots)) == 50 and all(r.startswith("rocksdb_") for r in roots),
            "C roots")

    def link(symbols):
        result = tmp / "layout"
        layout = tmp / "layout.map"
        subprocess.run([linker, "-flavor", "gnu", "-pie", "-e", "rocksdb_open", "--gc-sections",
                        "--unresolved-symbols=ignore-all", *["-u" + name for name in symbols], *libs,
                        "-Map=" + str(layout), "-o", result], check=True)
        return ELFFile(io.BytesIO(result.read_bytes())), layout.read_text(encoding="utf-8").splitlines()

    _, negative = link([s for s in roots if s != "rocksdb_writebatch_destroy"])
    require(sum(":(.text." in line for line in negative) == 10220, "omitted C root control")
    linked, lines = link(roots)
    mapped, merged = {}, []
    for line in lines:
        if ":(." not in line or ":(.eh_frame" in line:
            continue
        addr, _, width, _, section = line.split(None, 4)
        if section.startswith("<internal>:"):
            if ".rodata." in section:
                merged.append((int(addr, 16), int(width, 16), section))
            continue
        if ".a(" not in section:
            continue
        unit, name = re.search(r"\.a\(([^)]+)\):\((.+)\)$", section).groups()
        index = objects[unit].byname[name]
        require((unit, index) not in mapped, "ambiguous section name")
        mapped[unit, index] = int(addr, 16)
    return linked, objects, mapped, merged


def bounds(elf, name):
    section = elf.get_section_by_name(name)
    return section["sh_addr"], section["sh_addr"] + section["sh_size"]


def linked_text(objects, mapped, rows, frames):
    positions = {k: va for k, va in mapped.items() if objects[k[0]].names[k[1]].startswith(".text.")}
    first = min(rows)
    first_hash = rows[first]["source_body_sha256"]
    offsets = [first - va for (u, i), va in positions.items()
               if objects[u].sec[i][5] == rows[first]["end"] - first and digest(objects[u].data(i)) == first_hash]
    shift, = [d for d in offsets if all(x + d in frames and frames[x + d]["end"] == x + d + objects[u].sec[i][5]
                                         for (u, i), x in positions.items())]
    placed = {k: v + shift for k, v in positions.items()}
    by_va = {v: k for k, v in placed.items()}
    lo, hi = min(by_va), max(by_va)
    require(len(placed) == len(by_va) == 10221 and set(by_va) ==
            {va for va in frames if lo <= va <= hi}, "whole ordered FDE sequence")
    for va, row in rows.items():
        u, i = by_va[va]
        require(frames[va]["end"] == row["end"] and digest(objects[u].data(i)) == row["source_body_sha256"],
                "census candidate source mismatch")
    return placed, by_va, shift


def shortest(hits):
    """Unique shortest aligned interval covering all distinct source fragments in one merge class."""
    ordered = sorted((v, s) for s, addresses in hits.items() for v in addresses)
    choices, counts, left = [], Counter(), 0
    for end, s in ordered:
        counts[s] += 1
        while len(counts) == len(hits):
            start, old = ordered[left]
            left += 1
            counts[old] -= 1
            if not counts[old]:
                del counts[old]
            choices.append((end - start, start, end))
    choices.sort()
    require(choices and (len(choices) == 1 or choices[0][0] < choices[1][0]), "ambiguous merge interval")
    return choices[0][1:]


def merge_addresses(linked, merged, ro, rb):
    section = linked.get_section_by_name(".rodata")
    blob = section.data()
    pools, report = {}, []
    for addr, size, name in merged:
        strings = ".str1." in name
        w = int(name.split(".str1." if strings else ".cst")[1][:-1])
        pos = addr - section["sh_addr"]
        data = blob[pos:pos + size]
        hits = {}
        if strings:
            p = 0
            while p < len(data):
                end = data.index(0, p) + 1
                hits[data[p:end]] = []
                p = align(end, w)
            p = 0
            while p < len(ro):
                end = ro.find(b"\0", p)
                if end < 0:
                    break
                fragment = ro[p:end + 1]
                if fragment in hits:
                    hits[fragment].append(rb + p)
                p = align(end + 1, w)
        else:
            hits = {data[p:p + w]: [] for p in range(0, len(data), w)}
            for p in range(0, len(ro) - w + 1, w):
                fragment = ro[p:p + w]
                if fragment in hits:
                    hits[fragment].append(rb + p)
            if w == 4:
                # The other occurrence of float 1.0 lies within an already placed eight-byte pool.
                previous, = [r for r in report if not r["strings"] and r["width"] == 8]
                for s, sites in hits.items():
                    hits[s] = [p for p in sites if not previous["first"] <= p < previous["end"]]
        lo, hi = shortest(hits)
        for s, possible in hits.items():
            pools[strings, w, s], = [p for p in possible if lo <= p <= hi]
        report.append(dict(width=w, strings=strings, first=lo, end=max(pools[strings, w, s] + len(s)
                                                                     for s in hits),
                           fragments=len(hits), probe_sha256=digest(data)))
    require((True, 1, b"1.3.1\0") in pools and b"1.3.2\0" not in ro, "zlib literal control")
    return pools, report


def got_slots(elf, relative):
    lo, hi = bounds(elf, ".got")
    return {v: slot for slot, v in relative.items() if lo <= slot < hi}


def data_addresses(elf, linked, objects, mapped, merged, placed, relative, shift, ro, rb):
    """Pack source sections using independent read-only content and RELATIVE anchor groups."""
    local = {r["r_offset"]: r["r_addend"] for r in linked.get_section_by_name(".rela.dyn").iter_relocations()
             if r["r_info_type"] == 8}
    groups = defaultdict(list)
    for (u, i), va in mapped.items():
        name = objects[u].names[i]
        for group in (".data.rel.ro", ".rodata", ".data", ".bss"):
            if name == group or name.startswith(group + "."):
                groups[group].append((va, u, i))
                break
    for entries in groups.values():
        entries.sort()

    def pack(name, start):
        positions = {}
        cursor = start
        for _, u, i in groups[name]:
            section = objects[u].sec[i]
            cursor = align(cursor, section[8])
            positions[u, i] = cursor
            cursor += section[5]
        return positions, cursor

    report, addresses = {}, dict(placed)
    lb, le = bounds(linked, ".text")
    for name in (".data.rel.ro", ".data"):
        begin, end = bounds(linked, name)
        pairs = {p: va + shift for p, va in local.items() if begin <= p < end and lb <= va < le}
        first = min(pairs)
        starts = [p - first + begin for p, v in relative.items() if v == pairs[first]]
        candidates = []
        for start in starts:
            positions, stop = pack(name, start)
            refs = [(positions[u, i] + p - v, pairs[p]) for v, u, i in groups[name]
                    for p in range(v, v + objects[u].sec[i][5], 8) if p in pairs]
            if len(refs) == len(pairs) and all(relative.get(p) == value for p, value in refs):
                candidates.append((positions, stop))
        (positions, stop), = candidates
        start = min(positions.values())
        addresses.update(positions)
        section = elf.get_section_by_name(name)
        image = bytearray(stop - start)
        for (u, i), va in positions.items():
            source = objects[u].data(i)
            image[va - start:va - start + len(source)] = source
        data = section.data()[start - section["sh_addr"]:stop - section["sh_addr"]]
        require(data == image, "unrelocated " + name)
        report[name] = dict(first=start, end=stop, sections=len(positions), text_refs=len(pairs), sha256=digest(data))

    begin, end = bounds(linked, ".bss")
    anchors = [v - begin for v in got_slots(linked, local) if begin <= v < end]
    lo, hi = bounds(elf, ".bss")
    slots = {v for v in got_slots(elf, relative) if lo <= v < hi}
    start, = [v - anchors[0] for v in slots if all(v - anchors[0] + d in slots for d in anchors)]
    require(len(anchors) == 7 and lo <= start and start + end - begin <= hi, "BSS anchor group")
    positions, stop = pack(".bss", start)
    require(all(positions[u, i] - start == v - begin for v, u, i in groups[".bss"]), "BSS layout")
    addresses.update(positions)
    report[".bss"] = dict(first=start, end=stop, sections=len(positions), anchors=sorted(start + d for d in anchors))

    # Compiler constants of width two lie inline in this run. Other merge classes are separate.
    first, unit, index = groups[".rodata"][0]
    initial = objects[unit].data(index)
    require(ro.count(initial) == 1, "read-only layout anchor")
    start = rb + ro.index(initial)
    addr, size, _ = next(item for item in merged if item[2].endswith(".cst2)"))
    section = linked.get_section_by_name(".rodata")
    words = section.data()[addr - section["sh_addr"]:addr - section["sh_addr"] + size]
    entries = groups[".rodata"] + [(addr, None, None)]
    image = bytearray()
    cells = 0
    for _, u, i in sorted(entries):
        width = 2 if u is None else objects[u].sec[i][8]
        va = align(start + len(image), width)
        image.extend(bytes(va - start - len(image)))
        if u is None:
            image.extend(words)
            continue
        obj = objects[u]
        fields = []
        for off, kind, (_, _, owner, value), addend in obj.relocations(i):
            require(kind == 2 and (u, owner) in placed, "source switch edge")
            fields.append((off, placed[u, owner] + value, addend))
        cells += len(fields)
        image.extend(prior.apply_pc32(obj.data(i), va, fields))
        addresses[u, i] = va
    require(ro[start - rb:start - rb + len(image)] == image, "contiguous read-only layout")
    report[".rodata"] = dict(first=start, end=start + len(image), sections=len(entries), pc32=cells,
                              sha256=digest(image))
    return addresses, report


def add_helpers(args, helpers, plt, frames, text, base):
    """Place short uncatalogued callees using complete source bodies and caller-independent anchors."""
    result = {}
    inputs = {
        "zstd_common.o": (args.zstd_dir, "edcc46c8b726d97de2cd8681801e1b2cef22000f6a6ce6e790347cf5b3344d41"),
        "lz4.o": (args.lz4_dir, "ccea2284f063d0307ad71d14351327959a03fc2ca43f96ad03d7cc6613bcc072"),
        "lz4hc.o": (args.lz4_dir, "8ccaceed4dda869a7f41988da5a4147c78688460cfe9cf05bdb88b56484495ee"),
    }
    sources = {}
    for name, (folder, expected) in inputs.items():
        path, = folder.glob("*-" + name)
        sources[name] = Object(checked(path, expected))
    libdir = subprocess.check_output(["rustc", "+1.95.0", "--print", "target-libdir"], text=True).strip()
    library = Path(libdir) / "libcompiler_builtins-27cfc16bdf3bb694.rlib"
    checked(library, "c2ab63385e3ed4a2b5e9f2dcb58b84bf77c1365a2afb0da0ff528751359af486")
    member = "compiler_builtins-27cfc16bdf3bb694.compiler_builtins.4e30281dd23088d2-cgu.106.rcgu.o"
    sources[member] = Object(subprocess.check_output(["ar", "p", library, member]))
    starts = sorted(frames)
    index = {va: pos for pos, va in enumerate(starts)}

    def witness(unit, symbol, reference=None, distance=0):
        obj = sources[unit]
        idx = obj.byname[".text." + symbol]
        raw = obj.data(idx)
        if reference:
            va = starts[index[helpers[reference]] + distance]
        else:
            require(text.count(raw) == 1, "unique compiler sqrt")
            va = base + text.index(raw)
        fields = []
        for off, kind, (name, _, owner, _), addend in obj.relocations(idx):
            require(not owner and kind == 4, "library helper PLT call")
            fields.append((off, plt[name], addend))
        candidate = prior.apply_pc32(raw, va, fields)
        require(frames[va]["end"] == va + len(raw) and text[va - base:va - base + len(raw)] == candidate,
                "independent helper " + symbol)
        helpers[symbol] = va
        result[symbol] = dict(unit=unit, start=va, bytes=len(raw), sha256=digest(candidate), fields=fields)

    witness("zstd_common.o", "ZSTD_isError", "ZSTD_versionNumber", 1)
    witness("lz4.o", "LZ4_freeStream", "LZ4_loadDict", -1)
    witness("lz4.o", "LZ4_createStreamDecode", "LZ4_setStreamDecode", -2)
    witness("lz4.o", "LZ4_freeStreamDecode", "LZ4_setStreamDecode", -1)
    witness("lz4hc.o", "LZ4_freeStreamHC", "LZ4_createStreamHC", -2)
    witness(member, "sqrt")
    return result


def symbol_locations(objects, locations):
    public = {}
    for u, obj in objects.items():
        for symbol, info, owner, value in obj.syms:
            if info >> 4 in (1, 2, 10) and (u, owner) in locations:
                dest = locations[u, owner] + value
                require(public.setdefault(symbol, dest) == dest, "ambiguous public symbol " + symbol)
    return public


def bind(unit, obj, symbol, owner, value, kind, opcode, locations, public, pools, helpers, plt, got, local_got):
    if owner and obj.sec[owner][2] & 16:
        width = obj.sec[owner][8]
        strings = bool(obj.sec[owner][2] & 32)
        data = obj.data(owner)
        if strings:
            fragment = data[value:data.index(0, value) + 1]
            extra = 0
        else:
            extra = value % width
            fragment = data[value - extra:value - extra + width]
        return pools[strings, width, fragment] + extra, "pool"
    if (unit, owner) in locations:
        dest = locations[unit, owner] + value
    elif symbol in public:
        dest = public[symbol]
    elif symbol in helpers:
        dest = helpers[symbol]
    elif kind == 4 and symbol in plt:
        return plt[symbol], "PLT"
    elif kind in (9, 42) and symbol in got:
        return got[symbol], "import_GOT"
    else:
        raise ValueError("unresolved " + (symbol or obj.names[owner]))
    if kind == 9 or (kind == 42 and opcode != 0x8b):
        return local_got[dest], "local_GOT"
    return dest, "direct"


def compare(rows, objects, reverse, frames, text, base, locations, pools, helpers, plt, got, local_got):
    public = symbol_locations(objects, locations)
    records, image, counts = [], bytearray(), Counter()
    literals, edges = [], {}
    for va, row in sorted(rows.items()):
        u, i = reverse[va]
        obj = objects[u]
        raw = obj.data(i)
        target = text[va - base:row["end"] - base]
        require(digest(target) == row["target_body_sha256"], "target census hash")
        if row["raw_equal"]:
            require(raw == target, "original raw-equal body")
            continue
        code = bytearray(raw)
        details = []
        for off, kind, (symbol, _, owner, value), addend in obj.relocations(i):
            require(kind in (2, 4, 9, 42) and (2 if kind == 42 else 1) <= off <= len(code) - 4, "relocation kind or width")
            dest, method = bind(u, obj, symbol, owner, value, kind, code[off - 2] if kind == 42 else None, locations,
                                public, pools, helpers, plt, got, local_got)
            if method == "direct" and kind == 42:
                require(code[off - 2] == 0x8b and code[off - 1] & 0xc7 == 5, "relaxable MOV")
                code[off - 2] = 0x8d
            if symbol in helpers and method == "direct" and not owner and symbol not in public:
                edges[symbol] = dest
            if method == "pool" and dest == pools[True, 1, b"1.3.1\0"]:
                literals.append(dict(start=va, offset=off, destination=dest))
            counts[str(kind) + "_" + method] += 1
            details.append([off, kind, symbol or obj.names[owner], dest, addend])
        fields = [(off, dest, addend) for off, _, _, dest, addend in details]
        linked = prior.apply_pc32(code, va, fields)
        require(linked == target, "raw source link mismatch " + hex(va))
        off, dest, addend = fields[0]
        negative = prior.apply_pc32(code, va, [(off, dest + 1, addend), *fields[1:]])
        require(negative != target, "wrong destination accepted")
        build = dict(unit=u, symbol=obj.names[i][6:], section_index=i, fields=details,
                     wrong_destination_sha256=digest(negative))
        records.append(dict(id=row["id"], start=va, end=row["end"], offset=len(image),
                            fde=frames[va]["fde"], sha256=digest(linked), unlinked_sha256=digest(raw),
                            before_raw_equal_bytes=sum(x == y for x, y in zip(raw, target)), builds=[build]))
        image.extend(linked)
    require(len(records) == 6890 and len(literals) == 3, "all held-out rows and zlib string sites")
    return bytes(image), records, counts, literals, edges


def rebuild(args, tmp):
    check_lock()
    raw = checked(ROOT / "artifacts/node/115/hl-node", prior.TARGET)
    elf = ELFFile(io.BytesIO(raw))
    frames = {r["start"]: r for r in prior.fde_extents(raw)[1] if r["section"] == ".text"}
    ts, rs = elf.get_section_by_name(".text"), elf.get_section_by_name(".rodata")
    text, ro = ts.data(), rs.data()
    base, rb = ts["sh_addr"], rs["sh_addr"]
    rows, helpers = read_censuses()
    linked, objects, mapped, merged = probe(args.rdb_dir.resolve(), tmp)
    placed, reverse, shift = linked_text(objects, mapped, rows, frames)
    plt, got, relative = prior.imports(elf)
    helpers["__dso_handle"], = [p for p, v in relative.items() if p == v]
    witnesses = add_helpers(args, helpers, plt, frames, text, base)
    locations, areas = data_addresses(elf, linked, objects, mapped, merged, placed, relative, shift, ro, rb)
    pools, pool_report = merge_addresses(linked, merged, ro, rb)
    image, records, counts, literals, edges = compare(
        rows, objects, reverse, frames, text, base, locations, pools, helpers, plt, got, got_slots(elf, relative))
    report = dict(target_sha256=prior.TARGET, lock_sha256=LOCK, rocksdb_sha256=RDB, snappy_sha256=SNAPPY,
                  census_sha256=prior.CENSUSES, zstd_report_sha256=ZSTD, roots_sha256=digest((PACKET / "roots.txt").read_bytes()),
                  source_placement_fields=["offset", "ELF relocation type", "symbol or section", "destination VA", "addend"],
                  input_rows=len(rows), verified_prior_raw_equal=336, code_bytes=len(image), code_sha256=digest(image),
                  text_layout=dict(start=min(reverse), end=frames[max(reverse)]["end"], fdes=len(reverse),
                                   probe_delta=shift, dropped_destroy_root_count=10220),
                  sections=areas, merge_classes=pool_report, fixups=dict(sorted(counts.items())),
                  zlib_version_references=literals, external_targets=dict(sorted(edges.items())),
                  helper_witnesses=witnesses, unresolved=[])
    # A single compact line per body keeps field data reviewable without duplicating the source objects.
    header = json.dumps(report, indent=2)[:-2]
    body = ",\n".join(json.dumps(r, separators=(",", ":")) for r in records)
    manifest = (header + ',\n  "records": [\n' + body + '\n  ]\n}\n').encode()
    print(len(records), "newly matched FDEs,", len(image), "code bytes,", sum(counts.values()), "relocations,",
          sum(r["before_raw_equal_bytes"] for r in records), "equal unlinked positions")
    return {"linked-code.bin": image, "linked-comparison.json": manifest}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--rdb-dir", type=Path, required=True, help="librocksdb-sys build with libz-sys 1.1.22")
    parser.add_argument("--lz4-dir", type=Path, required=True, help="lz4-194 build output")
    parser.add_argument("--zstd-dir", type=Path, required=True, help="zstd2013-156 build output")
    parser.add_argument("--output-dir", type=Path)
    args = parser.parse_args()
    with tempfile.TemporaryDirectory() as tmp:
        outputs = rebuild(args, Path(tmp))
    for name, data in outputs.items():
        if args.output_dir:
            args.output_dir.mkdir(parents=True, exist_ok=True)
            (args.output_dir / name).write_bytes(data)
        else:
            require((PACKET / name).read_bytes() == data, "replay differs for " + name)
        print(digest(data), name)


if __name__ == "__main__":
    main()
