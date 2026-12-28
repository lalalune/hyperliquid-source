"""Place zstd-sys function sections using source layout and the authenticated node #115 ELF."""
import argparse
from collections import defaultdict
from hashlib import sha256
import io
import json
import os
from pathlib import Path
import struct
import subprocess
import sys
import tarfile
import tempfile
import tomllib

from elftools.elf.elffile import ELFFile

PACKET = Path(__file__).resolve().parent
ROOT = PACKET.parents[2]
sys.path.insert(0, str(ROOT / "tools"))
from fde_extents import fde_extents

TARGET = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
CENSUSES = {
    "vendor-census": "cf08908c4648115c71f5e323737047eb7ee0f0e5dc1a80ba7e33d9ec88c66f94",
    "native-libs-wave2-census": "5fbf755f2590ef67eb974f560ec7b9412711f38ed909c4b320e44e0adfc80fb1",
}
LOCK = "c0bdb76e605f0446c23d6bd131aa97ccfa070306548a0bed5c3f121d96ce19c0"
CRATE = "38ff0f21cfee8f97d94cef41359e0c89aa6113028ab0291aa8ca0038995a95aa"
MANIFEST = PACKET.parent / "RE-002-node115-native-libs-wave2-census/zstd2013-156"


def require(ok, why):
    if not ok:
        raise ValueError(why)


def digest(raw):
    return sha256(raw).hexdigest()


def build(toolchain, out, cache):
    require(digest((MANIFEST / "Cargo.lock").read_bytes()) == LOCK, "wave 2 Cargo.lock")
    # Use only freshly unpacked archive contents, even when a local source cache exists.
    vendor = out / "vendor"
    vendor.mkdir()
    for item in tomllib.loads((MANIFEST / "Cargo.lock").read_text(encoding="utf-8"))["package"]:
        if "checksum" not in item:
            continue
        folder = item["name"] + "-" + item["version"]
        raw = (cache / (folder + ".crate")).read_bytes()
        require(digest(raw) == item["checksum"], "archive hash " + folder)
        if item["name"] == "zstd-sys":
            require(digest(raw) == CRATE, "zstd-sys archive")
        with tarfile.open(fileobj=io.BytesIO(raw), mode="r:gz") as archive:
            archive.extractall(vendor, filter="data")
        directory = vendor / folder
        hashes = {str(path.relative_to(directory)): digest(path.read_bytes())
                  for path in directory.rglob("*") if path.is_file()}
        (directory / ".cargo-checksum.json").write_text(json.dumps(
            dict(package=item["checksum"], files=hashes)), encoding="utf-8")
    env = os.environ.copy()
    env.update({name.upper(): str(toolchain / name) for name in ("ar", "ranlib")})
    env["CC"] = str(toolchain / "gcc")
    subprocess.run(["cargo", "+1.95.0", "build", "--offline", "--locked", "--release",
                    "--config", 'source.crates-io.replace-with="zstd-source"',
                    "--config", f'source.zstd-source.directory="{vendor}"',
                    "--manifest-path", MANIFEST / "Cargo.toml", "--target-dir", out, "-j4"],
                   check=True, env=env)
    directory, = out.glob("release/build/zstd-sys-*/out")
    objects = {}
    for path in sorted(directory.glob("*.o")):
        unit = path.name.split("-", 1)[1]
        require(unit not in objects, "duplicate translation unit")
        objects[unit] = ELFFile(io.BytesIO(path.read_bytes()))
    return objects


def read_censuses():
    rows = {}
    for packet, expected in CENSUSES.items():
        raw = (PACKET.parent / ("RE-002-node115-" + packet) / "census.json").read_bytes()
        require(digest(raw) == expected, "original census hash")
        for row in json.loads(raw)["records"]:
            if row["crate"] != "zstd-sys":
                continue
            start = row["start"]
            require(start not in rows, "duplicate census address")
            row.setdefault("id", f"node115-vendor-{start:x}")
            rows[start] = row
    require(len(rows) == 440, "original cohort")
    return rows


def relocations(elf, name):
    table = elf.get_section_by_name(".rela" + name)
    if table is None:
        return []
    symbols = elf.get_section(table["sh_link"])
    records = []
    for entry in table.iter_relocations():
        symbol = symbols.get_symbol(entry["r_info_sym"])
        index = symbol["st_shndx"]
        owner = elf.get_section(index).name if isinstance(index, int) else None
        records.append((entry["r_offset"], entry["r_info_type"], symbol.name,
                        owner, symbol["st_value"], entry["r_addend"]))
    return records


def candidate_extents(elf, section, extents, text, base):
    """Index by exact FDE size and all source bytes outside the object's relocation fields."""
    body = section.data()
    spans = []
    start = 0
    for off, kind, *_ in sorted(relocations(elf, section.name)):
        require(kind in (2, 4, 9, 41, 42) and start <= off <= len(body) - 4, "unexpected fixup")
        stop = off - 2 if kind in (41, 42) else off
        require(stop >= start, "overlapping relocations")
        if stop > start:
            spans.append((start, body[start:stop]))
        start = off + 4
    if start < len(body):
        spans.append((start, body[start:]))
    spans.sort(key=lambda item: -len(item[1]))
    return [va for va in extents[len(body)] if all(
        text[va - base + pos:va - base + pos + len(fragment)] == fragment
        for pos, fragment in spans)]


def ordered_addresses(rows, reverse=False):
    """Earliest or latest strictly ordered placement. Inconsistent units get no order credit."""
    result = {}
    boundary = 1 << 64 if reverse else 0
    for name, hits in (reversed(rows) if reverse else rows):
        valid = [va for va in hits if (va < boundary if reverse else va > boundary)]
        if not valid:
            return {}
        boundary = max(valid) if reverse else min(valid)
        result[name] = boundary
    return result


def text_placements(objects, extents, text, base, rows):
    candidates = {}
    placed = {}
    limits = {}
    for unit, obj in objects.items():
        large = []
        for section in obj.iter_sections():
            name = section.name
            if not name.startswith(".text.") or section["sh_size"] < 5:
                continue
            hits = candidate_extents(obj, section, extents, text, base)
            if not hits:
                continue
            candidates[unit, name] = hits
            if section["sh_size"] >= 32:
                large.append((name, hits))
        lower = ordered_addresses(large)
        upper = ordered_addresses(large, reverse=True)
        anchors = [hits[0] for name, hits in large if len(hits) == 1]
        if anchors:
            limits[unit] = min(anchors), max(anchors)
        for name, hits in large:
            if len(hits) == 1:
                placed[unit, name] = hits[0]
            elif name in lower and lower[name] == upper[name]:
                placed[unit, name] = lower[name]

    # Constrain repeated legacy routines and short stubs between neighboring unit anchors.
    units = sorted(limits, key=limits.get)
    for i, unit in enumerate(units):
        lo = limits[units[i - 1]][1] if i else 0
        hi = limits[units[i + 1]][0] if i + 1 < len(units) else 1 << 64
        for key, hits in candidates.items():
            if key[0] != unit or key in placed:
                continue
            bounded = [va for va in hits if lo < va < hi]
            if len(bounded) == 1:
                placed[key] = bounded[0]

    # The two 12-byte allocation wrappers have the same shape but consecutive sections.
    names = [".text.ZSTDv07_defaultAllocFunction", ".text.ZSTDv07_defaultFreeFunction"]
    unit = "zstd_v07.o"
    first = placed[unit, ".text.ZSTDv07_getFrameParams.part.0"]
    for i, name in enumerate(names):
        va = first - 16 * (2 - i)
        require(va in candidates[unit, name], "legacy allocation wrapper placement")
        placed[unit, name] = va
    # The v03 thunk immediately follows the final aligned size helper in this unit.
    unit = "zstd_v03.o"
    previous = ".text.ZSTDv03_findFrameSizeInfoLegacy"
    thunk = ".text.ZSTDv03_decompress"
    va = align(placed[unit, previous] + objects[unit].get_section_by_name(previous)["sh_size"], 16)
    require(va in candidates[unit, thunk], "legacy v03 source thunk")
    placed[unit, thunk] = va

    # Six dispatch wrappers straddle the independently identified btultra2 body.
    unit = "zstd_opt.o"
    anchor = ".text.ZSTD_compressBlock_btultra2"
    wrappers = [s for s in objects[unit].iter_sections()
                if s.name.startswith(".text.ZSTD_compressBlock_bt")]
    require(len(wrappers) == 7 and wrappers[2].name == anchor, "dispatch wrapper order")
    cursor = placed[unit, anchor] - sum(align(s["sh_size"], 16) for s in wrappers[:2])
    for section in wrappers:
        key = unit, section.name
        require(cursor in candidates[key], "aligned dispatch wrapper extent")
        require(placed.setdefault(key, cursor) == cursor, "inconsistent wrapper placement")
        cursor = align(cursor + section["sh_size"], 16)

    # zstd_common.o contributes only small helpers, outside the large-unit order test.
    for key, hits in candidates.items():
        if len(hits) == 1 and objects[key[0]].get_section_by_name(key[1])["sh_size"] >= 8:
            if min(rows) - 128 <= hits[0] <= max(row["end"] for row in rows.values()):
                placed.setdefault(key, hits[0])

    public = {}
    for unit, obj in objects.items():
        for symbol in obj.get_section_by_name(".symtab").iter_symbols():
            idx = symbol["st_shndx"]
            if not isinstance(idx, int) or symbol["st_info"]["bind"] != "STB_GLOBAL":
                continue
            section = obj.get_section(idx)
            key = unit, section.name
            if key in placed:
                public[symbol.name] = placed[key] + symbol["st_value"]
            elif unit == "huf_decompress_amd64.o" and section.name == ".text":
                require(text.count(section.data()) == 1, "assembly helper cluster")
                public[symbol.name] = base + text.index(section.data()) + symbol["st_value"]
    return placed, public, candidates


def align(address, alignment):
    return (address + alignment - 1) // alignment * alignment


def apply_pc32(raw, start, fields):
    result = bytearray(raw)
    for offset, address, addend in fields:
        struct.pack_into("<i", result, offset, address + addend - start - offset)
    return bytes(result)


def constant_pools(used, objects, ro, ro_base):
    """Locate each width's smallest aligned interval covering every live source fragment."""
    extent = defaultdict(dict)
    for unit, name, value in sorted(used):
        section = objects[unit].get_section_by_name(name)
        width = section["sh_entsize"]
        require(width in (8, 16), "unexpected merged constant width")
        offset = value - value % width
        fragment = section.data()[offset:offset + width]
        require(len(fragment) == width, "incomplete source constant")
        if fragment in extent[width]:
            continue
        matches = []
        pos = ro.find(fragment)
        while pos >= 0:
            if (ro_base + pos) % width == 0:
                matches.append(ro_base + pos)
            pos = ro.find(fragment, pos + 1)
        require(matches, "missing source constant")
        extent[width][fragment] = matches
    manifest = []
    locations = {}
    for width, groups in sorted(extent.items()):
        spans = []
        for positions in groups.values():
            for start in positions:
                picks = [next((a for a in hits if a >= start), None) for hits in groups.values()]
                if None not in picks:
                    spans.append((max(picks) - start + width, start))
        spans.sort()
        require(len(spans) >= 2 and spans[0][0] < spans[1][0], "ambiguous shortest pool")
        length, start = spans[0]
        fragments = []
        for raw, hits in sorted(groups.items()):
            at, = [va for va in hits if start <= va < start + length]
            locations[raw] = at
            fragments.append(dict(hex=raw.hex(), va=at, aligned_hits=len(hits)))
        manifest.append(dict(width=width, first=start, end=start + length,
                             alternate_length=spans[1][0], fragments=fragments))
    return locations, manifest


def read_only_run(objects, placed, ro, base):
    """Link all non-merged .rodata in source section order from a switch-table anchor."""
    used = set()
    merged = set()
    for (unit, name) in placed:
        for _, _, _, section, value, _ in relocations(objects[unit], name):
            if not section or not section.startswith(".rodata."):
                continue
            if section.startswith(".rodata.cst"):
                merged.add((unit, section, value))
            elif not objects[unit].get_section_by_name(section)["sh_flags"] & 16:
                used.add((unit, section))

    units = sorted({unit for unit, _ in used},
                   key=lambda u: min(addr for (obj, _), addr in placed.items() if obj == u))
    entries = []
    for unit in units:
        obj = objects[unit]
        for s in obj.iter_sections():
            if (unit, s.name) not in used:
                continue
            fields = []
            for off, kind, _, dest, value, addend in relocations(obj, s.name):
                require(kind == 2 and (unit, dest) in placed, "unbound switch edge")
                fields.append((off, placed[unit, dest] + value, addend))
            if fields:
                require([f[0] for f in fields] == list(range(0, s["sh_size"], 4)), "switch cells")
            entries.append((unit, s, fields))

    # First table consists of signed PC-relative displacements. Solve its position
    # using the first case's independently placed text address, then check every case.
    _, first, fields = entries[0]
    require(first.name == ".rodata.ZSTD_cParam_getBounds", "first source switch table")
    _, dest, addend = fields[0]
    candidates = []
    for index, (delta,) in enumerate(struct.iter_unpack("<i", ro)):
        address = base + index * 4
        if address + delta != dest + addend:
            continue
        if apply_pc32(first.data(), address, fields) == ro[index*4:index*4 + first["sh_size"]]:
            candidates.append(address)
    start, = candidates
    data = bytearray()
    records = []
    locations = {}
    for unit, section, fields in entries:
        va = align(start + len(data), section["sh_addralign"])
        data.extend(bytes(va - start - len(data)))
        content = apply_pc32(section.data(), va, fields)
        data.extend(content)
        records.append(dict(unit=unit, section=section.name, va=va, bytes=len(content),
                            pc32_cells=len(fields), sha256=digest(content)))
        locations[unit, section.name] = va
    require(bytes(data) == ro[start - base:start - base + len(data)], "source-ordered .rodata")
    require(bytes(data) != ro[start - base + 4:start - base + 4 + len(data)], "shifted table control")
    pools, pool_records = constant_pools(merged, objects, ro, base)
    return locations, bytes(data), records, pools, pool_records


def imports(elf):
    symbols = elf.get_section_by_name(".dynsym")
    jumps, got, relative = {}, {}, {}
    for section in (".rela.plt", ".rela.dyn"):
        for rel in elf.get_section_by_name(section).iter_relocations():
            kind = rel["r_info_type"]
            addr = rel["r_offset"]
            if kind == 8:
                relative[addr] = rel["r_addend"]
            elif kind in (6, 7):
                name = symbols.get_symbol(rel["r_info_sym"]).name
                (got if kind == 6 else jumps)[addr] = name

    plt = elf.get_section_by_name(".plt")
    code = plt.data()
    names = {}
    for p in range(16, len(code), 16):
        require(code[p:p + 2] == b"\xff\x25", "unrecognized PLT entry")
        stub = plt["sh_addr"] + p
        slot = stub + 6 + struct.unpack_from("<i", code, p + 2)[0]
        names[jumps[slot]] = stub
    require(len(names) == len(jumps) and len(set(got.values())) == len(got), "import multiplicity")
    return names, {name: slot for slot, name in got.items()}, relative


def pointer_tables(elf, objects, placed, public, relative):
    """Match complete source pointer tables, including nulls, to dynamic RELATIVE entries."""
    locations = {}
    facts = []
    section = elf.get_section_by_name(".data.rel.ro")
    data, base = section.data(), section["sh_addr"]
    for unit, obj in objects.items():
        for s in obj.iter_sections():
            if not s.name.startswith(".data.rel.ro") or s["sh_size"] % 8:
                continue
            entries = relocations(obj, s.name)
            edges = {}
            for pos, kind, symbol, dest, value, addend in entries:
                address = placed.get((unit, dest)) if dest else public.get(symbol)
                if kind != 1 or address is None or pos % 8:
                    break
                edges[pos] = address + value + addend
            if not edges or len(edges) != len(entries):
                continue
            first = min(edges)
            matches = []
            for slot, va in relative.items():
                if va != edges[first]:
                    continue
                start = slot - first
                if start < base or start + s["sh_size"] > base + len(data):
                    continue
                if not all(relative.get(start + off) == edges.get(off) for off in range(0, s["sh_size"], 8)):
                    continue
                if data[start - base:start - base + s["sh_size"]] == s.data():
                    matches.append(start)
            if len(matches) == 1:
                locations[unit, s.name] = matches[0]
                facts.append(dict(unit=unit, section=s.name, va=matches[0],
                                  entries=[edges.get(off) for off in range(0, s["sh_size"], 8)]))
    return locations, facts


def resolve_field(unit, obj, name, section, value, kind, placed, public, data, pools, ro, base, plt, got):
    if section:
        if (unit, section) in placed:
            return placed[unit, section] + value
        if (unit, section) in data:
            return data[unit, section] + value
        fragment = obj.get_section_by_name(section)
        if section.startswith(".rodata.cst"):
            width = fragment["sh_entsize"]
            offset = value - value % width
            return pools[fragment.data()[offset:offset + width]] + value % width
        if fragment["sh_flags"] & 32:
            raw = fragment.data()
            string = raw[value:raw.index(0, value) + 1]
            if ro.count(string) == 1:
                return base + ro.index(string)
        return None
    if kind == 9 or (kind == 42 and name not in public):
        return got.get(name)
    return public.get(name, plt.get(name))


def link(objects, rows, placed, public, ro, ro_base, data, pools, plt, got, frames, text, base):
    records, excluded, rejected = [], [], []
    image = bytearray()
    selected = defaultdict(list)
    for (unit, section), va in sorted(placed.items()):
        if va in rows:
            selected[va].append((unit, section))
    for va, row in sorted(rows.items()):
        if row["raw_equal"]:
            continue
        size = row["end"] - va
        require(va in frames and frames[va]["end"] == row["end"], "target FDE extent")
        target = text[va - base:va - base + size]
        require(digest(target) == row["target_body_sha256"], "target code digest")
        unresolved = set()
        successful = []
        for unit, name in selected[va]:
            obj = objects[unit]
            raw = obj.get_section_by_name(name).data()
            if digest(raw) != row["source_body_sha256"]:
                continue
            code = bytearray(raw)
            operands = []
            details = []
            source_fields = relocations(obj, name)
            failed = False
            for off, kind, symbol, owner, value, addend in source_fields:
                dest = resolve_field(unit, obj, symbol, owner, value, kind, placed, public, data,
                                     pools, ro, ro_base, plt, got)
                if dest is None:
                    unresolved.add(owner or symbol)
                    failed = True
                    continue
                require(kind in (2, 4, 9, 42), "unsupported text fixup")
                if kind == 42 and symbol in public:
                    require(code[off - 2] == 0x8b and code[off - 1] & 0xc7 == 5, "RIP-relative MOV")
                    code[off - 2] = 0x8d
                operands.append((off, dest, addend))
                details.append([off, kind, symbol or owner, dest, addend])
            if failed or not operands:
                continue
            linked = apply_pc32(code, va, operands)
            if linked != target:
                rejected.append(dict(start=va, unit=unit, symbol=name[6:], sha256=digest(linked),
                                     differences=[i for i, (x, y) in enumerate(zip(linked, target)) if x != y]))
                continue
            first, dest, addend = operands[0]
            incorrect = apply_pc32(code, va, [(first, dest + 1, addend), *operands[1:]])
            require(incorrect != target, "wrong destination accepted")
            successful.append((linked, dict(unit=unit, symbol=name[6:], fields=details,
                                           wrong_destination_sha256=digest(incorrect)), raw))
        if not successful:
            excluded.append(dict(id=row["id"], start=va, symbol=row["symbol"], bytes=size,
                                 unresolved=sorted(unresolved)))
            continue
        linked, _, raw = successful[0]
        records.append(dict(id=row["id"], start=va, end=row["end"], offset=len(image),
                            fde=frames[va]["fde"], sha256=digest(linked), unlinked_sha256=digest(raw),
                            before_raw_equal_bytes=sum(x == y for x, y in zip(raw, target)),
                            builds=[entry for _, entry, _ in successful]))
        image.extend(linked)
    require(len(records) + len(excluded) == 364, "complete unresolved census partition")
    return bytes(image), records, excluded, rejected


def rebuild(objects):
    raw = (ROOT / "artifacts/node/115/hl-node").read_bytes()
    require(digest(raw) == TARGET, "node #115 SHA-256")
    elf = ELFFile(io.BytesIO(raw))
    text = elf.get_section_by_name(".text")
    ro = elf.get_section_by_name(".rodata")
    rows = read_censuses()
    extents = defaultdict(list)
    frames = {}
    for frame in fde_extents(raw)[1]:
        if frame["section"] == ".text":
            extents[frame["end"] - frame["start"]].append(frame["start"])
            frames[frame["start"]] = frame
    placed, public, candidates = text_placements(objects, extents, text.data(), text["sh_addr"], rows)
    data, blob, sections, pools, groups = read_only_run(objects, placed, ro.data(), ro["sh_addr"])
    plt, got, relative = imports(elf)
    pointers, tables = pointer_tables(elf, objects, placed, public, relative)
    data.update(pointers)
    code, records, missing, rejected = link(objects, rows, placed, public, ro.data(), ro["sh_addr"],
                                         data, pools, plt, got, frames, text.data(), text["sh_addr"])
    report = dict(target_sha256=TARGET, crate_sha256=CRATE, lock_sha256=LOCK, census_sha256=CENSUSES,
                  source_placement_fields=["offset", "ELF relocation type", "symbol or section",
                                           "destination VA", "addend"],
                  code_bytes=len(code), code_sha256=digest(code), rodata_sha256=digest(blob),
                  rodata_sections=sections, constant_pools=groups, pointer_tables=tables,
                  text_placements=[dict(unit=u, section=s, va=va, candidate_count=len(candidates[u, s]))
                                   for (u, s), va in sorted(placed.items())],
                  records=records, unresolved=missing, rejected_alternatives=rejected)
    print(len(records), "newly matched bodies,", len(code), "code bytes,", len(blob), "read-only bytes,",
          len(missing), "unresolved bodies")
    return {"linked-code.bin": code, "linked-rodata.bin": blob,
            "linked-comparison.json": (json.dumps(report, indent=2) + "\n").encode()}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--cache", type=Path, required=True, help="directory of locked .crate archives")
    parser.add_argument("--toolchain", type=Path, required=True, help="Ubuntu GCC 13.3 bin directory")
    parser.add_argument("--output-dir", type=Path, help="write results instead of checking retained files")
    args = parser.parse_args()
    with tempfile.TemporaryDirectory() as tmp:
        outputs = rebuild(build(args.toolchain.resolve(), Path(tmp), args.cache))
    for name, data in outputs.items():
        if args.output_dir is not None:
            args.output_dir.mkdir(parents=True, exist_ok=True)
            (args.output_dir / name).write_bytes(data)
        else:
            require((PACKET / name).read_bytes() == data, "rebuild changed " + name)
        print(digest(data), name)


if __name__ == "__main__":
    main()
