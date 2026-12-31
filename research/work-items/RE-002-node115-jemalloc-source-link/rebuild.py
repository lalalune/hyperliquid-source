"""Replay the complete jemalloc .text interval in node #115 from a licensed GCC build."""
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
from types import SimpleNamespace

from elftools.elf.elffile import ELFFile

PACKET = Path(__file__).resolve().parent
DB = PACKET.parent / "RE-002-node115-rocksdb-snappy-source-link"
ZSTD = PACKET.parent / "RE-002-node115-zstd-tail-link"
LINK = "879ff78e48e16b3e28a4a4af1fe17bba9912e01b4b9696e77de6dc11224920bd"
POOLS = "86a31e3bec91a69b8e58786cd9fc05d42eea1e2009b1f65f617417a417b8b45e"
TAIL = "26587ad9fcbb9127c45ceb575f7c0f01b3edb8960d6df8b69bd3c61c8c56661e"
LOCK = "d8eab1644c91341d9a09f3a9dfc7b77857103e50fed9ca0c94dee979efd2747c"
NONSHARED = "3341391290ddd596521a61152b4e2612f4625cc85f737d875b918f6cfb2b2786"
BUILTINS = "c2ab63385e3ed4a2b5e9f2dcb58b84bf77c1365a2afb0da0ff528751359af486"
ROOTS = ("malloc", "calloc", "mallocx", "realloc", "rallocx", "sdallocx", "mallctl",
         "mallctlnametomib", "mallctlbymib", "malloc_stats_print")
if sha256((DB / "rebuild.py").read_bytes()).hexdigest() != LINK:
    raise ValueError("source linker changed")
db = SimpleNamespace(**runpy.run_path(str(DB / "rebuild.py")))
require, digest, align = db.require, db.digest, db.align
CENSUSES = dict(db.prior.CENSUSES)
CENSUSES["native-libs-wave3-tls-census"] = "90a128066e20f5db014047d393de61b8cd505692abcdbdc83f79ed0717c471d5"


def inputs():
    probe = db.WAVE / "jemalloc061-stats-prof"
    db.checked(probe / "Cargo.toml", "ad6d54a2248528cfc14ee972f83a1a0133caa3d3361d3ea34da6eabb7ea6a7af")
    db.checked(probe / "Cargo.lock", LOCK)
    rows = {}
    for name, expected in CENSUSES.items():
        census = PACKET.parent / ("RE-002-node115-" + name) / "census.json"
        for row in json.loads(db.checked(census, expected))["records"]:
            if row["crate"] == "tikv-jemalloc-sys":
                va = row["start"]
                row.setdefault("id", f"node115-vendor-{va:x}")
                require(va not in rows, "duplicate census FDE")
                rows[va] = row
    require(len(rows) == 935 and sum(r["raw_equal"] for r in rows.values()) == 40, "original census scope")
    return rows


def probe(directory, tmp):
    archive = directory / "lib/libjemalloc_pic.a"
    objects = dict(db.members(archive.read_bytes()))
    require(len(objects) == 62, "archive member count")
    sysroot = subprocess.check_output(["rustc", "+1.95.0", "--print", "sysroot"], text=True).strip()
    linker = Path(sysroot) / "lib/rustlib/x86_64-unknown-linux-gnu/bin/rust-lld"

    def link(symbols):
        result = tmp / "layout"
        layout = tmp / "layout.map"
        subprocess.run([linker, "-flavor", "gnu", "-pie", "-e", "_rjem_" + symbols[0], "--gc-sections",
                        "--unresolved-symbols=ignore-all", *["-u_rjem_" + n for n in symbols[1:]], archive,
                        "-Map=" + str(layout), "-o", result], check=True)
        return ELFFile(io.BytesIO(result.read_bytes())), layout.read_text().splitlines()

    _, negative = link([s for s in ROOTS if s != "rallocx"])
    require(sum(":(.text." in line for line in negative) == 1164, "omit rallocx control")
    linked, lines = link(ROOTS)
    groups, merged, inputs = defaultdict(list), [], []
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
        obj = objects[unit]
        i = obj.byname[name]
        for group in (".data.rel.ro", ".rodata", ".data", ".bss", ".tdata", ".text"):
            if name == group or name.startswith(group + "."):
                groups[group].append((int(addr, 16), unit, i))
                size, alignment = obj.sec[i][5], obj.sec[i][8]
                require(int(width, 16) == size, "LLD input size")
                content = None if group == ".bss" else digest(obj.data(i))
                inputs.append([unit, name, size, alignment, content, obj.relocations(i)])
                break
    fingerprint = digest(json.dumps(inputs, separators=(",", ":"), sort_keys=True).encode())
    return linked, objects, groups, merged, fingerprint


def text_locations(objects, sections, rows, frames):
    first = min(rows)
    starts = [first - v for v, u, i in sections if objects[u].sec[i][5] == rows[first]["end"] - first
              and digest(objects[u].data(i)) == rows[first]["source_body_sha256"]]
    shift, = [d for d in starts if all(v + d in frames and frames[v + d]["end"] == v + d + objects[u].sec[i][5]
                                      for v, u, i in sections)]
    placed = {(u, i): v + shift for v, u, i in sections}
    reverse = {v: k for k, v in placed.items()}
    lo, hi = min(reverse), max(reverse)
    require(len(reverse) == len(placed) == len(sections) == 1165 and set(reverse) ==
            {va for va in frames if lo <= va <= hi}, "complete ordered FDE sequence")
    for va, row in rows.items():
        unit, i = reverse[va]
        require(frames[va]["end"] == row["end"] and digest(objects[unit].data(i)) == row["source_body_sha256"],
                "original census extent and source")
    return placed, reverse, shift


def merge_addresses(linked, merged, ro, rb):
    classes = json.loads(db.checked(DB / "linked-comparison.json", POOLS))["merge_classes"]
    ranges = {(r["strings"], r["width"]): (r["first"], r["end"]) for r in classes}
    pools, report = {}, []
    section = linked.get_section_by_name(".rodata")
    blob = section.data()
    for addr, size, name in merged:
        strings = ".str1." in name
        w = int(name.split(".str1." if strings else ".cst")[1][:-1])
        pos = addr - section["sh_addr"]
        data = blob[pos:pos + size]
        hits, p = {}, 0
        while p < len(data):
            end = data.index(0, p) + 1 if strings else p + w
            hits[data[p:end]] = []
            p = align(end, w)
        p = 0
        while p < len(ro):
            end = ro.find(b"\0", p) + 1 if strings else p + w
            if not end:
                break
            fragment = ro[p:end]
            if fragment in hits:
                hits[fragment].append(rb + p)
            p = align(end, w)
        lo, hi = ranges[strings, w]
        unique = 0
        for s, sites in hits.items():
            local = [x for x in sites if lo <= x < hi]
            if len(sites) == 1:
                unique += 1
            pools[strings, w, s], = sites if len(sites) == 1 else local
        report.append(dict(strings=strings, width=w, fragments=len(hits), unique=unique, first=lo,
                           end=hi, probe_sha256=digest(data)))
    require(len(pools) == 670, "all live merge fragments")
    return pools, report, ranges


def data_locations(elf, linked, groups, objects, placed, relative, shift, ro, rb):
    local = {r["r_offset"]: r["r_addend"] for r in linked.get_section_by_name(".rela.dyn").iter_relocations()
             if r["r_info_type"] == 8}
    addresses, report = dict(placed), {}

    def pack(name, start):
        positions, cursor = {}, start
        for _, u, i in groups[name]:
            section = objects[u].sec[i]
            cursor = align(cursor, section[8])
            positions[u, i] = cursor
            cursor += section[5]
        return positions, cursor

    # Infer the pointer-table translation and independently test first-section padding against file data.
    lb, le = db.bounds(linked, ".text")
    for name in (".data.rel.ro", ".data"):
        begin, end = db.bounds(linked, name)
        refs = {p: va + shift for p, va in local.items() if begin <= p < end and lb <= va < le}
        first = min(refs)
        delta, = [p - first for p, v in relative.items() if v == refs[first]
                  and all(relative.get(q + p - first) == a for q, a in refs.items())]
        alignment = max(objects[u].sec[i][8] for _, u, i in groups[name])
        section = elf.get_section_by_name(name)
        data, base = section.data(), section["sh_addr"]
        candidates = []
        for start in range(begin + delta, begin + delta + alignment):
            positions, stop = pack(name, start)
            if min(positions.values()) != start or stop != end + delta:
                continue
            if any(positions[u, i] != v + delta for v, u, i in groups[name]
                   if any(p in refs for p in range(v, v + objects[u].sec[i][5], 8))):
                continue
            image = bytearray(stop - start)
            for (unit, index), pos in positions.items():
                source = objects[unit].data(index)
                image[pos-start:pos-start+len(source)] = source
            if image == data[start-base:stop-base]:
                candidates.append((start, stop, positions, digest(image)))
        (start, stop, positions, checksum), = candidates
        addresses.update(positions)
        report[name] = dict(first=start, end=stop, text_refs=len(refs), sections=len(positions),
                            initial_adjustment=start-begin-delta, sha256=checksum)

    # Zstandard's trailing input and a jemalloc GOT entry constrain opposite sides of this run.
    previous = json.loads(db.checked(ZSTD / "linked-comparison.json", TAIL))["bss"]
    start = max(r["va"] + r["bytes"] for r in previous)
    positions, stop = pack(".bss", start)
    lo, hi = db.bounds(elf, ".bss")
    begin, end = db.bounds(linked, ".bss")
    probe_anchor, = [v for v in db.got_slots(linked, local) if begin <= v < end]
    anchor, = [positions[u, i] + probe_anchor - v for v, u, i in groups[".bss"]
               if v <= probe_anchor < v + objects[u].sec[i][5]]
    require(lo <= start < anchor < stop <= hi and anchor in db.got_slots(elf, relative), "BSS layout")
    addresses.update(positions)
    report[".bss"] = dict(first=start, end=stop, sections=len(positions), got_anchor=anchor)

    def fields(unit, index):
        result = []
        for off, kind, (_, _, owner, value), addend in objects[unit].relocations(index):
            require(kind == 2 and (unit, owner) in placed, "source switch edge")
            result.append((off, placed[unit, owner] + value, addend))
        return result

    # Solve the first read-only jump table from its source switch edges and the table contents.
    _, u, i = groups[".rodata"][0]
    obj = objects[u]
    fixups = fields(u, i)
    initial = obj.data(i)
    off, dest, addend = fixups[0]
    require(off == 0 and len(ro) % 4 == 0, "first switch table")
    start, = [rb + p for p, (delta,) in enumerate_bytes(ro)
              if delta == dest + addend - rb - p and
              db.prior.apply_pc32(initial, rb + p, fixups) == ro[p:p+len(initial)]]
    positions, stop = pack(".rodata", start)
    image, cells = bytearray(stop - start), 0
    for (u, i), v in positions.items():
        fixups = fields(u, i)
        data = db.prior.apply_pc32(objects[u].data(i), v, fixups)
        cells += len(fixups)
        image[v-start:v-start+len(data)] = data
    require(image == ro[start-rb:stop-rb], "complete read-only data")
    addresses.update(positions)
    report[".rodata"] = dict(first=start, end=stop, pc32=cells, sections=len(positions), sha256=digest(image))

    tls, = [s for s in elf.iter_segments() if s["p_type"] == "PT_TLS"]
    td = elf.get_section_by_name(".tdata")
    (_, u, i), = groups[".tdata"]
    data = objects[u].data(i)
    require(len(data) == 2632 and td.data().count(data) == 1 and td.data().endswith(data), "TLS template")
    start = td["sh_addr"] + td["sh_size"] - len(data)
    tp = tls["p_vaddr"] + align(tls["p_memsz"], tls["p_align"])
    require(tp == db.bounds(elf, ".tbss")[1], "thread-pointer position")
    addresses[u, i] = start
    report[".tdata"] = dict(first=start, end=start+len(data), offset=start-tp, thread_pointer=tp, sha256=digest(data))
    return addresses, report, tp


def enumerate_bytes(data):
    return ((4 * i, v) for i, v in enumerate(struct.iter_unpack("<i", data)))


def witnesses(toolchain, plt, relative, frames, ranges, text, base, ro, rb):
    """Resolve the external calls separately from every jemalloc caller."""
    nonshared = toolchain.parent / "root/usr/lib/x86_64-linux-gnu/libc_nonshared.a"
    directory = subprocess.check_output(["rustc", "+1.95.0", "--print", "target-libdir"], text=True).strip()
    library = Path(directory) / "libcompiler_builtins-27cfc16bdf3bb694.rlib"
    db.checked(nonshared, NONSHARED)
    db.checked(library, BUILTINS)
    members = {
        "atexit": (nonshared, "atexit.oS", ".text"),
        "pthread_atfork": (nonshared, "pthread_atfork.oS", ".text"),
        "round": (library, "compiler_builtins-27cfc16bdf3bb694.compiler_builtins.4e30281dd23088d2-cgu.119.rcgu.o",
                  ".text.round"),
        "__popcountdi2": (library, "45c91108d938afe8-popcountdi2.o", ".text.__popcountdi2"),
    }
    dso, = [p for p, v in relative.items() if p == v]
    helpers, report = {}, {}
    for name, (archive, member, section) in members.items():
        obj = db.Object(subprocess.check_output([toolchain / "ar", "p", archive, member]))
        i = obj.byname[section]
        data, fields = obj.data(i), []
        for off, kind, (sym, _, owner, value), addend in obj.relocations(i):
            if owner:
                require(name == "round" and kind == 2, "round constant")
                fragment = obj.data(owner)[value:value+16]
                lo, hi = ranges[False, 16]
                dest, = [p for p in range(lo, hi, 16) if ro[p-rb:p-rb+16] == fragment]
            else:
                require(kind in (2, 4), "external helper field")
                dest = dso if sym == "__dso_handle" else plt[sym]
            fields.append((off, dest, addend))
        if fields:
            va, = [p for p, f in frames.items() if f["end"] - p == len(data)
                   and db.prior.apply_pc32(data, p, fields) == text[p-base:f["end"]-base]]
        else:
            require(text.count(data) == 1, "popcount placement")
            va = base + text.index(data)
        helpers[name] = va
        report[name] = dict(member=member, start=va, bytes=len(data), fields=fields,
                            sha256=digest(db.prior.apply_pc32(data, va, fields)))
    return helpers, report


def function(unit, index, va, env, counts):
    obj = env.objects[unit]
    raw = obj.data(index)
    code, details = bytearray(raw), []
    for off, kind, (sym, _, owner, value), addend in obj.relocations(index):
        require(kind in (2, 4, 9, 22, 42) and 1 <= off <= len(code) - 4, "unsupported ELF field")
        if kind == 22:
            # Use the independent probe's relaxation for the instruction, then insert node TLS geometry.
            require(off >= 3 and addend == -4 and sym == "_rjem_je_tsd_tls", "GOTTPOFF field")
            pos = va - env.start + off
            code[off-3:off] = env.probe_text[pos-3:pos]
            dest = env.public[sym] - env.tp
            method = "thread_offset"
            delta = dest
        else:
            dest, method = db.bind(unit, obj, sym, owner, value, kind, raw[off-2], env.locations,
                                   env.public, env.pools, env.helpers, env.plt, env.got, env.slots)
            if kind == 42 and method == "direct":
                require(off >= 2 and raw[off-2] == 0x8b and raw[off-1] & 0xc7 == 5, "relaxable MOV")
                code[off-2] = 0x8d
            delta = dest + addend - va - off
        struct.pack_into("<i", code, off, delta)
        counts[f"{kind}_{method}"] += 1
        details.append([off, kind, sym or obj.names[owner], dest, addend])
    negative = bytearray(code)
    field = None
    if details:
        field = details[0][0]
        displacement, = struct.unpack_from("<i", code, field)
        struct.pack_into("<i", negative, field, displacement + 1)
    else:
        negative[0] ^= 1
    build = dict(unit=unit, symbol=obj.names[index][6:], section_index=index, fields=details,
                 control_offset=field, control_sha256=digest(negative))
    return raw, bytes(code), bytes(negative), build


def rebuild(args, tmp):
    rows = inputs()
    node = db.checked(db.ROOT / "artifacts/node/115/hl-node", db.prior.TARGET)
    elf = ELFFile(io.BytesIO(node))
    frames = {r["start"]: r for r in db.prior.fde_extents(node)[1] if r["section"] == ".text"}
    ts, rs = elf.get_section_by_name(".text"), elf.get_section_by_name(".rodata")
    text, base, ro, rb = ts.data(), ts["sh_addr"], rs.data(), rs["sh_addr"]
    linked, objects, groups, merged, fingerprint = probe(args.jemalloc_dir.resolve(), tmp)
    require(fingerprint == "b3ce3cc5d89f7cac26ea39d007dfa90d8dcea27ebfe9646f2f95b3744cb824e5",
            "live input digest")
    placed, reverse, shift = text_locations(objects, groups[".text"], rows, frames)
    plt, got, relative = db.prior.imports(elf)
    locations, areas, tp = data_locations(elf, linked, groups, objects, placed, relative, shift, ro, rb)
    pools, fragments, ranges = merge_addresses(linked, merged, ro, rb)
    helpers, report = witnesses(args.toolchain.resolve(), plt, relative, frames, ranges, text, base, ro, rb)
    probe_text = linked.get_section_by_name(".text").data()
    start, end = min(reverse), frames[max(reverse)]["end"]
    require(start == db.bounds(linked, ".text")[0] + shift and end == start + len(probe_text), "layout bounds")
    env = SimpleNamespace(objects=objects, locations=locations, public=db.symbol_locations(objects, locations),
                          pools=pools, helpers=helpers, plt=plt, got=got, slots=db.got_slots(elf, relative),
                          tp=tp, probe_text=probe_text, start=start)
    records, image, counts = [], bytearray(), Counter()
    whole, total = bytearray(probe_text), 0
    for va, (unit, i) in sorted(reverse.items()):
        raw, code, negative, build = function(unit, i, va, env, counts)
        stop = frames[va]["end"]
        target = text[va-base:stop-base]
        require(code == target and negative != target, "complete raw comparison " + hex(va))
        whole[va-start:stop-start] = code
        total += len(code)
        if va in rows:
            row = rows[va]
            require(digest(target) == row["target_body_sha256"] and row["raw_equal"] == (raw == target),
                    "census target hash and equality")
            if row["raw_equal"]:
                continue
            identifier = row["id"]
        else:
            identifier = f"node115-jemalloc-link-{va:x}"
        records.append(dict(id=identifier, start=va, end=stop, offset=len(image), fde=frames[va]["fde"],
                            sha256=digest(code), unlinked_sha256=digest(raw),
                            before_raw_equal_bytes=sum(x == y for x, y in zip(raw, target)), builds=[build]))
        image.extend(code)
    require(len(records) == 1125 and whole == text[start-base:end-base], "complete jemalloc text with padding")
    result = dict(target_sha256=db.prior.TARGET, lock_sha256=LOCK, live_inputs_sha256=fingerprint,
                  nonshared_sha256=NONSHARED, builtins_sha256=BUILTINS, census_sha256=CENSUSES,
                  rocksdb_report_sha256=POOLS, zstd_tail_sha256=TAIL, roots=["_rjem_" + s for s in ROOTS],
                  source_placement_fields=["offset", "ELF relocation type", "symbol or section",
                                           "destination VA or signed thread offset for type 22", "addend"],
                  input_rows=len(rows), verified_prior_raw_equal=40, code_bytes=len(image), code_sha256=digest(image),
                  text_layout=dict(start=start, end=end, fdes=len(reverse), probe_delta=shift, dropped_rallocx_count=1164,
                                   body_bytes=total, alignment_bytes=len(whole)-total, sha256=digest(whole)),
                  sections=areas, merge_classes=fragments, fixups=dict(sorted(counts.items())),
                  helper_witnesses=report, unresolved=[])
    header = json.dumps(result, indent=2, sort_keys=True)[:-2]
    body = ",\n".join(json.dumps(r, separators=(",", ":"), sort_keys=True) for r in records)
    manifest = (header + ',\n  "records": [\n' + body + '\n  ]\n}\n').encode()
    print(len(records), "additional FDEs,", len(image), "code bytes,", len(whole), "contiguous bytes")
    print(digest(whole), "complete text including alignment")
    return {"linked-code.bin": bytes(image), "linked-comparison.json": manifest}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--jemalloc-dir", type=Path, required=True, help="jemalloc061-stats-prof build output")
    parser.add_argument("--toolchain", type=Path, required=True, help="Ubuntu GCC 13.3 toolchain bin directory")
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
