"""RE-002. Place three HashBuilder::update and resize_masks pairs in native layout."""
import argparse
from collections import Counter
from copy import deepcopy
from hashlib import sha256
import importlib.util
import io
import json
from pathlib import Path
import re
import struct

from elftools.elf.elffile import ELFFile

if not __debug__:
    raise RuntimeError("Use Python without -O")

HERE = Path(__file__).resolve().parent
WORK = Path("research/work-items")
CHECK = WORK / "RE-002-node115-tokio-alloy-trie-helpers/check.py"
assert sha256(CHECK.read_bytes()).hexdigest() == "7ab74f53fa140c8632a793462fe30e63d5eddb21cdaa22a78792a9cfd4d5f661"
spec = importlib.util.spec_from_file_location("helpers", CHECK)
helpers = importlib.util.module_from_spec(spec)
spec.loader.exec_module(helpers)
infer, vt, link = helpers.infer, helpers.vt, helpers.link
TOKENS = {"update":"6update17h", "resize":"12resize_masks17h"}


def compiler(folder):
    paths = [p for p in sorted(folder.glob("hl_hf_probe*.o")) if p.read_bytes()[:4] == b"\x7fELF"]
    files = {p.name: ELFFile(io.BytesIO(p.read_bytes())) for p in paths}
    rows = vt.objects(paths, lambda n: "HashBuilder" if "HashBuilder" in n and
                      any(token in n for token in TOKENS.values()) else None)
    units = {}
    for role, token in TOKENS.items():
        item, = [(m, code) for m, code in rows if token in m["symbol"]]
        units[role] = item
    assert units["resize"][0]["object"] == units["update"][0]["object"]
    assert vt.digest(units["update"][1]) == "c64cc825ca7e83595a4f33fcb7e14854594c20f5a8bc203b813d4291a9b1f1f5"
    main = files[units["update"][0]["object"]]
    required = {r["symbol"] for m, _ in units.values() for r in m["relocations"]}
    defs = {}
    for elf in files.values():
        for sym in elf.get_section_by_name(".symtab").iter_symbols():
            if sym.name not in required or not isinstance(sym["st_shndx"], int):
                continue
            if sym.name.startswith(".L") and elf is not main:
                continue
            assert sym.name not in defs, sym.name
            defs[sym.name] = (elf, sym)
    return units, main, defs


def relocations(elf, index):
    table = elf.get_section_by_name(".symtab")
    section, = [s for s in elf.iter_sections() if s["sh_type"] == "SHT_RELA" and s["sh_info"] == index]
    return {r["r_offset"]:(table.get_symbol(r["r_info_sym"]), r["r_addend"]) for r in section.iter_relocations()}


def definition(elf, sym):
    start = sym["st_value"]
    data = elf.get_section(sym["st_shndx"]).data()
    return data[start:start+sym["st_size"]]


def payload(elf, pair, length):
    sym, addend = pair
    start = sym["st_value"] + addend
    raw = elf.get_section(sym["st_shndx"]).data()
    assert 0 <= start <= len(raw)-length
    return raw[start:start+length]


def filename(path):
    suffix = re.search(rb"([a-zA-Z0-9_-]+)-[0-9]+\.[0-9]+\.[0-9]+(/src/.*)$", path)
    assert suffix
    return suffix[1] + suffix[2]


def location(elf, index):
    value = elf.get_section(index).data()
    _, size, line, col = struct.unpack("<QQII", value)
    fields = relocations(elf, index)
    assert set(fields) == {0}
    return filename(payload(elf, fields[0], size)), line, col


def descriptors(t):
    result = {}
    for pos, ref in t.rel.items():
        if not t.dr["sh_addr"] <= pos <= t.dr["sh_addr"] + t.dr["sh_size"] - 24:
            continue
        if not t.ro["sh_addr"] <= ref < t.ro["sh_addr"]+t.ro["sh_size"]:
            continue
        length, line, col = struct.unpack("<QII", t.read(t.dr, pos+8, 16))
        if not (1 <= length <= 512 and 1 <= line <= 500000 and 1 <= col < 4096):
            continue
        if ref+length <= t.ro["sh_addr"]+t.ro["sh_size"]:
            result[pos] = t.read(t.ro, ref, length), line, col
    return result


def matches(desc, compiler):
    return desc and desc[0].endswith(b"/"+compiler[0]) and desc[1:] == compiler[1:]


def anonymous(sec, name):
    return sec.name.startswith((name+".anon.", name+"..Lanon."))


def pools(t, main, defs, locations):
    resolved, notes = {}, {}
    for label, category in [(".rodata", "strings"), (".data.rel.ro", "records")]:
        data, layout, panic = bytearray(), {}, {}
        for i, sec in enumerate(main.iter_sections()):
            if not anonymous(sec, label):
                continue
            if category == "records" and not data and sec.name.startswith(".data.rel.ro.anon."):
                # The leading unrelated vtable is not referenced by either method.
                assert sec["sh_size"] == 32
                continue
            alignment = sec["sh_addralign"]
            data.extend(bytes(-len(data) % alignment))
            layout[i] = len(data)
            if category == "records" and sec["sh_size"] == 24:
                panic[len(data)] = location(main, i)
            data.extend(sec.data())
        if category == "strings":
            starts = list(infer.aligned(t, data, 1))
        else:
            first = min(panic)
            starts = []
            for p, desc in locations.items():
                if not matches(desc, panic[first]):
                    continue
                base = p-first
                if not all(matches(locations.get(base+off), expected) for off, expected in panic.items()):
                    continue
                # Only path lengths differ in otherwise identical file-backed
                # records. The paths themselves were independently checked above.
                expected = bytearray(data)
                for off in panic:
                    struct.pack_into("<Q", expected, off+8, len(locations[base+off][0]))
                if t.read(t.dr, base, len(data)) == expected:
                    starts.append(base)
        starts = sorted(starts)
        assert len(starts) == 3, (category, len(layout), len(panic), starts)
        # Paths vary with Cargo home. Omit only their length words from the
        # description of the source-side descriptor pool, after resolving it.
        for offset in panic:
            struct.pack_into("<Q", data, offset+8, 0)
        notes[category] = dict(starts=starts, bytes=len(data), entries=len(layout),
                               descriptors=len(panic), zero_path_lengths_sha256=vt.digest(data))
        for index, offset in layout.items():
            names = [main.get_section(index).name]
            names.extend(name for name, (elf, sym) in defs.items() if elf is main and
                         sym["st_shndx"] == index and sym["st_value"] == 0)
            for n in names:
                resolved[n] = ([base+offset for base in starts], category)
    return resolved, notes


def traces(t, defs, slots):
    data_section = ELFFile(io.BytesIO(t.raw)).get_section_by_name(".data")
    cycles = {}
    for pc in slots:
        if not data_section["sh_addr"] <= pc <= data_section["sh_addr"]+data_section["sh_size"]-24:
            continue
        meta = t.rel.get(pc)
        if not meta or t.rel.get(meta+64) != pc or not t.dr["sh_addr"] <= meta <= t.dr["sh_addr"]+t.dr["sh_size"]-120:
            continue
        header = t.read(t.dr, meta, 120)
        if meta+32 not in t.rel or meta+96 not in t.rel:
            continue
        if header[40:48] != struct.pack("<Q", 18) or t.read(t.ro, t.rel[meta+32], 18) != b"trie::hash_builder":
            continue
        cycles[pc] = (meta, header)
    symbols = {}
    for name, (elf, sym) in defs.items():
        if "__CALLSITE" not in name:
            continue
        site = definition(elf, sym)
        md, delta = relocations(elf, sym["st_shndx"])[0]
        data = definition(elf, md)
        fields = relocations(elf, md["st_shndx"])
        assert not delta and len(site) == 24 and len(data) == 120
        assert fields[64][0].name == name and fields[64][1] == 0
        assert payload(elf, fields[32], 18) == b"trie::hash_builder"
        source_file = payload(elf, fields[96], struct.unpack_from("<Q", data, 104)[0])
        source_name = payload(elf, fields[16], struct.unpack_from("<Q", data, 24)[0])
        path = filename(source_file)
        candidates = []
        for pc, (meta, header) in cycles.items():
            length = struct.unpack_from("<Q", header, 104)[0]
            target_file = t.read(t.ro, t.rel[meta+96], length)
            if not target_file.endswith(b"/"+path):
                continue
            expected = bytearray(data)
            name_bytes = source_name.replace(source_file, target_file)
            struct.pack_into("<Q", expected, 24, len(name_bytes))
            struct.pack_into("<Q", expected, 104, length)
            if expected != header or t.read(t.ro, t.rel[meta+16], len(name_bytes)) != name_bytes:
                continue
            if t.read(data_section, pc, 24) == site:
                candidates.append(pc)
        pc, = candidates
        symbols[name] = pc
    assert len(symbols) == len(set(symbols.values()))
    return symbols


def anchors(t):
    rows = json.loads(vt.get(HERE/"anchors.json", "1234cb5aeaf9cbbdfeb55fcaaa57c39be8a0a0b0cf9dfbc20e9fc17a7db011d8"))
    result = {}
    for key, items in rows.items():
        for r in items:
            u = r["start"]
            assert t.frames[u] == r["end"] and vt.digest(t.body(u)) == r["target_body_sha256"]
            assert key in r["label"].replace("::", "..") or (key == "panic_const_add_overflow" and
                                                             "overflow_panic3add" in r["label"])
        result[key] = [r["start"] for r in items]
    return result


def resolve(t, folder):
    probes, main, defs = compiler(folder)
    hits = helpers.scan(t, probes, 0)
    assert hits == helpers.scan(t, probes, 255)
    hits["resize"] = [helpers.nearest(u, hits["resize"]) for u in hits["update"]]
    assert len(hits["update"]) == len(set(hits["resize"])) == 3
    locations = descriptors(t)
    data, notes = pools(t, main, defs, locations)
    assert notes["records"]["bytes"] == 1472 and notes["records"]["descriptors"] == 41
    known, slots, imports, resume = infer.bindings(t)
    known["_rjem_sdallocx"] = known["_rjem_je_sdallocx"]
    callsites = traces(t, defs, slots)
    assert len(callsites) == 17
    ext = anchors(t)
    previous = WORK / "RE-002-i3929-elf-http-stack-locations/check.py"
    witness = vt.get(previous, "c98b43f90c9e23078caa10a9ed6f1af1c7698623c48a70a56d3e4ac0ae2c9667")
    assert b'(0x64fee60,8,"metadata9MAX_LEVEL")' in witness
    named = {}
    for token, (elf, sym) in defs.items():
        if "metadata9MAX_LEVEL" in token:
            addr = 0x64fee60
            value = definition(elf, sym)
            assert len(value) == 8 and t.read(ELFFile(io.BytesIO(t.raw)).get_section_by_name(".data"), addr, 8) == value
            named[token] = addr
        elif "SLICE_MASKS" in token:
            addr, = infer.aligned(t, definition(elf, sym), 1)
            named[token] = addr
        elif token.startswith((".Lanon.", "anon.")) and token not in data:
            section = elf.get_section(sym["st_shndx"])
            if section.name.startswith(".rodata."):
                value = definition(elf, sym)
                addr, = infer.aligned(t, value, 1)
            else:
                desc = location(elf, sym["st_shndx"])
                addr, = [p for p, v in locations.items() if matches(v, desc)]
            named[token] = addr
    trace_slot, = slots[0x64fee60]
    plan, sources = [], []
    for role, (m, code) in probes.items():
        for rank, u in enumerate(hits[role]):
            row = dict(role=f"trie_{role}_{u:x}", start=u, size=len(code), symbol=m["symbol"],
                       input_sha256=vt.digest(code), fields=[])
            for original in m["relocations"]:
                f = dict(original)
                token = f["symbol"]
                if token in data:
                    addr, basis = data[token][0][rank], data[token][1]
                elif token in named:
                    addr, basis = named[token], "constant"
                elif token in callsites:
                    addr, basis = callsites[token], "trace"
                elif token in imports:
                    assert f["kind"] == 9
                    f.update(address=imports[token], basis="GLOB_DAT", got_value=0)
                    row["fields"].append(f)
                    continue
                elif token == "_Unwind_Resume":
                    addr, basis = resume, "PLT"
                elif TOKENS["resize"] in token:
                    addr, basis = hits["resize"][rank], "resize"
                elif token in known:
                    addr, basis = known[token], token
                elif "panic_in_cleanup" in token:
                    addr, basis = known["panic_in_cleanup"], "panic_in_cleanup"
                else:
                    basis, = [k for k in ext if k in token]
                    choices = ext[basis]
                    if basis == "get_default":
                        size = defs[token][1]["st_size"]
                        assert size in (448, 686)
                        addr, = [x for x in choices if (t.frames[x]-x == 448) == (size == 448)]
                    elif basis == "drop_slow":
                        # BranchNodeCompact owns the replaced Arc<Vec<B256>>.
                        # Preserve nearest-to-update as a separate control.
                        addr = helpers.nearest(ext["BranchNodeCompact3new"][rank], choices)
                        other = helpers.nearest(u, choices)
                        f["control_slot"], = slots[other]
                        f["control_value"] = other
                    else:
                        addr = choices[0 if len(choices)==1 else rank]
                if f["kind"] == 9:
                    f["got_value"] = addr
                    if len(slots[addr]) != 1:
                        assert basis == "Display3fmt" and len(slots[addr]) == 2
                        f["got_candidates"] = sorted(slots[addr])
                    addr = helpers.nearest(trace_slot, slots[addr])
                f.update(address=addr, basis=basis)
                row["fields"].append(f)
            plan.append(row)
            sources.append(code)
    plan, sources = zip(*sorted(zip(plan, sources), key=lambda row: row[0]["start"]))
    return list(plan), list(sources), notes


def verify(folder, out):
    t = vt.Image(Path("artifacts/node/115/hl-node"), infer.TARGET)
    plan, sources, notes = resolve(t, folder)
    out.mkdir(parents=True, exist_ok=False)
    actual, wrong = link(out / "placed", plan, sources)
    near, cycle = deepcopy(plan), deepcopy(plan)
    for row in near:
        for f in row["fields"]:
            if f["basis"] == "drop_slow":
                f["got_value"] = f["control_value"]
                f["address"] = f["control_slot"]
    for row in cycle:
        for f in row["fields"]:
            if f["basis"] in notes:
                pool = notes[f["basis"]]
                starts = pool["starts"]
                i, = [j for j, a in enumerate(starts) if a <= f["address"] < a+pool["bytes"]]
                f["address"] += starts[(i+1) % len(starts)]-starts[i]
    closest, _ = link(out / "nearest", near, sources)
    shifted, _ = link(out / "pool", cycle, sources)
    total = raw = rotated = 0
    kinds = Counter()
    for row, source, code, bad, naive, other in zip(plan, sources, actual, wrong, closest, shifted, strict=True):
        u = row["start"]
        native = t.body(u)
        before = vt.compare(source, native, vt.bare(row["fields"]))
        after = vt.compare(code, native, [])
        nearest = vt.compare(naive, native, [])
        print(row["role"], before["raw_equal_bytes"], "->", after["raw_equal_bytes"], "/", len(code),
              "fields", len(row["fields"]), "nearest misses", nearest["raw_difference_offsets"])
        assert before["relocation_qualified"] and not before["raw_equal"]
        assert after["raw_equal"] and not after["relocation_bytes"]
        assert all(t.read(t.text, u+delta, len(code)) != code for delta in (-1,1))
        changed = bytearray(code)
        for i in range(len(code)):
            changed[i] ^= 1
            assert changed != native
            changed[i] ^= 1
        for field in row["fields"]:
            p, basis = field["offset"], field["basis"]
            assert bad[p:p+4] != native[p:p+4]
            assert (other[p:p+4] != native[p:p+4]) == (basis in notes)
            rotated += int(basis in notes)
            kinds[field["kind"]] += 1
        row.update(offset=total, output_sha256=vt.digest(code), before=before, after=after,
                   nearest=nearest, displaced=vt.compare(bad, native, []),
                   rotated=vt.compare(other, native, []))
        total += len(code)
        raw += before["raw_equal_bytes"]
    assert (len(plan), total, sum(kinds.values())) == (6, 68085, 1101)
    miss, = [r for r in plan if not r["nearest"]["raw_equal"]]
    assert miss["start"] == 0x1441bc0 and miss["nearest"]["raw_difference_offsets"] == [16772,16773]
    print("Original",raw,"linked",total,"/",total,"no exclusions")
    print("RELA types", sorted(kinds.items()), "same candidates under 00 and ff")
    print("Rejected",total,"byte flips,",len(plan)*2,"shifted starts,",sum(kinds.values()),
          "displaced fields,",rotated,"rotated references")
    report = dict(target_sha256=infer.TARGET, pools=notes, functions=plan,
                  byte_flips=total, shifted_starts=len(plan)*2, displaced_fields=sum(kinds.values()),
                  rotated_fields=rotated)
    (out/"raw-symbols.json").write_bytes(json.dumps(report, indent=2, sort_keys=True).encode()+b"\n")
    # Symbol presentation only. No code or relocation is changed.
    for row in plan:
        for item in [row, *row["fields"]]:
            item["symbol"] = re.sub(r"\.llvm\.[0-9]+$", "", item["symbol"])
    return {"input.bin": b"".join(sources), "linked.bin": b"".join(actual),
            "links.json": json.dumps(report, separators=(",", ":"), sort_keys=True).encode() + b"\n"}


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("objects", type=Path)
    parser.add_argument("output", type=Path)
    parser.add_argument("--write", action="store_true")
    args = parser.parse_args()
    for name, data in verify(args.objects, args.output).items():
        if args.write:
            (HERE / name).write_bytes(data)
        assert (HERE / name).read_bytes() == data, name
        print(vt.digest(data), name)
