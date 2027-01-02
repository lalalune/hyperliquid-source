"""RE-002. Compare the Alloy block-root specialization of HashBuilder and its callers."""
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
CHECK = WORK / "RE-002-node115-tokio-alloy-trie-proofs/check.py"
assert sha256(CHECK.read_bytes()).hexdigest() == "21bb6176abc55ddd5e0197d552d95aa24049f77a6f25960ff25ec6bb1fa780b3"
spec = importlib.util.spec_from_file_location("proofs", CHECK)
proofs = importlib.util.module_from_spec(spec)
spec.loader.exec_module(proofs)
update, helpers, infer, vt, link = proofs.update, proofs.helpers, proofs.infer, proofs.vt, proofs.link
ROOTS = WORK / "RE-002-alloy-block-roots"
METHODS = {
    "update": (4, "6update17h", 25942),
    "resize": (4, "12resize_masks17h", 1027),
    "log": (4, "13log_key_value17h", 609),
    "root": (4, "4root17h", 342),
    "maybe": (4, "21maybe_track_nontarget17h", 241),
    "tx": (12, "30ordered_trie_root_with_encoder17h", 999),
    "receipt": (5, "30ordered_trie_root_with_encoder17h", 3482),
    "bloom": (4, "14accrue_raw_log17h", 812),
    "branch": (4, "BranchNodeCompact3new17h", 474),
    "span": (4, "40drop_in_place$LT$tracing", 123),
    "entered": (4, "47drop_in_place$LT$tracing", 195),
    "inner": (4, "69drop_in_place$LT$core..option..Option$LT$tracing..span..Inner", 35),
}


def compiler(folder):
    units, files, definitions = {}, {}, {}
    for count in (4, 5, 12):
        paths = [p for p in sorted((folder/str(count)).glob("hl_tr_probe*.o")) if p.read_bytes()[:4] == b"\x7fELF"]
        objects = {p.name: ELFFile(io.BytesIO(p.read_bytes())) for p in paths}
        rows = vt.objects(paths, lambda n: 1 if any(k == count and name in n for k, name, _ in METHODS.values()) else None)
        for role, (k, name, size) in METHODS.items():
            if k != count:
                continue
            units[role], = [(m, c) for m, c in rows if name in m["symbol"] and len(c) == size]
            files[role] = objects[units[role][0]["object"]]
        need = {r["symbol"] for role, (m, _) in units.items() if METHODS[role][0] == count for r in m["relocations"]}
        public = {}
        for elf in objects.values():
            for sym in elf.get_section_by_name(".symtab").iter_symbols():
                if sym.name in need and not sym.name.startswith(".L") and isinstance(sym["st_shndx"], int):
                    assert sym.name not in public, sym.name
                    public[sym.name] = elf, sym
        for role, elf in files.items():
            if METHODS[role][0] != count:
                continue
            local = {s.name:(elf, s) for s in elf.get_section_by_name(".symtab").iter_symbols()
                     if s.name in need and s.name.startswith(".L") and isinstance(s["st_shndx"], int)}
            definitions[role] = public | local
    assert all(files[k] is files["update"] for k in ("resize", "log", "root", "maybe", "span", "entered"))
    return units, files, definitions


def index(sec):
    match = re.fullmatch(r"\.(?:rodata|data\.rel\.ro)\.\.Lanon\.[a-f0-9]{32}\.([0-9]+)", sec.name)
    return int(match[1]) if match else -1


def pool(t, elf, locations):
    data, notes = {}, {}
    for label, first, last, category in ((".rodata.", 5, 101, "strings"), (".data.rel.ro.", 7, 100, "descriptors")):
        raw, layout, panic = bytearray(), {}, {}
        for i, sec in enumerate(elf.iter_sections()):
            if not sec.name.startswith(label) or not first <= index(sec) <= last:
                continue
            raw.extend(bytes(-len(raw) % sec["sh_addralign"]))
            layout[sec.name] = len(raw)
            if category == "descriptors" and sec["sh_size"] == 24:
                panic[len(raw)] = update.location(elf, i)
            raw.extend(sec.data())
        if category == "strings":
            starts = list(infer.aligned(t, raw, 1))
        else:
            starts = []
            for p, desc in locations.items():
                if not update.matches(desc, panic[0]):
                    continue
                if not all(update.matches(locations.get(p+off), val) for off, val in panic.items()):
                    continue
                expected = bytearray(raw)
                for off in panic:
                    struct.pack_into("<Q", expected, off+8, len(locations[p+off][0]))
                if t.read(t.dr, p, len(expected)) == expected:
                    starts.append(p)
        assert len(starts) == 1, (category, len(raw), len(panic), starts)
        base, = starts
        for off in panic:
            struct.pack_into("<Q", raw, off+8, 0)
        notes[category] = dict(start=base, size=len(raw), count=len(layout), locations=len(panic),
                               zero_path_lengths_sha256=vt.digest(raw))
        for section, off in layout.items():
            data[section] = base+off
    return data, notes


def anchors(t):
    rows = json.loads(vt.get(HERE/"anchors.json", "2fbe125181cf1fe28b3e862ab27f5b27e9d87a3246f8fd8be90971a09755c785"))
    result = {}
    for key, item in rows.items():
        u = item["start"]
        assert t.frames[u] == item["end"] and vt.digest(t.body(u)) == item["target_body_sha256"]
        token = {"tracing_drop_slow":"drop_slow", "hash_builder..HashBuilder":"HashBuilder cleanup"}.get(key, key)
        assert token in item["label"].replace("::", "..")
        result[key] = u
    return result


def candidates(t, folder, units, anchors):
    supporting = {}
    for role, key in [("log", "Display$GT$3fmt"), ("branch", "TrieMask")]:
        name, = [f["symbol"].removeprefix(".text.") for f in units[role][0]["relocations"] if key in f["symbol"]]
        supporting[key], = vt.objects(sorted((folder/"4").glob("hl_tr_probe*.o")), lambda n: 1 if n == name else None)
    probes = units | supporting
    hits = helpers.scan(t, probes, 0)
    assert hits == helpers.scan(t, probes, 255)
    assert len(hits["branch"]) == 4
    update_pc, = hits["update"]
    for role in units:
        if role == "branch":
            continue
        if role in ("resize", "log", "span", "entered", "inner"):
            hits[role] = [helpers.nearest(update_pc, hits[role])]
        assert len(hits[role]) == 1
    assert hits["entered"] == [anchors["EnteredSpan"]]
    assert hits["span"] == [anchors["tracing..span..Span"]]
    assert hits["maybe"] == [anchors["maybe_track_nontarget"]]
    assert anchors["BranchNodeCompact3new"] in hits["branch"]
    return hits


def metadata(t, definitions, slots):
    defs = definitions["update"]
    calls = {k: v for k, v in defs.items() if "__CALLSITE" in k}
    builder = update.traces(t, {k:v for k, v in calls.items() if "HashBuilder" in k}, slots)
    retained = proofs.traces(t, {k:v for k, v in calls.items() if "ProofRetainer" in k}, slots)
    assert len(builder) == 18 and len(retained) == 2
    level = 0x64fee60
    previous = WORK / "RE-002-i3929-elf-http-stack-locations/check.py"
    witness = vt.get(previous, "c98b43f90c9e23078caa10a9ed6f1af1c7698623c48a70a56d3e4ac0ae2c9667")
    assert b'(0x64fee60,8,"metadata9MAX_LEVEL")' in witness
    value, = [update.definition(*v) for k, v in defs.items() if "metadata9MAX_LEVEL" in k]
    assert value == t.read(ELFFile(io.BytesIO(t.raw)).get_section_by_name(".data"), level, 8)
    return builder | retained, level


def literal(t, token, role, files, definitions, locations, tables, data, notes, rank):
    if token in definitions[role]:
        elf, sym = definitions[role][token]
        i = sym["st_shndx"]
    else:
        elf, sym = files[role], None
        i = elf.get_section_index(token)
    sec = elf.get_section(i)
    if sec.name in data:
        return data[sec.name], "descriptor_pool" if sec.name.startswith(".data.") else "string_pool", None
    if sec.name.startswith(".rodata"):
        vector = token.startswith(".LCPI")
        if vector:
            value = update.payload(elf, (sym, 0), 16)
        else:
            value = update.definition(elf, sym) if sym else sec.data()
        starts = list(infer.aligned(t, value, 16 if vector else 1))
        if vector:
            assert len(starts) == 2
            return starts[0], "aligned_vector", starts[1]
        if value == b"\xc0\x00":
            assert sec.name == ".rodata.str1.1"
            choices = [p for p in starts if p > t.ro["sh_addr"] and t.read(t.ro, p-1, 1) == b"\x00"]
            return choices[0], "merged_string", choices[1]
        if len(starts) == 4:
            assert value.startswith(b"Cannot truncate")
            return helpers.nearest(notes["strings"]["start"], starts), "truncate", starts[0]
        addr, = starts
        return addr, "literal", None
    assert sec.name.startswith(".data.rel.ro.")
    if sec["sh_size"] == 40:
        fields = update.relocations(elf, i)
        assert set(fields) == set(range(0, 40, 8))
        stem, = [k for k in tables if k+"_clone" in fields[0][0].name]
        return tables[stem], stem, None
    if sec["sh_size"] == 376:
        matching, = [s for s in files["update"].iter_sections()
                     if s.name in data and s["sh_size"] == 376 and s.data() == sec.data()]
        return data[matching.name], "shared_table", None
    desc = update.location(elf, i)
    choices = sorted(p for p, value in locations.items() if update.matches(value, desc))
    if role == "branch":
        assert len(choices) == 4
        return choices[rank], "branch_descriptor", choices[(rank+1) % 4]
    if len(choices) == 1:
        return choices[0], "unique_descriptor", None
    addr = helpers.nearest(notes["descriptors"]["start"], choices)
    return addr, "group_descriptor", next(p for p in choices if p != addr)


def resolve(t, folder):
    units, files, definitions = compiler(folder)
    earlier = vt.get(ROOTS/"bodies.bin", "01249228ae2bb6a5c96536a8de08ffec921acab8b76ae6abf78d98266983ff3a")
    assert b"".join(units[k][1] for k in ("update", "tx", "receipt")) == earlier
    known = anchors(t)
    known["15track_nontarget"] = known.pop("track_nontarget")
    hits = candidates(t, folder, units, known)
    known["6update17h"], = hits["update"]
    known["12resize_masks17h"], = hits["resize"]
    known["4root17h"], = hits["root"]
    known["tracing..span..Inner"], = hits["inner"]
    locations = update.descriptors(t)
    data, notes = pool(t, files["update"], locations)
    assert notes["strings"]["size"] == 558 and notes["descriptors"]["size"] == 2016
    tables, _ = proofs.anchors(t)
    bases, slots, imports, resume = infer.bindings(t)
    calls, level = metadata(t, definitions, slots)
    known["metadata9MAX_LEVEL"] = level
    known["_rjem_malloc"], known["_rjem_sdallocx"] = bases["_rjem_je_malloc"], bases["_rjem_je_sdallocx"]
    for k in ("KECCAK_ASM_SHA3_absorb", "KECCAK_ASM_SHA3_squeeze", "panic_in_cleanup", "handle_error"):
        known[k] = bases[k]
    external = update.anchors(t)
    for key in ("DefaultCallsite8register", "Display3fmt", "__is_enabled", "expect_failed", "grow_one",
                "panic_bounds_check", "panic_const_add_overflow", "panic_const_shl_overflow", "panic_const_sub_overflow",
                "panic_fmt", "panic_invalid_index", "panic_invalid_slice", "unwrap_failed"):
        known[key], = external[key]
    level_slot, = slots[level]
    plan, sources = [], []
    for role, (m, code) in units.items():
        for rank, u in enumerate(hits[role]):
            row = dict(role=f"trie_{role}_{u:x}", start=u, size=len(code), symbol=m["symbol"],
                       input_sha256=vt.digest(code), fields=[])
            for original in m["relocations"]:
                f = dict(original)
                token, alternate = f["symbol"], None
                if token in calls:
                    addr, basis = calls[token], "trace"
                elif token in imports:
                    assert f["kind"] == 9
                    f.update(address=imports[token], basis="GLOB_DAT", got_value=0)
                    row["fields"].append(f)
                    continue
                elif token == "_Unwind_Resume":
                    addr, basis = resume, "PLT"
                elif "get_default" in token:
                    size = definitions[role][token][1]["st_size"]
                    assert size in (448, 686)
                    choices = external["get_default"]
                    addr, = [p for p in choices if (t.frames[p]-p == 448) == (size == 448)]
                    alternate, = [p for p in choices if p != addr]
                    basis = "dispatcher"
                elif "drop_slow" in token:
                    basis = "drop_slow" if role == "update" else "tracing_drop_slow"
                    addr = known[basis]
                elif "TrieMask" in token or "Display$GT$3fmt" in token:
                    basis = "TrieMask" if "TrieMask" in token else "Display$GT$3fmt"
                    anchor = known["track_branch"] if basis == "TrieMask" else known["keccak256"]
                    addr = helpers.nearest(anchor, hits[basis])
                    alternate = helpers.nearest(hits["update"][0], hits[basis])
                elif (token.startswith(("anon.", ".L", ".data.", ".rodata.")) or
                      "PROMOTABLE" in token or "SLICE_MASKS" in token):
                    addr, basis, alternate = literal(t, token, role, files, definitions, locations,
                                                     tables, data, notes, rank)
                else:
                    matches = [k for k in known if k in token]
                    assert len(matches) == 1, (role, token, matches)
                    basis, = matches
                    addr = known[basis]
                if f["kind"] == 9:
                    f["got_value"] = addr
                    if len(slots[addr]) != 1:
                        assert basis == "Display3fmt" and len(slots[addr]) == 2, (basis, slots[addr])
                        f["got_candidates"] = sorted(slots[addr])
                    addr = helpers.nearest(level_slot, slots[addr])
                    if alternate is not None:
                        f["other_value"] = alternate
                        alternate = helpers.nearest(level_slot, slots[alternate])
                if alternate is not None:
                    assert addr != alternate
                    f["other_address"] = alternate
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
    cycle = deepcopy(plan)
    alternatives = set()
    for row in cycle:
        for f in row["fields"]:
            if "other_address" in f:
                f["address"] = f["other_address"]
                if "other_value" in f:
                    f["got_value"] = f["other_value"]
                alternatives.add((row["start"], f["offset"]))
    shifted, _ = link(out / "pool", cycle, sources)
    total = raw = 0
    kinds = Counter()
    for row, source, code, bad, other in zip(plan, sources, actual, wrong, shifted, strict=True):
        u = row["start"]
        native = t.body(u)
        before = vt.compare(source, native, vt.bare(row["fields"]))
        after = vt.compare(code, native, [])
        print(row["role"], before["raw_equal_bytes"], "->", after["raw_equal_bytes"], "/", len(code),
              "fields", len(row["fields"]), "remaining", after["raw_difference_offsets"])
        assert before["relocation_qualified"] and not before["raw_equal"]
        assert after["raw_equal"] and not after["relocation_bytes"]
        assert all(t.read(t.text, u+delta, len(code)) != code for delta in (-1,1))
        changed = bytearray(code)
        for i in range(len(code)):
            changed[i] ^= 1
            assert changed != native
            changed[i] ^= 1
        for field in row["fields"]:
            p = field["offset"]
            assert bad[p:p+4] != native[p:p+4]
            assert (other[p:p+4] != native[p:p+4]) == ((u, p) in alternatives)
            kinds[field["kind"]] += 1
        row.update(offset=total, output_sha256=vt.digest(code), before=before, after=after,
                   displaced=vt.compare(bad, native, []), rotated=vt.compare(other, native, []))
        total += len(code)
        raw += before["raw_equal_bytes"]
    assert (len(plan), total, sum(kinds.values())) == (15, 35703, 594)
    print("Original", raw, "linked", total, "/", total, "no exclusions")
    print("RELA types", sorted(kinds.items()), "same candidates under 00 and ff")
    print("Rejected", total, "byte flips,", len(plan)*2, "shifted starts,", sum(kinds.values()),
          "displaced fields,", len(alternatives), "alternative destinations")
    report = dict(target_sha256=infer.TARGET, pools=notes, functions=plan,
                  byte_flips=total, shifted_starts=len(plan)*2, displaced_fields=sum(kinds.values()),
                  rotated_fields=len(alternatives))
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
