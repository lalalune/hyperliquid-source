"""RE-002. Link Rust ProofRetainer and support methods in the observed #115 layout."""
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
CHECK = WORK / "RE-002-node115-tokio-alloy-trie-update/check.py"
assert sha256(CHECK.read_bytes()).hexdigest() == "a291d090a5ec44f71702bf400dda4281cc80f3cf4bcff308c20c67a17fd678d2"
spec = importlib.util.spec_from_file_location("update", CHECK)
update = importlib.util.module_from_spec(spec)
spec.loader.exec_module(update)
helpers, infer, vt, link = update.helpers, update.infer, update.vt, update.link
definition, relocations, payload = update.definition, update.relocations, update.payload
filename, location, matches = update.filename, update.location, update.matches
TOKENS = {
    "unchecked": "16retain_unchecked",
    "branch": "19retain_branch_proof",
    "extension": "22retain_extension_proof",
    "leaf": "17retain_leaf_proof",
    "maybe": "21maybe_track_nontarget",
    "track": "12track_branch",
    "nontarget": "15track_nontarget",
    "prefix": "15is_prefix_added",
    "mask": "16get_removed_mask",
    "insert": "9hashbrown3map28HashMap$LT$K$C$V$C$S$C$A$GT$6insert",
    "ends": "7Nibbles9ends_with",
    "hex": "9const_hex12encode_inner",
}


def compiler(folder):
    paths = [p for p in sorted(folder.glob("hl_hf_probe*.o")) if p.read_bytes()[:4] == b"\x7fELF"]
    files = {p.name: ELFFile(io.BytesIO(p.read_bytes())) for p in paths}
    rows = vt.objects(paths, lambda n: 1 if any(k+"17h" in n for k in TOKENS.values()) else None)
    units = {}
    for role, token in TOKENS.items():
        choices = [(m, c) for m, c in rows if token+"17h" in m["symbol"]]
        if role == "insert":
            choices = [(m, c) for m, c in choices if ".alloy_trie." in m["object"]]
        if role == "hex":
            needed = {r["symbol"] for r in units["unchecked"][0]["relocations"]}
            choices = [(m, c) for m, c in choices if m["symbol"] in needed]
        units[role], = choices
    main = files[units["unchecked"][0]["object"]]
    tracker = files[units["track"][0]["object"]]
    value = next(i for i, s in enumerate(main.iter_sections())
                 if s.name.startswith(".data.rel.ro..Lanon.") and s.name.endswith(".5"))
    debug = relocations(main, value)[24][0].name
    assert "DebugValue" in debug
    units["debug"], = vt.objects(paths, lambda n: 1 if n == debug else None)
    required = {r["symbol"].removeprefix(".data.") for m, _ in units.values() for r in m["relocations"]}
    defs = {}
    for elf in files.values():
        for sym in elf.get_section_by_name(".symtab").iter_symbols():
            if sym.name not in required or not isinstance(sym["st_shndx"], int):
                continue
            if not sym.name.startswith(".L"):
                assert sym.name not in defs, sym.name
                defs[sym.name] = (elf, sym)
    return units, main, tracker, defs, files


def anchors(t):
    rows = json.loads(vt.get(HERE/"anchors.json", "21f6304b61c3b01bd2373c86ce32c77d443a5d15055aa9fc3c3fee075a68a7dc"))
    for r in rows:
        u = r["start"]
        assert t.frames[u] == r["end"] and vt.digest(t.body(u)) == r["target_body_sha256"]

    def find(token):
        u, = [r["start"] for r in rows if token in r["label"]]
        return u

    tables = {}
    for stem in ("static", "promotable_even", "promotable_odd"):
        keys = [stem+"_"+method for method in ("clone", "to_vec", "to_mut", "is_unique", "drop")]
        if stem != "static":
            keys[3] = "promotable_is_unique"
        targets = [find(k) for k in keys]
        addr, = [p for p, dst in t.rel.items() if dst == targets[0]
                 and all(t.rel.get(p+8*i) == v for i, v in enumerate(targets))]
        tables[stem] = addr
    return tables, {k: find(k) for k in ("maybe_track_nontarget", "slice_index_fail", "hash_one",
                                         "do_reserve_and_handle", "reserve_rehash")}


def data_pools(t, main, tracker, hits):
    locations = update.descriptors(t)
    data, notes = update.pools(t, main, {}, locations)

    def resolve(elf, number):
        i, = [i for i, s in enumerate(elf.iter_sections())
              if s.name.startswith((".data.rel.ro..Lanon.", ".rodata..Lanon.")) and s.name.endswith(f".{number}")]
        return i, elf.get_section(i)

    single = {}
    # The inlined fourth group has no leaf, branch or extension FDEs.
    # Its event records and strings are pooled with other specializations.
    i, s = resolve(main, 2)
    panic = location(main, i)
    known = data[s.name][0]
    p, = [u for u, d in locations.items() if matches(d, panic) and u not in known]
    single[s.name] = p
    _, literals = resolve(main, 3)
    string, = sorted(set(infer.aligned(t, literals.data(), 1))-set(data[literals.name][0]))
    single[literals.name] = string
    _, message = resolve(main, 0)
    single[message.name] = helpers.nearest(string, infer.aligned(t, message.data(), 1))
    for n in (4, 6):
        _, sec = resolve(main, n)
        records = data[sec.name][0]
        shared, = set(t.rel[v+24] for v in records)
        choices = [q-24 for q, ref in t.rel.items() if ref == shared and
                   t.dr["sh_addr"]+24 <= q <= t.dr["sh_addr"]+t.dr["sh_size"]-8 and
                   t.read(t.dr, q-24, 32) == sec.data()]
        addr = helpers.nearest(p, choices)
        single[sec.name] = addr
        if n == 4:
            first = addr
        else:
            assert addr == p+24
    _, sec = resolve(main, 5)
    debug = set(hits["debug"])
    candidates = sorted(q-24 for q, ref in t.rel.items() if first < q-24 < p
                        and ref in debug and t.read(t.dr, q-24, 32) == sec.data())
    # First compatible DebugValue table following the shared Arguments table.
    # The alternative closest table to the panic location is relinked below.
    single[sec.name] = candidates[0]
    notes["fourth"] = dict(panic=p, string=string, debug_candidates=candidates)
    assert len(candidates) > 1

    tracking = {}
    for n in (26, 31):
        i, sec = resolve(tracker, n)
        panic = location(tracker, i)
        addr, = [u for u, d in locations.items() if matches(d, panic)]
        tracking[sec.name] = addr
        if n == 26:
            for off, index in [(24, 28), (56, 29)]:
                _, value = resolve(tracker, index)
                assert t.read(t.dr, addr+off, 32) == value.data()
                assert addr+off+24 in t.rel
                tracking[value.name] = addr+off
    _, msg = resolve(tracker, 24)
    _, branch = resolve(tracker, 27)
    _, other = resolve(tracker, 32)
    addr, = infer.aligned(t, msg.data()+branch.data(), 1)
    tracking[msg.name], tracking[branch.name] = addr, addr+msg["sh_size"]
    tracking[other.name], = infer.aligned(t, other.data(), 1)
    return data, single, tracking, locations, notes


def traces(t, defs, slots):
    data_section = ELFFile(io.BytesIO(t.raw)).get_section_by_name(".data")
    cycles = {}
    for pc in set(slots) | set(t.rel):
        if not data_section["sh_addr"] <= pc <= data_section["sh_addr"]+data_section["sh_size"]-24:
            continue
        meta = t.rel.get(pc)
        if not meta or t.rel.get(meta+64) != pc or not t.dr["sh_addr"] <= meta <= t.dr["sh_addr"]+t.dr["sh_size"]-120:
            continue
        header = t.read(t.dr, meta, 120)
        if meta+32 not in t.rel or meta+96 not in t.rel:
            continue
        if header[40:48] != struct.pack("<Q", 20) or t.read(t.ro, t.rel[meta+32], 20) != b"trie::proof_retainer":
            continue
        cycles[pc] = (meta, header)
    symbols = {}
    for name, (elf, sym) in defs.items():
        if "__CALLSITE" not in name:
            continue
        site = definition(elf, sym)
        md, delta = relocations(elf, sym["st_shndx"])[0]
        assert md["st_value"] == 0
        data = elf.get_section(md["st_shndx"]).data()
        fields = relocations(elf, md["st_shndx"])
        assert not delta and len(site) == 24 and len(data) == 120
        assert fields[64][0]["st_shndx"] == sym["st_shndx"] and fields[64][1] == 0
        assert payload(elf, fields[32], 20) == b"trie::proof_retainer"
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


def resolve(t, folder):
    probes, main, tracker, defs, files = compiler(folder)
    hits = helpers.scan(t, probes, 0)
    assert hits == helpers.scan(t, probes, 255)
    assert len(hits["unchecked"]) == 4 and len(hits["hex"]) == 8
    grouped = {helpers.nearest(u, hits["unchecked"]): rank for rank, u in enumerate(hits["leaf"])}
    assert len(grouped) == 3
    tables, known = anchors(t)
    data, single, tracking, locations, notes = data_pools(t, main, tracker, hits)
    anchor, slots, imports, resume = infer.bindings(t)
    elf = ELFFile(io.BytesIO(t.raw))
    symbols = elf.get_section_by_name(".dynsym")
    imports["bcmp"], = [r["r_offset"] for r in elf.get_section_by_name(".rela.dyn").iter_relocations()
                        if r["r_info_type"] == 6 and symbols.get_symbol(r["r_info_sym"]).name == "bcmp"]
    callsites = traces(t, defs, slots)
    assert len(callsites) == 5
    ext = update.anchors(t)
    for key in ("__is_enabled", "DefaultCallsite8register", "expect_failed", "panic_invalid_index"):
        known[key], = ext[key]
    sizes = {sym["st_size"] for token, (_, sym) in defs.items() if "get_default" in token}
    assert sizes == {448}
    known["get_default"], = [p for p in ext["get_default"] if t.frames[p]-p in sizes]
    notes["other_dispatcher"], = [p for p in ext["get_default"] if t.frames[p]-p not in sizes]
    known["_rjem_sdallocx"] = anchor["_rjem_je_sdallocx"]
    known["_rjem_malloc"] = anchor["_rjem_je_malloc"]
    for key in ("panic_in_cleanup", "handle_error"):
        known[key] = anchor[key]
    previous = WORK / "RE-002-i3929-elf-http-stack-locations/check.py"
    witness = vt.get(previous, "c98b43f90c9e23078caa10a9ed6f1af1c7698623c48a70a56d3e4ac0ae2c9667")
    assert b'(0x64fee60,8,"metadata9MAX_LEVEL")' in witness
    known["metadata9MAX_LEVEL"] = 0x64fee60
    for token, (owner, sym) in defs.items():
        if "metadata9MAX_LEVEL" in token:
            assert definition(owner, sym) == t.read(elf.get_section_by_name(".data"), 0x64fee60, 8)
        if "SLICE_MASKS" in token:
            known["SLICE_MASKS"], = infer.aligned(t, definition(owner, sym), 1)
        if token.startswith("anon.") and sym["st_size"] == 24:
            desc = location(owner, sym["st_shndx"])
            known[token], = [p for p, v in locations.items() if matches(v, desc)]
        if ("PROMOTABLE" in token or token.startswith("anon.")) and sym["st_size"] == 40:
            refs = relocations(owner, sym["st_shndx"])
            assert set(refs) == set(range(0, 40, 8))
            stem, = [k for k in tables if k+"_clone" in refs[0][0].name]
            known[token] = tables[stem]

    insert = files[probes["insert"][0]["object"]]
    constant, = [s for s in insert.get_section_by_name(".symtab").iter_symbols() if s.name == ".LCPI2_0"]
    block = payload(insert, (constant, 0), 16)
    notes["insert_vectors"] = sorted(infer.aligned(t, block, 16))
    assert len(notes["insert_vectors"]) == 3
    known[constant.name] = notes["insert_vectors"][0]
    plan, sources = [], []
    for role, (m, code) in probes.items():
        if role in ("hex", "debug"):
            continue
        for u in hits[role]:
            group = helpers.nearest(u, hits["unchecked"])
            row = dict(role=f"trie_{role}_{u:x}", start=u, size=len(code), symbol=m["symbol"],
                       input_sha256=vt.digest(code), fields=[])
            for original in m["relocations"]:
                f = dict(original)
                token = f["symbol"]
                if token in data:
                    if group in grouped:
                        addr, basis = data[token][0][grouped[group]], data[token][1]
                    else:
                        addr, basis = single[token], "fourth"
                elif token in tracking:
                    addr, basis = tracking[token], "tracking"
                elif token.removeprefix(".data.") in callsites:
                    addr, basis = callsites[token.removeprefix(".data.")], "trace"
                elif token in imports:
                    assert f["kind"] == 9
                    f.update(address=imports[token], basis="GLOB_DAT", got_value=0)
                    row["fields"].append(f)
                    continue
                elif token == "_Unwind_Resume":
                    addr, basis = resume, "PLT"
                elif any(k+"17h" in token for k in TOKENS.values()):
                    basis, = [k for k, v in TOKENS.items() if v+"17h" in token]
                    options = list(hits[basis])
                    if basis == "maybe":
                        options.append(known["maybe_track_nontarget"])
                    addr = helpers.nearest(u, options)
                else:
                    key, = [k for k in known if k in token]
                    addr = known[key]
                    basis = "constant" if key.startswith(("anon.", ".LCPI")) or "VTABLE" in key else key
                if f["kind"] == 9:
                    f["got_value"] = addr
                    addr, = slots[addr]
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
            basis = f["basis"]
            original = f["address"]
            if basis in ("strings", "records"):
                pool = notes[basis]
                starts = pool["starts"]
                i, = [j for j, a in enumerate(starts) if a <= original < a + pool["bytes"]]
                f["address"] += starts[(i+1) % len(starts)]-starts[i]
            elif basis == "fourth" and original == notes["fourth"]["debug_candidates"][0]:
                f["address"] = notes["fourth"]["debug_candidates"][-1]
            elif basis == "get_default":
                f["address"] = notes["other_dispatcher"]
            elif f["symbol"] == ".LCPI2_0":
                f["address"] = notes["insert_vectors"][1]
            if original != f["address"]:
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
    assert (len(plan), total, sum(kinds.values())) == (21, 18516, 346)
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
