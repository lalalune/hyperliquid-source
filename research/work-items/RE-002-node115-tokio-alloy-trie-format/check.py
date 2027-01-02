"""RE-002. Resolve trie producers and Nibbles formatters from compiler sections and ordered pools."""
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
CHECK = Path("research/work-items/RE-002-node115-tokio-alloy-trie-helpers/check.py")
assert sha256(CHECK.read_bytes()).hexdigest() == "7ab74f53fa140c8632a793462fe30e63d5eddb21cdaa22a78792a9cfd4d5f661"
spec = importlib.util.spec_from_file_location("helpers", CHECK)
helpers = importlib.util.module_from_spec(spec)
spec.loader.exec_module(helpers)
infer, vt, link = helpers.infer, helpers.vt, helpers.link
TOKENS = {
    "builder": ("12hash_builder20HashBuilder$LT$K$GT$4root17h", 340),
    "leaf": ("12hash_builder20HashBuilder$LT$K$GT$8add_leaf17h", 508),
    "debug": ("nybbles..nibbles..Nibbles$u20$as$u20$core..fmt..Debug", 322),
    "ref": ("core..fmt..Debug$GT$3fmt17h", 319),
    "double": ("RF$T$u20$as$u20$core..fmt..Debug$GT$3fmt17h", 322),
    "hex": ("ruint3fmt74", 428),
    "wrapper": ("16alloy_primitives5utils9keccak25617h", 339),
    "clone": ("bytes5bytes12static_clone17h", 30),
    "drop": ("bytes5bytes11static_drop17h", 1),
    "unique": ("bytes5bytes16static_is_unique17h", 3),
}


def units(folder):
    rows = vt.objects(sorted(folder.glob("run.liballoy_genesis.*.o")), lambda x: 1 if x.startswith("_") else None)
    result = {}
    for key, (token, size) in TOKENS.items():
        item, = [(m, code) for m, code in rows if token in m["symbol"] and len(code) == size]
        result[key] = item
    return result


def anchors(t):
    data = json.loads(vt.get(HERE/"anchors.json", "f94bc4e83f419d1976ac5992b4925acaea14c9953f32621c44a002fc1a4b5cf5"))
    groups = {}
    for role, rows in data.items():
        groups[role] = []
        for r in rows:
            u = r["start"]
            assert t.frames[u] == r["end"] and vt.digest(t.body(u)) == r["target_body_sha256"]
            assert role in r["label"]
            if role not in ("update", "log_key_value", "retain_unchecked"):
                assert r["source_body_sha256"] == r["target_body_sha256"]
            groups[role].append(u)
        assert groups[role] == sorted(set(groups[role]))
    return groups


def source(elf, name):
    matches = elf.get_section_by_name(".symtab").get_symbol_by_name(name)
    if matches:
        symbol, = matches
        index = symbol["st_shndx"]
        sec = elf.get_section(index)
        start = symbol["st_value"]
        size = symbol["st_size"] or sec["sh_entsize"]
        assert size and start + size <= sec["sh_size"]
        return index, sec.data()[start:start+size]
    index = elf.get_section_index(name)
    return index, elf.get_section(index).data()


def relocs(elf, index):
    table = elf.get_section_by_name(".symtab")
    sec, = [s for s in elf.iter_sections() if s["sh_type"] == "SHT_RELA" and s["sh_info"] == index]
    for r in sec.iter_relocations():
        assert r["r_info_type"] == 1
        yield r["r_offset"], table.get_symbol(r["r_info_sym"]), r["r_addend"]


def locations(t, elf, index, value):
    _, n, line, col = struct.unpack("<QQII", value)
    (offset, filename, add), = relocs(elf, index)
    assert offset == 0
    start = filename["st_value"] + add
    name = elf.get_section(filename["st_shndx"]).data()[start:start+n]
    match = re.search(rb"/(alloy-trie|nybbles)-[0-9.]+(/src/.+)$", name)
    suffix = b"/" + match[1] + match[2]
    found = []
    for p, ref in t.rel.items():
        if not t.dr["sh_addr"] <= p <= t.dr["sh_addr"]+t.dr["sh_size"]-24:
            continue
        if not t.ro["sh_addr"] <= ref < t.ro["sh_addr"]+t.ro["sh_size"]:
            continue
        length, a, b = struct.unpack("<QII", t.read(t.dr, p+8, 16))
        if (a, b) == (line, col) and len(suffix) <= length <= 512 and t.read(t.ro, ref, length).endswith(suffix):
            found.append(p)
    assert len(found) == 4
    return dict(file=suffix.decode(), line=line, column=col, sites=sorted(found))


def pools(t, folder, probes, sites, external):
    tables, target, notes = {}, {}, {}
    for role in ("debug", "ref", "double", "leaf", "builder", "clone"):
        m = probes[role][0]
        elf = ELFFile(io.BytesIO((folder / m["object"]).read_bytes()))
        literals = {}
        for f in m["relocations"]:
            name = f["symbol"]
            if f["kind"] != 2 or name.startswith("_") or name.startswith(".text."):
                continue
            index, data = source(elf, name)
            if data.startswith(b"Nibbles(") or b"Nibbles(" in data:
                literals["pattern" if data[0] == 10 else "empty"] = (name, data)
            elif data in (b"old value", b"new value", b"\x80"):
                literals["root" if data == b"\x80" else data[:3].decode()] = (name, data)
            elif len(data) == 24:
                item = locations(t, elf, index, data)
                notes[item["file"]] = item
                target[role, name] = item["sites"]
            elif len(data) == 40:
                fields = [(p, s.name, a) for p, s, a in relocs(elf, index)]
                tokens = ["static_clone", "static_to_vec", "static_to_mut", "static_is_unique", "static_drop"]
                for i, ((off, symbol, add), token) in enumerate(zip(fields, tokens, strict=True)):
                    assert off == 8*i and token in symbol and add == 0
                tables[role] = name
            elif b"add_leaf key" in data:
                addr, = infer.aligned(t, data, 1)
                target[role, name] = [addr] * 4
                notes["message"] = dict(hex=data.hex(), address=addr)
            elif len(data) in (16, 32):
                # Split constants are entries in cst16. Their bytes also appear
                # inside the non-split cst32 entry, which is laid out later.
                options = list(infer.aligned(t, data, len(data)))
                if len(data) == 32:
                    full, = options
                    notes["full"] = full
                else:
                    assert "full" in notes
                    options = [a for a in options if a < notes["full"]]
                addr, = options
                target[role, name] = [addr] * 3
                notes[data.hex()] = addr
            else:
                raise ValueError((role, name, len(data)))
        if role in ("debug", "ref", "double"):
            empty, pattern = literals["empty"], literals["pattern"]
            pair = empty[1] + pattern[1]
            starts = list(infer.aligned(t, pair, 1))
            groups = sorted(sites["debug"] + sites["ref"])
            assert len(starts) == len(groups) == 8
            assert notes.setdefault("nibbles", dict(hex=pair.hex(), sites=starts))["hex"] == pair.hex()
            group_role = "ref" if role == "double" else role
            indices = [groups.index(u) for u in sites[group_role]]
            target[role, empty[0]] = [starts[i] for i in indices]
            target[role, pattern[0]] = [starts[i]+len(empty[1]) for i in indices]
        if role == "leaf":
            old, new = literals["old"], literals["new"]
        if role == "builder":
            root = literals["root"]
    labels = old[1] + new[1] + root[1]
    starts = list(infer.aligned(t, labels, 1))
    assert len(starts) == 4
    notes["labels"] = dict(hex=labels.hex(), sites=starts)
    target["leaf", old[0]] = starts
    target["leaf", new[0]] = [u+len(old[1]) for u in starts]
    target["builder", root[0]] = [starts[i]+len(old[1])+len(new[1]) for i in sites["ranks"]]
    # Dynamic RELATIVE records identify complete static Bytes tables. The short
    # local helpers flank the clone body immediately before Nibbles::fmt.
    selected = []
    for u in sites["clone"]:
        assert t.body(u-16) == probes["drop"][1] and t.body(u+32) == probes["unique"][1]
        expected = [u, external["static_to_vec"][0], external["static_to_mut"][0], u+32, u-16]
        table, = [p for p, v in t.rel.items() if v == u and
                  [t.rel.get(p+8*j) for j in range(5)] == expected]
        selected.append(table)
    notes["tables"] = selected
    for role, name in tables.items():
        target[role, name] = selected
    return target, notes


def resolve(t, folder, probes, sites, ext):
    known, slots, imports, _ = infer.bindings(t)
    for name in ("fmt5write", "panic_fmt"):
        known[name], = ext[name]
    assert len(sites["debug"]) == len(sites["ref"]) == len(sites["double"]) == len(sites["leaf"]) == 4
    for a, b in zip(sites["ref"], sites["double"], strict=True):
        assert (t.frames[a] + 15) & -16 == b
    ranks = [ext["update"].index((t.frames[u]+15) & -16) for u in sites["builder"]]
    assert len(ranks) == 3 and ranks == sorted(set(ranks))
    sites["ranks"] = ranks
    local = [sites["debug"][i]-48 for i in ranks]
    assert set(local) <= set(sites["clone"])
    sites["clone"] = local
    data, notes = pools(t, folder, probes, sites, ext)
    plan, sources = [], []
    for u, role, i in sorted((u, role, i) for role in ("debug", "ref", "double", "leaf", "builder", "clone")
                             for i, u in enumerate(sites[role])):
        m, code = probes[role]
        row = dict(role=f"trie_{role}_{u:x}", start=u, size=len(code), symbol=m["symbol"],
                   input_sha256=vt.digest(code), fields=[])
        ix = ranks[i] if role == "builder" else i
        for original in m["relocations"]:
            f = dict(original)
            token = f["symbol"]
            if (role, token) in data:
                addr = data[role, token][i]
                basis = "pool"
            elif token in imports:
                assert f["kind"] == 9
                f.update(basis="GLOB_DAT", address=imports[token], got_value=0)
                row["fields"].append(f)
                continue
            elif TOKENS["hex"][0] in token:
                addr, basis = helpers.nearest(u, sites["hex"]), "hex"
            elif TOKENS["debug"][0] in token:
                addr, basis = sites["debug"][i], "debug"
            elif TOKENS["wrapper"][0] in token:
                addr, basis = helpers.nearest(u, sites["wrapper"]), "wrapper"
            elif "do_reserve_and_handle" in token:
                hex_func = helpers.nearest(sites["debug"][i], sites["hex"])
                addr, basis = helpers.nearest(hex_func, ext["reserve"]), "reserve"
            elif any(n in token for n in ("update", "log_key_value", "retain_unchecked")):
                basis, = [n for n in ("update", "log_key_value", "retain_unchecked") if n in token]
                addr = ext[basis][ix]
            else:
                basis, = [k for k in known if k in token]
                addr = known[basis]
            if f["kind"] == 9:
                f["got_value"] = addr
                addr, = slots[addr]
            f.update(address=addr, basis=basis)
            row["fields"].append(f)
        plan.append(row)
        sources.append(code)
    return plan, sources, notes


def verify(folder, out):
    t = vt.Image(Path("artifacts/node/115/hl-node"), infer.TARGET)
    folder = folder / "release"
    probes = units(folder)
    scan = {k:v for k, v in probes.items() if k not in ("drop", "unique")}
    sites = helpers.scan(t, scan, 0)
    assert sites == helpers.scan(t, scan, 255)
    ext = anchors(t)
    plan, sources, notes = resolve(t, folder, probes, sites, ext)
    out.mkdir(parents=True, exist_ok=False)
    linked, shifted = link(out / "link", plan, sources)
    # Change the literal assignment while leaving the compiler bytes, helper
    # choices, placement addresses and relocation types untouched.
    shifted_pool = deepcopy(plan)
    starts = notes["nibbles"]["sites"]
    next_pair = dict(zip(starts, starts[1:] + starts[:1], strict=True))
    rotations = 0
    for row in shifted_pool:
        if row["role"].split("_")[1] not in ("debug", "ref", "double"):
            continue
        first = min(f["address"] for f in row["fields"] if f["basis"] == "pool")
        for f in row["fields"]:
            if f["basis"] == "pool":
                f["address"] += next_pair[first] - first
                rotations += 1
    assert rotations == 24
    rotated, _ = link(out / "rotated", shifted_pool, sources)
    total = raw = 0
    kinds = Counter()
    for row, source_code, code, bad, wrong in zip(plan, sources, linked, shifted, rotated, strict=True):
        u = row["start"]
        native = t.body(u)
        before = vt.compare(source_code, native, vt.bare(row["fields"]))
        after = vt.compare(code, native, [])
        print(row["role"], before["raw_equal_bytes"], "->", after["raw_equal_bytes"], "/", len(code), "fields", len(row["fields"]))
        assert before["relocation_qualified"] and not before["raw_equal"]
        assert after["raw_equal"] and not after["relocation_bytes"], after["raw_difference_offsets"]
        assert all(t.read(t.text, u+shift, len(code)) != code for shift in (-1, 1))
        for i in range(len(code)):
            changed = bytearray(code)
            changed[i] ^= 1
            assert changed != native
        for f in row["fields"]:
            p = f["offset"]
            assert bad[p:p+4] != native[p:p+4]
            formatter = row["role"].split("_")[1] in ("debug", "ref", "double")
            assert (wrong[p:p+4] != native[p:p+4]) == (formatter and f["basis"] == "pool")
            kinds[f["kind"]] += 1
        row.update(offset=total, output_sha256=vt.digest(code), before=before, after=after,
                   shifted=vt.compare(bad, native, []), rotated=vt.compare(wrong, native, []))
        raw += before["raw_equal_bytes"]
        total += len(code)
    assert (len(plan), raw, total, sum(kinds.values())) == (22, 6531, 6994, 130)
    print("Original", raw, "linked", total, "/", total, "no exclusions")
    print("RELA types", sorted(kinds.items()), "same candidates under 00 and ff")
    print("Rejected", total, "byte flips,", len(plan)*2, "shifted starts,", sum(kinds.values()), "shifted fields,", rotations, "rotated literals")
    report = dict(target_sha256=infer.TARGET, positions=sites, pools=notes, functions=plan,
                  rotated_fields=rotations, byte_flips=total, shifted_starts=len(plan)*2, shifted_fields=sum(kinds.values()))
    # The linker and all checks above use the original ELF symbol names.
    # ThinLTO distinguishes local definitions by a build-specific numeric suffix.
    raw = json.dumps(report, indent=2, sort_keys=True).encode() + b"\n"
    (out / "raw-symbols.json").write_bytes(raw)
    for row in plan:
        for item in [row, *row["fields"]]:
            item["symbol"] = re.sub(r"\.llvm\.[0-9]+$", "", item["symbol"])
    return {"input.bin": b"".join(sources), "linked.bin": b"".join(linked),
            "links.json": json.dumps(report, indent=2, sort_keys=True).encode() + b"\n"}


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
