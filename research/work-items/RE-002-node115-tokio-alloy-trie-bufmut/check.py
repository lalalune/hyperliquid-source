"""RE-002. Resolve the remaining five BufMut methods on fourteen Alloy-layout tables."""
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
CHECK = WORK / "RE-002-node115-tokio-alloy-trie-imports/check.py"
assert sha256(CHECK.read_bytes()).hexdigest() == "7ad369ddea648770fc4f9120360bcde7f4d8d085770f9f7127ca0cbebec360ec"
spec = importlib.util.spec_from_file_location("imports_probe", CHECK)
imports_probe = importlib.util.module_from_spec(spec)
spec.loader.exec_module(imports_probe)
helpers, update, vt, infer, link = imports_probe.helpers, imports_probe.update, imports_probe.vt, imports_probe.infer, imports_probe.link
def anchors(t):
    rows = json.loads(vt.get(HERE/"anchors.json", "8512f4f3ac35326974acf004bae8564e2748bff4b3dd996773c11cce0de387a4"))
    for items in rows.values():
        for item in items:
            u = item["start"]
            assert t.frames[u] == item["end"] and vt.digest(t.body(u)) == item["target_body_sha256"]
    return {name:[r["start"] for r in items] for name, items in rows.items()}


ROLES = {
    "advance": (32, "11advance_mut"),
    "chunk": (48, "9chunk_mut"),
    "slice": (56, "9put_slice"),
    "fill": (64, "9put_bytes"),
    "byte": (72, "6put_i8"),
    "put16": (88, "7put_i16"),
}


def compiler(folder):
    paths = sorted(folder.glob("hl_tr_probe-*.o"))
    methods = vt.objects(paths, lambda n: 1 if "BufMut" in n else None)
    units = {}
    for role, (_, key) in ROLES.items():
        units[role], = [(m, c) for m, c in methods if key+"17h" in m["symbol"]]
    name, = {m["object"] for m, _ in units.values()}
    elf = ELFFile(io.BytesIO((folder/name).read_bytes()))
    # Recover all 45 compiler references to check the table fingerprint
    # independently of the earlier metadata used by imports_probe.bufmut.
    index, = [i for i, sec in enumerate(elf.iter_sections())
              if sec.name.startswith(".data.rel.ro.") and sec["sh_size"] == 376]
    table = elf.get_section(index).data()
    assert table[8:24] == struct.pack("<QQ", 24, 8)
    refs = update.relocations(elf, index)
    assert tuple(sorted(refs)) == imports_probe.SLOTS
    sections = {k:elf.get_section(sym["st_shndx"]) for k, (sym, _) in refs.items()}
    assert all(addend == 0 for _, addend in refs.values())
    assert tuple(sections[k]["sh_size"] for k in imports_probe.SLOTS) == imports_probe.LENGTHS
    assert sections[72].name == sections[80].name
    for role, (k, _) in ROLES.items():
        assert units[role][0]["section"] == sections[k].name
    return units, elf


def descriptors(t, units, elf, tables):
    result, local = {}, update.descriptors(t)
    for role in ("advance", "chunk"):
        for f in units[role][0]["relocations"]:
            if f["kind"] != 2:
                continue
            token = f["symbol"]
            witness = update.location(elf, elf.get_section_index(token))
            assert witness[0] == b"bytes/src/buf/buf_mut.rs"
            choices = sorted(p for p, d in local.items() if update.matches(d, witness))
            assert len(choices) == len(tables)
            result[token] = choices
    sub, add, chunk = result.values()
    for i, table in enumerate(tables):
        end = tables[i+1] if i+1 < len(tables) else t.dr["sh_addr"]+t.dr["sh_size"]
        assert table+376 <= sub[i] < end-72
        assert add[i] == sub[i]+24 and chunk[i] == sub[i]+48
    return result


def reserve_groups(t, units, local, tables):
    # Read only the already exact put_i16 sibling. The five candidate
    # methods and their operand reports are withheld from this step.
    m, code = units["put16"]
    f, = m["relocations"]
    p = f["offset"]
    assert f["kind"] == 4 and f["addend"] == -4 and "do_reserve_and_handle" in f["symbol"]
    assert code[p-1:p] == b"\xe8"
    reserves = []
    for table in tables:
        u = t.rel[table+88]
        assert u in local["put16"]
        body = t.body(u)
        assert vt.compare(code, body, vt.bare([f]))["relocation_qualified"]
        dest = u+p+4+struct.unpack_from("<i", body, p)[0]
        assert dest in local["reserve"]
        reserves.append(dest)
    assert set(reserves) == set(local["reserve"])
    return reserves


def resolve(t, folder):
    units, elf = compiler(folder)
    local = anchors(t)
    tables = sorted(imports_probe.bufmut(t).values())
    locations = descriptors(t, units, elf, tables)
    reserves = reserve_groups(t, units, local, tables)
    proposed = {role:[t.rel[p+k] for p in tables] for role, (k, _) in ROLES.items() if role != "put16"}
    del units["put16"]
    hits = helpers.scan(t, units, 0)
    assert hits == helpers.scan(t, units, 255)
    assert all(sorted(proposed[k]) == sorted(set(hits[k]) & set(proposed[k])) for k in units)
    assert len({u for pcs in proposed.values() for u in pcs}) == 70
    bases, slots, imports, resume = infer.bindings(t)
    known = {"panic_advance":local["panic_advance"][0]}
    for key in ("panic_const_add_overflow", "panic_const_sub_overflow"):
        known[key], = update.anchors(t)[key]
    notes = dict(tables=tables, reserves=reserves, locations=list(locations.values()),
                 text_candidates=hits, selected=proposed)
    plan, sources = [], []
    for role, (m, code) in units.items():
        for rank, u in enumerate(proposed[role]):
            row = dict(role=f"trie_{role}_{u:x}", start=u, size=len(code), symbol=m["symbol"],
                       input_sha256=vt.digest(code), fields=[])
            for original in m["relocations"]:
                f = dict(original)
                token, alternate = f["symbol"], None
                if token in imports:
                    assert token in ("memcpy", "memset") and f["kind"] == 9
                    f.update(address=imports[token], basis="GLOB_DAT", got_value=0)
                    row["fields"].append(f)
                    continue
                if "do_reserve_and_handle" in token:
                    assert f["kind"] == 4
                    addr, basis = reserves[rank], "put_i16 group"
                    alt = (local["reserve"].index(addr)+1) % len(local["reserve"])
                    alternate = local["reserve"][alt]
                elif f["kind"] == 2:
                    options = locations[token]
                    addr, basis = options[rank], "source descriptor"
                    alternate = options[(rank+1)%len(options)]
                else:
                    assert f["kind"] == 9
                    basis, = [key for key in known if key in token]
                    dest = known[basis]
                    f["got_value"] = dest
                    addr, = slots[dest]
                if alternate is not None:
                    assert alternate != addr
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
    assert (len(plan), total, sum(kinds.values())) == (70, 7210, 182)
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
