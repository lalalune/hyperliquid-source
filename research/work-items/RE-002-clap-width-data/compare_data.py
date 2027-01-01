"""Verify data operands of the nine help callers against remapped crate builds."""
import json
from pathlib import Path
import struct
import sys
from collections import Counter, defaultdict

from elftools.elf.elffile import ELFFile

HERE = Path(__file__).resolve().parent
BASE = HERE.parent / "RE-002-clap-width-013"
sys.path.insert(0, str(BASE))
from compare import ROOT, SHA, digest, objects, sections


def definitions(deps, wanted):
    """Use section extents or symbol sizes, including subranges of merged strings."""
    found = {}
    for path in sorted(deps.glob("*.*-*.rcgu.o.rcgu.o")):
        with path.open("rb") as f:
            elf = ELFFile(f)
            table = elf.get_section_by_name(".symtab")
            for s in table.iter_symbols():
                if not isinstance(s["st_shndx"], int):
                    continue
                if s.name and s.name not in wanted:
                    continue
                sec = elf.get_section(s["st_shndx"])
                name = s.name or sec.name
                if name not in wanted:
                    continue
                assert name not in found and not sec["sh_flags"] & 4
                i, size = s["st_value"], s["st_size"]
                if name.startswith(".LCPI"):
                    assert sec["sh_entsize"] == 4
                    size = 4
                if not size:
                    assert not i and not s.name
                    size = sec["sh_size"]
                b = sec.data()[i:i+size]
                assert len(b) == size
                reloc = elf.get_section_by_name(".rela" + sec.name)
                refs = []
                if reloc:
                    for r in reloc.iter_relocations():
                        assert r["r_info_type"] == 1 and i <= r["r_offset"] <= i+size-8
                        t = table.get_symbol(r["r_info_sym"])
                        refs.append((r["r_offset"]-i, t, r["r_addend"]))
                if not refs:
                    item = dict(kind="literal", raw=b.hex())
                elif size == 16:
                    (off, t, add), = refs
                    assert off == 0 and b[:8] == bytes(8)
                    n, = struct.unpack("<Q", b[8:])
                    start = t["st_value"] + add
                    data = elf.get_section(t["st_shndx"]).data()[start:start+n]
                    assert len(data) == n == 4
                    item = dict(kind="slice", data=data.hex(), raw=b.hex())
                elif size == 24:
                    (off, t, add), = refs
                    assert off == 0
                    n, line, col = struct.unpack("<QII", b[8:])
                    section = elf.get_section(t["st_shndx"])
                    start = t["st_value"] + add
                    filename = section.data()[start:start+n]
                    assert len(filename) == n and b[:8] == bytes(8)
                    item = dict(kind="Location", path=filename, line=line, column=col, raw=b.hex())
                else:
                    item = dict(kind="table", raw=b.hex(), fields=[off for off, _, _ in refs],
                                symbols=[t.name or elf.get_section(t["st_shndx"]).name
                                         for _, t, _ in refs])
                    assert all(t["st_value"] == add == 0 for _, t, add in refs)
                found[name] = item
    assert set(found) == wanted, wanted - set(found)
    return found


def build(directory, rows):
    deps = Path(directory) / "release/deps"
    units = objects(deps)
    bindings = {}
    for row in rows:
        _, b, rels, _, _ = units[row["symbol"]]
        assert digest(b) == row["source_body_sha256"]
        for old, new in zip(row["relocations"], rels, strict=True):
            assert all(old[k] == new[k] for k in ("offset", "kind", "addend"))
            assert old["addend"] == -4
            if old["kind"] == 2 and not old["symbol"].startswith(("_", ".text")):
                key = int(old["target_pc_next_plus_disp"], 16)
                assert bindings.setdefault(key, new["symbol"]) == new["symbol"]
    defs = definitions(deps, set(bindings.values()))
    return {va: defs[s] for va, s in bindings.items()}


def main():
    raw = (ROOT / "artifacts/node/115/hl-node").read_bytes()
    doc = json.loads((BASE / "records.json").read_bytes())
    assert digest(raw) == doc["target_sha256"] == SHA
    secs = {s["name"]: s for s in sections(raw)}

    def read(section, a, size):
        s = secs[section]
        i = a - s["address"]
        assert 0 <= i <= s["size"]-size
        return raw[s["offset"]+i:s["offset"]+i+size]

    rd = secs[".rela.dyn"]
    slots = {a: v for a, k, v in struct.iter_unpack("<QQq", read(".rela.dyn", rd["address"], rd["size"])) if k == 8}
    candidates = defaultdict(list)
    dr = secs[".data.rel.ro"]
    for va, dest in slots.items():
        if dr["address"] <= va <= dr["address"] + dr["size"] - 24:
            candidates[dest, read(".data.rel.ro", va, 24)].append(va)
    rows = doc["records"]
    assert len({Path(d).resolve() for d in sys.argv[1:]}) == 3
    a, b, control = [build(d, rows) for d in sys.argv[1:]]
    assert a == b and a.keys() == control.keys()
    sites = defaultdict(list)
    for row in rows:
        code = read(".text", row["start"], row["bytes"])
        assert digest(code) == row["target_body_sha256"]
        for r in row["relocations"]:
            if r["kind"] == 2:
                field = row["start"] + r["offset"]
                dest = field + 4 + struct.unpack_from("<i", code, r["offset"])[0]
                assert hex(dest) == r["target_pc_next_plus_disp"]
                if dest in a:
                    sites[dest].append(hex(field))
    reference = BASE.parent / "RE-002-node115-clap-anyarg-link/linked-comparison.json"
    prior = json.loads(reference.read_bytes())
    assert prior["target_sha256"] == SHA
    tables = {t["address"]: t for t in prior["tables"] if not t["alternate"]}
    stats = Counter()
    results = []
    for va, item in sorted(a.items()):
        kind = item["kind"]
        stats[kind] += 1
        stats[kind + "_sites"] += len(sites[va])
        body = bytes.fromhex(item["raw"])
        sec = ".rodata" if kind == "literal" else ".data.rel.ro"
        target = read(sec, va, len(body))
        assert target == body, (hex(va), target, body)
        rec = dict(va=hex(va), operand_vas=sites[va], **item)
        if kind == "table":
            fields = sorted(x-va for x in slots if va <= x < va+len(body))
            assert fields == item["fields"]
            rec["relative"] = [hex(slots[va+i]) for i in fields]
            if va in tables:
                t = tables[va]
                assert digest(body) == t["sha256"]
                assert [(p, slots[va+p]) for p in fields] == [(p, v) for p, _, _, v in t["references"]]
                stats["anyarg_fields"] += len(fields)
        elif kind == "slice":
            rec["pointer"] = hex(slots[va])
            assert read(".rodata", slots[va], 4).hex() == item["data"]
            assert item == control[va]
        elif kind == "Location":
            path = item["path"]
            assert read(".rodata", slots[va], len(path)) == path
            rec["path"] = path.decode()
            rec["same_pointer_and_record"] = [hex(x) for x in sorted(candidates[slots[va], body])]
            assert hex(va) in rec["same_pointer_and_record"]
            rec["pointer"] = hex(slots[va])
            original = control[va]
            assert (original["line"], original["column"]) == (item["line"], item["column"])
            if path.startswith(b"/rustc/"):
                assert original == item
            else:
                assert original["path"] != path and original["raw"] != item["raw"]
                rec["unremapped_path_and_length_differ"] = True
                stats["vendor"] += 1
                stats["vendor_sites"] += len(sites[va])
        else:
            assert control[va] == item
        # A shifted base and corruption of a non-pointer field must be rejected.
        if kind == "Location":
            assert read(sec, va+1, len(body)) != body
            damaged = bytearray(target)
            damaged[16] ^= 1
            assert damaged != body
            assert read(".rodata", slots[va]+1, len(path)) != path
        results.append(rec)
    assert len(sites) == len(results) == 72 and sum(map(len, sites.values())) == 217
    assert stats["vendor"] == 33 and stats["anyarg_fields"] == 125
    print(json.dumps(dict(sha256=SHA, stats=stats, records=results), indent=1, sort_keys=True))


if __name__ == "__main__":
    main()
