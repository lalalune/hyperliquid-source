"""Cross-check relocation values against other readers from the same Rust build."""
from collections import Counter, defaultdict
import json
from pathlib import Path
import struct
import sys

from elftools.elf.elffile import ELFFile

from check import CASES as ALL, P, R, I, base, label

# The nested template reader is a helper witness for the primary eight.
CASES = {a: row for a, row in ALL.items() if a not in (0x40fa5e0, 0x40f74a0)}

ANCHOR = 0x647d838


def extract(folder, include_nested=False, include_instance=False):
    cases = dict(CASES)
    if include_nested:
        cases[0x40fa5e0] = ALL[0x40fa5e0]
    if include_instance:
        cases[0x40f74a0] = ALL[0x40f74a0]
    doc = json.loads((P / "comparison.json").read_text())
    blob = (P / "bodies.bin").read_bytes()
    # Bind to unplaced object bytes and keep full symbol names before shortening.
    rows = R.read_objects(folder)
    # Only share full symbol names within the same object. Other units
    # can have distinct STB_LOCAL definitions with identical manglings.
    unit, = sorted(folder.glob("vote_json.vote_json.*-cgu.00.rcgu.o"))
    local = {(n, b) for n, b, _ in R.read_object(unit)[0]}
    # Retain the identity of each referenced vtable in this object.
    with unit.open("rb") as stream:
        elf = ELFFile(stream)
        tables = {}
        for section in elf.iter_sections():
            if section.name.startswith(".rela.text."):
                tables[section.name[len(".rela.text."):]] = {
                    rel["r_offset"]: rel["r_info_sym"] for rel in section.iter_relocations()
                }
    result, formats = {}, {}
    for rec in R.unpack(doc):
        a = rec["start"]
        if a not in cases:
            continue
        (name, body, ops), = [f for f in rows if R.short(f[0]) == rec["symbol"]
                              and R.digest(f[1]) == rec["source_body_sha256"]]
        assert (name, body) in local
        assert body == blob[rec["source_offset"]:][:cases[a][0]]
        assert rec["relocations"] == [q for q, ref in ops]
        data = base["data_refs"](folder, name, [q["offset"] for q, (k, _) in ops if k == "data"])
        fields = []
        for q, (kind, v) in ops:
            off = q["offset"]
            assert q["width"] == 4 and q["addend"] == -4 and body[off:off+4] == bytes(4)
            if kind == "data":
                loc = data[str(off)]
                if len(loc) == 4:
                    kind, v = "location", tuple(loc)
                else:
                    kind, v = "vtable", tables[name][off]
                    if bytes.fromhex(loc[0]) == struct.pack("<QQQQ", 0, 0, 1, 0):
                        fmt, = [f for f in rows if f[0] == loc[1]]
                        assert a not in formats
                        formats[a] = off, fmt
            if kind in ("table", "strings"):
                # A switch is local to this function. Equal vtables and slices can have different addresses.
                key = None
            else:
                assert kind in ("location", "symbol", "bytes", "vtable")
                key = q["kind"], kind, v
            fields.append((q, key, kind, v))
        result[a] = body, fields
    assert result.keys() == cases.keys()
    assert formats.keys() == cases.keys()
    return result, formats


def formatter_table(a, fmt):
    # The formatter references the name without the arity suffix.
    name, body, ops = fmt
    (field, ref), = ops
    assert "Expected" in name and len(body) == 25 and field["offset"] == 14
    assert ref[0] == "bytes" and bytes.fromhex(ref[1]) == label(a).rsplit(b" with ", 1)[0]
    methods = {k for k, end in I.ends.items() if end-k == len(body)
               and R.compare(body, I.body(k), [field])["relocation_qualified"]
               and R.refers(I, k, 14, ref)}
    choices = sorted((slot-24 for slot, method in I.pointers.items()
                      if method in methods and I.at(slot-24, 32) == struct.pack("<QQQQ", 0, 0, 1, 0)),
                     key=lambda addr: abs(addr-ANCHOR))
    print("formatter", hex(a), R.digest(body), [hex(x) for x in sorted(methods)],
          "vtables", [hex(x) for x in choices])
    assert len(methods) == 3 and len(choices) in (5, 8)
    assert abs(choices[0]-ANCHOR) < abs(choices[1]-ANCHOR)
    return choices[0], choices[1]


def data_candidates(rows):
    # Search the file-backed .rodata and the complete relative relocation index.
    literals = {v for _, fields in rows.values() for _, _, kind, v in fields if kind == "bytes"}
    strings = {tuple(v) for _, fields in rows.values() for _, _, kind, v in fields if kind == "strings"}
    section, = [s for s in I.sections if s["name"] == ".rodata"]
    start = section["address"]
    raw = I.at(start, section["size"])
    index = {}
    for v in literals:
        b = bytes.fromhex(v)
        i = raw.find(b)
        if i >= 0 and raw.find(b, i+1) == -1:
            index["bytes", v] = start+i
    # The relative jump slots refer to offsets within the matching FDE.
    switches = {a: v for a, (_, fields) in rows.items() for _, _, kind, v in fields if kind == "table"}
    assert start % 4 == 0 and len(switches) == 3
    first = {a+v[0]: a for a, v in switches.items()}
    assert len(first) == 3
    for i, (delta,) in enumerate(struct.iter_unpack("<i", raw[:len(raw)//4*4])):
        base = start + i*4
        a = first.get(base+delta)
        if a is not None and all(struct.unpack("<i", I.at(base+j*4, 4))[0] + base == a+off
                                 for j, off in enumerate(switches[a])):
            assert ("table", a) not in index
            index["table", a] = base
    wanted = {len(bytes.fromhex(v[0])) for v in strings}
    heads = defaultdict(list)
    for addr, text in I.pointers.items():
        size = int.from_bytes(I.at(addr+8, 8), "little")
        if size in wanted:
            heads[I.at(text, size).hex()].append(addr)
    # Placement hypothesis: choose the expectation slice nearest Register.
    anchor = ANCHOR
    label = b"struct variant CValidatorAction::Register with 3 elements"
    assert I.at(I.pointers[anchor], len(label)) == label
    for v in sorted(strings):
        matches = [a for a in heads[v[0]] if all(
            a+16*i in I.pointers and I.at(a+16*i+8, 8) == struct.pack("<Q", len(h)//2)
            and I.at(I.pointers[a+16*i], len(h)//2).hex() == h for i, h in enumerate(v))]
        print("slices", bytes.fromhex(v[0]), [hex(x) for x in sorted(matches)])
        if len(v) == 1:
            assert len(matches) == 8
            best, second, *_ = sorted(matches, key=lambda x: abs(x-anchor))
            assert abs(best-anchor) < abs(second-anchor)
            index["strings", v] = best
        else:
            assert len(matches) == 3
    return index


def replay(folder):
    print("node #115", R.SHA)
    rows, formats = extract(folder)
    index = data_candidates(rows)
    totals = Counter()
    replayed = {}
    for a, (body, fields) in rows.items():
        # Exclude every occurrence in a, even when the field repeats.
        witness = defaultdict(set)
        for other, (_, refs) in rows.items():
            if other != a:
                for q, key, _, _ in refs:
                    if key is not None:
                        witness[key].add(I.operand(other, q["offset"]))
        placed = bytearray(body)
        pending, resolved = [], []
        counts = Counter()
        for q, key, kind, v in fields:
            off = q["offset"]
            if key is not None and len(witness[key]) == 1:
                dest, = witness[key]
                counts["peer"] += 1
            elif kind == "vtable":
                site, fmt = formats[a]
                assert site == off
                dest, alternative = formatter_table(a, fmt)
                counts["formatter"] += 1
            elif kind == "strings" and (kind, tuple(v)) in index:
                dest = index[kind, tuple(v)]
                counts["nearest"] += 1
            elif kind == "table":
                dest = index[kind, a]
                counts["switch"] += 1
            elif kind == "bytes" and (kind, v) in index:
                dest = index[kind, v]
                counts["literal"] += 1
            else:
                pending.append(q)
                reason = kind if key is None else ("ambiguous" if witness[key] else "unseen")
                counts[reason] += 1
                continue
            struct.pack_into("<i", placed, off, dest + q["addend"] - (a+off))
            resolved.append((off, dest))
            counts["placed"] += 1
        target = I.body(a)
        m = R.compare(bytes(placed), target, pending)
        print(hex(a), R.digest(body), R.digest(placed), dict(counts), "fixed", m["equal_non_relocation_bytes"])
        print("placed", " ".join(f"{off}={dst:x}" for off, dst in resolved))
        print("pending", [q["offset"] for q in pending])
        assert m["relocation_qualified"], m["non_relocation_difference_offsets"]
        different = placed.copy()
        struct.pack_into("<i", different, site, alternative - (a+site+4))
        assert not R.compare(bytes(different), target, pending)["relocation_qualified"]
        if a in (0x3fa8010, 0x3fb45e0):
            assert not pending and placed == target
            print("conditional equality", hex(a), len(placed), R.digest(target))
        replayed[a] = bytes(placed), fields, pending
        totals.update(counts)
        totals["fixed"] += m["equal_non_relocation_bytes"]
        # Move each inferred destination by one, retaining the reduced mask.
        for off, dst in resolved:
            corrupt = placed.copy()
            struct.pack_into("<i", corrupt, off, dst+1 - (a+off+4))
            assert not R.compare(bytes(corrupt), target, pending)["relocation_qualified"]
    assert totals == Counter(peer=629, placed=665, nearest=24, formatter=8, unseen=83, fixed=35118,
                             switch=3, strings=1, literal=1)
    print("total", dict(totals), "all off-by-one controls rejected")
    return replayed


if __name__ == "__main__":
    replay(Path(sys.argv[1]))
