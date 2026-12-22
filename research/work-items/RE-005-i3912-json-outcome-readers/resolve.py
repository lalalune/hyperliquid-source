"""Predict remaining reader operands from the object, holding out all eight readers."""
from collections import defaultdict, Counter
from contextlib import redirect_stdout
from io import StringIO
from pathlib import Path
import struct
import sys

from withhold import ANCHOR, CASES, ELFFile, I, P, R, replay


def bindings(unit, wanted):
    sizes = defaultdict(list)
    for a, end in I.ends.items():
        sizes[end-a].append(a)
    found = defaultdict(set)
    sources = {}
    ambiguous = {}
    for name, body, ops in R.read_object(unit)[0]:
        key = (4, "symbol", name)
        refs = [(q["offset"], (q["kind"], k, v)) for q, (k, v) in ops
                if k in ("symbol", "bytes") and (q["kind"], k, v) in wanted]
        if key not in wanted and not refs:
            continue
        fields = [q for q, _ in ops]
        if len(body) < 80 or any(q["kind"] not in (2, 4, 9) for q in fields):
            continue
        hits = [a for a in sizes[len(body)]
                if R.compare(body, I.body(a), fields)["relocation_qualified"]
                and all(R.refers(I, a, q["offset"], ref) is not False for q, ref in ops)]
        if len(hits) != 1 or hits[0] in CASES:
            if key in wanted and len(hits) > 1:
                ambiguous[key] = hits, ops
            continue
        a, = hits
        assert a not in sources
        sources[a] = name
        print("unique", hex(a), len(body), R.digest(body), R.digest(I.body(a)), len(fields))
        if key in wanted:
            found[key].add(a)
            print("definition", name)
        for off, ref in refs:
            dst = I.operand(a, off)
            found[ref].add(dst)
            print("xref", hex(a), off, hex(dst), ref[-1])
    assert all(len(v) == 1 for v in found.values())
    index = {k: ("unique", next(iter(v))) for k, v in found.items()}
    # The unit has two directly witnessed outcome destructors. Test the
    # hypothesis that the others occupy that same aligned 64 KiB region.
    def outcome(key):
        return "drop_in_place" in key[2] and "..outcome.." in key[2] and "..Result" not in key[2]

    anchors = {dst for key, (_, dst) in index.items() if outcome(key)}
    print("drop anchors", sorted(map(hex, anchors)))
    assert len(anchors) == 2
    region, = {a >> 16 for a in anchors}
    for key, (hits, ops) in ambiguous.items():
        if key in index or not outcome(key):
            continue
        matches = [a for a in hits if a >> 16 == region]
        print("local", key[-1], len(hits), list(map(hex, matches)))
        if len(matches) == 1:
            index[key] = "region", matches[0]
    # A Result cleanup must invoke its payload's destructor at the
    # corresponding object relocation. The body alone has many twins.
    for key, (hits, ops) in ambiguous.items():
        if key in index or "..Result" not in key[-1]:
            continue
        calls = [(q["offset"], index[4, k, v][1]) for q, (k, v) in ops
                 if q["kind"] == 4 and k == "symbol" and (4, k, v) in index]
        if calls:
            matches = [a for a in hits if all(I.operand(a, off) == dst for off, dst in calls)]
            print("payload", key[-1], len(hits), calls, list(map(hex, matches)))
            if len(matches) == 1:
                index[key] = "payload", matches[0]
    return index


def constants(unit, wanted, index):
    section, = [s for s in I.sections if s["name"] == ".rodata"]
    base = section["address"]
    raw = I.at(base, section["size"])
    with unit.open("rb") as f:
        parts = [s.data() for s in ELFFile(f).iter_sections()
                 if s.name.startswith(".rodata") and s.data_size]
    names = {v for _, k, v in wanted if k == "bytes"}
    pooled = defaultdict(set)
    for slot, ptr in I.pointers.items():
        if I.at(slot+8, 8) == struct.pack("<Q", 4):
            pooled[I.at(ptr, 4).hex()].add(ptr)
    for v in sorted(names):
        key = 2, "bytes", v
        if key in index:
            continue
        val = bytes.fromhex(v)
        if len(val) == 4 and len(pooled[v]) == 1:
            dst, = pooled[v]
            print("slice pointer", val, hex(dst))
            index[key] = "pointer", dst
            continue
        if len(val) < 5 or parts.count(val) != 1:
            continue
        # Require a complete adjacent object constant as context.
        i = parts.index(val)
        candidates = set()
        for before, after in ((parts[i-1], b""), (b"", parts[i+1])):
            pair = before + val + after
            pos = raw.find(pair)
            while pos >= 0:
                candidates.add(base+pos+len(before))
                pos = raw.find(pair, pos+1)
        anchor = I.pointers[ANCHOR]
        choices = sorted(candidates, key=lambda a: (abs(a-anchor), a))
        print("neighbor", val, list(map(hex, choices)))
        if len(choices) >= 2 and abs(choices[0]-anchor) < abs(choices[1]-anchor):
            index[key] = "neighbor", choices[0]


def secondary(folder, unit, wanted, index, results):
    # A uniquely witnessed drop still provides useful outgoing references
    # even though the destructor code alone has many matching FDEs.
    for name, body, ops in R.read_object(unit)[0]:
        if "..outcome..RegisterTemplateArgs$GT$" not in name or "drop_in_place" not in name:
            continue
        key = 4, "symbol", name
        if key not in index or index[key][0] != "unique":
            continue
        a = index[key][1]
        assert R.compare(body, I.body(a), [q for q, _ in ops])["relocation_qualified"]
        for q, (k, v) in ops:
            ref = q["kind"], k, v
            if k == "symbol" and ref in wanted and "dying_next" in v:
                dst = I.operand(a, q["offset"])
                assert index.setdefault(ref, ("cursor", dst)) == ("cursor", dst)
                print("cursor", hex(a), q["offset"], hex(dst))

    rows = R.read_objects(folder)
    # The first Option in this code region with a peer address provides
    # the locality anchor. This does not identify the Option payload.
    options = sorted(dst for (_, k, v), (_, dst) in index.items()
                     if k == "symbol" and "..option..Option" in v and "11deserialize" in v)
    print("option anchors", list(map(hex, options)))
    assert len(options) == 2
    for key in sorted(wanted - index.keys()):
        _, k, v = key
        if k != "symbol" or not ("..option..Option" in v or "UnvalidatedTemplateRole" in v):
            continue
        (_, body, ops), = [row for row in rows if row[0] == v]
        hits = [a for a, end in I.ends.items() if end-a == len(body)
                and R.compare(body, I.body(a), [q for q, _ in ops])["relocation_qualified"]
                and all(R.refers(I, a, q["offset"], r) is not False for q, r in ops)]
        print("copies", v, R.digest(body), list(map(hex, hits)))
        if "UnvalidatedTemplateRole" in v:
            # One call is to a 2707-byte struct variant whose unique match
            # was also seen in the first pass. Check the full called body.
            (q, (_, name)), = [(q, r) for q, r in ops if r[0] == "symbol" and "struct_variant" in r[1]
                               and any(n == r[1] and len(b) == 2707 for n, b, _ in rows)]
            (_, arm, refs), = [row for row in rows if row[0] == name]
            choices = []
            for a in hits:
                dst = I.operand(a, q["offset"])
                print("role arm", hex(a), q["offset"], hex(dst), len(I.body(dst)))
                if len(I.body(dst)) == len(arm) and R.compare(
                        arm, I.body(dst), [f for f, _ in refs])["relocation_qualified"]:
                    choices.append(a)
            dest, = choices
            index[key] = "arm", dest
        else:
            first, other, *_ = sorted(hits, key=lambda a: abs(a-options[0]))
            assert abs(first-options[0]) < abs(other-options[0])
            for q, (kind, symbol) in ops:
                if kind == "symbol" and q["kind"] == 4:
                    child, = [len(b) for n, b, _ in rows if n == symbol]
                    dst = I.operand(first, q["offset"])
                    print("option child", hex(first), q["offset"], hex(dst), child, len(I.body(dst)))
            index[key] = "option locality", first

    values, = [v for _, fields, pending in results.values() for q, _, k, v in fields
               if q in pending and k == "strings"]
    choices = sorted((a for a in I.pointers if I.at(a+8, 8) == struct.pack("<Q", 1)
                      and all(I.at(I.pointers.get(a+16*i, 0), 1).hex() == val
                              and I.at(a+16*i+8, 8) == struct.pack("<Q", 1)
                              for i, val in enumerate(values))), key=lambda a: abs(a-ANCHOR))
    print("field list", values, list(map(hex, choices)))
    assert len(choices) == 3 and abs(choices[0]-ANCHOR) < abs(choices[1]-ANCHOR)
    index[None] = "list locality", choices[0]
    # Use the other single-byte keys from the same field list as anchors.
    missing, = [v for v in values if (2, "bytes", v) not in index]
    peers = [index[2, "bytes", v][1] for v in values if v != missing]
    section, = [s for s in I.sections if s["name"] == ".rodata"]
    start = section["address"]
    raw = I.at(start, section["size"])

    def distance(a):
        return min(abs(a-p) for p in peers)

    byte = int(missing, 16)
    candidates = sorted((start+i for i, x in enumerate(raw) if x == byte), key=distance)
    print("key locality", missing, list(map(hex, peers)), list(map(hex, candidates[:4])))
    assert distance(candidates[0]) < distance(candidates[1])
    index[2, "bytes", missing] = "key locality", candidates[0]


def map_alternatives(folder, symbol, witness):
    # The 1801-byte map family has a different extent from this build.
    # Compare the typed grandchildren, without aligning mismatched parents.
    rows = R.read_objects(folder)

    def child(name, part):
        (_, b, ops), = [row for row in rows if row[0] == name]
        sub, = [v for q, (k, v) in ops if k == "symbol" and part in v and q["kind"] == 4]
        return sub

    seq = child(symbol, "visit_seq")
    mapping = child(symbol, "visit_map")
    lookup = [child(seq, "next_element_seed"), child(mapping, "next_key_seed"), child(mapping, "HintKind$GT$11deserialize")]
    matches = []
    for name in lookup:
        (_, b, ops), = [row for row in rows if row[0] == name]
        hits = {s for s, end in I.ends.items() if end-s == len(b)
                and R.compare(b, I.body(s), [q for q, _ in ops])["relocation_qualified"]
                and all(R.refers(I, s, q["offset"], r) is not False for q, r in ops)}
        print("map descendant", name, len(b), R.digest(b), sorted(map(hex, hits)))
        matches.append(hits)

    def call(start, off):
        if start + off + 4 <= I.ends[start] and I.at(start+off-1, 1) == b"\xe8":
            return I.operand(start, off)

    candidates = []
    for addr, end in I.ends.items():
        if end-addr != 1801:
            continue
        x, y = call(addr, 242), call(addr, 563)
        if x not in I.ends or y not in I.ends or I.ends[x]-x != 499 or I.ends[y]-y != 789:
            continue
        ends = call(x, 142), call(y, 139), call(y, 285)
        if all(dst in hits for dst, hits in zip(ends, matches, strict=True)):
            print("chain", hex(addr), hex(x), hex(y), list(map(hex, ends)))
            candidates.append(addr)
    assert sorted(candidates) == [0x3c8fa20, 0x3ca4440]
    # Independently follow the uniquely matched instance reader. Its two
    # map references were excluded from the field index for the outer eight.
    (_, instance, refs), = [row for row in rows if len(row[1]) == len(I.body(witness))
                             and R.compare(row[1], I.body(witness),
                                           [q for q, _ in row[2]])["relocation_qualified"]]
    map_refs = [(q, v) for q, (k, v) in refs if k == "symbol" and "..L1Map" in v and q["kind"] == 4]
    assert [q["offset"] for q, _ in map_refs] == [927, 1639]
    other, = {v for _, v in map_refs}
    sibling, = {call(witness, q["offset"]) for q, _ in map_refs}
    visitor = child(other, "visit_map")
    assert child(visitor, "next_key_seed") == lookup[1]
    # Both visitors refer to the same undefined global in one object.
    unit, = folder.glob("vote_json.vote_json.*-cgu.15.rcgu.o")
    with unit.open("rb") as stream:
        elf = ELFFile(stream)
        symbols = elf.get_section_by_name(".symtab")
        slots = set()
        for name, off in ((mapping, 139), (visitor, 161)):
            section = elf.get_section_by_name(".rela.text." + name)
            rel, = [r for r in section.iter_relocations() if r["r_offset"] == off]
            assert rel["r_info_type"] == 4 and rel["r_addend"] == -4
            slots.add(rel["r_info_sym"])
        slot, = slots
        sym = symbols.get_symbol(slot)
        assert sym.name == lookup[1] and sym["st_info"]["bind"] == "STB_GLOBAL"
        assert sym["st_shndx"] == "SHN_UNDEF"
        print("shared PLT32", slot, sym.name)
    peer = call(sibling, 563)
    key = call(peer, 161)
    assert key in matches[1]
    print("key witness", hex(witness), R.digest(instance), hex(sibling), hex(peer), hex(key))
    # Visitors differ after these calls. Require agreement through the
    # complete call instructions, and retain the first subsequent failure.
    for name, dst, site in [(visitor, peer, 161)] + [(mapping, call(c, 563), 139) for c in candidates]:
        (_, model, refs), = [row for row in rows if row[0] == name]
        assert len(model) == len(I.body(dst))
        m = R.compare(model, I.body(dst), [q for q, _ in refs])
        first = m["non_relocation_difference_offsets"][0]
        assert first >= site + 4 and model[site-1] == 0xe8
        print("visitor", hex(dst), R.digest(model), R.digest(I.body(dst)), len(model),
              "equal fixed", m["equal_non_relocation_bytes"], "first difference", first)
    chosen, = [c for c in candidates if call(call(c, 563), 139) == key]
    rejected, = [c for c in candidates if c != chosen]
    print("shared key selects", hex(chosen), "rejects", hex(rejected))
    return chosen, rejected


def main(folder):
    print("node #115", R.SHA)
    log = StringIO()
    with redirect_stdout(log):
        results = replay(folder)
    assert log.getvalue() == (P/"withhold.log").read_text()
    unit, = folder.glob("vote_json.vote_json.*-cgu.00.rcgu.o")
    wanted = {key for _, fields, pending in results.values()
              for q, key, _, _ in fields if q in pending and key}
    index = bindings(unit, wanted)
    constants(unit, wanted, index)
    secondary(folder, unit, wanted, index, results)
    map_key, = [k for k in wanted-index.keys() if k[1] == "symbol" and "..L1Map" in k[2]]
    witness, = {addr for how, addr in index.values() if how == "unique" and addr == 0x40fa5e0}
    chosen, alternative = map_alternatives(folder, map_key[2], witness)
    index[map_key] = "shared key", chosen
    totals = Counter()
    for a, (placed, fields, pending) in results.items():
        new = bytearray(placed)
        changed = []
        for q, key, kind, v in fields:
            if q not in pending:
                continue
            off = q["offset"]
            if key is None:
                assert kind == "strings"
            basis, dst = index[key]
            struct.pack_into("<i", new, off, dst + q["addend"] - (a+off))
            changed.append(off)
            totals[basis] += 1
            print("predict", hex(a), off, basis, hex(dst))
        t = I.body(a)
        m = R.compare(bytes(new), t, [])
        print("reader", hex(a), R.digest(new), len(changed), m["equal_non_relocation_bytes"])
        assert m["relocation_qualified"], m["non_relocation_difference_offsets"]
        assert new == t
        totals["complete"] += 1
        if a == 0x40b3d90:
            sites = [q for q, key, _, _ in fields if key == map_key]
            assert [q["offset"] for q in sites] == [1255, 5166]
            for q in sites:
                bad = new.copy()
                off = q["offset"]
                struct.pack_into("<i", bad, off, alternative + q["addend"] - (a+off))
                assert bad != t
                print("substitute", hex(alternative), off, R.digest(bad), "rejected")
        for off in changed:
            bad = new.copy()
            bad[off] ^= 1
            assert not R.compare(bytes(bad), t, [])["relocation_qualified"]
        totals["fixed"] += m["equal_non_relocation_bytes"]
        totals["added"] += len(changed)
    assert (totals["complete"], totals["fixed"], totals["added"]) == (8, 35454, 84)
    print("total", dict(totals), "all single-bit changes rejected")


if __name__ == "__main__":
    main(Path(sys.argv[1]))
