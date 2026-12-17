"""Link BTree dispatch tables, removals, clones, balancing and remaining tree drops."""
import argparse
from pathlib import Path
import runpy
import struct

PACKET = Path(__file__).resolve().parent
B = runpy.run_path(str(PACKET.parent / "RE-002-node115-hashbrown-residual-bulk-link/rebuild.py"))
V, R, M, D, G, Y, S, T, F, digest, read, require = (
    B[k] for k in ("V", "R", "M", "D", "G", "Y", "S", "T", "F", "digest", "read", "require")
)


def dispatch(p, v, group, sec):
    obj, t, code, refs = group
    rel = obj.get_section_by_name(".rela" + sec.name)
    require(sec.data() == bytes(64) and sec["sh_addralign"] == 4 and p.base % 4 == 0 and
            rel.num_relocations() == 16, "four 4-way compiler tables")
    symbols = obj.get_section(rel["sh_link"])
    starts = {i.address for i in p.md.disasm(code, v)}
    terms, branches = [], []
    for i, r in enumerate(rel.iter_relocations()):
        j, a = r["r_offset"], r["r_addend"]
        target = symbols.get_symbol(r["r_info_sym"])
        require(j == i * 4 and r["r_info_type"] == 2 and target["st_value"] == 0 and
                target["st_shndx"] == t["st_shndx"], "table entry references compiler body")
        # Each group of four words is relative to its own base.
        terms.append(v + a - j)
        branches.append(v + a - (j % 16))
        require(branches[-1] in starts, "branch reaches instruction start")

    # Find every aligned table with the first relocation's value,
    # then solve and check all sixteen displacements together.
    hits = []
    words = memoryview(p.ro)[:len(p.ro)//4*4].cast("i")
    for i, word in enumerate(words):
        addr = p.base + 4 * i
        if addr + word == terms[0] and i + 16 <= len(words) and all(
                addr + words[i+j] == value for j, value in enumerate(terms)):
            hits.append(addr)
    addr, = hits
    linked = struct.pack("<16i", *(q - addr for q in terms))
    require(linked == p.ro[addr-p.base:addr-p.base+64], "whole dispatch region")
    for j in range(16):
        other = bytearray(linked)
        other[j*4] ^= 1
        require(other != p.ro[addr-p.base:addr-p.base+64], "negative table entry")
    return dict(address=addr, destinations=branches, linked=linked.hex(), sha256=digest(linked))


def resolve(p, v, group, table, facts, ref):
    obj, t, code, refs = group
    j, k, a, s = ref
    if k == 2:
        x, y = p.resolve(obj, s)
        sec = x.get_section(y["st_shndx"])
        if sec.name.startswith(".rodata._R"):
            require(x is obj and "find_leaf_edges_spanning_range" in t.name and
                    a + 4 in (0, 16, 32, 48), "dispatch group")
            if v not in facts["dispatch"]:
                facts["dispatch"][v] = dispatch(p, v, group, sec)
            entry = facts["dispatch"][v]
            return [entry["address"]], "table", dict(sha256=entry["sha256"], subtable=a+4)
    opts, role, support = B["options"](p, obj, ref, table)
    if role == "location" and "clone_subtree" in t.name:
        role = "location " + support["path"]
    if role == "callee" and len(opts) > 1 and v in facts["local_clones"]:
        # For this pair of clones, use nearby Wave 12 representatives.
        # The two cleanup symbols with 175 possibilities each are
        # restricted to previously complete registered helpers.
        local = [q for q in opts if q in p.reg and p.reg[q]["id"].startswith("node115-coll-w12-")
                 and abs(q-v) < 0x100000]
        if len(opts) > 100:
            local = [q for q in local if p.reg[q]["target_body_sha256"] == p.reg[q]["source"]["body_sha256"]]
        require(local and all(digest(read(p.text, q, p.frames[q]-q)) == p.reg[q]["target_body_sha256"]
                              for q in local), f"registered clone callee at {v:#x}+{j}")
        support = dict(support, local_wave12=local)
        opts = local
    return opts, role, support


def family(row):
    name = row["generic"]
    return "collections::btree" in name and not any(
        s in name for s in ("insert_recursing", "insert_entry", "DedupSortedIter"))


def compare(args):
    p = S["Placement"](args.build)
    facts = M["registry"](p, args)
    M["U"]["Q"]["global_slot"](p, "memcmp")
    table = D["locations"](p)
    rows, raw = V["select"](p, args, facts, family)
    selected = [r for group in rows.values() for r in group]
    require(len(selected) == 35, "remaining BTreeMap and BTreeSet methods")
    facts.update(dispatch={}, local_clones=[r["start"] for r in selected if
                 "clone_subtree" in r["generic"] and r["harness"] == "rsc4_nearev_db"])
    compiled, predicted, controls = {}, {}, set()
    for h in sorted(rows):
        for v, group in R["load"](p, args, facts, h, rows[h], raw, compiled):
            predicted[v] = B["place"](p, v, group, facts, controls,
                                      lambda ref: resolve(p, v, group, table, facts, ref))
    require(len(facts["dispatch"]) == 3 and len(facts["local_clones"]) == 2, "navigation and clone sites")
    for v in facts["dispatch"]:
        labels = {f["support"]["subtable"] for f in predicted[v][0] if f["role"] == "table"}
        require(labels == {0, 16, 32, 48}, "all compiler dispatch groups referenced")
    B["previous"](p, args, facts, compiled, predicted, selected)
    return G["finish"](p, compiled, predicted, facts, controls)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("registry", type=Path)
    parser.add_argument("build", type=Path)
    parser.add_argument("--prior", type=Path, default=PACKET.parent)
    parser.add_argument("--output-dir", type=Path)
    args = parser.parse_args()
    for name, data in compare(args).items():
        if args.output_dir:
            (args.output_dir / name).write_bytes(data)
        else:
            require((PACKET / name).read_bytes() == data, "replay drift " + name)
        print(f"{digest(data)}  {name}")
