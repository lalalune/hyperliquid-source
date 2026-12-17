"""Resolve retained bulk builders including two five-entry jump tables."""
import argparse
import json
import struct
from pathlib import Path
import runpy

PACKET = Path(__file__).resolve().parent
I = runpy.run_path(str(PACKET.parent / "RE-002-node115-hashbrown-collections-iterator-link/rebuild.py"))
B, C, M, D, G, Y, S, T, F, digest, read, require = (
    I[k] for k in ("B", "C", "M", "D", "G", "Y", "S", "T", "F", "digest", "read", "require")
)


J = runpy.run_path(str(PACKET.parent / "RE-002-node115-hashbrown-residual-sequences-link/rebuild.py"))
R = J["R"]
Q = runpy.run_path(str(PACKET.parent / "RE-002-node115-hashbrown-residual-sort-link/rebuild.py"))
HARNESSES = {"rsc_a_bp": 48, "rsc5_kvleaf_a": 45}


def jump_table(p, v, group, obj, symbol, facts):
    """Check the independent read-only table with all compiler-provided targets."""
    x, y = p.resolve(obj, symbol)
    sec = x.get_section(y["st_shndx"])
    rel = x.get_section_by_name(".rela" + sec.name)
    require(x is obj and sec.data() == bytes(20) and sec["sh_addralign"] >= 4 and
            not y["st_value"] and rel is not None, "jump table data")
    symtab = x.get_section(rel["sh_link"])
    offsets = []
    for i, item in enumerate(rel.iter_relocations()):
        target = symtab.get_symbol(item["r_info_sym"])
        field = item["r_offset"]
        require(field == 4*i and item["r_info_type"] == 2 and target["st_shndx"] ==
                group[1]["st_shndx"] and not target["st_value"], "caller-relative entry")
        offsets.append(item["r_addend"] - field)
    require(len(offsets) == 5, "jump table slots")
    instructions = {ins.address for ins in p.md.disasm(group[2], v)}
    require(all(v+offset in instructions for offset in offsets), "entry destinations")
    # For each external aligned table base, its first signed word must
    # branch to the first compiler label. Verify the four other entries
    # before accepting it. No relocation from the caller is decoded here.
    require(p.base % 4 == 0, "aligned rodata")
    values = [v+j for j in offsets]
    hits = []
    for i, (delta,) in enumerate(struct.iter_unpack("<i", p.ro[:len(p.ro)//4*4])):
        q = p.base + 4*i
        if q+delta != values[0]:
            continue
        encoded = struct.pack("<5i", *(value-q for value in values))
        if p.ro[4*i:4*i+20] == encoded:
            require(p.ro[4*i+4:4*i+24] != encoded, "wrong table offset")
            hits.append(dict(base=q, destinations=values, encoded=encoded.hex(), sha256=digest(encoded)))
    table, = hits
    facts.setdefault("jump_tables", {})[v] = table
    return table["base"]


def domains(p, v, group, table, facts):
    obj, _, code, refs = group
    options, labels, fields, support = {}, {}, [], {}
    for ref in refs:
        j, k, a, s = ref
        name = s.name or obj.get_section(s["st_shndx"]).name
        if k == 2 and name.startswith(".rodata._R") and "bulk_push" in name:
            require(a == -4, "PC-relative table address")
            if name not in options:
                options[name] = [jump_table(p, v, group, obj, s, facts)]
            candidates, role, proof = options[name], "jump table", facts["jump_tables"][v]
        else:
            candidates, role, proof = J["options"](p, obj, ref, table)
        require(candidates and options.setdefault(name, candidates) == candidates, "consistent options " + name)
        fields.append((j, k, a, name))
        labels[name], support[name] = role, proof
    common = {name: vs[0] for name, vs in options.items() if len(vs) == 1}
    choices = {name: vs for name, vs in options.items() if len(vs) > 1}
    return common, choices, fields, labels, support


def compare(args):
    return Q["cohort"](args, HARNESSES, domains)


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
