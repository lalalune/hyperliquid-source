"""Read the ordinary and permuted links and the very same post-ThinLTO object files."""
from hashlib import sha256
from pathlib import Path
import argparse
import json
import sys

from elftools.elf.elffile import ELFFile

HERE = Path(__file__).resolve().parent
PARENT = Path("research/work-items/RE-009-i3910-db-markers")
sys.path.insert(0, str(PARENT.resolve()))
from objects import i32, label, one, refs, require, unwind
from image import body, datum

PIN = json.loads((PARENT / "objects.json").read_text())
ROLES = ("outer", "rmp", "rmp_io", "slice_debug", "string_debug")
MERGED = {46: "rmp", 284: "outer"}
TAGS = {76: "rmp", 82: "outer", 378: "outer", 403: "outer"}
ORDINARY = "markers"
REVERSE = "reverse-data"
SHUFFLE = "shuffle-code"


def digest(data):
    return sha256(data).hexdigest()


def raw_objects(folder, pkg):
    roles = {}
    for path in sorted(folder.glob(f"markers.lib{pkg}.{pkg}.*.o")):
        with path.open("rb") as f:
            elf = ELFFile(f)
            require(elf["e_type"] == "ET_REL" and elf["e_machine"] == "EM_X86_64", "object ABI")
            for sym in elf.get_section_by_name(".symtab").iter_symbols():
                if sym["st_info"]["type"] != "STT_FUNC" or not sym["st_size"]:
                    continue
                sec = elf.get_section(sym["st_shndx"])
                for role in ROLES:
                    src = PIN[role]
                    if sym["st_size"] != len(body(src)) or sec.data() != body(src):
                        continue
                    fields = [[o, k, a, label(elf, ref)] for o, k, a, ref in refs(elf, sec)]
                    if [r[:3] for r in fields] != [r[:3] for r in src["fields"]]:
                        continue
                    if role == "rmp_io" and "repr_bitpacked" not in fields[0][3]:
                        continue
                    require(role not in roles and sym["st_value"] == 0, "one complete Rust definition")
                    literals = {}
                    for o, kind, add, dest in refs(elf, sec):
                        if MERGED.get(o) == role:
                            s = elf.get_section(dest["st_shndx"])
                            start, size = dest["st_value"], dest["st_size"]
                            require(s.name == ".rodata.cst16" and s["sh_flags"] == 18 and
                                    s["sh_entsize"] == size == 16 and dest["st_info"]["type"] == "STT_OBJECT"
                                    and s.data()[start:start+size] == datum(src, o), "mergeable literal")
                            literals[str(o)] = dict(body=datum(src, o).hex(), flags=s["sh_flags"],
                                                    size=size, section=s.name)
                        if TAGS.get(o) != role:
                            continue
                        s = elf.get_section(dest["st_shndx"])
                        require(dest["st_info"]["type"] == "STT_SECTION" and kind == 2 and add == -4,
                                "local anonymous relocation")
                        require(s.name.startswith(".rodata..Lanon.") and s.data() == datum(src, o),
                                "private name")
                        literals[str(o)] = dict(body=s.data().hex(), flags=s["sh_flags"],
                                                alignment=s["sh_addralign"], section=s.name)
                    roles[role] = dict(**(unwind(elf, sec) if role == "rmp" else {}),
                                       name=sym.name, body=sec.data().hex(), fields=fields, literals=literals,
                                       member=path.name, sha256=digest(path.read_bytes()))
    return roles


def validate_objects(groups):
    require(set(groups) == set("abc"), "three independent crates")
    for pkg, roles in groups.items():
        require(set(roles) == set(ROLES), "all payload roles")
        for role, obj in roles.items():
            require(body(obj) == body(PIN[role]), "ET_REL bytes")
            require([f[:3] for f in obj["fields"]] == [f[:3] for f in PIN[role]["fields"]], "relocation types")
            require(obj["member"].startswith(f"markers.lib{pkg}.{pkg}."), "wrong crate")
            require(set(map(int, obj["literals"])) ==
                    {o for o, k in (TAGS | MERGED).items() if k == role}, "name coverage")
            for off, lit in obj["literals"].items():
                if int(off) in MERGED:
                    require(lit == dict(body=datum(PIN[role], int(off)).hex(), flags=18, size=16,
                                        section=".rodata.cst16"), "mergeable 16-byte section")
                    continue
                require((lit["flags"], lit["alignment"], body(lit)) == (2, 1, datum(PIN[role], int(off))),
                        "allocated, non-mergeable name")
                require(one(r[3] for r in obj["fields"] if r[0] == int(off)) == lit["section"], "name binding")
        for role, dest, offsets in (("outer", "rmp", (153, 720)), ("outer", "slice_debug", (355, 621)),
                                    ("outer", "string_debug", (252, 519)), ("rmp", "rmp_io", (150, 252))):
            for off in offsets:
                name = one(r[3] for r in roles[role]["fields"] if r[0] == off)
                require(name == roles[dest]["name"], "caller and payload symbols")
        require("repr_bitpacked" in roles["rmp_io"]["fields"][0][3], "I/O payload")
    for role in ("rmp", "rmp_io"):
        require(len({g[role]["name"] for g in groups.values()}) == 3, "independent definitions")


def link(path, groups):
    with path.open("rb") as f:
        elf = ELFFile(f)
        require(elf["e_type"] == "ET_DYN" and elf["e_machine"] == "EM_X86_64", "inspection ABI")
        text, ro = (elf.get_section_by_name(s) for s in (".text", ".rodata"))
        base, buf = text["sh_addr"], text.data()
        table = elf.get_section_by_name(".rela.text")
        syms = elf.get_section(table["sh_link"])
        rels = {r["r_offset"]: r for r in table.iter_relocations()}
        code = {}
        for pkg, roles in groups.items():
            # The upstream parent has three local symbols with the same spelling.
            # Select the one whose direct calls reach this crate's 326-byte function.
            start = one(syms.get_symbol_by_name(roles["rmp"]["name"]))["st_value"]
            code[pkg] = {}
            for key, item in roles.items():
                n = len(body(item))
                candidates = [s for s in syms.get_symbol_by_name(item["name"])
                              if s["st_size"] == n and s["st_info"]["type"] == "STT_FUNC"]
                if key == "outer":
                    candidates = [s for s in candidates if
                                  s["st_value"] + 157 + i32(buf, s["st_value"]-base+153) == start]
                p = one(candidates)["st_value"]
                fields = []
                for o, kind, _, _ in item["fields"]:
                    r = rels[p+o]
                    require(r["r_info_type"] == kind, "link relocation class")
                    sym = syms.get_symbol(r["r_info_sym"])
                    fields.append([o, kind, r["r_addend"], sym["st_value"], sym.name])
                    if (TAGS | MERGED).get(o) == key:
                        at = sym["st_value"] + r["r_addend"] + 4 - ro["sh_addr"]
                        name = datum(PIN[key], o)
                        require(at >= 0 and ro.data()[at:at+len(name)] == name, "linked literal")
                code[pkg][key] = dict(start=p, body=buf[p-base:p-base+n].hex(), fields=fields)
        return dict(sha256=digest(path.read_bytes()), code=code)


def validate_link(groups, row):
    for pkg, roles in groups.items():
        copy = row["code"][pkg]
        for key, src in roles.items():
            placed = copy[key]
            p, raw = placed["start"], bytearray(body(placed))
            vals = {}
            for (o, k, add, base, name), expected in zip(placed["fields"], src["fields"], strict=True):
                require([o, k] == expected[:2], "linked field coverage")
                vals[o] = p + o + 4 + i32(raw, o)
                if k != 9:
                    require(vals[o] == base + add + 4, "LLD relative operand")
                raw[o:o+4] = bytes(4)
            require(raw == body(src), "link changed fixed code")
            if key == "rmp":
                require(vals[150] == vals[252] == copy["rmp_io"]["start"], "I/O pair")
            if key == "outer":
                require(vals[153] == vals[720] == copy["rmp"]["start"] and
                        vals[355] == vals[621] == copy["slice_debug"]["start"] and
                        vals[252] == vals[519] == copy["string_debug"]["start"], "parent helpers")
    code = row["code"]
    result = {}
    for dst in ("rmp", "rmp_io", "slice_debug", "outer"):
        result[dst] = sorted(code, key=lambda p: code[p][dst]["start"])
    for off, key in MERGED.items():
        require(len({row[key]["start"]+off+4+i32(body(row[key]), off) for row in code.values()}) == 1,
                "16-byte literals should be folded")
    for off, key in TAGS.items():
        values = {pkg: row[key]["start"] + off + 4 + i32(body(row[key]), off) for pkg, row in code.items()}
        require(len(set(values.values())) == 3, "one anonymous name per input")
        result[str(off)] = sorted(values, key=values.get)
    return result


def verify(report):
    groups = report["crates"]
    validate_objects(groups)
    ranks = {k: validate_link(groups, report[k]) for k in (ORDINARY, REVERSE, SHUFFLE)}
    for key, order in ranks.items():
        print("compiler", key, "child/name/IO", *("".join(order[v]) for v in ("rmp", "76", "rmp_io")))
    require(all(x == ranks[ORDINARY]["rmp"] for x in ranks[ORDINARY].values()), "default section order")
    require(ranks[REVERSE]["rmp"] == ranks[REVERSE]["76"][::-1], "reverse-data control")
    require(ranks[SHUFFLE]["rmp"] != ranks[SHUFFLE]["rmp_io"], "shuffle-code control")


def main():
    p = argparse.ArgumentParser(allow_abbrev=False)
    p.add_argument("build", type=Path)
    p.add_argument("--record", action="store_true")
    args = p.parse_args()
    groups = {k: raw_objects(args.build, k) for k in "abc"}
    validate_objects(groups)
    result = {"crates": groups}
    for name in (ORDINARY, REVERSE, SHUFFLE):
        result[name] = link(args.build/name, groups)
        print(name, result[name]["sha256"])
    verify(result)
    path = HERE / "compiler.json"
    if args.record:
        path.write_text(json.dumps(result, indent=2, sort_keys=True)+"\n")
    old = json.loads(path.read_text())
    require(old == result, "changed compiler output")
    print("PASS matched all object and link captures")


if __name__ == "__main__":
    main()
