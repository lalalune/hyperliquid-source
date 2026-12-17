"""Place two Wave 20 A visitors and two Debug methods with nested descriptor references."""
import argparse
from io import BytesIO
from pathlib import Path
import runpy
import struct

from elftools.elf.elffile import ELFFile

PACKET = Path(__file__).resolve().parent
A = runpy.run_path(str(PACKET.parent / "RE-002-node115-hashbrown-wave20-maps-link/rebuild.py"))
I, M, G, F, S, J, PEER, PRIOR, digest, read, require = (
    A[k] for k in ("I", "M", "G", "F", "S", "J", "PEER", "PRIOR", "digest", "read", "require")
)

SITES = {0x1511ba0, 0x26f9ef0, 0x2a8d4f0, 0x2ea89b0}
NUMBER = "_ZN9rmp_serde6decode7any_num17h"


def helpers(p, root, groups):
    """Load any out-of-object functions referenced by compiler vtables."""
    required = set()
    for obj, _, _, fields in groups.values():
        for _, k, _, s in fields:
            if k != 2:
                continue
            x, y = p.resolve(obj, s)
            sec = x.get_section(y["st_shndx"])
            if not sec.name.startswith(".data.rel.ro"):
                continue
            rel = x.get_section_by_name(".rela" + sec.name)
            for r in rel.iter_relocations():
                t = x.get_section(rel["sh_link"]).get_symbol(r["r_info_sym"])
                if not isinstance(t["st_shndx"], int) and t.name not in p.symbols:
                    required.add(t.name)
    if required:
        for path in sorted(root.glob("**/deps/*.rcgu.o")):
            data = path.read_bytes()
            if not data.startswith(b"\x7fELF") or not any(name.encode() in data for name in required):
                continue
            obj = ELFFile(BytesIO(data))
            obj.filename = path.name
            for t in obj.get_section_by_name(".symtab").iter_symbols():
                if isinstance(t["st_shndx"], int) and t.name in required:
                    p.symbols[t.name] = obj, t
    require(required <= p.symbols.keys(), "complete nested symbol table")


def literal(p, sec, t):
    offset = t["st_value"]
    size = t["st_size"] or sec["sh_entsize"] or sec["sh_size"]-offset
    data = sec.data()[offset:offset+size]
    require(sec.name.startswith(".rodata") and 0 < len(data) == size <= 27, "compiler literal")
    options = []
    i = p.ro.find(data)
    while i != -1:
        options.append(p.base+i)
        i = p.ro.find(data, i+1)
    require(options, "complete literal")
    return options, "literal", dict(section=sec.name, offset=offset, hex=data.hex(), size=size)


def descriptor(p, obj, sec):
    raw = sec.data()
    rel = obj.get_section_by_name(".rela" + sec.name)
    n = len(raw)
    is_error = n == 24
    if is_error:
        require(raw == struct.pack("<3Q", 0, 27, 37), "error descriptor")
    else:
        require(n == 32 and struct.unpack("<4Q", raw) in
                ((0, 1, 1, 0), (0, 8, 8, 0), (0, 24, 8, 0), (0, 32, 8, 0)), "debug or visitor vtable")
    functions = {}
    for r in rel.iter_relocations():
        off = r["r_offset"]
        require(off not in functions and r["r_info_type"] == 1 and not r["r_addend"], "static pointer")
        t = obj.get_section(rel["sh_link"]).get_symbol(r["r_info_sym"])
        x, y = p.resolve(obj, t)
        body = x.get_section(y["st_shndx"])
        if is_error:
            sites, _, info = literal(p, body, y)
            require(bytes.fromhex(info["hex"]) == b"failed to fill whole buffer", "message")
            functions[off] = dict(literal=info, compatible=sites)
        else:
            require(body.name.startswith(".text."), "function pointer")
            try:
                _, _, sites = p.function(x, y)
            except ValueError as err:
                require(str(err).startswith("no matching callee "), "compiler function shape")
                sites = []
            functions[off] = dict(name=y.name or body.name, source=digest(body.data()),
                                  length=body["sh_size"], compatible=sorted(sites))
    expected = [0] if is_error else [0, 24] if raw[8] == 32 else [24]
    require(sorted(functions) == expected, "complete pointer positions")
    top = max(expected)
    base, size = p.relro["sh_addr"], p.relro["sh_size"]
    tables, strict = {}, []
    for addr, dst in p.slots.items():
        v = addr-top
        if v % 8 or not base <= v <= base+size-n or read(p.relro, v, n) != raw:
            continue
        if [j for j in range(0, n, 8) if v+j in p.slots] != expected:
            continue
        values = [p.slots[v+j] for j in expected]
        if is_error and dst not in functions[0]["compatible"]:
            continue
        if not is_error and not all(q in p.frames for q in values):
            continue
        tables[v] = values
        if all(p.slots[v+j] in functions[j]["compatible"] for j in expected):
            strict.append(v)
    require(tables, "compatible relocation tables")
    pool = sorted(strict) + sorted(tables.keys()-set(strict))
    proof = dict(raw=raw.hex(), functions=functions, tables=tables, strict=sorted(strict))
    return pool, "descriptor" if is_error else "vtable", proof


def plans(p, group, table, numbers):
    obj, _, _, refs = group
    options, labels, fields, support = {}, {}, [], {}
    for ref in refs:
        j, k, a, s = ref
        name = s.name or obj.get_section(s["st_shndx"]).name
        require(a == -4 and name, "address reference")
        if name.startswith(NUMBER):
            require(k == 9, "any_num via GOT")
            x, y = p.resolve(obj, s)
            body = x.get_section(y["st_shndx"])
            pool, role, proof = sorted(numbers), "GOT", dict(registered=numbers, compiler=digest(body.data()))
        elif k == 2:
            x, y = p.resolve(obj, s)
            sec = x.get_section(y["st_shndx"])
            if sec.name.startswith(".rodata"):
                pool, role, proof = literal(p, sec, y)
            elif sec.name.startswith(".text"):
                _, _, sites = p.function(x, y)
                pool, role, proof = sorted(sites), "formatter", dict(compiler=digest(sec.data()), size=sec["sh_size"])
            else:
                require(sec.name.startswith(".data.rel.ro") and y["st_value"] == 0, "static reference")
                pool, role, proof = descriptor(p, x, sec)
        else:
            pool, role, proof = J["options"](p, obj, ref, table)
        require(pool and options.setdefault(name, pool) == pool, "consistent domain")
        fields.append((j, k, a, name))
        labels[name], support[name] = role, proof
    common = {name: vs[0] for name, vs in options.items() if len(vs) == 1}
    choices = {name: vs for name, vs in options.items() if len(vs) > 1}
    return common, choices, fields, labels, support


def compare(args):
    p = S["Placement"](args.build)
    facts = M["registry"](p, args)
    facts.update(finite_only=[], first_exact=[], fixed_only=[], internal=[], extended=[], duplicates={}, harnesses={})
    M["U"]["Q"]["global_slot"](p, "memcmp")
    numbers = {}
    for slot, q in p.got.items():
        r = p.reg.get(q)
        if r and NUMBER in r["label"]:
            require(p.frames[q] == r["end"] and digest(read(p.text, q, r["end"]-q)) == r["target_body_sha256"],
                    "registered number reader")
            numbers[slot] = dict(start=q, id=r["id"], label=r["label"])
    table = J["locations"](p)
    rows, raw = A["census"](p, args, facts, lambda r: r["start"] in SITES, 4)
    require(rows.keys() == SITES, "all selected sites")
    compiled, predicted, controls = {}, {}, set()
    groups, by_site = {}, {}
    for h in sorted({r["harness"] for r in rows.values()}):
        subset = {v: r for v, r in rows.items() if r["harness"] == h}
        facts["harnesses"][h] = len(subset)
        current = A["sections"](p, args.build / h, subset, raw, facts, compiled)
        helpers(p, args.build / h, current)
        groups.update(current)
        for v, group in current.items():
            by_site[v] = plans(p, group, table, numbers)
    require(rows.keys() == groups.keys(), "all harness sections")
    A["corroborate"](p, args.prior / PEER, PRIOR, facts, compiled, 0)
    for v, group in groups.items():
        common, choices, fields, labels, support = by_site[v]
        chosen, log = I["solve"](v, group[2], fields, common, choices, read(p.text, v, len(group[2])))
        if not choices:
            facts["fixed_only"].append(v)
        else:
            (facts["finite_only"] if log["baseline_bits"] else facts["first_exact"]).append(v)
        facts["trials"][v] = dict(log, ordered=choices)
        links = []
        for ref, (j, k, a, name) in zip(group[3], fields, strict=True):
            q = chosen[name] if name in chosen else common[name]
            if labels[name] == "vtable" and q not in support[name]["strict"]:
                facts["extended"].append(dict(caller=v, offset=j, table=q, slots=support[name]["tables"][q]))
            link = F["field"](ref, labels[name], q, support[name])
            if name in choices:
                link["basis"] = "first" if not log["baseline_bits"] else "whole-body trial"
                controls.add((v, j, next(t for t in choices[name] if t != q)))
            controls.add((v, j, q+8))
            links.append(link)
        predicted[v] = links, []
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
