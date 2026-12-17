"""RE-009 #3923. Follow indirect root visitors and compare independent layout builds."""
import importlib.util
import json
from elftools.elf.elffile import ELFFile
from pathlib import Path
import struct
import subprocess
import tempfile

from capstone import Cs, CS_ARCH_X86, CS_MODE_64

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
BASE = HERE.parent / "RE-002-node115-elf-root-maps"
spec = importlib.util.spec_from_file_location("maps", BASE / "replay.py")
maps = importlib.util.module_from_spec(spec)
spec.loader.exec_module(maps)
require = maps.require


def build():
    flags = ["rustc", "+1.95.0", "--edition=2024", "-Copt-level=3", "-Coverflow-checks=true"]
    with tempfile.TemporaryDirectory(dir=ROOT / "work") as tmp:
        path = Path(tmp)
        obj = path / "objects"
        obj.mkdir()
        prefix, sep, _ = (BASE / "maps.rs").read_text().partition("\nmaps! {")
        require(sep, "upstream model")
        source = path / "maps.rs"
        source.write_text(prefix.replace("struct Len(", "pub struct Len(") + "\n" + (HERE / "layouts.rs").read_text())
        subprocess.run(flags + ["--crate-name", "root", "--out-dir", tmp, BASE / "root.rs"], check=True)
        subprocess.run(flags + ["-Clto=thin", "-Ccodegen-units=16", "--extern",
                                f"root={tmp}/libroot.rlib", "--emit=obj", "--out-dir", obj, source],
                       check=True)
        return maps.extract(path), forwards(obj)


class Image(maps.visitors.Image):
    def read(self, address, size, name=None):
        for s in self.sections:
            if s["address"] <= address and address + size <= s["address"] + s["size"]:
                require(name in (None, s["name"]), "section")
                off = s["offset"] + address - s["address"]
                return self.data[off:off + size]
        raise ValueError("unmapped")

    def body(self, va):
        return self.read(va, self.fdes[va] - va, ".text")


def forwards(obj):
    result = {}
    for path in obj.glob("*.o"):
        with path.open("rb") as stream:
            elf = ELFFile(stream)
            symbols = elf.get_section_by_name(".symtab")
            for sym in symbols.iter_symbols():
                if not sym.name.startswith("forward_") or sym["st_shndx"] == "SHN_UNDEF":
                    continue
                index = int(sym.name.split("_")[1])
                section = elf.get_section(sym["st_shndx"])
                require(sym["st_info"]["type"] == "STT_FUNC" and sym["st_size"] == 5
                        and sym["st_value"] == 0 and section.data_size == 5, "forward extent")
                rel, = elf.get_section_by_name(".rela" + section.name).iter_relocations()
                require((rel["r_offset"], rel["r_info_type"], rel["r_addend"]) == (1, 4, -4)
                        and symbols.get_symbol(rel["r_info_sym"]).name == f"map_{index}", "forward PLT32")
                result[index] = section.data()
    return result


# Focused RIP-relative xref leads. Re-decode the entire containing FDE at replay.
USERS = (
    0x2b7f5b0, 0x364c610, 0x37bac60, 0x37bd740, 0x3918770, 0x3b84070,
    0x3b84b90, 0x3bcd310, 0x3d24cb0, 0x3d24e80, 0x3d26420, 0x3d2abe0,
    0x3d2ded0, 0x3d2e1e0, 0x3d6b0e0, 0x41f7b50, 0x430a090, 0x43cee00,
    0x43d8e10, 0x442e0b0, 0x44e80d0, 0x45132f0, 0x4719570, 0x472e500, 0x54423c0,
)


def xrefs(im, descriptors):
    md = Cs(CS_ARCH_X86, CS_MODE_64)
    md.detail = True
    refs = {d: [] for d in descriptors}
    for va in USERS:
        end = va
        for ins in md.disasm(im.body(va), va):
            end = ins.address + ins.size
            if ins.mnemonic == "lea" and "rip" in ins.op_str and end + ins.disp in refs:
                refs[end + ins.disp].append([va, ins.address])
        require(end == im.fdes[va], "user decode " + hex(va))
    require(all(refs.values()), "descriptor without consumer")
    return refs


def population(im):
    entries = {}
    for row in json.loads(maps.CONSTRUCTORS.read_bytes())["records"]:
        ctor = row["start"]
        if row["count"] != 3:
            continue
        require(maps.digest(im.body(ctor)) == row["sha256"], "constructor")
        for d, _, size, align, visit in row["descriptors"]:
            if (size, align) == (32, 8):
                require(im.vtable(d) == [32, 8] and im.relative[d+24] == visit
                        and im.relative[d+32] == ctor, "root descriptor")
                entries.setdefault(visit, {})[d] = ctor
    return entries


def check_forward(body, start, dest, compiled):
    require(compiled[:1] == b"\xe9" and body == compiled[:1] +
            struct.pack("<i", dest - start - 5), "misbound tail")


def placed(im, model, start, edges):
    # Use the same import slots for every layout, including the specific grow_one alias.
    got = {"malloc": 0x64df480, "sdallocx": 0x64df4a0,
           "handle_error": 0x64df498, "grow_one": 0x64e4d40}
    buf = bytearray.fromhex(model["body"])
    for f, dest in zip(model["fields"], edges, strict=True):
        if f["kind"] == maps.GOTPCREL:
            slot = got[f["role"]]
            im.read(slot, 8, ".got")
            require(im.relative[slot] == dest, "GOT target")
            dest = slot
        else:
            require(f["kind"] in (maps.PC32, maps.PLT32), "relocation kind")
        off = f["offset"]
        require(buf[off:off+4] == bytes(4), "nonzero placeholder")
        struct.pack_into("<i", buf, off, dest + f["addend"] - (start + off))
    require(buf == im.body(start), "placed visitor " + hex(start))


def unwind(im):
    stub = 0x63f0a50
    require(stub + 6 + struct.unpack("<i", im.read(stub+2, 4, ".plt"))[0] == 0x64ee178, "PLT")
    with (ROOT / "artifacts/node/115/hl-node").open("rb") as stream:
        elf = ELFFile(stream)
        rela = elf.get_section_by_name(".rela.plt")
        rel, = (r for r in rela.iter_relocations() if r["r_offset"] == 0x64ee178)
        sym = elf.get_section(rela["sh_link"]).get_symbol(rel["r_info_sym"])
        require(rel["r_info_type"] == 7 and sym.name == "_Unwind_Resume", "JUMP_SLOT")


def replay():
    im = Image()
    unwind(im)
    models, wrappers = build()
    require(len(models) == len(wrappers) == 21, "build inventory")
    entries = population(im)
    old = json.loads((BASE / "records.json").read_bytes())
    original = {r["start"] for r in old["records"]}
    require(len(entries) == 180 and len(original) == 139 and original <= entries.keys(), "scope")
    # The short direct functions are field/enum visitors, independent of these maps.
    other = {v for v in entries if 128 <= len(im.body(v)) <= 141}
    focus = entries.keys() - original - other
    require(len(other) == 12 and len(focus) == 29, "residual")
    refs = xrefs(im, {d for v in focus for d in entries[v]})
    records = []
    for v in sorted(focus):
        entry = im.body(v)
        dest = v
        if len(entry) == 5:
            dest = v + 5 + struct.unpack_from("<i", entry, 1)[0]
        code = im.body(dest)
        hits = [(n, e) for n, m in enumerate(models) if (e := maps.match(m, code, dest, im))]
        require(len(hits) == 1, "layout " + hex(v))
        (n, edges), = hits
        if dest != v:
            check_forward(entry, v, dest, wrappers[n])
        model = models[n]
        placed(im, model, dest, edges)
        methods = {}
        for field, edge in zip(model["fields"], edges, strict=True):
            if "leaf" in field:
                methods[edge] = [im.relative[edge+24], im.relative[edge+32]]
            elif field["role"] == "group":
                require(edge == 0x41adc70, "group")
            elif field["role"] == "resume":
                require(edge == 0x63f0a50, "resume")
        records.append(dict(entry=v, entry_sha256=maps.digest(entry), start=dest, end=im.fdes[dest],
                            sha256=maps.digest(code), model=n, edges=edges, leaf_methods=methods,
                            bindings=[[d, ctor, refs[d]] for d, ctor in entries[v].items()]))
    return im, models, wrappers, records, original, other


def controls(im, models, wrappers, rows):
    row = next(r for r in rows if r["entry"] == 0x451d0a0)
    # Redirect to a real, same-layout map. A type/extent-only check would accept it.
    other = next(r for r in rows if r["entry"] == 0x451d140)
    require(row["model"] == other["model"], "control layout")
    v = row["entry"]
    bad = im.body(v)[:1] + struct.pack("<i", other["start"] - v - 5)
    try:
        check_forward(bad, v, row["start"], wrappers[row["model"]])
    except ValueError as error:
        require(str(error) == "misbound tail", "control")
    else:
        raise ValueError("redirect accepted")
    code = bytearray(im.body(row["start"]))
    model = models[row["model"]]
    code[0] ^= 1
    require(maps.match(model, code, row["start"], im) is None, "body control")
    code[0] ^= 1
    field = next(f for f in model["fields"] if "leaf" in f)
    # Point the key operand into the length descriptor (8 instead of 24).
    struct.pack_into("<i", code, field["offset"],
                     0x6473ff8 - row["start"] - field["offset"] + field["addend"])
    require(maps.match(model, code, row["start"], im) is None, "descriptor control")
    print("rejected: same-layout tail redirect, flipped prologue, key LEA redirected to length")


def catalogue(im, rows, models, original, other):
    catalog = json.loads((ROOT / "research/catalogue/byte-coverage.json").read_bytes())
    windows = catalog["windows"]
    print("ABCI component subtotal", catalog["components"]["abci"]["windows"],
          "dependency-tagged rows", sum(bool(w.get("dependency")) for w in windows if w["component"] == "abci"))
    covered = {}
    for w in windows:
        a = w["start"]
        if w["target"] == "node115" and w["end"] == im.fdes.get(a):
            covered[a] = w["component"]
    starts = {r["start"] for r in rows}
    tails = {r["entry"] for r in rows} - starts
    steps = {edge for r in rows for edge, f in zip(r["edges"], models[r["model"]]["fields"])
             if f.get("role") == "step"}
    def count(group, component):
        return sum(covered.get(x) == component for x in group)
    import csv
    with (HERE.parent / "RE-009-node115-abci-mapped-inventory/inventory.tsv").open() as src:
        inventory = {int(r["start_va"], 16): int(r["end_va"], 16)
                     for r in csv.DictReader(src, delimiter="\t")}
    require(all(im.fdes[a] == b for a, b in inventory.items()), "mapped FDE drift")
    print("historical mapped leads", len(inventory), "full ABCI", count(inventory, "abci"),
          "other component", sum(a in covered and covered[a] != "abci" for a in inventory),
          "no full window", len(inventory.keys() - covered.keys()))
    print("ABCI full FDEs outside historical leads",
          sum(c == "abci" and a not in inventory for a, c in covered.items()))
    leaves = {x for r in rows for methods in r["leaf_methods"].values() for x in methods}
    print("leaf methods with full windows", len(leaves & covered.keys()), "/", len(leaves))
    print("existing ABCI map/short/redirected-body/tail FDEs",
          count(original, "abci"), count(other, "abci"), count(starts, "abci"), count(tails, "abci"))
    print("foundation steps", count(steps, "foundation"), "/", len(steps),
          "imports", count(set(maps.IMPORTS.values()), "foundation"), "/ 4")
    print("ABCI users", count(USERS, "abci"), "/", len(USERS),
          "users without full window", *map(hex, sorted(set(USERS) - covered.keys())))
    print("tails outside historical leads", *map(hex, sorted(tails - inventory.keys())))
    print("already covered bodies", *map(hex, sorted(starts & covered.keys())))
    for label, group in [("bodies", starts), ("tails", tails)]:
        missing = group - covered.keys()
        require(not any(a < w["end"] and w["start"] < im.fdes[a]
                        for w in windows if w["target"] == "node115" for a in missing), "partial overlap")
        print("candidate", label, len(missing), "bytes", sum(len(im.body(a)) for a in missing))


def main():
    import argparse
    parser = argparse.ArgumentParser()
    parser.add_argument("--write", action="store_true")
    parser.add_argument("--catalogue", action="store_true")
    args = parser.parse_args()
    im, models, wrappers, rows, original, other = replay()
    controls(im, models, wrappers, rows)
    require(len({r["start"] for r in rows}) == 29, "distinct bodies")
    require({r["model"] for r in rows} == set(range(21)), "layout coverage")
    bodies = bytearray()
    for n, model in enumerate(models):
        model["offset"] = len(bodies)
        bodies.extend(bytes.fromhex(model.pop("body")))
        model["forward_offset"] = len(bodies)
        bodies.extend(wrappers[n])
    proof = dict(target_sha256=maps.SHA, models=models, records=rows)
    for name, data in [("records.json", (json.dumps(proof, separators=(",", ":"))+"\n").encode()),
                       ("bodies.bin", bytes(bodies))]:
        path = HERE / name
        if args.write:
            path.write_bytes(data)
        require(path.read_bytes() == data, name + " drift")
    print("node115", maps.SHA)
    print("180 descriptor entries by unique visit VA: 139 prior maps, 12 short, 27 tails, 2 direct maps")
    bindings = [b for r in rows for b in r["bindings"]]
    print("descriptors", len(bindings), "LEAs", sum(len(b[2]) for b in bindings), "users", len(USERS))
    print("visitor FDEs", len(rows), "bytes", sum(r["end"]-r["start"] for r in rows),
          "rel32 fields", sum(len(r["edges"]) for r in rows))
    for r in rows:
        print(f'{r["entry"]:#x} -> {r["start"]:#x} size={r["end"]-r["start"]} model={r["model"]}')
    if args.catalogue:
        catalogue(im, rows, models, original, other)


if __name__ == "__main__":
    main()
