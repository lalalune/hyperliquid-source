"""Full cleanup comparisons through the actual local symbols referenced by signal."""
from io import BytesIO
import json
from pathlib import Path
import runpy
import sys

from elftools.elf.elffile import ELFFile

HERE = Path(__file__).resolve().parent
BASE = HERE.parent / "RE-004-node115-spot-trigger-removal"
sys.path.insert(0, str(BASE))
import census as stores

err = runpy.run_path(str(HERE.parent / "RE-012-info-error-cleanup-115/census.py"))
views, caller = stores.views, stores.signal
check, sha = stores.check, stores.sha
ERROR, EVENT, INNER, IO, T = 0x2df6730, 0x2ddd6e0, 0x2dfd080, 0x2df7230, 0x2dffc10
TABLES = {EVENT: (0x6156d0, [8]), ERROR: (0x615708, [156, 26, 7]), INNER: (0x615d94, [36])}
ROLES = {
    ERROR: "views..errors..Error$", EVENT: "views..Event$", INNER: "views..errors..Inner$",
    IO: "std..io..error..Error$", T: "views..errors..tm..T$", 0x23023a0: "views..Pair$",
    0x230af10: "views..Prefix$", 0x64df4c0: "panic_in_cleanup",
    0x2df90b0: "payload..Node$", 0x2dfdc40: "views..Unknown$", 0x24432e0: "dying_next",
    0x2e022c0: "option..Option", 0x64df4a0: "_rjem_sdallocx", 0x63f0a50: "_Unwind_Resume",
}


def find(objects, pattern):
    (obj, sym), = [(o, s) for o in objects for s in o.get_section_by_name(".symtab").iter_symbols()
                   if (s.name == pattern if pattern.startswith("_") else pattern in s.name) and s["st_info"]["type"] == "STT_FUNC" and s["st_size"]]
    section = obj.get_section(sym["st_shndx"])
    check(sym["st_value"] == 0 and sym["st_size"] == section.data_size
          and section.name == ".text." + sym.name, "source extent")
    return obj, sym, section


def compare(directory, trees=False):
    objects = [ELFFile(BytesIO(p.read_bytes())) for p in directory.glob("view_probe.twap_views*rcgu.o.rcgu.o")]
    node = err["Image"](err["Q"]["NODE"])
    model = err["Image"](directory / "view_probe")
    linked = ELFFile(BytesIO(model.data)).get_section_by_name(".symtab")
    image = stores.ref.x.load_image(expected=views.DIGEST)
    check(views.DIGEST == err["Q"]["SHA"] == caller.DIGEST, "digest")
    va = caller.VA
    frames = {start: f[0] for start, f in node.frames.items()}
    base, text = image.text_bytes()
    sites = caller.incoming(text, base, frames)[va]
    obj, sym, section = find(objects, "6signal17h")
    caller.CALLS[0] = ("4both17h", 4, stores.BOTH)
    caller.CALLS[1] = (ROLES[ERROR], 4, ERROR)
    signal = caller.analyze(obj, sym["st_shndx"], node.data, node.frame(va), node.code(va))
    print(hex(va), section.data_size, signal["raw_equal_positions"], "raw positions, unqualified")
    old = json.loads((views.BASE / "comparison.json").read_text(encoding="utf-8"))
    matched = {}
    for index, name in [(3, "running"), (4, "trigger")]:
        edge = signal["calls"][index]
        dest = edge["target"]
        row, raw, _ = views.resolve(image, objects, frames[dest], edge["symbol"][6:], old[name], 0)
        matched[name] = [hex(dest), len(raw), sha(raw), row["raw_equal_bytes"]]
    if trees:
        from removal import removal_paths
        matched.update(removal_paths(objects, image, node, stores, find, signal, BASE))
    else:
        removal, raw = stores.analyze(directory)
        first, both = removal["records"]
        check(raw == (BASE / "bodies.bin").read_bytes()
              and signal["calls"][0]["symbol"] == ".text." + both["symbol"], "removal edge")
        for row in [first, both]:
            matched[hex(row["start"])] = [row["symbol"], row["source_body_sha256"], row["raw_equal_bytes"]]
    dests = {edge["target"]: edge["symbol"] for edge in signal["calls"] if edge["target"] in (ERROR, EVENT)}
    check(set(dests) == {ERROR, EVENT}, "cleanup roots")
    err["TABLES"].update(TABLES)
    records = []
    for dest in (ERROR, EVENT, INNER, IO, T, 0x2df90b0, 0x230af10):
        owner, symbol, sec = find(objects, ROLES[dest])
        check(sec.name == dests[dest] and owner is obj, "same object edge")
        metric = stores.helper(objects, symbol.name, image, dest)
        check(metric["relocation_qualified"], f"residual {dest:#x}")
        fields = list(err["relocations"](owner, sec))
        edges = []
        for field, (off, name, address) in zip(fields, metric["edges"], strict=True):
            check((off, name) == (field["offset"], field["symbol"]), "field order")
            base = int(address, 16) - field["addend"] - 4
            if field["kind"] == 2:
                check(name == ".rodata." + symbol.name and base == TABLES[dest][0], "table")
            else:
                check(field["addend"] == -4 and ROLES[base] in name, "call role")
                check(dests.setdefault(base, name) == name, "consistent callee")
            edges.append(dict(binding=hex(base)))
        source, target = sec.data(), node.code(dest)
        views.place(dest, source, target, fields, edges)
        controls = views.controls(dest, source, target, fields, edges)
        if dest in (0x2df90b0, 0x230af10):
            # The assembler resolves self-recursion inside the inner section.
            for data, start in [(target, dest), (source, 0)]:
                for site in (0x60, 0xd0):
                    check(data[site] == 0xe8, "recursive opcode")
                    if start or dest == 0x230af10:
                        check(caller.dest(data, start, site+1) == (0x230af10 if start else 0),
                              "recursive binding")
            check([f["offset"] for f in fields if "Prefix$" in f["symbol"]] ==
                  ([0x61, 0xd1] if dest == 0x2df90b0 else []), "recursive operands")
        entry, = linked.get_symbol_by_name(symbol.name)
        src = entry["st_value"]
        check(len(model.code(src)) == len(target) and
              node.cfi(dest).rstrip(b"\0") == model.cfi(src).rstrip(b"\0"), "CFI")
        # The last model tables can be closer than 128 bytes to the section end.
        prefix = bytes.fromhex(node.sites(dest)[1])
        lsda = model.frame(src)["lsda"]
        check(bool(prefix) == bool(lsda), "LSDA presence")
        if lsda:
            check(model.read(lsda, len(prefix), ".gcc_except_table") == prefix, "LSDA call sites")
        table = err["jump_tables"](node, dest, owner, symbol.name, fields) if dest in TABLES else None
        records.append(dict(frame=node.frame(dest), name=symbol.name, unplaced=source.hex(),
                            target=target.hex(), fields=fields, bindings=edges, table=table,
                            cfi=node.cfi(dest).hex(), sites=node.sites(dest), **controls, metrics=metric))
        print(hex(dest), len(source), metric["raw_equal_bytes"], "raw,", len(fields), "fields, placed")
    children = {}
    for dest in (0x23023a0, 0x2dfdc40, 0x24432e0, 0x2e022c0):
        name = dests[dest].removeprefix(".text.")
        owner, symbol, section = find(objects, name)
        source, target = section.data(), node.code(dest)
        item = dict(symbol=name, source=source.hex(), target=target.hex(),
                    frame=node.frame(dest), sizes=[len(source), len(target)])
        if len(source) == len(target):
            result = stores.helper(objects, name, image, dest)
            item["residual"] = result["non_relocation_difference_offsets"]
            item["raw"] = result["raw_equal_bytes"]
            item["fields"] = result["fields"]
            if not item["residual"]:
                item["edges"] = result["edges"]
                refs = [dict(binding=addr) for _, _, addr in result["edges"]]
                views.place(dest, source, target, result["fields"], refs)
                item.update(views.controls(dest, source, target, result["fields"], refs))
        check((item.get("residual") == []) == (trees or dest != 0x24432e0),
              "event helper change")
        print(hex(dest), item["sizes"], "residual",
              len(item["residual"]) if "residual" in item else "unaligned")
        children[hex(dest)] = item
    if trees:
        from checktree import verify_tree
        from collect import collectors
        verify_tree(objects, image, node, model, linked, children, find, stores, views, matched["helpers"])
        matched["collection"] = collectors(objects, image, node, model, linked, matched["helpers"], stores)
    return dict(target=views.DIGEST, caller=signal, xrefs=sites, linked=matched, children=children,
                cleanups=records, runtime=err["external_edges"](node), credit=0)


trees = sys.argv[2:3] == ["--trees"]
data = (json.dumps(compare(Path(sys.argv[1]), trees), indent=2, sort_keys=True) + "\n").encode()
output = HERE / ("trees.json" if trees else "comparison.json")
if sys.argv[2+int(trees):] == ["--generate"]:
    output.write_bytes(data)
check(data == output.read_bytes(), "comparison drift")
print(output.name, sha(data))
