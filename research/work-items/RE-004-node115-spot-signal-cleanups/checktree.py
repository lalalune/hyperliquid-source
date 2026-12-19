"""Follow the event and removal paths to their tree destructors and iterators."""
import struct


def verify_tree(objects, image, node, model, linked, children, find, stores, views, helpers):
    check, prior, ref = stores.check, stores.prior, stores.ref
    check(image.relative()[0x64df830] == 0x1680c10, "unwrap slot")
    alt = children["0x2dfdc40"]["edges"]
    tree, = {name for off, name, dest in alt if dest == "0x24722c0"}
    check([(off, name) for off, name, dest in alt if dest == "0x24722c0"] ==
          [(off, tree) for off in (186, 205, 220)] and "4drop17h" in tree, "map calls")
    dying = children["0x24432e0"]["symbol"]
    entry = helpers["0x2db1cb0"]
    account, = {name for _, name, dest in entry["edges"] if dest == "0x247b480"}
    check([(off, name) for off, name, dest in entry["edges"] if dest == "0x247b480"] ==
          [(194, account), (334, account)] and "BTreeMap" in account, "trigger tree calls")
    running = helpers["0x2470130"]
    cursor, = {name for _, name, dest in running["edges"] if dest == "0x2442b80"}
    check("dying_next" in cursor and helpers["0x2471630"]["edges"] ==
          [[119, helpers["0x244ea80"]["symbol"], "0x244ea80"]], "inner tree links")
    iterators = {0x24432e0: dying, 0x2442b80: cursor, 0x2442070: helpers["0x2442070"]["symbol"],
                 0x244ea80: helpers["0x244ea80"]["symbol"]}
    check(len(set(iterators.values())) == 4, "distinct cursors")
    for va, label in [(0x24722c0, tree), (0x2470130, running["symbol"]),
                       (0x247b480, account), *iterators.items()]:
        if va == 0x24722c0:
            frees, sites = (51, 586, 669, 709), [(716, 0x642fba8)]
        elif va in (0x2470130, 0x247b480):
            frees, sites = (126, 1044), [(1051, 0x642fba8)]
        else:
            delta = 4 if va == 0x2442b80 else 0
            frees = (229+delta, 298+delta, 499, 904)
            sites = [(911, 0x642fba8), (926, 0x642fc20)]
        obj, sym, section = find(objects, label)
        source, target = section.data(), node.code(va)
        item = stores.helper(objects, label, image, va)
        check(item["relocation_qualified"], "tree placement")
        expected = [(off, 9, "_rjem_sdallocx", 0x64df4a0) for off in frees]
        if va in (0x2470130, 0x247b480):
            expected.extend([(off, 4, cursor, 0x2442b80) for off in (105, 178)])
            expected.sort()
        locations = []
        for off, dest in sites:
            expected.extend([(off, 2, ".data.rel.ro.", dest), (off+6, 9, "unwrap_failed", 0x64df830)])
            sy = prior.references(obj, label)[off][2]
            index = sy["st_shndx"]
            section = obj.get_section(index)
            data = section.data()
            check(sy["st_info"]["type"] == "STT_SECTION" and sy["st_value"] == 0 and
                  len(data) == 24 and data[:8] == bytes(8), "Location extent")
            check(data[8:] == ref.blob_at(image, dest+8, 16), "Location coordinates")
            table, = [s for s in obj.iter_sections() if s["sh_type"] == "SHT_RELA" and s["sh_info"] == index]
            rel, = table.iter_relocations()
            check((rel["r_info_type"], rel["r_offset"], rel["r_addend"]) == (1, 0, 0), "path")
            path = obj.get_section(table["sh_link"]).get_symbol(rel["r_info_sym"])
            size, line, col = struct.unpack_from("<QII", data, 8)
            base = image.relative()[dest]
            raw = prior.contents(obj, path, objects)[:size]
            check(base == 0x43a956 and raw == ref.blob_at(image, base, size)
                  and raw.endswith(b"/btree/navigate.rs"), "path data")
            locations.append([hex(dest), hex(base), data.hex(), raw.decode(), line, col])
        bindings = []
        for field, edge, (off, kind, name, dest) in zip(item["fields"], item["edges"], expected, strict=True):
            check(field == dict(offset=off, kind=kind, width=4, addend=-4), "tree field")
            check(edge[0] == off and name in edge[1] and edge[2] == hex(dest), "tree binding")
            bindings.append(dict(binding=edge[2]))
        views.place(va, source, target, item["fields"], bindings)
        controls = views.controls(va, source, target, item["fields"], bindings)
        entry, = linked.get_symbol_by_name(sym.name)
        src = entry["st_value"]
        check(len(model.code(src)) == len(target) and
              node.cfi(va).rstrip(b"\0") == model.cfi(src).rstrip(b"\0"), "tree CFI")
        width = 20 if va in iterators else 16
        lsda = node.read(node.frame(va)["lsda"], width, ".gcc_except_table")
        check(model.read(model.frame(src)["lsda"], width, ".gcc_except_table") == lsda, "tree LSDA")
        if hex(va) in helpers:
            record = helpers[hex(va)]
        else:
            record = dict(symbol=label, source=source.hex(), target=target.hex(), **item)
            children[hex(va)] = record
        record.update(frame=node.frame(va), cfi=node.cfi(va).hex(), lsda=lsda.hex(), locations=locations, **controls)
        print(hex(va), item["raw_equal_bytes"], len(source), len(bindings), "placed", locations)
