"""Verify removal and its cleanup edges in the same ThinLTO build as the event."""


def removal_paths(objects, image, node, stores, find, signal, base):
    views, check = stores.views, stores.check
    frames = {f["start"]: f for f in stores.prior.eh_frame_records(image.blob, image.sections)[1]}
    original = (base / "bodies.bin").read_bytes()
    result, helpers, labels = {}, {}, {}
    both_obj, _, both = find(objects, "4both17h")
    first_obj, _, first = find(objects, "5first17h")
    check(both_obj is first_obj and signal["calls"][0]["symbol"] == both.name, "same removal unit")
    check(first.data() + both.data() == original, "both removal bodies")
    for va, section, expected in [(stores.VA, first, stores.EDGES), (stores.BOTH, both, stores.CALLER_EDGES)]:
        symbol = section.name.removeprefix(".text.")
        row = stores.helper(objects, symbol, image, va)
        check(row["relocation_qualified"], "removal residual")
        edges = []
        for field, edge, (dest, kind, role) in zip(row["fields"], row["edges"], expected, strict=True):
            off, label, address = edge
            check(field == dict(offset=off, width=4, kind=kind, addend=-4), "removal operand")
            check(role in label and address == hex(dest), "removal binding")
            edges.append(dict(binding=address))
            if kind != 4 or dest == 0x63f0a50:
                continue
            name = label.removeprefix(".text.")
            check(labels.setdefault(dest, name) == name, "duplicate direct target")
            if dest == stores.VA:
                check(label == first.name, "trigger linkage")
                continue
            if dest in helpers:
                continue
            (obj, sym), = [(o, s) for o in objects for s in o.get_section_by_name(".symtab").iter_symbols()
                           if s.name == name and s["st_info"]["type"] == "STT_FUNC" and s["st_size"]]
            raw = obj.get_section(sym["st_shndx"]).data()
            target = node.code(dest)
            check(sym["st_value"] == 0 and len(raw) == sym["st_size"], "child extent")
            canonical = obj.get_section(sym["st_shndx"]).name.removeprefix(".text.")
            check(name == canonical or dest == 0x24c55a0, "unexpected alias")
            metric = stores.helper(objects, canonical, image, dest)
            helpers[dest] = dict(symbol=name, source=raw.hex(), target=target.hex(), **metric)
        views.place(va, section.data(), node.code(va), row["fields"], edges)
        controls = views.controls(va, section.data(), node.code(va), row["fields"], edges)
        unwind = stores.frame_data(image, both_obj, frames[va], symbol)
        result[hex(va)] = dict(symbol=symbol, unwind=unwind, **controls, **row)
        print(hex(va), row["raw_equal_bytes"], section.data_size, "placed", controls)
    residual = {hex(k): len(v["non_relocation_difference_offsets"]) for k, v in helpers.items()
                if not v["relocation_qualified"]}
    check(residual == {"0x2db1cb0": 3}, "removal helper differences")
    print("Helper residuals", residual)
    verify_entry(helpers[0x2db1cb0], base, stores)
    result["helpers"] = {hex(k): v for k, v in helpers.items()}
    return result


def verify_entry(entry, base, stores):
    """Separate register changes from the inverted branch pair at +0x2ba."""
    import capstone as cs

    check = stores.check
    prior = stores.load(base.with_name("RE-004-node115-spot-sweep-trees") / "entry.py")
    md = cs.Cs(cs.CS_ARCH_X86, cs.CS_MODE_64)
    md.detail = True
    spans = {i for ranges in prior.PATHS.values() for a, b in ranges for i in range(a, b)}
    residual = set(entry["non_relocation_difference_offsets"])
    check(residual == {0x2ba, 0x2bb, 0x2bd}, "unexpected entry difference")
    for key, cond, taken, other in [("source", "je", 0x2df, 0x2c8), ("target", "jne", 0x2c8, 0x2df)]:
        code = bytes.fromhex(entry[key])
        ins = {x.address: x for x in md.disasm(code, 0)}
        check(sum(x.size for x in ins.values()) == len(code) == 984, "lookup extent")
        for off, op, dest in [(0x2ba, cond, taken), (0x2bc, "jmp", other)]:
            branch = ins[off]
            check(branch.mnemonic == op and branch.size == 2 and
                  branch.operands[0].imm == dest and dest in ins, "lookup branch")
        check(all(not (spans & set(range(x.address, x.address+x.size)))
                  for x in ins.values() if x.group(cs.CS_GRP_JUMP)), "branch within writes")
        paths = {p: prior.writes(ins, p, check) for p in prior.PATHS}
        if key == "source":
            entry["path_writes"] = paths
        else:
            check(paths == entry["path_writes"], "entry result writes")
    check(paths["occupied"][-1] == ("out", 0, 8, 1), "occupied tag")
    for p in ("empty", "vacant"):
        check(paths[p][-1] == ("out", 0, 8, 0), "vacant tag")
    print("0x2db1cb0 five write paths agree, inverted branch pair, unqualified")
