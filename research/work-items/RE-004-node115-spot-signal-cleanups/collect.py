"""Follow the demotion collectors, their cleanup paths and shared growth code."""
from io import BytesIO

import capstone as cs
from elftools.elf.elffile import ELFFile

# Expected call order in each #115 FDE. Repeated entries are distinct fields.
RESERVE = 0x231e050
FREE, PANIC, RESUME = 0x64df4a0, 0x64df4c0, 0x63f0a50
ALLOC = [0x64df498, 0x64df480]


def quantity(cursor):
    return ALLOC + [cursor, cursor, RESERVE, cursor, PANIC, cursor, PANIC,
                    FREE, RESUME, cursor, RESUME, PANIC]


def account(drop, release):
    return ALLOC + [0x2442b80, drop, RESERVE, drop, PANIC, drop, release,
                    PANIC, drop, RESUME, PANIC]


EDGES = {
    0x2db1cb0: [0x23590b0, 0x247b480, 0x24c55a0, 0x23a8ae0, 0x247b480, 0x24b16a0,
                0x24b16a0, FREE, 0x64dfb50, 0x24b16a0, FREE, PANIC, RESUME, RESUME],
    0x23a8ae0: [0x2364270, 0x64df480, 0x1d38ed0, 0x2329a40, FREE, 0x26c7130,
                0x64df490, 0x64e5478, 0x2433b90, PANIC, FREE, RESUME, 0x2433b90, RESUME, PANIC],
    0x26c7130: [0x64dfb50],
    0x2433b90: [0x2329a40, FREE, FREE, RESUME],
    0x24c55a0: [0x64dfb50] * 5,
    0x2346150: quantity(0x2442070),
    0x237a500: quantity(0x244ea80),
    0x236de50: account(0x247f960, 0x2307350),
    0x23590b0: account(0x247f4a0, 0x2307630),
    0x247f960: [0x2442b80, FREE, 0x2442b80, FREE, 0x642fba8, 0x64df830],
    0x247f4a0: [0x2442b80, FREE, 0x2442b80, FREE, 0x642fba8, 0x64df830],
    0x2307350: [0x23261c0, FREE, FREE, RESUME],
    0x2307630: [0x2329a40, FREE, FREE, RESUME],
    0x23261c0: [FREE, 0x244ea80, 0x23060e0, RESUME, PANIC],
    0x2329a40: [FREE, 0x2442070, 0x23063f0, RESUME, PANIC],
    0x23060e0: [FREE, 0x244ea80],
    0x23063f0: [FREE, 0x2442070],
    0x24b16a0: [FREE, 0x2442070, 0x24b0880, RESUME, PANIC],
    0x24b0880: [FREE, 0x2442070],
    RESERVE: [0x64df498, 0x231dc90, 0x64df498],
    0x231dc90: [0x64df580, 0x64df588, 0x64df590, 0x64df480],
}
EXTERNAL = {
    0x64df490: "handle_alloc_error", 0x64e5478: "driftsort_main",
    0x2364270: "9from_iter", 0x1d38ed0: "9bulk_push",
    0x64dfb50: "memcmp", FREE: "_rjem_sdallocx", PANIC: "panic_in_cleanup",
    RESUME: "_Unwind_Resume", 0x64df498: "handle_error", 0x64df480: "_rjem_malloc",
    0x64df580: "_rjem_rallocx", 0x64df588: "_rjem_realloc", 0x64df590: "_rjem_mallocx",
    0x642fba8: ".data.rel.ro.", 0x64df830: "unwrap_failed",
}


def collectors(objects, image, node, model, linked, helpers, stores):
    check, views = stores.check, stores.views
    md = cs.Cs(cs.CS_ARCH_X86, cs.CS_MODE_64)
    md.detail = True
    definitions = {}
    for obj in objects:
        for s in obj.get_section_by_name(".symtab").iter_symbols():
            if s["st_info"]["type"] == "STT_FUNC" and s["st_size"]:
                definitions.setdefault(s.name, []).append((obj, s))
    names = {int(a, 16): h["symbol"] for a, h in helpers.items()}
    lookup = helpers["0x2db1cb0"]["edges"]
    for va in (0x23590b0, 0x24b16a0, 0x24c55a0, 0x247b480):
        name, = {s for _, s, dest in lookup if dest == hex(va)}
        if va == 0x24c55a0:
            (owner, alias), = definitions[names[va]]
            (obj, sym), = definitions[name]
            check(name != names[va] and obj is owner and sym["st_shndx"] == alias["st_shndx"]
                  and sym["st_size"] == alias["st_size"] == 455 and
                  sym["st_value"] == alias["st_value"] == 0, "ring alias extent")
        names[va] = name
    elf = ELFFile(BytesIO(image.blob))
    dyn = elf.get_section_by_name(".rela.dyn")
    rel, = [r for r in dyn.iter_relocations() if r["r_offset"] == 0x64dfb50]
    check(rel["r_info_type"] == 6 and rel["r_addend"] == 0 and
          elf.get_section(dyn["sh_link"]).get_symbol(rel["r_info_sym"]).name == "memcmp",
          "memcmp GLOB_DAT")
    for slot, target in [(0x64df490, 0x141e251), (0x64e5478, 0x4f40410),
                         (0x64df498, 0x141e264), (0x64df480, 0x6355830), (FREE, 0x635de30),
                         (0x64df580, 0x635a790), (0x64df588, 0x635a7a0), (0x64df590, 0x63577f0)]:
        check(image.relative()[slot] == target, "allocator slot")
    records = {}
    check("9entry_ref" in names[0x2db1cb0], "concrete account lookup")
    for va, expected in EDGES.items():
        name = names[va]
        if va == 0x23a8ae0:
            check("BTreeMap" in name and "9from_iter" in name, "promotion target")
        (obj, sym), = definitions[name]
        idx = sym["st_shndx"]
        section = obj.get_section(idx)
        raw, native = section.data(), node.code(va)
        owner = name
        if va == 0x26c7130:
            owner = section.name.removeprefix(".text.")
            (other, canonical), = definitions[owner]
            check("insertion_sort_shift_left" in owner and "insertion_sort_shift_left" in name
                  and other is obj and canonical["st_shndx"] == idx and
                  canonical["st_value"] == 0 and canonical["st_size"] == len(raw), "sort alias")
        check(section.name in (".text." + owner, ".text.unlikely." + owner) and
              sym["st_value"] == 0 and sym["st_size"] == len(raw) == len(native), "FDE extent")
        table, = [r for r in obj.iter_sections() if r["sh_type"] == "SHT_RELA" and r["sh_info"] == idx]
        ins = list(md.disasm(raw, 0))
        check(sum(i.size for i in ins) == len(raw), "full decode")
        operands = {}
        for i in ins:
            if i.bytes[0] in (0xe8, 0xe9) and i.imm_size == 4 and i.bytes[1:] == bytes(4):
                operands[i.address+i.imm_offset] = 4
            elif any(o.type == cs.CS_OP_MEM and o.mem.base == cs.x86.X86_REG_RIP for o in i.operands):
                check(i.disp_size == 4, "RIP width")
                operands[i.address+i.disp_offset] = 2 if i.mnemonic == "lea" else 9
        fields, bindings = [], []
        for r, dest, (off, kind) in zip(table.iter_relocations(), expected, operands.items(), strict=True):
            check((r["r_offset"], r["r_info_type"], r["r_addend"]) == (off, kind, -4), "field")
            ref = obj.get_section(table["sh_link"]).get_symbol(r["r_info_sym"])
            label = ref.name or obj.get_section(ref["st_shndx"]).name
            if dest in EXTERNAL:
                check(EXTERNAL[dest] in label, "external role")
            else:
                called = label.removeprefix(".text.")
                first = names.setdefault(dest, called)
                if first != called:
                    check(dest == 0x2442b80, "inconsistent direct edge")
                    (left, a), = definitions[first]
                    (right, b), = definitions[called]
                    check(left is right and a["st_shndx"] == b["st_shndx"] and
                          a["st_size"] == b["st_size"] == 938 and
                          a["st_value"] == b["st_value"] == 0, "iterator alias")
            fields.append(dict(offset=off, kind=kind, addend=-4, width=4))
            bindings.append(dict(binding=hex(dest), symbol=label))
        views.place(va, raw, native, fields, bindings)
        checks = views.controls(va, raw, native, fields, bindings)
        func, = linked.get_symbol_by_name(name)
        address = func["st_value"]
        check(len(model.code(address)) == len(raw) and
              node.cfi(va).rstrip(b"\0") == model.cfi(address).rstrip(b"\0"), "frame")
        sites, prefix = node.sites(va)
        start = model.frame(address)["lsda"]
        check(bool(prefix) == bool(start), "LSDA presence")
        if start:
            check(model.read(start, len(prefix)//2, ".gcc_except_table").hex() == prefix, "call sites")
        metric = views.metrics(raw, native, fields)
        records[hex(va)] = dict(symbol=name, source=raw.hex(), target=native.hex(),
                                fields=fields, bindings=bindings, frame=node.frame(va),
                                cfi=node.cfi(va).hex(), sites=node.sites(va), **checks, **metric)
        print(hex(va), metric["raw_equal_bytes"], len(raw), len(fields), "placed")
    check(len({names[a] for a in EDGES}) == len(EDGES), "shared object body")
    return records
