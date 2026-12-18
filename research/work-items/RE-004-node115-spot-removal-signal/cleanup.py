"""Check the signal's event landing pad and the tag-4 subgraph, not a window."""
from io import BytesIO
import struct

from elftools.elf.elffile import ELFFile


def verify(obj, report, stores, image, objects):
    check, caller = stores.check, stores.signal
    base = 0x2ddd6e0
    check(image.exact_fde(base) == (base, 0x2dddbaa), "drop bounds")
    native = stores.ref.blob_at(image, base, 1226)
    event = report["signal"]["calls"][8]
    check((event["site"], event["target"], event["relocation"]) ==
          (0x2d32db2, base, 4), "signal drop")
    for label in ("call_pad_action", "object_call_pad_action"):
        actions = report["signal"]["unwind"][label]
        check([108, 123, 0] in actions and [125, 127, 1] in actions, "grow and cleanup pads")
    check("drop_in_place$LT$twap_views..Event" in event["symbol"], "event type")
    section = obj.get_section_by_name(event["symbol"])
    name = section.name.removeprefix(".text.")
    sym, = obj.get_section_by_name(".symtab").get_symbol_by_name(name)
    body = section.data()
    check(sym["st_value"] == 0 and sym["st_size"] == len(body) == 1218 and
          sym["st_info"]["type"] == "STT_FUNC" and sym["st_info"]["bind"] == "STB_LOCAL"
          and obj.get_section(sym["st_shndx"]).name == section.name, "event bounds")
    print("Event drop", hex(base), name, "not qualified")
    for label, data in (("object", body), ("target", native)):
        print(label, len(data), caller.sha(data), data.hex())

    def rels(sec):
        tab, = [s for s in obj.iter_sections() if s["sh_type"] == "SHT_RELA"
                and obj.get_section(s["sh_info"]).name == sec.name]
        syms = obj.get_section(tab["sh_link"])
        out = {}
        for r in tab.iter_relocations():
            symbol = syms.get_symbol(r["r_info_sym"])
            target = symbol.name or obj.get_section(symbol["st_shndx"]).name
            off = r["r_offset"]
            check(off not in out and sec.data()[off:off+4] == bytes(4), "RELA field")
            out[off] = (r["r_info_type"], r["r_addend"], target)
        return out

    fields = rels(section)
    print("Object relocations", fields)
    jt = obj.get_section_by_name(".rodata." + name)
    check(len(jt.data()) == 32 and fields[46] == (2, -4, jt.name), "table PC32")
    entries = rels(jt)
    check(len(entries) == 8, "table length")
    compiled = []
    for off in range(0, 32, 4):
        kind, addend, label = entries[off]
        check(kind == 2 and label == section.name, "table reference")
        compiled.append(addend - off)
    table = caller.dest(native, base, 46)
    check(table == 0x6156d0, "table base")
    raw = stores.ref.blob_at(image, table, 32)
    linked = [table + x - base for x in struct.unpack("<8i", raw)]
    check(compiled == [0x40f, 0x1ea, 0xe3, 0x11a, 0x3b, 0x240, 0x3b, 0x142], "source table")
    check(linked == [0x43f, 0x209, 0xe3, 0x11a, 0x3b, 0x262, 0x3b, 0x161], "node table")
    print("Table", hex(table), raw.hex(), "relative to function", linked, compiled)
    # A payload with a low choice word 0/1 uses index 7. Other words
    # select the jump table only while the subtraction fits 0..7.
    def dispatch(word):
        index = 7 if word < 2 else word - 2
        return index if index <= 7 else None

    tags = [0, 1, 2, 3, 4, 5, 8, 9, 10, 2**64 - 1]
    check([dispatch(x) for x in tags] == [7, 7, 0, 1, 2, 3, 6, 7, None, None], "split")
    check(native[17:37].hex() == "488b0f4883e902b807000000480f43c14883f807"
          and native[43:46].hex() == "488d0d" and native[50:59].hex() == "486304814801c8ffe0",
          "dispatch code")
    index = dispatch(4)
    check(linked[index] == compiled[index] == 0xe3 and linked.count(0xe3) == 1
          and compiled.count(0xe3) == 1, "signal case")
    print("Dispatch indices", list(zip(tags, map(dispatch, tags))))
    # Two shared exits: an ordinary return and a tail call with flags zero.
    # The two exits start at different offsets in the object and node.
    spans = [(0, 0x3b), (0xe3, 0x11a), (0x377, 0x38d), (0x40f, 0x41e)]
    selected = [i for lo, hi in spans for i in range(lo, hi)]

    def linked_offset(i):
        return i + (0x30 if i >= 0x40f else 0x34 if i >= 0x377 else 0)

    check([i for i in fields if i in selected] == [46, 0xf4, 0x389], "selected fields")
    elf = ELFFile(BytesIO(image.blob))
    slot = 0x64df4a0
    check([(kind, addend) for addr, kind, addend in struct.iter_unpack(
        "<QQq", elf.get_section_by_name(".rela.dyn").data()) if addr == slot]
        == [(8, 0x635de30)], "deallocator binding")
    for off, op in [(0xf4, b"\xff\x15"), (0x389, b"\xff\x25")]:
        check(fields[off] == (9, -4, "_rjem_sdallocx") and body[off-2:off] == op
              and caller.dest(native, base, linked_offset(off)) == slot, "release slot")

    # The unsigned default branch cannot fire for tag 4. Its displacement
    # differs and is not a relocation. Check both targets independently.
    check(body[37:39] == native[37:39] == b"\x0f\x87", "unsigned split")
    print("Default offsets", hex(caller.dest(body, 0, 39)), hex(caller.dest(native, base, 39)-base))
    check(caller.dest(native, base, 39) == 0x2ddd95c, "node default")
    check(caller.dest(body, 0, 39) == 0x25a, "object default")

    # Check the branch edges on both sides, including the changed
    # jump to the tail. They are not linker relocation fields.
    for code, to, ret in [(body, 0x377, 0x40f), (native, 0x3ab, 0x43f)]:
        check(code[0x115] == 0xe9 and caller.dest(code, 0, 0x116) == to, "tail edge")
        check(code[0x102:0x104] == b"\x0f\x88" and code[0x108:0x10a] == b"\x0f\x84"
              and caller.dest(code, 0, 0x104) == caller.dest(code, 0, 0x10a) == ret, "reason")
        check(code[0xea:0xec] == b"\x74\x0c", "empty key")

    branches = {39: 0x25a, 0x104: 0x40f, 0x10a: 0x40f, 0x116: 0x377}
    branch_bytes = {i for off in branches for i in range(off, off+4)}

    def same(candidate, bindings):
        if len(candidate) != len(body):
            return False
        if any(caller.dest(candidate, 0, off) != to for off, to in branches.items()):
            return False
        placed = bytearray(candidate)
        for off, value in zip([46, 0xf4, 0x389], bindings, strict=True):
            if any(placed[off:off+4]):
                return False
            struct.pack_into("<i", placed, off, value - (base + linked_offset(off) + 4))
        return all(placed[i] == native[linked_offset(i)] for i in selected
                   if i not in branch_bytes)

    refs = [table, slot, slot]
    check(same(body, refs) and not same(body[:-1], refs), "selected paths")
    for i in selected:
        change = bytearray(body)
        change[i] ^= 1
        check(not same(change, refs), f"accepted flip {i}")
    for i in range(3):
        change = refs.copy()
        change[i] += 1
        check(not same(body, change), "accepted moved binding")
    print("Tag 4", spans, "raw equal", sum(body[i] == native[linked_offset(i)] for i in selected),
          "of", len(selected), "flips rejected", len(selected), "moved 3 short 1")
    for off, va in [(0x3ab, 0x24432e0), (0x476, 0x2e022c0)]:
        kind, addend, label = fields[off]
        check(kind == 4 and addend == -4 and body[off-1] == 0xe8, "direct helper")
        row = stores.helper(objects, label.removeprefix(".text."), image, va)
        check(row["relocation_qualified"] == (va == 0x2e022c0), "helper outcome")
        if row["relocation_qualified"]:
            check(row["edges"] == [[25, "_rjem_sdallocx", "0x64df4a0"]], "rows binding")
        print("Other arm", hex(va), label, row["raw_equal_bytes"], row["bytes"],
              row["relocation_qualified"], row["source_sha256"], row["target_sha256"])

    # Index 3 (tag 5), distinct from the signal. The target calls one
    # element destructor in a stride-648 loop. Rust can also inline it.
    check(linked[3] == 0x11a, "vector case")
    loop = native[0x11a:0x144]
    check(loop[0x16:0x1a] == bytes.fromhex("4c89f7e8"), "element call")
    check(caller.dest(native, base, 0x134) == 0x23023a0 and
          loop[0x1e:] == bytes.fromhex("4981c68802000049ffcf75ec"), "stride")
    print("Tag 5", hex(base+0x11a), loop.hex())
    pair(stores, image, objects)
    alternative(obj, stores, image, objects, fields, body, native)


def pair(stores, image, objects):
    check, caller = stores.check, stores.signal
    va = 0x23023a0
    check(image.exact_fde(va) == (va, 0x230244f), "element FDE")
    frame, = [f for f in caller.eh_frame_records(image.blob)[1] if f["start"] == va]
    check(frame["lsda"] is None, "unexpected element LSDA")
    target = stores.ref.blob_at(image, va, 175)
    print("Element", frame, target.hex())
    matches = [(o, s) for o in objects for s in o.get_section_by_name(".symtab").iter_symbols()
               if "drop_in_place$LT$twap_views..Pair$GT$" in s.name and s["st_size"]]
    check(sorted(s["st_info"]["bind"] for _, s in matches) == ["STB_GLOBAL", "STB_LOCAL"],
          "element copies")
    for obj, sym in sorted(matches, key=lambda x: x[1].name):
        idx = sym["st_shndx"]
        raw = obj.get_section(idx).data()
        row = stores.helper([obj], sym.name, image, va)
        check(row["relocation_qualified"] and row["bytes"] == 175, "element mismatch")
        offsets = [39, 80, 116, 163]
        check(row["edges"] == [[i, "_rjem_sdallocx", "0x64df4a0"] for i in offsets]
              and row["fields"] == [dict(offset=i, width=4, kind=9, addend=-4) for i in offsets],
              "element bindings")
        syms = obj.get_section_by_name(".symtab")
        rel, = [r for r in obj.get_section_by_name(".rela.eh_frame").iter_relocations()
                if syms.get_symbol(r["r_info_sym"])["st_shndx"] == idx]
        check(rel["r_info_type"] == 2 and rel["r_addend"] == 0, "element frame PC32")
        eh = obj.get_section_by_name(".eh_frame").data()
        at = rel["r_offset"]-8
        cie = at+4-struct.unpack_from("<I", eh, at+4)[0]
        sf, tf = caller.frame(eh, at), caller.frame(image.blob, frame["fde"])
        sc, tc = caller.frame(eh, cie), caller.frame(image.blob, frame["cie"])
        check(sc == tc and sf[:4]+sf[12:] == tf[:4]+tf[12:], "element CFI")
        print("Element CIE, object and target FDE", sc.hex(), sf.hex(), tf.hex())
        edges = [dict(binding="0x64df4a0") for _ in offsets]
        stores.views.place(va, raw, target, row["fields"], edges)
        controls = stores.views.controls(va, raw, target, row["fields"], edges)
        print(sym.name, raw.hex(), row, controls)


def alternative(obj, stores, image, objects, fields, body, native):
    """Follow the index-5 tail call and compare its entire callee."""
    check, caller = stores.check, stores.signal
    va = 0x2dfdc40
    kind, addend, section = fields[0x256]
    check((kind, addend) == (4, -4) and "twap_views..Unknown$GT$" in section,
          "alternative relocation")
    check(body[0x240:0x256] == native[0x262:0x278] and native[0x277] == 0xe9
          and caller.dest(native, 0x2ddd6e0, 0x278) == va, "tail jump")
    check(image.exact_fde(va) == (va, va + 238), "alternative FDE")
    name = section.removeprefix(".text.")
    raw = obj.get_section_by_name(section).data()
    target = stores.ref.blob_at(image, va, 238)
    row = stores.helper([obj], name, image, va)
    check(row["relocation_qualified"] and row["raw_equal_bytes"] == 194, "alternative body")
    tree = row["edges"][6][1]
    check("BTreeMap" in tree and "4drop17h" in tree, "tree target")
    offsets = [57, 78, 99, 127, 156, 177, 186, 205, 220, 228, 234]
    symbols = ["_rjem_sdallocx"] * 6 + [tree] * 3 + [
        "_Unwind_Resume", "_RNvNtCsgEmfK2I1SDS_4core9panicking16panic_in_cleanup"]
    destinations = ["0x64df4a0"] * 6 + ["0x24722c0"] * 3 + ["0x63f0a50", "0x64df4c0"]
    check(row["edges"] == [list(x) for x in zip(offsets, symbols, destinations, strict=True)]
          and row["fields"] == [dict(offset=i, width=4, addend=-4, kind=4 if 186 <= i <= 228 else 9)
                                for i in offsets], "alternative bindings")
    edges = [dict(binding=d) for d in destinations]
    stores.views.place(va, raw, target, row["fields"], edges)
    print("Alternative", name, row, raw.hex(), target.hex())
    print("Alternative controls", stores.views.controls(va, raw, target, row["fields"], edges))
    frame, = [f for f in caller.eh_frame_records(image.blob)[1] if f["start"] == va]
    syms = obj.get_section_by_name(".symtab")
    refs = {}
    for rel in obj.get_section_by_name(".rela.eh_frame").iter_relocations():
        symbol = syms.get_symbol(rel["r_info_sym"])
        check(rel["r_info_type"] == 2 and rel["r_addend"] == 0, "frame PC32")
        refs[rel["r_offset"]] = symbol.name or obj.get_section(symbol["st_shndx"]).name
    start, = [pos - 8 for pos, label in refs.items() if label == section]
    eh = obj.get_section_by_name(".eh_frame").data()
    cie = start + 4 - struct.unpack_from("<I", eh, start + 4)[0]
    check(refs[cie+19] == "DW.ref.rust_eh_personality" and
          refs[start+17] == ".gcc_except_table." + name, "frame references")
    sc, tc = caller.frame(eh, cie), caller.frame(image.blob, frame["cie"])
    sf, tf = caller.frame(eh, start), caller.frame(image.blob, frame["fde"])
    check(sc[:19]+sc[23:] == tc[:19]+tc[23:], "personality CIE")
    check(sf[:4]+sf[12:17]+sf[21:] == tf[:4]+tf[12:17]+tf[21:], "alternative CFI")
    table = obj.get_section_by_name(refs[start+17]).data()
    check(len(table) == 36 and table == stores.ref.blob_at(image, frame["lsda"], 36), "LSDA")
    print("Alternative unwind", frame, sc.hex(), tc.hex(), sf.hex(), tf.hex(), table.hex())

    # Keep the two independent register moves in compiler order. This is a
    # negative comparison even though each reversed instruction pair commutes.
    tree_row = stores.helper(objects, tree, image, 0x24722c0)
    owner, = [o for o in objects if any(s.name == tree and s["st_size"]
                                        for s in o.get_section_by_name(".symtab").iter_symbols())]
    source = owner.get_section_by_name(".text." + tree).data()
    linked = stores.ref.blob_at(image, 0x24722c0, 730)
    check(tree_row["bytes"] == 730 and not tree_row["relocation_qualified"]
          and tree_row["non_relocation_difference_offsets"] ==
          [67, 68, 69, 70, 72, 73, 74, 428, 429, 430, 431, 433, 434, 435], "tree residual")
    for i in (67, 428):
        check(source[i:i+8].hex() == "b8000000004889df" and
              linked[i:i+8].hex() == "4889dfb800000000", "move ordering")
    print("Alternative tree", tree_row, source.hex(), linked.hex())
