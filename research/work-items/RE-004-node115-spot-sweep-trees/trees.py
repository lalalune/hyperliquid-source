"""RE-004 #3908. Trace the spot sweep's chained iterator into three tree cursors."""
import io
import struct
import sys
from pathlib import Path

import capstone as cs
import row as copy_check
import entry as entry_check
from elftools.elf.elffile import ELFFile

sys.path.insert(0, "research/work-items/RE-004-node115-spot-sweep")
import census as sweep
from census import check, find, prior, ref, sha, signal, stores, views

objects = [ELFFile(io.BytesIO(p.read_bytes())) for p in sorted(Path(sys.argv[1]).glob("view_probe*twap_views*rcgu.o.rcgu.o"))]
image = ref.x.load_image(expected=views.DIGEST)
frames = {f["start"]: f for f in prior.eh_frame_records(image.blob, image.sections)[1]}
decoder = cs.Cs(cs.CS_ARCH_X86, cs.CS_MODE_64)
decoder.detail = True


def decode(raw, va):
    ins = list(decoder.disasm(raw, va))
    check(sum(i.size for i in ins) == len(raw), "decode")
    return ins


def symbol(name, build=objects):
    (obj, sym), = [(o, s) for o in build for s in o.get_section_by_name(".symtab").iter_symbols()
                   if s.name == name and isinstance(s["st_shndx"], int)]
    return obj, sym


def location(name, dest, owner=None):
    obj, sym = owner if owner else symbol(name)
    index = sym["st_shndx"]
    data = obj.get_section(index).data()
    check(len(data) == 24 and data[:8] == bytes(8) and not sym["st_value"], "Location")
    check(data[8:] == ref.blob_at(image, dest+8, 16), "Location coordinates")
    table, = [s for s in obj.iter_sections() if s["sh_type"] == "SHT_RELA" and s["sh_info"] == index]
    rel, = table.iter_relocations()
    check((rel["r_info_type"], rel["r_offset"], rel["r_addend"]) == (1, 0, 0), "path pointer")
    path = obj.get_section(table["sh_link"]).get_symbol(rel["r_info_sym"])
    size, line, col = struct.unpack_from("<QII", data, 8)
    base = image.relative()[dest]
    text = prior.contents(obj, path, objects)[:size]
    check(base == 0x43a956 and text == ref.blob_at(image, base, size)
          and text.endswith(b"/btree/navigate.rs"), "Location path")
    print("Location", hex(dest), data.hex(), text.decode(), line, col)


def cursor(label, va):
    obj, sym = symbol(label)
    section = obj.get_section(sym["st_shndx"])
    name = section.name.removeprefix(".text.")
    check(sym["st_info"]["type"] == "STT_FUNC", "cursor type")
    check(sym["st_size"] == section["sh_size"] and sym["st_value"] == 0, "alias extent")
    raw = section.data()
    native = ref.blob_at(image, va, len(raw))
    check(image.exact_fde(va) == (va, va + len(raw)), "cursor extent")
    row = stores.helper(objects, name, image, va)
    check(row["relocation_qualified"], "cursor mismatch")
    fields = row["fields"]
    check([(f["kind"], f["addend"]) for f in fields] == [(2,-4),(9,-4)] * 2, "cursor operands")
    goals = [0x642fbc0, 0x64df830, 0x642e318, 0x64df830]
    edges = []
    for (_, symbol_name, ptr), dest in zip(row["edges"], goals, strict=True):
        check(ptr == hex(dest), "cursor destination")
        if dest == 0x64df830:
            check("unwrap_failed" in symbol_name and image.relative()[dest] == 0x1680c10, "unwrap")
        else:
            location(symbol_name, dest)
        edges.append(dict(binding=ptr))
    views.place(va, raw, native, fields, edges)
    print("Cursor", hex(va), label, "section", name, row["raw_equal_bytes"], len(raw), sha(raw), sha(native))
    print("Fields", fields, row["edges"])
    print("Controls", views.controls(va, raw, native, fields, edges))
    print("Object", raw.hex())
    print("Target", native.hex())
    print("Exception data", obj.get_section_by_name(".gcc_except_table." + name).data().hex(), frames[va])
    info = sweep.unwind(image, obj, frames[va], name)
    check(info["cfi_equal"] and len(info["target_lsda"]) == 32, "CFI and LSDA")
    print("CIE", info["source_cie"], info["target_cie"])
    return name


obj, name, code = find(objects, "5sweep17h")
check(code == (sweep.HERE / "bodies.bin").read_bytes(), "sweep bytes")
s = stores.helper(objects, name, image, sweep.VA)
check([e[2] for e in s["edges"]] == ["0x2369600", "0x2d32af0", "0x64df4a0", "0x64df4a0", "0x63f0a50"],
      "sweep bindings")
collector = s["edges"][0][1]
check("SpecFromIterNested" in collector, "collector")
c = stores.helper(objects, collector, image, 0x2369600)
owner, _, collected = find(objects, collector)
copy_check.verify(owner, collector, collected, ref.blob_at(image, 0x2369600, 505),
                  c, decode, check, prior)
step, hint = (e[1] for e in c["edges"][:2])
check([e[1] for e in c["edges"][5:7]] == [step, hint], "loop")
check([e[2] for e in c["edges"][:2]+c["edges"][5:7]] == ["0x229bce0", "0x229e160"] * 2, "paired calls")
check("Chain" in step and "4next" in step and "size_hint" in hint, "roles")
check(find(objects, hint)[2] == ref.blob_at(image, 0x229e160, 1628), "hint")
print("Sweep", sha(code), "collector", collector, c["raw_equal_bytes"], c["non_relocation_difference_offsets"])
for pattern in ["6signal17h", "7running17h", "7trigger17h", "4both17h", "5first17h"]:
    _, label, raw = find(objects, "twap_views" + pattern)
    print("Other bodies", label, len(raw), sha(raw))

obj, name, raw = find(objects, step)
va = 0x229bce0
start, end = image.exact_fde(va)
native = ref.blob_at(image, va, end-start)
check((start, end) == (va, 0x229c66a) and len(raw) == len(native), "step sizes")


def plain_frame(obj, name, va, prefix=".text."):
    frame = frames[va]
    check(frame["lsda"] is None, "unexpected target LSDA")
    check(obj.get_section_by_name(".gcc_except_table." + name) is None, "source LSDA")
    table = obj.get_section_by_name(".rela.eh_frame")
    symbols = obj.get_section(table["sh_link"])
    offsets = []
    for r in table.iter_relocations():
        sym = symbols.get_symbol(r["r_info_sym"])
        if sym["st_info"]["type"] == "STT_SECTION" and obj.get_section(sym["st_shndx"]).name == prefix + name:
            check((r["r_info_type"], r["r_addend"]) == (2, 0), "frame PC")
            offsets.append(r["r_offset"])
    pc, = offsets
    eh = obj.get_section_by_name(".eh_frame").data()
    pos = pc - 8
    cie = pos + 4 - struct.unpack_from("<I", eh, pos + 4)[0]
    sc, tc = signal.frame(eh, cie), signal.frame(image.blob, frame["cie"])
    sf, tf = signal.frame(eh, pos), signal.frame(image.blob, frame["fde"])
    print("Plain frame", hex(va), frame, sc.hex(), tc.hex(), sf.hex(), tf.hex())

    check(sc == tc and sf[:4]+sf[12:] == tf[:4]+tf[12:], "plain CIE/CFI")


plain_frame(obj, name, va)
hint_obj, _, hint_bytes = find(objects, hint)
check(image.exact_fde(0x229e160) == (0x229e160, 0x229e7bc), "hint FDE")
check(hint_obj.get_section_by_name(".rela.text." + hint) is None, "hint fields")
plain_frame(hint_obj, hint, 0x229e160)
print("Raw hint", hint, sha(hint_bytes), hint_bytes.hex())
print("Hint controls", views.controls(0x229e160, hint_bytes, ref.blob_at(image, 0x229e160, 1628), [], []))
row = stores.helper(objects, name, image, va)
check(row["relocation_qualified"] and len(row["fields"]) == 10, "step bytes")
print("Qualified step", name, row)
print("Step object", raw.hex())
print("Step target", native.hex())
rels = prior.references(obj, name)
a = [i for i in decode(raw, 0) if i.mnemonic == "call"]
b = [i for i in decode(native, va) if i.mnemonic == "call"]
outer, trigger, running = 0x2385b20, 0x2385d50, 0x238ffe0
expected = [trigger, outer, trigger, outer, trigger, running, outer, running, outer, running]
edges = [dict(binding=hex(dest)) for dest in expected]
views.place(va, raw, native, row["fields"], edges)
print("Step controls", views.controls(va, raw, native, row["fields"], edges))
seen = {}
for x, y, dest in zip(a, b, expected, strict=True):
    check(x.address == y.address - va, "call offset")
    kind, addend, sym = rels.pop(x.address + 1)
    check(kind == 4 and addend == -4 and bytes(x.bytes) == bytes([0xe8]) + bytes(4), "step relocation")
    check(y.bytes[0] == 0xe8 and y.operands[0].imm == dest, "step destination")
    check("btree..map..Iter" in sym.name and "4next" in sym.name, "tree iterator")
    print("Step call", hex(x.address), hex(y.address), y.bytes.hex(), hex(dest), sym.name)
    check(seen.setdefault(sym.name, dest) == dest, "inconsistent symbol")
check(not rels and len(seen) == 4, "step inventory")
distinct = {}
for label, dest in seen.items():
    name = cursor(label, dest)
    check(distinct.setdefault(dest, name) == name, "outer aliases")
check(len(distinct) == 3, "cursor denominator")
print("Three unique cursor targets", sorted(map(hex, distinct)))


def cold(label, va, size, expected):
    obj, name, code = find(objects, label)
    section = obj.get_section_by_name(".text.unlikely." + name)
    check(section.data() == code and name == label, "cold symbol")
    check(len(code) == size and image.exact_fde(va) == (va, va+size), "cold FDE")
    native = ref.blob_at(image, va, size)
    index = obj.get_section_index(section.name)
    table, = [s for s in obj.iter_sections() if s["sh_type"] == "SHT_RELA" and s["sh_info"] == index]
    calls = [i for i in decode(code, 0) if i.mnemonic == "call"]
    fields, bindings, names = [], [], []
    for rel, ins, (offset, kind, role, dest) in zip(table.iter_relocations(), calls, expected, strict=True):
        check((rel["r_offset"], rel["r_info_type"], rel["r_addend"]) == (offset, kind, -4), "cold RELA")
        opcode = b"\xe8" if kind == 4 else b"\xff\x15"
        check(ins.address == offset-len(opcode) and ins.bytes == opcode+bytes(4), "call form")
        sym = obj.get_section(table["sh_link"]).get_symbol(rel["r_info_sym"])
        check(role in sym.name and signal.dest(native, va, offset) == dest, "growth call target")
        names.append(sym.name)
        fields.append(dict(offset=offset, width=4, kind=kind, addend=-4))
        bindings.append(dict(binding=hex(dest)))
    views.place(va, code, native, fields, bindings)
    print("Growth", hex(va), label, views.metrics(code, native, fields))
    print("Growth operands", names, fields, bindings)
    print("Growth bytes", sha(code), code.hex(), sha(native), native.hex())
    print("Growth controls", views.controls(va, code, native, fields, bindings))
    plain_frame(obj, name, va, ".text.unlikely.")
    return names


# Follow the symbols reached from this precise collector instantiation.
reserve = c["edges"][7][1]
error = c["edges"][2][1]
check("do_reserve_and_handle" in reserve and "handle_error" in error, "allocator roles")
expected_names = [step, hint, error, "_rjem_malloc", "memcpy", step, hint, reserve,
                  error, "_rjem_sdallocx", "_Unwind_Resume"]
check([x[1] for x in c["edges"]] == expected_names, "collector symbols")
check([x[2] for x in c["edges"]] == [
    "0x229bce0", "0x229e160", "0x64df498", "0x64df480", "0x64df508", "0x229bce0",
    "0x229e160", "0x231e050", "0x64df498", "0x64df4a0", "0x63f0a50"], "collector destinations")
print("Collector operands", c["edges"], c["fields"])
print("Collector bytes", collected.hex(), ref.blob_at(image, 0x2369600, 505).hex())
check(sweep.unwind(image, owner, frames[0x2369600], collector)["cfi_equal"], "collector frame")
a, grow, b = cold(reserve, 0x231e050, 142, [
    (19, 9, error, 0x64df498), (96, 4, "finish_grow", 0x231dc90), (138, 9, error, 0x64df498)])
check(a == b == error, "shared failure path")
cold(grow, 0x231dc90, 233, [
    (111, 9, "_rjem_rallocx", 0x64df580), (125, 9, "_rjem_realloc", 0x64df588),
    (168, 9, "_rjem_mallocx", 0x64df590), (179, 9, "_rjem_malloc", 0x64df480)])
for slot, dest in [(0x64df498, 0x141e264), (0x64df480, 0x6355830), (0x64df4a0, 0x635de30),
                   (0x64df580, 0x635a790), (0x64df588, 0x635a7a0), (0x64df590, 0x63577f0)]:
    check(image.relative()[slot] == dest, "allocator binding")
    print("Relative", hex(slot), hex(dest))

plt = ref.blob_at(image, 0x63f0a50, 6)
check(plt[:2] == b"\xff\x25" and signal.dest(plt, 0x63f0a50, 2) == 0x64ee178, "resume PLT")
elf = ELFFile(io.BytesIO(image.blob))
for table_name, slot, kind, label in [(".rela.dyn", 0x64df508, 6, "memcpy"),
                                       (".rela.plt", 0x64ee178, 7, "_Unwind_Resume")]:
    table = elf.get_section_by_name(table_name)
    rel, = [r for r in table.iter_relocations() if r["r_offset"] == slot]
    symbol_name = elf.get_section(table["sh_link"]).get_symbol(rel["r_info_sym"]).name
    check((symbol_name, rel["r_info_type"], rel["r_addend"]) == (label, kind, 0), "dynamic reference")
    print("Dynamic", table_name, hex(slot), kind, label)


def event_helpers():
    """Follow the alternative and the default map branches of the shared drop."""
    va = 0x2ddd6e0
    obj, event, raw = find(objects, "twap_views..Event$GT$")
    check(image.exact_fde(va) == (va, 0x2dddbaa) and len(raw) == 1167, "event extents")
    native = ref.blob_at(image, va, 1226)
    print("Unmatched event", event, len(raw), len(native), sha(raw), sha(native))
    print("Event source", raw.hex())
    print("Event target", native.hex())
    rels = prior.references(obj, event)
    table = 0x6156d0
    ro = ".rodata." + event
    source_rows = []
    reltab = obj.get_section_by_name(".rela" + ro)
    check(obj.get_section(reltab["sh_info"]).name == ro and
          obj.get_section_by_name(ro).data() == bytes(32), "dispatch section")
    for r in reltab.iter_relocations():
        sym = obj.get_section(reltab["sh_link"]).get_symbol(r["r_info_sym"])
        check(r["r_info_type"] == 2 and r["r_offset"] == 4*len(source_rows)
              and obj.get_section(sym["st_shndx"]).name == ".text." + event
              and sym["st_value"] == 0, "dispatch PC32")
        source_rows.append(r["r_addend"] - r["r_offset"])
    data = ref.blob_at(image, table, 32)
    target_rows = [table + x - va for x in struct.unpack("<8i", data)]
    check(source_rows == [0x3cf, 0x1a0, 0xc1, 0x178, 0x3b, 0x1f6, 0x3b, 0xf2], "object table")
    check(target_rows == [0x43f, 0x209, 0xe3, 0x11a, 0x3b, 0x262, 0x3b, 0x161], "node table")
    print("Dispatch", hex(table), data.hex(), source_rows, target_rows)
    cursor_name = rels[0x365][2].name
    check("10dying_next" in cursor_name, "destructive cursor")
    alt_obj, alt, _ = find(objects, "twap_views..Unknown$GT$")
    check(alt_obj is obj, "alternative owner")
    release = "_rjem_sdallocx"
    expected = {
        0x2e: (2, ro, table), 0x20c: (4, ".text." + alt, 0x2dfdc40),
        0x365: (4, cursor_name, 0x24432e0), 0x397: (4, cursor_name, 0x24432e0),
        **{x: (9, release, 0x64df4a0) for x in [0x2c3, 0x343, 0x380, 0x3fc]},
    }

    def follow(target):
        # Follow both successors. Compare direct local branches by their
        # destination instruction pairs, preserving opcode and operand width.
        left = {i.address: i for i in decode(raw, 0)}
        right = {i.address: i for i in decode(target, 0)}
        check(set(source_rows) <= left.keys() and set(target_rows) <= right.keys(), "table entry")
        todo = [(0, 0), (source_rows[5], target_rows[5])]
        pairs, seen, matched = {}, set(), 0
        while todo:
            a, b = todo.pop()
            if a in pairs:
                check(pairs[a] == b, "branch join")
                continue
            check(a in left and b in right and b not in pairs.values(), "branch boundary")
            pairs[a] = b
            x, y = left[a], right[b]
            check(x.mnemonic == y.mnemonic and x.size == y.size, "instruction")
            jump = x.group(cs.CS_GRP_JUMP)
            direct = (jump or x.mnemonic == "call") and x.operands[0].type == cs.CS_OP_IMM
            rip = any(op.type == cs.CS_OP_MEM and op.mem.base == cs.x86.X86_REG_RIP for op in x.operands)
            if direct or rip:
                off = x.imm_offset if direct else x.disp_offset
                width = x.imm_size if direct else x.disp_size
                check(off + width == x.size and x.bytes[:off] == y.bytes[:off], "operand form")
                if a + off in rels:
                    kind, addend, sym = rels[a + off]
                    label = sym.name or obj.get_section(sym["st_shndx"]).name
                    check(width == 4 and x.bytes[off:] == bytes(4) and addend == -4, "RELA")
                    link = (kind, label, signal.dest(target, va, b + off))
                    check(expected.get(a + off) == link, "event binding")
                    seen.add(a + off)
                else:
                    check(direct and jump, "missing RELA")
                    todo.append((x.operands[0].imm, y.operands[0].imm))
            else:
                check(x.bytes == y.bytes, "event bytes")
            matched += sum(u == v for u, v in zip(x.bytes, y.bytes, strict=True))
            if x.mnemonic not in ("ret", "jmp"):
                todo.append((a + x.size, b + y.size))
        check(seen == expected.keys() and pairs[0x39] == 0x39 and pairs[0x210] == 0x27c,
              "map and alternative paths")
        return matched, sum(left[a].size for a in pairs), sorted(pairs.items())

    matched, size, pairs = follow(native)
    check((matched, size) == (522, 565), "reachable byte counts")
    print("Event paths", matched, size, pairs, expected)
    # Mutate the default destination, map sentinel test, element scaling,
    # first cursor binding and alternative tail. All are in the traversed CFG.
    for offset in [0x27, 0x286, 0x438, 0x278, 0x3df]:
        bad = bytearray(native)
        bad[offset] ^= 1
        try:
            follow(bytes(bad))
        except ValueError as err:
            print("Rejected event mutation", hex(va+offset), str(err))
        else:
            raise AssertionError("event mutation")
    return alt, cursor_name


def drop_helper(label, va, length, expected, build=objects):
    obj, sym = symbol(label, build)
    check(sym["st_info"]["type"] == "STT_FUNC" and sym["st_size"] == length, "drop STT_FUNC")
    check(image.exact_fde(va) == (va, va+length), "drop FDE")
    raw = obj.get_section(sym["st_shndx"]).data()
    native = ref.blob_at(image, va, length)
    row = stores.helper(build, label, image, va)
    check(row["relocation_qualified"], "drop bytes")
    bindings = []
    for field, edge, (offset, kind, role, dest) in zip(row["fields"], row["edges"], expected, strict=True):
        check(field == dict(offset=offset, kind=kind, width=4, addend=-4), "drop field")
        check(edge[0] == offset and role in edge[1] and edge[2] == hex(dest), "drop binding")
        if kind == 2:
            rel = prior.references(obj, label)[offset][2]
            check(rel["st_info"]["type"] == "STT_SECTION" and
                  obj.get_section(rel["st_shndx"]).name == edge[1], "Location section")
            location(edge[1], dest, (obj, rel))
        bindings.append(dict(binding=edge[2]))
    views.place(va, raw, native, row["fields"], bindings)
    print("Drop", hex(va), label, row, sha(raw), sha(native))
    print("Drop bytes", raw.hex(), native.hex())
    print("Drop controls", views.controls(va, raw, native, row["fields"], bindings))
    if va in (0x2471630, 0x24b0880):
        plain_frame(obj, label, va)
    elif va in (0x2df90b0, 0x230af10, 0x24b16a0):
        recursive_frame(obj, label, va)
    else:
        info = sweep.unwind(image, obj, frames[va], label)
        check(info["cfi_equal"], "drop CFI")
        print("Drop CIE", info["source_cie"], info["target_cie"])
    return row["edges"]


alt, dying = event_helpers()
check(image.relative()[0x64df4c0] == 0x1680cab, "cleanup panic slot")
print("Relative", hex(0x64df4c0), hex(0x1680cab))


def releases(*offsets):
    return [(i, 9, "_rjem_sdallocx", 0x64df4a0) for i in offsets]


edges = drop_helper(alt, 0x2dfdc40, 238, releases(57, 78, 99, 127, 156, 177) + [
    (i, 4, "BTreeMap", 0x24722c0) for i in (186, 205, 220)] + [
    (228, 4, "_Unwind_Resume", 0x63f0a50), (234, 9, "panic_in_cleanup", 0x64df4c0)])
tree = edges[6][1]
check("4drop17h" in tree and edges[7][1] == edges[8][1] == tree, "same map destructor")
drop_helper(tree, 0x24722c0, 730, releases(51, 586, 669, 709) + [
    (716, 2, ".data.rel.ro.", 0x642fba8), (722, 9, "unwrap_failed", 0x64df830)])
drop_helper(dying, 0x24432e0, 938, releases(229, 298, 499, 904) + [
    (911, 2, ".data.rel.ro.", 0x642fba8), (917, 9, "unwrap_failed", 0x64df830),
    (926, 2, ".data.rel.ro.", 0x642fc20), (932, 9, "unwrap_failed", 0x64df830)])


def call_sites(table, offset):
    """Read this probe's ULEB128 call-site table, without the action/type data."""
    check(table[offset] == 1, "ULEB128 format")
    pos = offset + 1

    def uleb():
        nonlocal pos
        value = 0
        for shift in range(0, 64, 7):
            check(pos < len(table), "short LSDA")
            b = table[pos]
            pos += 1
            value |= (b & 127) << shift
            if b < 128:
                return value
        raise ValueError("long LSDA")

    length = uleb()
    end = pos + length
    rows = []
    while pos < end:
        rows.append(tuple(uleb() for _ in range(4)))
    check(pos == end, "call-site length")
    return rows


def event_unwind(base, native):
    info = frames[base]
    table = ref.blob_at(image, info["lsda"], 28)
    check(table[:2] == b"\xff\xff", "event table format")
    rows = call_sites(table, 2)
    check(rows == [(0x240, 8, 0x4af, 0), (0x248, 0x137, 0, 0),
                   (0x37f, 5, 0x4a5, 0), (0x384, 0x146, 0, 0)], "event landing pads")
    print("Target event LSDA", hex(info["lsda"]), table.hex(), rows)
    ins = {i.address: i for i in decode(native, base)}
    check(ins[0x2ddd8f3].mnemonic == "lea" and ins[0x2ddd8f3].op_str == "r14, [rbx + 8]",
          "event payload base")
    for off, site, arg, start in [(8, 0x2ddd923, "rdi, r14", 0x2ddd920),
                                  (16, 0x2ddda5f, "rdi, [rbx + 0x10]", 0x2ddda5b)]:
        check(ins[start].op_str == arg and ins[start].mnemonic == ("mov" if off == 8 else "lea"),
              "prefix pointer")
        pad, = [base + lp for a, n, lp, action in rows if a <= site-base < a+n]
        normal, cleanup = ins[site+5], ins[pad+3]
        check(normal.mnemonic == "mov" and normal.op_str == f"rsi, qword ptr [rbx + {off+168:#x}]",
              "optional tail")
        check(ins[pad].op_str == "rbx, rax" and cleanup.mnemonic == "mov" and
              cleanup.op_str == f"eax, {off+168-8:#x}", "tail cleanup offset")
        print("Event cleanup", hex(site), off, hex(pad), normal.op_str, cleanup.op_str)
    check(ins[0x2dddb8d].mnemonic == "jmp" and ins[0x2dddb8d].operands[0].imm == 0x2dddb97,
          "cleanup join")
    check([(i.mnemonic, i.op_str) for i in ins.values() if i.address >= 0x2dddb97] == [
        ("add", "r14, rax"), ("mov", "rdi, r14"), ("call", "0x2e022c0"),
        ("mov", "rdi, rbx"), ("call", "0x63f0a50")], "cleanup tail")


def recursive_frame(obj, name, va):
    target = frames[va]
    table = obj.get_section_by_name(".rela.eh_frame")
    syms = obj.get_section(table["sh_link"])
    refs = {}
    for r in table.iter_relocations():
        sym = syms.get_symbol(r["r_info_sym"])
        check((r["r_info_type"], r["r_addend"]) == (2, 0), "frame PC32")
        refs[r["r_offset"]] = sym.name or obj.get_section(sym["st_shndx"]).name
    pos, = [x-8 for x, label in refs.items() if label == ".text." + name]
    eh = obj.get_section_by_name(".eh_frame").data()
    cie = pos+4-struct.unpack_from("<I", eh, pos+4)[0]
    check(refs[cie+19] == "DW.ref.rust_eh_personality", "personality symbol")
    check(refs[pos+17] == ".gcc_except_table." + name, "exception table")
    sc, tc = signal.frame(eh, cie), signal.frame(image.blob, target["cie"])
    sf, tf = signal.frame(eh, pos), signal.frame(image.blob, target["fde"])
    # DW_EH_PE_pcrel uses the field address itself as the base.
    def pointer(data, base, off):
        return base + off + struct.unpack_from("<i", data, off)[0]

    slot = pointer(tc, target["cie"], 19)
    check(tc[18] == 0x9b and slot == 0x64efa28 and image.relative()[slot] == 0x5cad7b0,
          "indirect personality")
    check(sc[:19]+sc[23:] == tc[:19]+tc[23:], "recursive CIE")
    check(sf[:4]+sf[12:17]+sf[21:] == tf[:4]+tf[12:17]+tf[21:], "recursive CFI")
    check(pointer(tf, target["fde"], 8) == va and
          pointer(tf, target["fde"], 17) == target["lsda"], "FDE bindings")
    lsda = obj.get_section_by_name(refs[pos+17]).data()
    check(obj.get_section_by_name(".rela" + refs[pos+17]) is None, "LSDA fields")
    native = ref.blob_at(image, target["lsda"], len(lsda))
    header = "ff9b150111" if va == 0x24b16a0 else "ff9b150110"
    check(lsda == native and len(lsda) == 28 and lsda[:5] == bytes.fromhex(header),
          "recursive LSDA")
    sites = call_sites(lsda, 3)
    expected = ([(224, 11, 263, 0), (277, 12, 302, 1), (289, 19, 0, 0)] if va == 0x24b16a0
                else [(96, 5, 183, 0), (197, 16, 291, 1), (213, 84, 0, 0)])
    check(sites == expected, "landing pads")
    print("Recursive call sites", sites)
    print("Recursive frame", target, sc.hex(), tc.hex(), sf.hex(), tf.hex(),
          lsda.hex(), native.hex(), hex(slot), hex(image.relative()[slot]))


def recursive_copies():
    # The default build folds the vector destructor differently in each CGU.
    build = [ELFFile(io.BytesIO(p.read_bytes())) for p in
             sorted(Path(sys.argv[2]).glob("view_probe*twap_views*rcgu.o.rcgu.o"))]
    caller, event, raw = find(build, "twap_views..Event$GT$")
    check(len(raw) == 726, "alternate event")
    local, = [s.name for s in caller.get_section_by_name(".symtab").iter_symbols()
              if "twap_views..Prefix$GT$" in s.name and s["st_info"]["bind"] == "STB_LOCAL"
              and s["st_info"]["type"] == "STT_FUNC"]
    normal_obj, normal_sym = symbol(local)
    check(normal_sym["st_size"] == 196, "default local prefix")
    print("Default local prefix", local, normal_obj.get_section(normal_sym["st_shndx"]).data().hex())
    base, entry, recurse = 0x2ddd6e0, 0x2df90b0, 0x230af10
    native = ref.blob_at(image, base, 1226)
    event_unwind(base, native)
    refs = prior.references(caller, event)
    print("Alternate event", event, len(raw), sha(raw), raw.hex())
    for off, site in [(0x1ca, 0x2ddd923), (0x232, 0x2ddda5f)]:
        kind, addend, sym = refs[off+1]
        check(raw[off:off+5] == b"\xe8"+bytes(4) and (kind, addend) == (4, -4), "prefix call")
        check(sym["st_info"]["type"] == "STT_SECTION" and
              caller.get_section(sym["st_shndx"]).name == ".text." + local, "local binding")
        check(native[site-base] == 0xe8 and signal.dest(native, base, site-base+1) == entry,
              "prefix destination")
        print("Event call", hex(off), local, hex(site), hex(entry))
    owner, sym = symbol(local, build)
    check(owner is caller and sym["st_info"]["bind"] == "STB_LOCAL", "local symbol")
    child = prior.references(owner, local)[97][2].name
    obj, sym = symbol(child, build)
    check(obj is not owner and sym["st_info"]["bind"] == "STB_GLOBAL" and
          child.startswith(local + ".llvm."), "global symbol")
    goals = releases(30, 51, 129, 164, 258, 279) + [
        (i, 4, child, recurse) for i in (97, 209)] + [
        (i, 4, "_Unwind_Resume", 0x63f0a50) for i in (240, 287)] + [
        (293, 9, "panic_in_cleanup", 0x64df4c0)]
    for va, name in [(entry, local), (recurse, child)]:
        edges = drop_helper(name, va, 297, sorted(goals), build)
        check(edges[2][1] == edges[5][1] == child, "recursive symbol")
        check(edges[2][2] == edges[5][2] == hex(recurse), "recursive binding")
        print("Recurse", hex(va+96), hex(va+208), child, hex(recurse))


recursive_copies()


def removal_drops():
    other = [ELFFile(io.BytesIO(p.read_bytes())) for p in
             sorted(Path(sys.argv[3]).glob("view_probe*twap_views*rcgu.o.rcgu.o"))]
    original = (sweep.BASE / "bodies.bin").read_bytes()

    def caller(build, pattern, va, body):
        _, name, raw = find(build, "twap_views" + pattern)
        check(raw == body, "removal source")
        result = stores.helper(build, name, image, va)
        check(result["relocation_qualified"], "removal caller")
        print("Removal", hex(va), name, sha(raw), result["edges"])
        return result["edges"]

    def edge(edges, off, dest, role):
        (label, address), = [(n, a) for x, n, a in edges if x == off]
        check(role in label and address == hex(dest), "destructor edge")
        return label

    first = caller(objects, "5first17h", 0x2d2f510, original[:1387])
    normal = caller(objects, "4both17h", 0x2d2d020, original[1387:])
    running = caller(other, "4both17h", 0x2d2d020, original[1387:])
    for build, chain, length in [(objects, normal, 1387), (other, running, 2537)]:
        _, name, body = find(build, "twap_views5first17h")
        check(edge(chain, 42, 0x2d2f510, "5first17h") == ".text." + name and
              len(body) == length, "first-store extent")
        print("First store", name, length, sha(body))

    # The entry lookup has register differences. Follow only its checked edges.
    lookup = edge(first, 38, 0x2db1cb0, "entry_ref")
    result = stores.helper(objects, lookup, image, 0x2db1cb0)
    check(len(result["non_relocation_difference_offsets"]) == 35, "entry residual")
    print("Entry residual", result)
    entry_check.verify(find(objects, lookup)[2], ref.blob_at(image, 0x2db1cb0, 984),
                       result["non_relocation_difference_offsets"], decode, check)
    entry = result["edges"]
    account = edge(entry, 194, 0x247b480, "BTreeMap")
    check(account == edge(entry, 334, 0x247b480, "BTreeMap"), "entry tree")
    rows = edge(entry, 505, 0x24b16a0, "Trigger")
    for off in [516, 890]:
        check(rows == edge(entry, off, 0x24b16a0, "Trigger"), "entry slice")
    trigger = edge(first, 951, 0x2442070, "dying_next")
    check(trigger == edge(first, 1271, 0x2442070, "dying_next"), "trigger cursor")
    cleanup = drop_helper(rows, 0x24b16a0, 308, releases(194) + [
        (231, 4, trigger, 0x2442070), (285, 4, "Trigger", 0x24b0880),
        (298, 4, "_Unwind_Resume", 0x63f0a50), (304, 9, "panic_in_cleanup", 0x64df4c0)])
    drop_helper(cleanup[2][1], 0x24b0880, 171, releases(99) + [(151, 4, trigger, 0x2442070)])

    def cursor_drop(build, label, va):
        delta = 4 if va == 0x2442b80 else 0
        drop_helper(label, va, 938, releases(229+delta, 298+delta, 499, 904) + [
            (911, 2, ".data.rel.ro.", 0x642fba8), (917, 9, "unwrap_failed", 0x64df830),
            (926, 2, ".data.rel.ro.", 0x642fc20), (932, 9, "unwrap_failed", 0x64df830)], build)

    cursor_drop(objects, trigger, 0x2442070)
    for build, chain in [(objects, normal), (other, running)]:
        inner = edge(chain, 1351, 0x244ea80, "dying_next")
        direct = edge(chain, 2232, 0x2471630, "BTreeMap")
        drop_helper(direct, 0x2471630, 139, [(119, 4, inner, 0x244ea80)], build)
        cursor_drop(build, inner, 0x244ea80)
    split = edge(normal, 2110, 0x2470130, "BTreeMap")
    check(symbol(split)[1]["st_size"] == 96, "split drop negative")
    print("Normal account drop", split, 96, "vs 1065")
    second = edge(running, 2110, 0x2470130, "BTreeMap")
    for build, label, va in [(objects, account, 0x247b480), (other, second, 0x2470130)]:
        row = drop_helper(label, va, 1065, [
            (105, 4, "dying_next", 0x2442b80), *releases(126),
            (178, 4, "dying_next", 0x2442b80), *releases(1044),
            (1051, 2, ".data.rel.ro.", 0x642fba8), (1057, 9, "unwrap_failed", 0x64df830)], build)
        check(row[0][1] == row[2][1], "account cursor")
        cursor_drop(build, row[0][1], 0x2442b80)


removal_drops()


def sized_free_calls(va, reg, sites):
    """Track the GOT load across all normal CFG paths to each register call."""
    _, end = image.exact_fde(va)
    code = {x.address: x for x in decode(ref.blob_at(image, va, end-va), va)}
    incoming = [(va, None)]
    seen = set()
    calls = set()
    aliases = ({"rbx", "ebx", "bx", "bh", "bl"} if reg == "rbx"
               else {"r12", "r12d", "r12w", "r12b"})
    while incoming:
        pc, source = incoming.pop()
        if (pc, source) in seen:
            continue
        seen.add((pc, source))
        x = code[pc]
        following = pc + x.size
        if x.mnemonic == "call" and x.operands[0].type == cs.CS_OP_REG:
            check(x.op_str == reg and source is not None, "unresolved register call")
            calls.add((source-va, pc-va))
        # Both registers are callee-saved in the x86-64 System V ABI.
        if aliases.intersection(x.reg_name(r) for r in x.regs_access()[1]):
            source = None
            if (x.mnemonic == "mov" and x.op_str.startswith(reg + ", ") and
                    x.operands[1].type == cs.CS_OP_MEM and
                    x.operands[1].mem.base == cs.x86.X86_REG_RIP and
                    following + x.disp == 0x64df4a0):
                source = pc
        if x.group(cs.CS_GRP_JUMP):
            check(x.operands[0].type == cs.CS_OP_IMM, "indirect jump")
            incoming.append((x.operands[0].imm, source))
        if x.mnemonic not in ("jmp", "ret", "ud2") and following < end:
            incoming.append((following, source))
    check(sorted(calls) == sites, "sized free sites")
    print("Sized free load/call offsets", hex(va), reg, sorted(calls))


for base in (0x2442070, 0x244ea80, 0x2442b80):
    shift = 4 if base == 0x2442b80 else 0
    sized_free_calls(base, "rbx", [(226+shift, 261), (496, 550+shift)])
for base in (0x247b480, 0x2470130):
    sized_free_calls(base, "r12", [(123, i) for i in (163, 549, 788 if base == 0x247b480 else 784, 965)])


def reject_other_layout(left, right):
    # A similarly sized function with different node sizes must fail even
    # after all link-dependent operands have been excluded.
    length = image.exact_fde(left)[1] - left
    check(image.exact_fde(right)[1] == right + length, "layout control extent")
    def stable(va):
        data = bytearray(ref.blob_at(image, va, length))
        for x in decode(bytes(data), va):
            if x.mnemonic == "call" and x.operands[0].type == cs.CS_OP_IMM:
                off = x.address - va + x.imm_offset
            elif any(o.type == cs.CS_OP_MEM and o.mem.base == cs.x86.X86_REG_RIP
                     for o in x.operands):
                off = x.address - va + x.disp_offset
            else:
                continue
            data[off:off+4] = bytes(4)
        return data

    diff = [i for i, (a, b) in enumerate(zip(stable(left), stable(right), strict=True)) if a != b]
    check(diff, "accepted other layout")
    print("Separate targets", hex(left), hex(right), diff)


reject_other_layout(0x2442070, 0x244ea80)
reject_other_layout(0x247b480, 0x2470130)
