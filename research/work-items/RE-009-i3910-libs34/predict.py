"""MIT. Generate all code and unwind records using only the redacted view and compiler products."""
from bisect import bisect_left
from collections import defaultdict
from hashlib import sha256
import re
import struct
import sys

import capstone

sys.path.insert(0, "tools")
import unwind_compare_115 as u

check = u.require
ROOTS = {0x230e6e0: "row", 0x3ef37d0: "envelope", 0x4e342b0: "evm_db", 0x5c15220: "oid"}


def digest(raw):
    return sha256(raw).hexdigest()


def read(image, section, addr, size):
    off = image._offset(section, addr)
    s = image.secs[section]
    check(off + size <= s["offset"] + s["size"], "section bounds")
    return image.data[off:off+size]


def rel(image, start, at):
    return start + at + 4 + struct.unpack("<i", image.body(start+at, 4))[0]


def only(seq, reason):
    values = list(seq)
    check(len(values) == 1, reason + " expected one, got " + str(len(values)))
    return values[0]


def dynamic(image):
    s = image.secs[".rela.dyn"]
    entries = read(image, ".rela.dyn", s["address"], s["size"])
    return {slot: (s["address"] + 24*i, addend)
            for i, (slot, typ, addend) in enumerate(struct.iter_unpack("<QQq", entries)) if typ == 8}


def one_slot(edges, target):
    return only((addr for addr, (_, dest) in edges.items() if dest == target), "RELATIVE reference")


def plt_resume(image):
    s = image.secs[".rela.plt"]
    entries = read(image, ".rela.plt", s["address"], s["size"])
    symbols = list(image._symtab(".dynsym", ".dynstr"))
    idx, slot = only(((i, slot) for i, (slot, info, add) in enumerate(struct.iter_unpack("<QQq", entries))
                      if info & 0xffffffff == 7 and symbols[info >> 32][0] == "_Unwind_Resume"
                      and not add), "JUMP_SLOT")
    pc = image.secs[".plt"]["address"] + (idx+1)*16
    code = read(image, ".plt", pc, 6)
    check(code[:2] == b"\xff\x25" and pc+6+struct.unpack_from("<i", code, 2)[0] == slot, "PLT")
    return pc, slot


def object_mask(row):
    return tuple((f["offset"], f["width"]) for f in row["fields"])


def peers(image, candidates, source, mask):
    return [pc for pc in candidates[len(source)] if u.same_code(source, mask, image.body(pc, len(source)))]


def visible(image, objects, witnesses):
    sizes = defaultdict(list)
    for va, fde in sorted(image.fdes.items()):
        sizes[fde["end"]-va].append(va)
    result = {}
    exceptions = {0x16a1b60, 0x5616320, 0x43bdc90, 0x4aeb2f0}
    ro = image.secs[".rodata"]
    for a, (raw, mask) in witnesses.items():
        if ro["address"] <= a < ro["address"]+ro["size"]:
            check(read(image, ".rodata", a, len(raw)) == raw, "registered literal")
            continue
        hits = peers(image, sizes, raw, mask)
        check(a in hits and (len(hits) == 1 or a in exceptions), f"registered body {a:#x}")
        result[a] = hits

    fresh = {name: peers(image, sizes, bytes.fromhex(obj["code"]), object_mask(obj))
             for name, obj in objects.items() if name not in ROOTS.values()}
    return sizes, result, fresh


def lone_map(image, edges, variants):
    # This is deliberately a superset of direct references, including possible
    # opcode-looking immediates. Never infer an instruction boundary from it.
    s = image.secs[".text"]
    code = image.body(s["address"], s["size"])
    owners = {a: [p for p, (_, q) in edges.items() if q == a] for a in variants}
    for m in re.finditer(rb"[\xe8\xe9]|\x8d[\x05\x0d\x15\x1d\x25\x2d\x35\x3d]", code):
        if m.end()+4 > len(code):
            continue
        field = s["address"] + m.end()
        dest = field + 4 + struct.unpack_from("<i", code, m.end())[0]
        if dest in owners:
            owners[dest].append(field)
    return only((a for a in variants if not owners[a]), "unreferenced map clone"), owners


def archive(image, objects, hits, fresh, edges):
    row, poll = objects["row"], objects["poll"]
    p = only(fresh["poll"], "Poll body")
    check(hits[0x2de8f90] == [p] and
          [f["offset"] for f in poll["fields"] if f["symbol"] == row["symbol"]] == [145, 272],
          "Poll object references")
    check(rel(image, p, 145) == rel(image, p, 272) == 0x230e6e0, "two Poll arms")
    alloc = one_slot(edges, 0x635de30)
    panic = one_slot(edges, 0x1680cab)
    resume, jump = plt_resume(image)
    runtime = {196: alloc, 305: alloc, 313: resume, 319: panic}
    check(all(rel(image, p, pos) == addr for pos, addr in runtime.items()), "Poll runtime")
    # Independent typed callers pick the Vec aliases. The short destructors
    # alone coincide with several unrelated instantiations.
    body = rel(image, 0x232dff0, 1714)
    wrapper = rel(image, 0x232dff0, 1766)
    receipts = rel(image, 0x234ae90, 336)
    check(body == rel(image, 0x232dff0, 1789) == 0x23046c0 and
          wrapper in fresh["entries"] and wrapper == 0x2312560 and receipts == 0x2315060,
          "block builder and fee-history prefix cleanup")
    check([rel(image, body, k) for k in (53, 107, 115, 121)] == list(runtime.values()), "body runtime")
    entries = rel(image, wrapper, 8)
    check(entries == 0x2327e80 and
          {rel(image, a, k) for a, group in ((entries, [81, 116]), (receipts, [46, 142]),
                                             (0x232dff0, [1615])) for k in group} == {0x2310540},
          "common receipt cleanup")
    iterator, pairs = hits[0x24812e0][0], hits[0x24af750][0]
    check(iterator in fresh["iter"] and pairs in fresh["slice"], "typed iterator and slice")
    check(rel(image, iterator, 147) == rel(image, pairs, 130) and
          rel(image, iterator, 289) == rel(image, pairs, 242), "nested map children")
    variants = [m for m in fresh["map"] if rel(image, m, 150) == iterator and
                all(rel(image, m, k) == pairs for k in (186, 197, 259))]
    outer, owners = lone_map(image, edges, variants)
    check(len(variants) > 1 and outer == 0x2306750, "independent registered map")
    roles = {41: (body, "hlevm..BlockBody"), 53: (receipts, "receipts..Receipt"),
             68: (entries, "Entries$LT$T"), 99: (alloc, "_rjem_sdallocx"),
             267: (iterator, "map..IntoIter"), 298: (pairs, "ptr181drop_in_place"),
             425: (resume, "_Unwind_Resume"), 431: (panic, "panic_in_cleanup"),
             516: (wrapper, "sys..SystemTx"), 531: (outer, "ptr204drop_in_place")}
    labels = {}
    for r in row["fields"]:
        k = r["offset"]
        if k in roles:
            addr, marker = roles[k]
            check(marker in r["symbol"], "row role")
            labels[r["symbol"]] = addr
    check(len(labels) == len(roles), "row symbols")
    result = {f["offset"]: labels[f["symbol"]] for f in row["fields"]}
    return result, dict(poll=p, poll_runtime=runtime, resume_jump_slot=jump, map_candidates=owners,
                        builder=0x232dff0, receipt_copy=0x234ae90, receipt_drop=0x2310540)


def switch_table(image, start, adds):
    ro = image.secs[".rodata"]
    raw = read(image, ".rodata", ro["address"], ro["size"])
    check(len(adds) == 5 and len(raw) % 4 == 0, "switch extent")
    cases = [start + add - i*4 for i, add in enumerate(adds)]
    check(len(set(cases)) == 5 and all(start <= pc < start+254 for pc in cases), "case targets")
    first = cases[0] - ro["address"]
    offsets = [4*i for i, (x,) in enumerate(struct.iter_unpack("<i", raw)) if x+4*i == first]
    hits = []
    for i in offsets:
        base = ro["address"]+i
        expected = struct.pack("<5i", *(case-base for case in cases))
        if raw[i:i+20] == expected:
            hits.append(base)
    return only(hits, "five-way PC-relative switch"), cases


def envelope(image, obj, edges):
    start = rel(image, 0x43140f0, 556)
    check(start == 0x3ef37d0, "ordered-trie caller")
    table = rel(image, 0x43140f0, 551)
    check(edges[table+72][1] == 0x43bdc90, "BufMut byte dispatch")
    switch, cases = switch_table(image, start, obj["switch"])
    result = {27: switch}
    typed = {
        "TxLegacy": (0x14323d0, 28, 483, 0x14328c0, 0x1432060),
        "TxEip7702": (0x43292b0, 28, 411, 0x1428d10, 0x1428460),
        "TxEip1559": (0x43294b0, 28, 411, 0x142dc20, 0x142d420),
        "TxEip4844": (0x432a470, 43, 424, 0x142b800, 0x142aee0),
        "TxEip2930": (0x43290b0, 28, 411, 0x14301f0, 0x142faa0),
    }
    bindings = {}
    for field in obj["fields"][1:]:
        terms = field.get("typed", [field["symbol"]])
        role = only((role for role in typed if all(role in name for name in terms)), "typed route")
        addr, first, second, length, fields = typed[role]
        slots = [rel(image, addr, i) for i in (first, second)]
        check(all(image.body(addr+i-2, 2) == b"\xff\x15" for i in (first, second)) and
              [edges[p][1] for p in slots] == [length, fields], "length/fields encoder pair")
        check((role == "TxLegacy") == (field["kind"] == 9), "legacy slot")
        result[field["offset"]] = one_slot(edges, addr) if field["kind"] == 9 else addr
        bindings[role] = dict(encoder=addr, slots=slots, length=length, fields=fields)
    check(set(bindings) == set(typed), "route coverage")
    return result, dict(caller=0x43140f0, bufmut=table, switch=switch, cases=cases, typed=bindings)


def template(image, obj):
    ro = image.secs[".rodata"]
    raw = read(image, ".rodata", ro["address"], ro["size"])
    value = bytes.fromhex(obj["literal"])
    check(raw.count(value) == 1 and value.endswith(b"\0"), "unique fmt literal")
    return ro["address"] + raw.index(value)


def missing(image, objects, hits, fresh):
    visitor = only((a for a in hits[0x4aeb2f0] if rel(image, a, 3650) == 0x4e342b0), "EvmState visitor")
    obj = objects["evm_db"]
    text = template(image, obj)
    display = rel(image, visitor, 3731)
    custom = rel(image, visitor, 3753)
    check(visitor == 0x4aeb2f0 and text == rel(image, visitor, 3743) == 0x4325c4 and
          display == rel(image, visitor, 4707) == rel(image, visitor, 4774) == 0x5616320 and
          custom == rel(image, visitor, 4734) == rel(image, visitor, 4801) == 0x4892290,
          "visitor inline sibling references")
    check(display in fresh["str_fmt"] and custom in fresh["custom"] and
          "rmp_serde..decode..Error" in obj["fields"][2]["symbol"], "typed missing-field helpers")
    return {28: display, 40: text, 55: custom}, dict(visitor=visitor, inline_fields=[3731, 3743, 3753],
                                                   repeated_pairs=[[4707, 4734], [4774, 4801]])


def vtable_family(image, edges, center):
    # The method at center is deliberately not considered in the signature.
    signature = []
    area = image.secs[".data.rel.ro"]
    for ordinal in range(-5, 3):
        p = center+32*ordinal
        if (p not in edges or p-24 in edges or p-24 < area["address"] or
                p+8 > area["address"] + area["size"]):
            return None
        method = edges[p][1]
        if ordinal and method not in image.fdes:
            return None
        data = read(image, ".data.rel.ro", p-24, 32)
        drop, size, align, slot = struct.unpack("<4Q", data)
        if drop or slot:
            return None
        signature.append([size, align, image.fdes[method]["end"]-method if ordinal else None])
    return signature


def neighborhood(image, edges, slot, peer):
    decoder = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    decoder.detail = True

    def shape(pc):
        raw = image.body(pc, image.fdes[pc]["end"] - pc)
        mask = []
        end = pc
        for ins in decoder.disasm(raw, pc):
            end = ins.address + ins.size
            if any(op.type == capstone.x86.X86_OP_MEM and op.mem.base == capstone.x86.X86_REG_RIP
                   for op in ins.operands):
                offset, width = ins.disp_offset, ins.disp_size
            elif ins.mnemonic in ("call", "jmp") and ins.imm_size == 4:
                offset, width = ins.imm_offset, ins.imm_size
            else:
                continue
            at = ins.address - pc + offset
            check(width == 4, "peer field width")
            if not pc <= rel(image, pc, at) < pc+len(raw):
                mask.append((at, width))
        check(end == pc+len(raw), "complete peer decode")
        return raw, mask

    records = []
    for i in (-5, -4, -3, -2, -1, 1, 2):
        left, right = edges[slot+32*i][1], edges[peer+32*i][1]
        a, ma = shape(left)
        b, mb = shape(right)
        check(ma == mb and u.same_code(a, ma, b), "neighbor code")
        records.append(dict(ordinal=i, left=left, right=right, size=len(a), disjoint_rel32=[x for x, _ in ma]))
    return records


def identifier(image, objects, sizes, edges, fresh):
    obj = objects["oid"]
    slot = one_slot(edges, 0x5c15220)
    family = vtable_family(image, edges, slot)
    check(family is not None, "ObjectIdentifier vtable group")
    # Search every surviving RELATIVE method pointer to a 61-byte function.
    methods = set(sizes[61])
    peer = only((p for p, (_, addr) in edges.items() if addr in methods and
                 vtable_family(image, edges, p) == family), "other vtable group")
    adjacent = neighborhood(image, edges, slot, peer)
    twin = edges[peer][1]
    raw = bytes.fromhex(obj["code"])
    check(twin == 0x16a1b60 and u.same_code(raw, object_mask(obj), image.body(twin, len(raw))),
          "compiler Debug specialization")
    literal = template(image, obj)
    shim = rel(image, twin, 22)
    fmt = rel(image, twin, 52)
    check(literal == 0x44d668 == rel(image, twin, 41) and shim == 0x167b550 and
          shim in fresh["oid_fmt"] and "const_oid..ObjectIdentifier" in objects["oid_fmt"]["fields"][0]["symbol"]
          and edges[rel(image, shim, 5)][1] == 0x167b740 and edges[fmt][1] == 0x1680500,
          "ObjectIdentifier display and fmt::write")
    return {22: shim, 41: literal, 52: fmt}, dict(slot=slot, peer_slot=peer, peer=twin, family=family,
                                                 display=0x167b740, write=0x1680500, neighbors=adjacent)


def unwind(image, edges, start, obj):
    program = bytes.fromhex(obj["cfi"])
    cies = []
    for addr, info in image.cies.items():
        blank, _ = u.blank_personality(image._record_bytes(addr), info["augmentation"])
        slot = info["personality_slot"]
        if blank.hex() != obj["cie"]:
            continue
        if slot is None and obj["personality"] is None:
            cies.append(addr)
        elif (slot in edges and edges[slot][1] == 0x5cad7b0 and
              image.slots.get(slot) == obj["personality"] == "rust_eh_personality"):
            cies.append(addr)
    cie = only(cies, "CIE and personality")
    visible = sorted(a for a, f in image.fdes.items() if f["cie"] == cie)
    i = bisect_left(visible, start)
    lo, hi = visible[i-1], visible[i]
    low, high = image.fdes[lo], image.fdes[hi]
    pos = low["fde"] + len(image._record_bytes(low["fde"]))
    check(pos+16+len(program) == high["fde"], "FDE neighbors")
    lsda, table = None, b""
    if "lsda" in obj:
        table = bytes.fromhex(obj["lsda"])
        lsda = low["lsda"] + ((len(image.frame(lo)["lsda"])+3) & ~3)
        check(lsda + len(table) == high["lsda"] and program[:5] == b"\x04"+bytes(4), "LSDA neighbors")
        program = program[:1] + struct.pack("<i", lsda-(pos+17)) + program[5:]
    size = len(bytes.fromhex(obj["code"]))
    record = struct.pack("<IIiI", len(program)+12, pos+4-cie, start-(pos+8), size) + program
    base = image.secs[".eh_frame_hdr"]["address"]
    all_starts = sorted([*image.fdes, *ROOTS])
    n = all_starts.index(start)
    header = base+12+n*8
    check(read(image, ".eh_frame_hdr", base, 4) == bytes.fromhex("011b033b") and
          read(image, ".eh_frame_hdr", base+8, 4) == struct.pack("<I", len(all_starts)), "FDE index")
    for step in (-1, 1):
        pc = all_starts[n+step]
        expected = struct.pack("<ii", pc-base, image.fdes[pc]["fde"]-base)
        check(read(image, ".eh_frame_hdr", header+8*step, 8) == expected, "index neighbors")
    return dict(cie=cie, preceding=lo, following=hi, fde=pos, fde_hex=record.hex(),
                header=header, header_hex=struct.pack("<ii", start-base, pos-base).hex(),
                lsda=lsda, lsda_hex=table.hex())


def place(start, obj, destinations):
    data = bytearray.fromhex(obj["code"])
    fields = []
    for field in obj["fields"]:
        off = field["offset"]
        addr = destinations[off]
        check(field["width"] == 4 and field["addend"] == -4 and field["kind"] in (2, 4, 9) and
              data[off:off+4] == bytes(4), "unplaced operand")
        disp = addr + field["addend"] - (start+off)
        struct.pack_into("<i", data, off, disp)
        fields.append(dict(offset=off, width=4, kind=field["kind"], destination=addr, displacement=disp))
    check(len(fields) == len(destinations), "binding cardinality")
    return bytes(data), fields


def predict(image, objects, witnesses):
    check(not set(ROOTS).intersection(image.fdes), "withhold all four FDEs")
    sizes, hits, fresh = visible(image, objects, witnesses)
    edges = dynamic(image)
    bindings = {
        "row": archive(image, objects, hits, fresh, edges),
        "envelope": envelope(image, objects["envelope"], edges),
        "evm_db": missing(image, objects, hits, fresh),
        "oid": identifier(image, objects, sizes, edges, fresh),
    }
    code = {}
    measures = {}
    for start, name in ROOTS.items():
        obj = objects[name]
        destinations, reasons = bindings[name]
        raw, fields = place(start, obj, destinations)
        code[start] = raw
        measures[name] = dict(start=start, size=len(raw), fields=fields, witnesses=reasons,
                              unwind=unwind(image, edges, start, obj), placed_sha256=digest(raw))
    return code, dict(functions=measures,
                      registered_hits={hex(a): len(h) for a, h in hits.items()},
                      disjoint_post_lto_hits=fresh)

