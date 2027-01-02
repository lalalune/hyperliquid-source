"""RE-009 / #3910. Place both rocksdb Rust openings with both FDEs erased."""
import argparse
from bisect import bisect_right
from collections import Counter
from pathlib import Path
import importlib.util
import json
import os
import re
import struct

HERE = Path(__file__).resolve().parent
ROOT = Path(os.environ.get("RECEIPT_ROOT", HERE.parents[2])).resolve()
NODE = ROOT / "artifacts/node/115/hl-node"
SHARD = HERE / "storage-receipt-open.json"
DIGEST = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
spec = importlib.util.spec_from_file_location(
    "snapshot_elf", ROOT / "research/work-items/RE-009-i3910-a-snapshot-vectors/verify.py")
elf = importlib.util.module_from_spec(spec)
spec.loader.exec_module(elf)
from byte_progress import load_registry
Image, sha, check, compare, rel32 = elf.Image, elf.sha, elf.check, elf.compare, elf.rel32

# Caller-observed callee starts and observed FDE lengths, never operands inside them.
OPEN = {"read_only": (0x2A0DB40, 1485), "read_write": (0x2A0E110, 1392)}
NAMES = {"read_write": "E4openRNtNt", "read_only": "E18open_for_read_onlyNtNt"}
DIRECT = {
    "collect": ("spec_from_iter", "OptionsMustOutliveDB", "open_cf_descriptors_internal"),
    "path_borrowed": ("to_cpathRRNtNt", "6string6String"),
    "path_owned": ("to_cpathRNtNt", "6string6String"),
    "drop_io": ("drop_in_place", "2io5error5Error"),
    "drop_options_vec": ("drop_in_place", "3vec3Vec", "20OptionsMustOutliveDB"),
    "drop_descriptors": ("drop_in_place", "3vec3Vec", "ColumnFamilyDescriptor"),
    "drop_options": ("drop_in_placeNtNt", "20OptionsMustOutliveDB"),
    "raw": ("DBCommon", "8open_raw"),
    "dying_next": ("rocksdb_column_family_handle_t", "10dying_next"),
    "map_from": ("BTreeMap", "12ColumnFamily", "9from_iter"),
    "map_drop": ("BTreeMap", "rocksdb_column_family_handle_t", "4drop"),
}
SLOTS = ["rocksdb_options_create", "rocksdb_options_set_create_if_missing",
         "rocksdb_options_prepare_for_bulk_load", "rocksdb_open", "rocksdb_open_for_read_only",
         "rocksdb_open_as_secondary", "rocksdb_open_with_ttl"]
BULK = "_ZN7rocksdb7Options18PrepareForBulkLoadEv"
FORMAT = b"%Failed to create RocksDB directory: " + b"\x60\xc0\x02\x60.\0"
NULL = b"Could not initialize database."


def one(values, reason):
    values = list(values)
    check(len(values) == 1, f"{reason}: {len(values)} candidates")
    return values[0]


def read(img, va, size):
    return img.read(".text", va, size)


def area(img, name):
    sec = img.sections[name]
    return sec["address"], img.read(name, sec["address"], sec["size"])


def personality(img, addr):
    cie = img.frames[addr]["cie"]
    record = img.read(".eh_frame", cie, 32)
    check(record[:19].hex() == "1c00000000000000017a504c5200017810079b"
          and record[23:].hex() == "1b1b0c070890010000", "zPLR CIE")
    # DW_EH_PE_indirect | pcrel | sdata4, displacement from the field itself.
    slot = cie + 19 + struct.unpack_from("<i", record, 19)[0]
    return dict(cie=cie, slot=slot, function=img.got[slot], raw=record.hex())


def metadata(img, addr, size):
    frame = img.frames[addr]
    check(frame["end"] == addr + size, "wrong FDE extent")
    head = img.read(".eh_frame", frame["fde"], 21)
    n = int.from_bytes(head[:4], "little") + 4
    check(head[16] == (4 if frame["lsda"] else 0), "unexpected FDE augmentation")
    skip = 17 + head[16]
    cfi = img.read(".eh_frame", frame["fde"] + skip, n - skip)
    lsda = None
    if frame["lsda"]:
        prefix = img.read(".gcc_except_table", frame["lsda"], 3)
        check(prefix[:2] == b"\xff\x9b" and prefix[2] < 128, "unexpected LSDA encoding")
        lsda = img.read(".gcc_except_table", frame["lsda"], 3 + prefix[2]).hex()
    return dict(cfi=cfi.hex(), lsda=lsda)


def object_inputs(path):
    """Use original ET_REL symbols, addends, alignment and bytes, including local sections."""
    data = path.read_bytes()
    check(data[16:20] == b"\x01\x00\x3e\x00", "expected x86_64 ET_REL")
    secs = elf.sections(data)
    by_name = {s["name"]: i for i, s in enumerate(secs)}

    def contents(index):
        row = secs[index]
        return data[row["offset"]:row["offset"] + row["size"]]

    syms = list(struct.iter_unpack("<IBBHQQ", contents(by_name[".symtab"])))
    names = contents(by_name[".strtab"])
    shoff = struct.unpack_from("<Q", data, 40)[0]
    check(struct.unpack_from("<H", data, 58)[0] == 64, "section entry size")
    roots, literals = {}, {}
    for key, (_, size) in OPEN.items():
        section = one((s for s in by_name if s.startswith(".text.") and NAMES[key] in s
                       and "DBCommon" in s and "6string6String" in s), key)
        body = contents(by_name[section])
        check(len(body) == size, key + " code size")
        fields = []
        for offset, info, addend in struct.iter_unpack(
                "<QQq", contents(by_name[".rela" + section])):
            ni, si, _, index, value, _ = syms[info >> 32]
            raw = names[ni:names.index(0, ni)].decode()
            if si & 15 == 3:
                raw = secs[index]["name"]
            kind = info & 0xffffffff
            check(body[offset:offset + 4] == bytes(4), "nonempty relocation placeholder")
            check(kind in (2, 4, 9), "unexpected relocation type")
            if kind == 2:
                literal = contents(index)
                role = {NULL: "null_db", FORMAT: "format", bytes(24): "read_write"}[literal]
                check(value == 0 and (addend == -4 or (role == "null_db" and addend == 10)),
                      "unexpected data addend")
                alignment = struct.unpack_from("<Q", data, shoff + 64 * index + 48)[0]
                literals[role] = dict(hex=literal.hex(), section=index, alignment=alignment)
            elif kind == 4 and raw != "_Unwind_Resume":
                role = one((k for k, tags in DIRECT.items() if all(tag in raw for tag in tags)), raw)
            else:
                role = raw
            check(kind == 2 or addend == -4, "nonstandard instruction addend")
            fields.append(dict(offset=offset, type=kind, addend=addend, symbol=raw, role=role))
        roots[key] = dict(symbol=section[6:], object_hex=body.hex(), relocations=fields)
    check(literals["null_db"]["section"] + 1 == literals["read_write"]["section"]
          and literals["read_write"]["alignment"] == 8, "null message / access enum layout")
    return roots, literals


def extract(build):
    release = build / "target/release"
    obj = one((release / "deps").glob("receipt_open-*.receipt_open.*-cgu.00.rcgu.o"), "root CGU")
    roots, literals = object_inputs(obj)
    img = Image(release / "receipt-open")
    functions = {}
    for i in range(img.sections[".symtab"]["size"] // 24):
        symbol, va, size, kind = img.symbol(i)
        if kind == 2 and size:
            functions[va] = (symbol, size)
    relas = list(img.relas(".rela.text"))
    helpers = {}
    for key, row in roots.items():
        addr = one((a for a, (n, _) in functions.items() if n == row["symbol"]), key)
        length = functions[addr][1]
        linked = read(img, addr, length)
        row.update(linked_hex=linked.hex(), address=addr, metadata=metadata(img, addr, length))
        row["personality"] = personality(img, addr)
        check(functions[row["personality"]["function"]][0] == "rust_eh_personality", "Rust CIE")
        check(compare(bytes.fromhex(row["object_hex"]), linked, row["relocations"])
              ["relocation_qualified"], "link changed code outside relocations")
        reloc = {a - addr: i & 0xffffffff for a, i, _ in relas if addr <= a < addr + length}
        check(reloc == {f["offset"]: f["type"] for f in row["relocations"]}, "ELF relocs")
        for field in row["relocations"]:
            role = field["role"]
            if role not in DIRECT:
                continue
            dest = rel32(linked, addr, field["offset"])
            symbol, n = functions[dest]
            check(all(tag in symbol for tag in DIRECT[role]), "linked " + role)
            masks = [dict(offset=a - dest, type=i & 0xffffffff, addend=d)
                     for a, i, d in relas if dest <= a < dest + n]
            item = dict(symbol=symbol, address=dest, body=read(img, dest, n).hex(), relocations=masks)
            if role == "raw":
                item["metadata"] = metadata(img, dest, n)
                item["native"] = {img.symbol(i >> 32)[0]: a - dest for a, i, _ in relas
                                  if dest <= a < dest + n and img.symbol(i >> 32)[0] in SLOTS}
                table = rel32(bytes.fromhex(item["body"]), dest, 0x21)
                item["branches"] = [table + x - dest for x in struct.unpack(
                    "<4i", img.read(".rodata", table, 16))]
            if role in helpers:
                old = helpers[role]
                check(compare(bytes.fromhex(old["body"]), bytes.fromhex(item["body"]), masks)
                      ["relocation_qualified"], "distinct implementations for " + role)
                continue
            helpers[role] = item
    check(set(helpers) == set(DIRECT), "missing helper")
    return dict(roots=roots, literals=literals, helpers=helpers)

def static_slots(img, roots):
    """Map compiler symbols to disjoint registry witnesses, ELF RELATIVEs or imports."""
    got = img.sections[".got"]
    in_got = lambda a: got["address"] <= a < got["address"] + got["size"]
    names = {field["symbol"] for root in roots.values() for field in root["relocations"]
             if field["type"] == 9} | set(SLOTS) | {BULK, "rust_eh_personality"}
    names.remove("memcpy")
    candidates = {n: [] for n in names}
    for w in load_registry(ROOT)["windows"]:
        if w["target"] == "node115" and w["component"] == "foundation":
            n = w["label"].split()[-1]
            if n in names:
                candidates[n].append(w)
    slots, witnesses = {}, {}
    for name, records in sorted(candidates.items()):
        row = one(records, name)
        start, end = row["start"], row["end"]
        check(img.frames[start]["end"] == end and sha(read(img, start, end - start))
              == row["target_body_sha256"], "disjoint registry identity " + name)
        if name not in (BULK, "rust_eh_personality"):
            slots[name] = one((a for a, value in img.got.items()
                               if in_got(a) and value == start), "GOT " + name)
        witnesses[name] = dict(start=start, end=end, sha256=row["target_body_sha256"])
    slots["memcpy"] = one((a for a, i, d in img.relas(".rela.dyn")
                          if i & 0xffffffff == 6 and d == 0 and in_got(a)
                          and img.symbol(i >> 32, True)[0] == "memcpy"), "GLOB_DAT memcpy")
    addr, plt = area(img, ".plt")
    slots["_Unwind_Resume"] = one((addr + m.start() for m in re.finditer(rb"\xff\x25", plt)
                                    if img.imports.get(rel32(plt, addr, m.start() + 2))
                                    == "_Unwind_Resume"), "PLT resume")
    return slots, witnesses


def locate_data(img, literals):
    addr, data = area(img, ".rodata")
    matches = {k: [addr + p.start() for p in re.finditer(
        re.escape(bytes.fromhex(literals[k]["hex"])), data)] for k in ("format", "null_db")}
    # Use the compiler's consecutive input sections and alignment. The
    # identical 30-byte null diagnostic alone is ambiguous in this binary.
    access = literals["read_write"]
    zeros = bytes.fromhex(access["hex"])
    aligned = {}
    for candidate in matches["null_db"]:
        align = access["alignment"]
        adjacent = (candidate + len(NULL) + align - 1) & -align
        if img.read(".rodata", adjacent, len(zeros)) == zeros:
            aligned[candidate] = adjacent
    null = one(aligned, "null DB literal followed by aligned ReadWrite value")
    return dict(format=one(matches["format"], "directory diagnostic"),
                null_db=null, read_write=aligned[null]), matches


def helper_candidates(img, helpers):
    groups = {}
    matches = {name: [] for name in helpers}
    for name, h in helpers.items():
        src = bytes.fromhex(h["body"])
        groups.setdefault(len(src), []).append((name, src, h["relocations"]))
    for a, f in img.frames.items():
        size = f["end"] - a
        for name, src, mask in groups.get(size, ()):
            if compare(src, read(img, a, size), mask)["relocation_qualified"]:
                matches[name].append(a)
    return {k: sorted(v) for k, v in matches.items()}


def find_calls(img, values):
    base, data = area(img, ".text")
    refs = {v: [] for v in values}
    for m in re.finditer(rb"[\xe8\xe9]", data):
        offset = m.start()
        if offset + 5 > len(data):
            continue
        site = base + offset
        dest = rel32(data, base, offset + 1)
        if dest in refs and not any(site < a + z and site + 5 > a for a, z in OPEN.values()):
            refs[dest].append(site)
    return refs


def call(img, va, indirect=False):
    prefix = b"\xff\x15" if indirect else b"\xe8"
    raw = read(img, va, len(prefix) + 4)
    check(raw.startswith(prefix), f"call opcode at {va:#x}")
    return rel32(raw, va, len(prefix))


def trace_direct(img, helpers):
    candidates = helper_candidates(img, helpers)
    refs = find_calls(img, {a for values in candidates.values() for a in values}
                      | {a for a, _ in OPEN.values()})
    values = {k: one(candidates[k], k) for k in ("path_owned", "path_borrowed", "raw", "map_from")}
    # Infer the otherwise isolated cleanup specializations on the image with
    # *both* callers erased. Check their outbound edges as a separate condition.
    unreferenced = {}
    pointers = set(img.got.values())
    for key in ("drop_options_vec", "drop_descriptors", "map_drop"):
        unreferenced[key] = [a for a in candidates[key] if not refs[a] and a not in pointers]
        values[key] = one(unreferenced[key], key + " isolated cleanup")

    def callees(key):
        start = values[key]
        return [call(img, start + field["offset"] - 1) for field in helpers[key]["relocations"]
                if field["type"] == 4]

    vec, cf, btree = (callees(k) for k in ("drop_options_vec", "drop_descriptors", "map_drop"))
    values["drop_options"] = one(set(vec) & set(cf) & set(candidates["drop_options"]),
                                 "shared 32-byte options destructor")
    check(vec.count(values["drop_options"]) == 2, "both options cleanup paths")
    values["dying_next"] = one(set(btree), "BTreeMap common iterator")
    check(len(btree) == 2 and img.frames[btree[0]]["end"] - btree[0] ==
          len(bytes.fromhex(helpers["dying_next"]["body"])), "iterator length and two edges")

    # The retained local io::Error destructor is cloned across codegen units.
    # Require the nearest two independent references on *each* side to agree.
    lo, hi = OPEN["read_only"][0], sum(OPEN["read_write"])
    io = sorted((site, a) for a in candidates["drop_io"] for site in refs[a])
    around = [pair for pair in io if pair[0] < lo][-2:] + [pair for pair in io if pair[0] >= hi][:2]
    check(len(around) == 4 and around[1][0] < lo < hi <= around[2][0], "io::Error brackets")
    values["drop_io"] = one({call(img, site) for site, _ in around}, "io::Error references")

    # The target collector inlines Chain::fold. Derive it from the 32-byte
    # element destructor and a separate Vec drop reached on allocation unwind.
    starts = sorted(img.frames)
    calls = refs[values["drop_options"]]
    by_caller = Counter(starts[bisect_right(starts, site) - 1] for site in calls)
    fold_candidates = []
    for addr, count in by_caller.items():
        if count != 2:
            continue
        n = img.frames[addr]["end"] - addr
        code = read(img, addr, n)
        if (sum(any(addr <= x < addr + n for x in refs[y]) for y in candidates["drop_options_vec"]) == 1
                and code.count(b"\xf0\x49\xff") == 3
                and b"\xb9\x08\0\0\0\x41\xb8\x20\0\0\0" in code):
            fold_candidates.append(addr)
    values["collect"] = one(fold_candidates, "Vec<OptionsMustOutliveDB> from_iter")
    check(set(values) == set(DIRECT), "missing direct binding")
    incoming = {key: refs[va] for key, (va, _) in OPEN.items()}
    return values, dict(candidates=candidates, isolated=unreferenced, io_neighbors=[list(x) for x in around],
                        map_drop_edges=btree, vector_drop_edges=vec, descriptor_edges=cf,
                        collect_candidates=fold_candidates, incoming=incoming)


def place(roots, bindings):
    """No image, target hashes, or original field bytes are parameters here."""
    result, relocations = {}, {}
    for key, row in roots.items():
        start, length = OPEN[key]
        out = bytearray.fromhex(row["object_hex"])
        check(len(out) == length, "wrong input size")
        relocations[key] = []
        for r in row["relocations"]:
            offset, role = r["offset"], r["role"]
            value = bindings[role] + r["addend"] - (start + offset)
            struct.pack_into("<i", out, offset, value)
            relocations[key].append(dict(offset=offset, role=role, operand=bindings[role]
                                         + r["addend"] + 4, displacement=value))
        result[key] = bytes(out)
    return result, relocations


def predict(img, build):
    # Remove both complete windows together. Disjoint witnesses cannot depend
    # on either candidate's original fields, even indirectly through each other.
    original = img.data
    wiped = bytearray(original)
    text = img.sections[".text"]
    for va, n in OPEN.values():
        pos = text["offset"] + va - text["address"]
        wiped[pos:pos + n] = bytes(n)
    img.data = bytes(wiped)
    del wiped
    try:
        check(all(read(img, a, n) == bytes(n) for a, n in OPEN.values()), "erasure failed")
        slots, witnesses = static_slots(img, build["roots"])
        data, literals = locate_data(img, build["literals"])
        direct, trace = trace_direct(img, build["helpers"])
        bindings = {**slots, **data, **direct}
        placed, fields = place(build["roots"], bindings)
        return placed, dict(bindings=bindings, witnesses=witnesses, data_candidates=literals,
                            direct_evidence=trace, predicted_fields=fields)
    finally:
        img.data = original

def opcode(img, addr, expected):
    data = bytes.fromhex(expected)
    check(read(img, addr, len(data)) == data, f"unexpected opcode at {addr:#x}")


def address(img, va, prefix):
    opcode(img, va, prefix)
    n = len(bytes.fromhex(prefix))
    return rel32(read(img, va, n + 4), va, n)


def native_path(img, build, proof):
    slots = proof["bindings"]
    fn = {k: v["start"] for k, v in proof["witnesses"].items()}
    raw = build["helpers"]["raw"]
    addr = slots["raw"]
    compiled = bytes.fromhex(raw["body"])
    code = read(img, addr, len(compiled))
    result = compare(compiled, code, raw["relocations"])
    check(result["relocation_qualified"] and metadata(img, addr, len(compiled))
          == raw["metadata"], "open_raw comparison")
    opcode(img, addr + 0x1B, "0fb601")
    jump = address(img, addr + 0x1E, "488d3d")
    opcode(img, addr + 0x25, "486304874801f8ffe0")
    branches = [jump + n - addr for n in struct.unpack("<4i", img.read(".rodata", jump, 16))]
    check(branches == raw["branches"] == [46, 340, 101, 222], "access switch")
    order = ["rocksdb_open", "rocksdb_open_for_read_only", "rocksdb_open_as_secondary",
             "rocksdb_open_with_ttl"]
    arms = []
    for tag, name in enumerate(order):
        site = addr + raw["native"][name] - 2
        slot = call(img, site, True)
        check(slot == slots[name] and img.got[slot] == fn[name], "native entry " + name)
        arms.append(dict(tag=tag, arm=addr + branches[tag], call=site, slot=slot,
                         name=name, function=fn[name]))
    opcode(img, addr + 0x3C, "4889f74889d64889c2")
    opcode(img, addr + 0x154, "0fb64101")
    opcode(img, addr + 0x16C, "89c2")
    # Both empty descriptor vectors and empty [begin,end) ranges. No explicit
    # CF name or handle array is passed to the native call.
    for vec, endpoints, delta in ((0x2A0DB69, 0x2A0DBEE, 0), (0x2A0E132, 0x2A0E1B9, 8)):
        for i, val in enumerate((0, 8, 0)):
            op = read(img, vec + i * 12, 12)
            check(op[:4] == b"\x48\xc7\x84\x24"
                  and struct.unpack_from("<II", op, 4) == (0xA8 + 8 * i + delta, val), "empty descriptor Vec")
        for i in range(2):
            op = read(img, endpoints + i * 12, 12)
            check(op[:4] == b"\x48\xc7\x84\x24"
                  and struct.unpack_from("<II", op, 4) == (0xE0 + 8 * i + delta, 8), "empty descriptor iteration")
    opcode(img, 0x2A0DB5A, "888c24f1000000c68424f000000001")
    opcode(img, 0x2A0DD43, "498b7520488d7c2448488d8c24f00000004c89e2")
    opcode(img, 0x2A0E313, "498b742420")
    ptr = address(img, 0x2A0E318, "488d0d")
    check(ptr == slots["read_write"] and img.read(".rodata", ptr, 24) == bytes(24),
          "AccessType::ReadWrite")
    check(call(img, 0x2A0DD57) == call(img, 0x2A0E327) == addr, "shared open_raw")
    # Trace the native options setter and tail jump, including the two constants
    # read through RIP-relative operands in the registered bulk-load routine.
    opcode(img, fn[SLOTS[1]], "f30f1efa4084f60f9507c3")
    opcode(img, fn[SLOTS[2]], "f30f1efa")
    bulk = address(img, fn[SLOTS[2]] + 4, "e9")
    check(bulk == fn[BULK], "Options::PrepareForBulkLoad")
    constants = {}
    for pc, expected in ((bulk + 4, (2, 1 << 30)), (bulk + 0x2D, (6, 1))):
        data = address(img, pc, "488b15")
        check(struct.unpack("<II", img.read(".rodata", data, 8)) == expected, "bulk constants")
        constants[hex(data)] = list(expected)
    return dict(raw=addr, raw_comparison=result, jump_table=jump, modes=arms,
                bulk_load=bulk, constants=constants)


def callers(img, proof):
    slots = proof["bindings"]
    calls = proof["direct_evidence"]["incoming"]
    check(calls == {"read_only": [0x2AE290F], "read_write": [0x2AD9269, 0x2CADEFC]},
          "unexplained or missing direct xref")
    check(not {a for a, _ in OPEN.values()}.intersection(img.got.values()), "RELATIVE xref")
    fmt = one((v for k, v in slots.items() if k.endswith("format_inner")), "format_inner")
    rows = []
    for key, begin, end, site, opts, tag, disp, lit, render in (
        ("read_write", 0x2AD7140, 0x2ADCE3A, 0x2AD9269, 0x2AD9155, 0x2AD91CF,
         0x2AD9210, 0x2AD921F, 0x2AD9231),
        ("read_write", 0x2CAD9B0, 0x2CB1DFF, 0x2CADEFC, 0x2CADDF0, 0x2CADE72,
         0x2CADEB0, 0x2CADEBC, 0x2CADECB),
        ("read_only", 0x2AE27C0, 0x2AE3CBF, 0x2AE290F, 0x2AE28AE, 0x2AE2850,
         0x2AE2881, 0x2AE288D, 0x2AE28A1),
    ):
        check(img.frames[begin]["end"] == end and begin <= site < end, "caller extent")
        check(call(img, site) == OPEN[key][0] and call(img, opts, True) == slots[SLOTS[0]],
              "DB open / options constructor")
        opcode(img, tag, {0x2AD91CF: "c644245002", 0x2CADE72: "c684247001000002",
                          0x2AE2850: "c644241002"}[tag])
        display = img.got[address(img, disp, "488b05")]
        opcode(img, display, "4889f00fb60f85c9741a83f901752a")
        name_ptr = address(img, display + 0x39, "488d35")
        check(img.read(".rodata", name_ptr, 8) == b"EvmState", "selector 2")
        opcode(img, display + 0x40, "ba08000000")
        template = address(img, lit, "488d35")
        check(img.read(".rodata", template, 5) == b"\xc0\x01/\xc0\x00"
              and call(img, render, True) == fmt, "path format")
        rows.append(dict(key=key, start=begin, end=end, site=site, constructor=opts,
                         display=display, path_name=name_ptr, template=template, format=render))
    for create, prepare in ((0x2AD918A, 0x2AD9197), (0x2CADE29, 0x2CADE37)):
        opcode(img, create - 8, "4889c7be01000000")
        check(call(img, create, True) == slots[SLOTS[1]] and call(img, prepare, True)
              == slots[SLOTS[2]], "create_if_missing then prepare_for_bulk_load")
    # Borrow formatted String from the two receiving states. For read-only,
    # transfer the complete 24-byte owned String and pass error_if_WAL = true.
    for pc, seq in (
        (0x2AD9164, "48898328060000"), (0x2AD9190, "488bbb28060000"),
        (0x2AD91B8, "4c8db330060000"), (0x2AD9237, "4c8da308060000"),
        (0x2AD925B, "488dbc24500300004c89e64c89f2"),
        (0x2CADDFF, "49898424c0030000"), (0x2CADE2F, "498bbc24c0030000"),
        (0x2CADE5A, "4d8db424c8030000"), (0x2CADED1, "498d9c24a0030000"),
        (0x2CADEF1, "488d7c24404889de4c89f2"),
        (0x2AE2894, "488dbc24d8010000"), (0x2AE28BD, "4889442430"),
        (0x2AE28DC, "488b8424e80100004889442460f30f6f8424d8010000660f7f442450"),
        (0x2AE28F8, "488dbc24e0000000488d742410488d542450b901000000"),
    ):
        opcode(img, pc, seq)
    return rows

def different(data, index):
    work = bytearray(data)
    work[index] ^= 1
    return bytes(work)


def controls(entry, original, placed, meta):
    masks = entry["relocations"]
    rebuilt = bytes.fromhex(entry["object_hex"])
    # These mutations must be invisible to the masked comparator and caught
    # by full post-placement comparison, one independent mutation per field.
    for field in masks:
        mutant = different(original, field["offset"])
        check(compare(rebuilt, mutant, masks)["relocation_qualified"]
              and not compare(placed, mutant, [])["raw_equal"], "undetected field mutation")
    check(not compare(rebuilt, different(original, 0), masks)["relocation_qualified"],
          "opcode mutation")
    for shift in (-1, 1):
        other = original[shift:] + original[:shift]
        check(not compare(rebuilt, other, masks)["relocation_qualified"], "shift")
    try:
        compare(rebuilt, original[:-1], masks)
    except ValueError:
        pass
    else:
        raise ValueError("truncated comparison accepted")
    for key in ("cfi", "lsda"):
        mutated = {**meta, key: different(bytes.fromhex(meta[key]), 0).hex()}
        check(mutated != entry["metadata"], key + " mutation")
    return dict(operand_flips=len(masks), opcode=1, shifts=2, truncation=1, cfi=1, lsda=1)


def evaluate(build):
    img = Image(NODE, True)
    placed, proof = predict(img, build)
    ownership = callers(img, proof)
    native = native_path(img, build, proof)
    records, windows, output = {}, [], bytearray()
    base = "research/work-items/RE-009-i3910-receipt-open/"
    for key, (va, n) in OPEN.items():
        root = build["roots"][key]
        original, candidate = read(img, va, n), placed[key]
        meta = metadata(img, va, n)
        check(meta == root["metadata"], key + " CFI / LSDA mismatch")
        check((len(meta["cfi"]), len(meta["lsda"])) == (126, 256), key + " unwind size")
        owner = personality(img, va)
        check(owner["function"] == proof["witnesses"]["rust_eh_personality"]["start"],
              "target CIE personality")
        masks = root["relocations"]
        check(len(masks) == (40 if key == "read_only" else 39), "relocation count")
        linked = bytes.fromhex(root["linked_hex"])
        obj = bytes.fromhex(root["object_hex"])
        raw, link, done = compare(obj, original, masks), compare(linked, original, masks), compare(
            candidate, original, [])
        check(raw["relocation_qualified"] and link["relocation_qualified"] and done["raw_equal"],
              key + " mismatch")
        negative = controls(root, original, candidate, meta)
        # A misplaced mode pointer or path specialization must fail even if
        # the rest of the function and every other field were reconstructed.
        role = "path_owned" if key == "read_only" else "path_borrowed"
        opposite = "path_borrowed" if key == "read_only" else "path_owned"
        bad = dict(proof["bindings"])
        bad[role] = bad[opposite]
        swapped = place({key: root}, bad)[0][key]
        check(not compare(swapped, original, [])["raw_equal"], "path type control")
        negative.update(path_type=1)
        records[key] = dict(frame=img.frames[va], target_sha256=sha(original), metadata=meta,
                            personality=owner,
                            object_comparison=raw, linked_comparison=link, placed_comparison=done,
                            controls=negative, source_offset=len(output))
        label = ("DB::open_for_read_only::<String> with the default column family"
                 if key == "read_only" else "DB::open::<&String> with the default column family")
        windows.append(dict(
            id=f"node115-storage-receipt-open-{va:x}", component="storage",
            dependency="vendored-crates", target="node115", start=va, end=va+n,
            label="rocksdb 0.21.0 " + label,
            source_kind="Rust 1.95.0 rocksdb monomorphization with independent operand placement",
            boundary_basis="Whole #115 FDE and STT_FUNC, matching CFI and LSDA, no residual masks",
            target_body_sha256=sha(original), evidence=base + "records.json",
            source=dict(path=base + "placed.hex", encoding="hex", offset=len(output),
                        length=n, body_sha256=sha(candidate))))
        output.extend(candidate)
        print(f"{key} {va:#x}..{va+n:#x} object {raw['raw_equal_bytes']}/{n}, "
              f"linked {link['raw_equal_bytes']}/{n}, outside {len(masks)} fields "
              f"{raw['equal_non_relocation_bytes']}/{raw['non_relocation_bytes']}, "
              f"placed {done['raw_equal_bytes']}/{n}, CFI 63/63, LSDA 128/128")
        print("  rejected controls", negative)
    print("EvmState callers", [hex(r["site"]) for r in ownership])
    for arm in native["modes"]:
        print(f"access {arm['tag']} at {arm['arm']:#x} via {arm['slot']:#x} "
              f"to {arm['name']} {arm['function']:#x}")
    result = dict(digest=DIGEST, placement=proof, callers=ownership, native=native, records=records)
    shard = dict(schema_version=1, windows=windows)
    return result, shard, output.hex() + "\n"


def render(x):
    return json.dumps(x, indent=2, sort_keys=True) + "\n"


def main():
    parser = argparse.ArgumentParser(allow_abbrev=False, description=__doc__)
    parser.add_argument("--build", type=Path, help="Inspect a fresh build.sh output")
    parser.add_argument("--write", action="store_true", help="Regenerate review evidence")
    args = parser.parse_args()
    check(not args.write or args.build is not None, "generation requires a fresh Rust build")
    print("Linux x86-64 node #115", DIGEST)
    saved = HERE / "compiler.json"
    build = extract(args.build) if args.build else json.loads(saved.read_text())
    result, shard, body = evaluate(build)
    for path, data in ((saved, render(build)), (HERE / "records.json", render(result)),
                       (HERE / "placed.hex", body), (SHARD, render(shard))):
        if args.write:
            path.parent.mkdir(exist_ok=True, parents=True)
            path.write_text(data)
        else:
            check(path.read_text() == data, "stale or corrupt evidence " + path.name)
    print("PASS", "generated" if args.write else "checked", "all records and both source windows")


if __name__ == "__main__":
    main()

