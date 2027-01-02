"""Rebuild Rust allocation calls with independently resolved symbols for node #115."""
import argparse
from collections import defaultdict
from hashlib import sha256
import json
from pathlib import Path
import re
import runpy
import struct
import subprocess
import tempfile

HERE = Path(__file__).resolve().parent
COLL = HERE.parent / "RE-002-node115-collections-monomorph-census"
NATIVE = HERE.parent / "RE-002-node115-native-libs-wave3-tls-census"
CENSUS = runpy.run_path(str(COLL / "census.py"))
TARGET = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
RESERVE = "_ZN5alloc7raw_vec20RawVecInner$LT$A$GT$7reserve21do_reserve_and_handle17h2a920b82417006b9E"
UNWIND = "_Unwind_Resume"
JEMALLOC = {"do_rallocx", "_rjem_malloc", "_rjem_mallocx", "_rjem_realloc", "_rjem_sdallocx"}
IMPORTS = {"memcmp", "memcpy", "memmove"}


def require(condition, message):
    if not condition:
        raise ValueError(message)


def digest(data):
    return sha256(data).hexdigest()


def names_by_function(obj, wanted):
    """Pair the collection census's exact ELF fields with their object symbol names."""
    shoff, = struct.unpack_from("<Q", obj, 40)
    size, count, names = struct.unpack_from("<HHH", obj, 58)
    hdr = struct.Struct("<IIQQQQIIQQ")
    zero = hdr.unpack_from(obj, shoff)
    headers = [hdr.unpack_from(obj, shoff + i * size) for i in range(count or zero[5])]
    if names == 0xffff:
        names = zero[6]

    def string(table, offset):
        pos = headers[table][4] + offset
        name = obj[pos:obj.index(0, pos)].decode()
        return re.sub(r"\.llvm\.\d+$", "", name).removeprefix(".text.").removeprefix("unlikely.")

    result = {}
    for sec in headers:
        if sec[1] != 4:  # SHT_RELA
            continue
        function = string(names, headers[sec[7]][0])
        if function not in wanted:
            continue
        table = headers[sec[6]]
        fields = []
        for at in range(sec[4], sec[4] + sec[5], 24):
            offset, info, addend = struct.unpack_from("<QQq", obj, at)
            index, = struct.unpack_from("<I", obj, table[4] + 24 * (info >> 32))
            fields.append((offset, info & 0xffffffff, addend, string(table[6], index)))
        result[function] = sorted(fields)
    return result


def compile_inputs(deps, rows):
    wanted = {row["source_symbol"] for row in rows}
    result = {}
    for path in sorted(deps.glob("*hl_w12_coll*.rcgu.o")):
        obj = path.read_bytes()
        if not obj.startswith(b"\x7fELF") or b"alloc" not in obj:
            continue
        names = names_by_function(obj, wanted)
        if not names:
            continue
        for aliases, raw, rels in CENSUS["object_functions_xindex"](obj):
            for alias in aliases:
                sym = re.sub(r"\.llvm\.\d+$", "", alias)
                if sym in names:
                    fields = names[sym]
                    require([f[:3] for f in fields] == sorted(rels), "source relocation shape")
                    result[sym] = raw, fields
    for row in rows:
        raw, fields = result[row["source_symbol"]]
        require(digest(raw) == row["source_body_sha256"] and len(raw) == row["bytes"],
                "recompiled template mismatch")
        expected = [(r["offset"], r["type"], r["addend"]) for r in row["relocations"]]
        require([f[:3] for f in fields] == expected, "relocation differs from original census")
    return result


def rallocx_wrapper(deps, cc):
    # The 11-byte wrapper lies below the earlier C census's 16-byte cutoff.
    path, = sorted(deps.parent.glob("build/tikv-jemalloc-sys-*/out/build"))
    with tempfile.TemporaryDirectory() as tmp:
        obj = Path(tmp) / "jemalloc.o"
        subprocess.run([cc, "-std=gnu11", "-fvisibility=hidden", "-O3", "-funroll-loops",
                        "-ffunction-sections", "-fdata-sections", "-fPIC", "-m64", "-march=x86-64",
                        "-fcf-protection=branch", "-D_GNU_SOURCE", "-D_REENTRANT", "-DPIC",
                        "-Iinclude", "-c", "src/jemalloc.c", "-o", obj], cwd=path, check=True)
        dump = subprocess.check_output(["objdump", "-r", "-j", ".text._rjem_rallocx", obj], text=True)
        require(re.search(r"^0*7\s+R_X86_64_PC32\s+\.text\.do_rallocx-0x0*4\s*$", dump, re.M),
                "rallocx callee")
        raw, rels = next((code, fields) for symbols, code, fields in
                         CENSUS["object_functions_xindex"](obj.read_bytes())
                         if "_rjem_rallocx" in symbols)
        require(len(raw) == 11 and rels == [(7, 2, -4)], "rallocx section shape")
        return raw


def index_node(node, wrapper):
    sections = {s["name"]: s for s in CENSUS["sections"](node)}

    def section(name):
        row = sections[name]
        return node[row["offset"]:row["offset"] + row["size"]]

    text = section(".text")
    base = sections[".text"]["address"]
    _, frames, _ = CENSUS["fde_extents"](node)
    extents = {x["start"]: x["end"] for x in frames if x["section"] == ".text"}

    def body(row):
        start, end = row["start"], row["end"]
        require(extents[start] == end, "target FDE")
        raw = text[start - base:end - base]
        require(digest(raw) == row["target_body_sha256"], "target SHA-256")
        return raw

    candidates = json.loads((NATIVE / "census.json").read_bytes())["records"]
    blobs = (NATIVE / "bodies.bin").read_bytes()
    helpers = {}
    for symbol in sorted(JEMALLOC):
        row, = (r for r in candidates if r["symbol"] == symbol)
        raw = body(row)
        offset = row["source_offset"]
        original = blobs[offset:offset + len(raw)]
        require(digest(original) == row["source_body_sha256"] and row["copy_count"] == 1,
                "native attribution")
        require(CENSUS["compare"](original, raw, row["relocations"])["relocation_qualified"],
                "native helper mismatch")
        helpers[symbol] = row["start"]
    # Resolve the jump at every candidate VA, then require one whole-FDE hit.
    wrapper_va, = (start for start, end in extents.items() if end - start == len(wrapper)
                   and wrapper[:7] + struct.pack("<i", helpers["do_rallocx"] - end)
                   == text[start - base:end - base])
    helpers["_rjem_rallocx"] = wrapper_va
    strings, symbols = section(".dynstr"), section(".dynsym")

    def symbol(info):
        offset, = struct.unpack_from("<I", symbols, 24 * (info >> 32))
        return strings[offset:strings.index(0, offset)].decode()

    got = sections[".got"]
    slots = defaultdict(list)
    for slot, info, addend in struct.iter_unpack("<QQq", section(".rela.dyn")):
        if not got["address"] <= slot < got["address"] + got["size"]:
            continue
        if info == 8:
            slots[addend].append(slot)
        elif info & 0xffffffff == 6 and addend == 0:
            slots[symbol(info)].append(slot)
    fixed = {}
    for name in sorted((helpers.keys() - {"do_rallocx"}) | IMPORTS):
        fixed[name], = slots[helpers.get(name, name)]
    resume, = (slot for slot, info, addend in struct.iter_unpack("<QQq", section(".rela.plt"))
               if info & 0xffffffff == 7 and addend == 0 and symbol(info) == UNWIND)
    plt = section(".plt")
    plt_base = sections[".plt"]["address"]
    fixed[UNWIND], = (plt_base + i for i in range(0, len(plt), 16)
                      if plt[i:i + 2] == b"\xff\x25" and
                      plt_base + i + 6 + struct.unpack_from("<i", plt, i + 2)[0] == resume)
    return body, fixed, helpers


def reserve_anchors(rows, templates, body):
    """Use only Vec specializations with extra, unresolved drop code as callers."""
    anchors = []
    helpers = {r["start"]: r for r in rows if r["source_symbol"] == RESERVE}
    for row in rows:
        name = row["source_symbol"]
        if row["family"] != "vec" or "from_iter" not in name:
            continue
        source, fields = templates[name]
        if not any("drop" in sym for _, _, _, sym in fields):
            continue
        raw = body(row)
        require(CENSUS["compare"](source, raw, row["relocations"])["relocation_qualified"],
                "held-out caller mismatch")
        pos, = (off for off, kind, add, sym in fields if (kind, add, sym) == (4, -4, RESERVE))
        require(raw[pos - 1] == 0xe8, "reserve witness is not a direct call")
        field = row["start"] + pos
        target = field + 4 + struct.unpack_from("<i", raw, pos)[0]
        helper = helpers[target]
        require(CENSUS["compare"](templates[RESERVE][0], body(helper), helper["relocations"])
                ["relocation_qualified"], "unverified reserve helper")
        anchors.append(dict(caller=row["start"], field=field, destination=target))
    return anchors


def place(source, fields, start, bindings):
    linked = bytearray(source)
    for pos, kind, addend, symbol in fields:
        expected_kind = 4 if symbol in (RESERVE, UNWIND) else 9
        require(kind == expected_kind and addend == -4 and source[pos:pos + 4] == bytes(4),
                "source relocation contract")
        struct.pack_into("<i", linked, pos, bindings[symbol] + addend - (start + pos))
    return bytes(linked)


def generate(deps, cc):
    node = (CENSUS["ROOT"] / CENSUS["TARGET"]).read_bytes()
    require(digest(node) == TARGET, "node #115 SHA-256")
    census = (COLL / "census.json").read_bytes()
    rows = [r for r in json.loads(census)["windows"] if r["dependency"] == "rust-alloc"
            and r["relocations"] and (r["family"] == "vec" or r["source_symbol"] == RESERVE
                                      or {f["type"] for f in r["relocations"]} == {9}
                                      and r["family"] in ("btree", "raw_vec"))]
    templates = compile_inputs(deps, rows)
    wrapper = rallocx_wrapper(deps, cc)
    body, fixed, helpers = index_node(node, wrapper)
    anchors = reserve_anchors(rows, templates, body)
    archive = bytearray()
    records, deferred, selected = [], [], {}
    for row in rows:
        symbol, start = row["source_symbol"], row["start"]
        raw, fields = templates[symbol]
        refs = {f[3] for f in fields}
        if not refs <= fixed.keys() | {RESERVE}:
            continue
        bindings = fixed.copy()
        if RESERVE in refs:
            nearby = [a for a in anchors if abs(a["caller"] - start) <= 4096]
            targets = {a["destination"] for a in nearby}
            if len(nearby) < 2 or len(targets) != 1:
                deferred.append(row["id"])
                continue
            bindings[RESERVE], = targets
        linked = place(raw, fields, start, bindings)
        native = body(row)
        require(linked == native, f"raw mismatch at {start:#x}")
        equal = sum(a == b for a, b in zip(raw, native))
        require(equal == row["raw_equal_bytes"], "unlinked comparison changed")
        if RESERVE in refs:
            control_symbol = RESERVE
            other = next(a["destination"] for a in anchors if a["destination"] != bindings[RESERVE])
        else:
            control_symbol = fields[0][3]
            other = fixed["memcpy"] if control_symbol == "memcmp" else fixed["memcmp"]
        wrong = place(raw, fields, start, {**bindings, control_symbol: other})
        require(wrong != native, "wrong placement passed")
        selected[symbol] = dict(sha256=digest(raw), fields=fields)
        record = dict(id=row["id"], offset=len(archive), length=len(raw), sha256=digest(linked),
                      source_symbol=symbol, before_raw_equal_bytes=equal,
                      wrong_binding_mismatches=sum(a != b for a, b in zip(wrong, native)))
        if RESERVE in refs:
            record.update(reserve=bindings[RESERVE], independent_callers=len(nearby))
        records.append(record)
        archive.extend(linked)
    measured = {row["id"] for row in records}
    starts = {row["start"] for row in rows if row["id"] in measured}
    require(len(starts) == len(records) == 296, "selected allocation cohort changed")
    require(len(anchors) == 220 and starts.isdisjoint(a["caller"] for a in anchors),
            "reserve witnesses cannot be measured")
    require(deferred == ["node115-coll-w12-2ee6f90"], "uncorroborated reserve call")
    result = dict(target_sha256=TARGET, census_sha256=digest(census), bytes=len(archive),
                  linked_sha256=digest(archive), raw_equal_before=sum(r["before_raw_equal_bytes"] for r in records),
                  allocator_helpers=helpers, rallocx_object_sha256=digest(wrapper), fixed_bindings=fixed,
                  reserve_witnesses=anchors, deferred_reserve=deferred, source_templates=selected, records=records)
    return {"linked-code.bin": bytes(archive),
            "linked-comparison.json": (json.dumps(result, indent=2) + "\n").encode()}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--deps", type=Path, help="reuse saved objects from a matching harness build")
    parser.add_argument("--cc", default="gcc", help="GCC for the independent jemalloc wrapper")
    parser.add_argument("--output-dir", type=Path, help="write results instead of verifying")
    args = parser.parse_args()
    with tempfile.TemporaryDirectory() as tmp:
        deps = args.deps or CENSUS["rebuild_harness"](Path(tmp))
        result = generate(deps.resolve(), args.cc)
    for name, raw in result.items():
        if args.output_dir:
            (args.output_dir / name).write_bytes(raw)
        else:
            require((HERE / name).read_bytes() == raw, f"{name} differs")
        print(digest(raw), name)


if __name__ == "__main__":
    main()
