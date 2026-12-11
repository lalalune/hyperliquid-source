"""Place source sort FDEs from imports and separate, uncredited quicksort witnesses."""
import argparse
from collections import defaultdict
from hashlib import sha256
import json
from pathlib import Path
import re
import runpy
import struct
import tempfile

HERE = Path(__file__).resolve().parent
COLL = HERE.parent / "RE-002-node115-collections-monomorph-census"
STD = HERE.parent / "RE-002-node115-std-census"
CENSUS = runpy.run_path(str(COLL / "census.py"))
NODE = CENSUS["ROOT"] / CENSUS["TARGET"]
TARGET = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
PANIC = "_RNvNtNtNtNtCsgEmfK2I1SDS_4core5slice4sort6shared9smallsort22panic_on_ord_violation"
QUICK = "_ZN4core5slice4sort6stable9quicksort9quicksort17h"
DRIFT = "_ZN4core5slice4sort6stable5drift4sort17h"
SMALL = "_ZN4core5slice4sort6shared9smallsort"
UNWIND = "_Unwind_Resume"


def require(condition, message):
    if not condition:
        raise ValueError(message)


def digest(data):
    return sha256(data).hexdigest()


def symbol_name(name):
    return re.sub(r"\.llvm\.\d+$", "", name.removeprefix(".text."))


def named_relocations(obj):
    """Read the symbol indices omitted by the original byte-mask census."""
    shoff, = struct.unpack_from("<Q", obj, 40)
    size, count, names = struct.unpack_from("<HHH", obj, 58)
    header = struct.Struct("<IIQQQQIIQQ")
    zero = header.unpack_from(obj, shoff)
    headers = [header.unpack_from(obj, shoff + i * size) for i in range(count or zero[5])]
    if names == 0xffff:
        names = zero[6]

    def string(table, offset):
        start = headers[table][4] + offset
        return obj[start:obj.index(0, start)].decode()

    for section in headers:
        if section[1] != 4:  # SHT_RELA
            continue
        code = headers[section[7]]
        function = symbol_name(string(names, code[0]))
        if not function.startswith((QUICK, DRIFT, SMALL)):
            continue
        symtab = headers[section[6]]
        fields = []
        for at in range(section[4], section[4] + section[5], 24):
            offset, info, addend = struct.unpack_from("<QQq", obj, at)
            index = info >> 32
            name, = struct.unpack_from("<I", obj, symtab[4] + index * 24)
            symbol = symbol_name(string(symtab[6], name))
            fields.append((offset, info & 0xffffffff, addend, symbol))
        yield function, tuple(sorted(fields))


def source_templates(deps):
    """Retain all byte-identical candidates, including different generic callees."""
    by_hash = defaultdict(dict)
    for path in sorted(deps.glob("*hl_w12_coll*.rcgu.o")):
        obj = path.read_bytes()
        if not obj.startswith(b"\x7fELF") or b"_ZN4core5slice4sort" not in obj:
            continue
        named = dict(named_relocations(obj))
        for names, body, original in CENSUS["object_functions_xindex"](obj):
            for alias in names:
                symbol = symbol_name(alias)
                if symbol not in named:
                    continue
                fields = named[symbol]
                require([f[:3] for f in fields] == sorted(original), "source relocation mismatch")
                by_hash[digest(body)][symbol] = body, fields
    return by_hash


def index_node(image):
    sections = {s["name"]: s for s in CENSUS["sections"](image)}

    def section(name):
        entry = sections[name]
        return image[entry["offset"]:entry["offset"] + entry["size"]]

    text = section(".text")
    base = sections[".text"]["address"]
    _, frames, _ = CENSUS["fde_extents"](image)
    extents = {f["start"]: f["end"] for f in frames if f["section"] == ".text"}

    def body(row):
        start, end = row["start"], row["end"]
        require(extents[start] == end and base <= start < end <= base + len(text), "target FDE")
        raw = text[start - base:end - base]
        require(digest(raw) == row["target_body_sha256"], "target FDE digest")
        return raw

    strings, symbols = section(".dynstr"), section(".dynsym")

    def symbol(info):
        offset, = struct.unpack_from("<I", symbols, 24 * (info >> 32))
        return strings[offset:strings.index(0, offset)].decode()

    slots = defaultdict(list)
    got = sections[".got"]
    for slot, info, addend in struct.iter_unpack("<QQq", section(".rela.dyn")):
        if not got["address"] <= slot < got["address"] + got["size"]:
            continue
        if info & 0xffffffff == 6 and addend == 0:  # GLOB_DAT
            slots[symbol(info)].append(slot)
        elif info == 8:  # RELATIVE, STN_UNDEF
            slots[addend].append(slot)

    resume, = (slot for slot, info, addend in struct.iter_unpack("<QQq", section(".rela.plt"))
               if info & 0xffffffff == 7 and addend == 0 and symbol(info) == UNWIND)
    plt = section(".plt")
    plt_base = sections[".plt"]["address"]
    stub, = (plt_base + i for i in range(0, len(plt), 16)
             if plt[i:i + 2] == b"\xff\x25" and
             plt_base + i + 6 + struct.unpack_from("<i", plt, i + 2)[0] == resume)

    # The earlier sysroot census binds the panic helper independently of the sort callers.
    panic, = (r for r in json.loads((STD / "census.json").read_bytes())["records"]
              if r["symbol"] == PANIC)
    offset = panic["source_offset"]
    size = panic["end"] - panic["start"]
    source = (STD / "bodies.bin").read_bytes()[offset:offset + size]
    require(digest(source) == panic["source_body_sha256"], "panic source")
    require(CENSUS["compare"](source, body(panic), panic["relocations"])["relocation_qualified"],
            "panic reference body")
    require([va for va, end in extents.items() if end - va == size and
             CENSUS["compare"](source, text[va - base:end - base], panic["relocations"])
             ["relocation_qualified"]] == [panic["start"]], "ambiguous panic helper")

    def unique_slot(key):
        address, = slots[key]
        return address

    fixed = {"memcmp": unique_slot("memcmp"), "memcpy": unique_slot("memcpy"),
             PANIC: unique_slot(panic["start"]), UNWIND: stub}
    return body, unique_slot, fixed


def check_template(row, source, fields):
    require(len(source) == row["end"] - row["start"], "source extent")
    expected = [(r["offset"], r["type"], r["addend"]) for r in row["relocations"]]
    require([f[:3] for f in fields] == expected, "source fixup geometry")


def reverse_edges(rows, templates, body):
    """Only read quicksort operands here. These functions receive zero match credit."""
    result = {}
    for row in rows:
        if not row["source_symbol"].startswith(QUICK):
            continue
        raw = body(row)
        options = templates[row["source_body_sha256"]]
        for symbol, (source, fields) in sorted(options.items()):
            if not symbol.startswith(QUICK):
                continue
            check_template(row, source, fields)
            require(CENSUS["compare"](source, raw, row["relocations"])["relocation_qualified"],
                    "quicksort witness differs outside source fields")
            field, = (f for f in fields if f[3].startswith(DRIFT))
            pos, kind, addend, drift = field
            require(kind == 4 and addend == -4 and raw[pos - 1] == 0xe8, "direct drift call")
            dest = row["start"] + pos + 4 + struct.unpack_from("<i", raw, pos)[0]
            key = dest, drift, symbol
            require(key not in result, "ambiguous reverse edge")
            result[key] = row["start"], pos
    return result


def place(source, fields, start, destinations):
    """ELF x86-64 PLT32 and GOTPCREL use the resolved destination plus A minus P."""
    linked = bytearray(source)
    for pos, kind, addend, symbol in fields:
        require((kind == 4 if symbol == UNWIND else kind == 9) and addend == -4,
                "unexpected source relocation type")
        require(source[pos:pos + 4] == bytes(4), "nonzero unlinked field")
        struct.pack_into("<i", linked, pos, destinations[symbol] + addend - (start + pos))
    return bytes(linked)


def choose_candidate(row, options, reverse, unique_slot, fixed):
    """Select using fresh object symbols and external witnesses before reading measured bytes."""
    name = row["source_symbol"]
    source, fields = options[name]
    refs = {f[3] for f in fields}
    if name.startswith(SMALL) and refs <= fixed.keys():
        return name, source, fields, fixed, None
    extra = refs - fixed.keys()
    if not name.startswith(DRIFT) or len(extra) != 1:
        return None
    quick, = extra
    witness = reverse.get((row["start"], name, quick))
    if not witness:
        return None
    require(quick.startswith(QUICK) and sum(f[3] == quick for f in fields) == 4,
            "unexpected drift callback")
    quick_start, pos = witness
    slot = unique_slot(quick_start)
    edge = dict(start=quick_start, call_field=quick_start + pos, got=slot, symbol=quick)
    return name, source, fields, {**fixed, quick: slot}, edge


def generate(deps):
    node = NODE.read_bytes()
    require(digest(node) == TARGET, "node #115 digest")
    body, unique_slot, fixed = index_node(node)
    census_bytes = (COLL / "census.json").read_bytes()
    census = json.loads(census_bytes)
    require(census["target_sha256"] == TARGET, "original census target")
    rows = [r for r in census["windows"] if r["dependency"] == "rust-core"]
    templates = source_templates(deps)
    reverse = reverse_edges(rows, templates, body)
    records, deferred, sources = [], [], {}
    archive = bytearray()
    for row in rows:
        if not row["source_symbol"].startswith((SMALL, DRIFT)) or not row["relocations"]:
            continue
        candidates = templates[row["source_body_sha256"]]
        require(row["source_symbol"] in candidates, "original source template missing")
        choice = choose_candidate(row, candidates, reverse, unique_slot, fixed)
        if not choice:
            deferred.append(row["id"])
            continue
        symbol, source, fields, bindings, edge = choice
        check_template(row, source, fields)
        start = row["start"]
        linked = place(source, fields, start, bindings)
        raw = body(row)
        require(linked == raw, f"linked body mismatch at {start:#x}")
        original_equal = sum(a == b for a, b in zip(source, raw))
        require(original_equal == row["raw_equal_bytes"], "unlinked control")
        # Redirect one symbol to another real slot. In drift use the held-out quicksort
        # slot so that all four indirect references must change, even in aliased bodies.
        control_symbol = edge["symbol"] if edge else fields[0][3]
        wrong = fixed["memcpy"] if control_symbol == "memcmp" else fixed["memcmp"]
        changed = place(source, fields, start, {**bindings, control_symbol: wrong})
        differences = [i for i, (a, b) in enumerate(zip(changed, raw)) if a != b]
        require(differences and all(changed[pos:pos + 4] != raw[pos:pos + 4]
                                    for pos, _, _, ref in fields if ref == control_symbol),
                "wrong destination passed")
        sources[symbol] = dict(sha256=digest(source), fields=fields)
        record = dict(id=row["id"], offset=len(archive), length=len(linked),
                      sha256=digest(linked), before_raw_equal_bytes=original_equal,
                      source_symbol=symbol, wrong_binding_mismatches=len(differences))
        if edge:
            record["quicksort_witness"] = edge
        records.append(record)
        archive.extend(linked)
    require(len(records) == 660 and len(deferred) == 156, "candidate set changed")
    witnesses = {r["quicksort_witness"]["start"] for r in records if "quicksort_witness" in r}
    starts = {r["id"]: r["start"] for r in rows}
    require(len(witnesses) == 369 and witnesses.isdisjoint(starts[r["id"]] for r in records),
            "quicksort witnesses must be distinct and uncredited")
    require("node115-coll-w12-2ed2080" in deferred, "mismatched generic pair must stay deferred")
    # Placements extend the existing census by its stable IDs. Keep the original
    # intervals as the sole owner of each target range.
    summary = dict(target_sha256=TARGET, census_sha256=digest(census_bytes),
                   linked_sha256=digest(archive), bytes=len(archive),
                   raw_equal_before=sum(r["before_raw_equal_bytes"] for r in records),
                   fixed_bindings=fixed, source_fields="offset, type, addend, symbol",
                   source_templates=sources, records=records, excluded=deferred)
    return {"linked-code.bin": bytes(archive),
            "linked-comparison.json": (json.dumps(summary, indent=2) + "\n").encode()}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--deps", type=Path, help="reuse saved ThinLTO objects from the same harness")
    parser.add_argument("--output-dir", type=Path, help="write outputs instead of checking retained files")
    args = parser.parse_args()
    with tempfile.TemporaryDirectory() as tmp:
        deps = args.deps or CENSUS["rebuild_harness"](Path(tmp))
        result = generate(deps)
    for name, data in result.items():
        if args.output_dir:
            (args.output_dir / name).write_bytes(data)
        else:
            require((HERE / name).read_bytes() == data, f"{name} changed")
        print(digest(data), name)


if __name__ == "__main__":
    main()
