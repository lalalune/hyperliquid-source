"""Extract complete STT_FUNC bodies, their ELF RELA fields, and local links."""
from collections import defaultdict
from pathlib import Path

from witnesses import (c, SPECS, LOCATIONS, LITERALS, GOT, TABLES,
                       location, symbol_binding, exception_frame)

PATTERNS = {
    "reserve": "21do_reserve_and_handle", "grow": "11finish_grow",
    "escape": "27format_escaped_str_contents", "key": "SerializeMap$GT$13serialize_key",
    "variant": "25serialize_newtype_variant", "end": "SerializeStruct$GT$3end",
    "digits": "u32$GT$5write", "tagged": "Serializer$GT$16serialize_struct17h",
    "add": "24panic_const_add_overflow", "sub": "24panic_const_sub_overflow",
    "panic": "9panicking5panic", "syntax": "5Error6syntax",
}
FUNCTIONS = {
    "reserve_error": "7raw_vec12handle_error", "panic_fmt": "9panic_fmt",
    "alloc_error": "18handle_alloc_error", "cleanup": "16panic_in_cleanup",
    "rallocx": "_rjem_rallocx", "realloc": "_rjem_realloc",
    "mallocx": "_rjem_mallocx", "malloc": "_rjem_malloc",
    "drop_error": "drop_in_place$LT$serde_json..error..ErrorImpl$GT$",
    "resume": "_Unwind_Resume", "memcpy": "memcpy",
    "escape_table": "6ESCAPE", "hex_digits": "10HEX_DIGITS",
}


def symbolic_role(symbol):
    if symbol in FUNCTIONS.values():
        return next(k for k, name in FUNCTIONS.items() if name == symbol)
    roles = [k for k, name in (PATTERNS | FUNCTIONS).items() if name in symbol]
    role, = roles
    return role


def identify(image, dst, row):
    if row["kind"] == 2:
        if dst in image.relative:
            return location(image, dst)
        name, = [k for k, b in LITERALS.items() if k not in TABLES
                 and image.read(dst, len(b)) == b]
        return name, dict(data_hex=LITERALS[name].hex())
    role = symbolic_role(row["symbol"])
    detail = {}
    if role in ("memcpy", "resume"):
        return role, symbol_binding(image, dst, role)
    addr = image.relative[dst] if role in GOT | TABLES else dst
    detail["resolved"] = addr
    if role in TABLES:
        data = image.read(addr, len(LITERALS[role]))
        assert data == LITERALS[role]
        detail["data_hex"] = data.hex()
    else:
        body = image.body(addr)
        detail.update(length=len(body), body_sha256=c.digest(body))
    return role, detail


def symbols(image, names):
    found = defaultdict(list)
    for s in image.elf.get_section_by_name(".symtab").iter_symbols():
        if s["st_info"]["type"] != "STT_FUNC" or not s["st_size"]:
            continue
        for role in names:
            if PATTERNS[role] not in s.name or s["st_size"] != SPECS[role][1]:
                continue
            if role == "digits" and "itoa" not in s.name:
                continue
            if role == "tagged" and "TaggedSerializer" not in s.name:
                continue
            if role == "variant" and "serde_json" not in s.name:
                continue
            found[role].append((s["st_value"], s.name))
    if found.keys() != names:
        raise ValueError(f"missing symbols {names - found.keys()}")
    return {k: sorted(v) for k, v in found.items()}


def object_body(obj, symbol):
    sec = obj.get_section(symbol["st_shndx"])
    begin, size = symbol["st_value"], symbol["st_size"]
    assert sec["sh_flags"] & 4 and symbol["st_info"]["type"] == "STT_FUNC"
    raw = sec.data()[begin:begin + size]
    table = obj.get_section_by_name(".rela" + sec.name)
    symtab = obj.get_section(table["sh_link"])
    rows = []
    for r in table.iter_relocations():
        if not begin <= r["r_offset"] < begin + size:
            continue
        ref = symtab.get_symbol(r["r_info_sym"])
        name = ref.name or obj.get_section(ref["st_shndx"]).name
        rows.append(dict(offset=r["r_offset"] - begin, kind=r["r_info_type"],
                         addend=r["r_addend"], width=4, symbol=name))
    return raw, rows


def extract(directory, names):
    """Choose the lowest linked address per specialization, retaining the aliases."""
    image = c.Image(directory / "pretty_helpers")
    found = symbols(image, names)
    wanted = {lst[0][1]: k for k, lst in found.items()}
    sources = {}
    for path in sorted(directory.glob("*.o")):
        data = path.read_bytes()
        if not any(s.encode() in data for s in wanted):
            continue
        obj = c.arms.ELFFile(c.arms.BytesIO(data))
        for sym in obj.get_section_by_name(".symtab").iter_symbols():
            if sym.name not in wanted or not sym["st_size"]:
                continue
            role = wanted[sym.name]
            v, _ = found[role][0]
            raw, rows = object_body(obj, sym)
            linked = image.body(v)
            if len(raw) != len(linked) or not c.arms.compare(raw, linked, rows)["relocation_qualified"]:
                continue
            # The independent link supplies each symbol's role. The #115
            # destinations have already been computed in a separate pass.
            local_refs = []
            for r in rows:
                dst = c.pc(linked, v, r["offset"])
                label, info = identify(image, dst, r)
                local_refs.append(dict(role=label, linked_destination=dst, **info))
            frame = image.frames[v]
            if frame["lsda"] is not None:
                assert role == "syntax"
                exception = exception_frame(image, v)
                personality, = [s for s in image.elf.get_section_by_name(".symtab").iter_symbols()
                                if s.name == "rust_eh_personality" and s["st_size"]]
                assert personality["st_value"] == int(exception["personality"], 16)
            else:
                exception = None
            record = dict(profile=directory.name, source_exception=exception, symbol=sym.name, source_start=v,
                          source_frame=frame, source_object=path.name,
                          aliases=[a for a, _ in found[role]],
                          source_unwind=image.unwind(v) if frame["lsda"] is None else None,
                          relocations=rows, local_references=local_refs)
            assert role not in sources, role
            sources[role] = record, raw, linked
    assert sources.keys() == names, names - sources.keys()
    return sources


def build(folder):
    shared = extract(folder / "shared", set(SPECS) - {"tagged"})
    entry = extract(folder / "entry", {"tagged"})
    # Check that the eleven shared functions call the same instances we
    # extracted. This also catches an accidental alias in a different unit.
    for record, _, _ in shared.values():
        for ref in record["local_references"]:
            name = ref["role"]
            if name in shared:
                assert ref["resolved"] == shared[name][0]["source_start"]
    return shared | entry


if __name__ == "__main__":
    import sys
    for name, (r, raw, _) in build(Path(sys.argv[1])).items():
        print(name, len(raw), len(r["relocations"]), len(r["aliases"]),
              sorted(set(x["role"] for x in r["local_references"])))
