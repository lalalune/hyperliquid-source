"""RE-010: verify the three signer roots and the typed digest / cleanup edges."""
import json
import re
import struct
import sys

from entries import BUILD, HERE, ROOT, SHA, DIRECT, INNER, OUTER, model, require
from linked import Object, symbol, sha, read, resume, bind, reject, portable
import byte_progress

CORE, VENDOR = "rust-core", "vendored-crates"
# A source section can occur at several distinct target addresses. The
# references from the parents below select the copies, including folded drops.
SPEC = {
    DIRECT: ("6direct17h", 286, 7, None),
    INNER: ("7recover17h", 1300, 26, None),
    OUTER: ("5outer17h", 325, 4, None),
    0x46e1cb0: ("5Typed8generate17h", 1380, 40, None),
    0x46e2460: ("5Typed8generate17h", 564, 22, None),
    0x14cef90: ("typed..Agent.*9type_hash17h", 561, 17, None),
    0x3bca050: ("typed..Send.*9type_hash17h", 636, 22, None),
    0x3bcae80: ("13encode_eip71217h", 870, 21, VENDOR),
    0x169f720: ("14make_type_hash17h", 671, 19, VENDOR),
    0x46ee670: ("74drop_in_place.*EIP712Domain", 90, 2, CORE),
    0x3d11260: ("74drop_in_place.*EIP712Domain", 90, 2, CORE),
    0x46ee560: ("73drop_in_place.*Eip712Error", 166, 5, CORE),
    0x4233e10: ("73drop_in_place.*Eip712Error", 166, 5, CORE),
    0x4232760: ("45drop_in_place.*rmp_serde..encode..Error", 70, 2, CORE),
    0x43021e0: ("rmp_serde..encode..Error.*Debug.*3fmt", 796, 23, VENDOR),
    0x4303370: ("anyhow..Error.*9construct", 167, 6, VENDOR),
    0x14c49c0: ("115drop_in_place.*ParamType", 119, 5, CORE),
    0x3cefe90: ("115drop_in_place.*ParamType", 132, 5, CORE),
    0x14c51c0: ("62drop_in_place.*ParamType", 268, 7, CORE),
    0x3d0f570: ("62drop_in_place.*ParamType", 268, 7, CORE),
    0x14c5700: ("94drop_in_place.*ParamType", 40, 2, CORE),
    0x3d15ab0: ("94drop_in_place.*ParamType", 40, 2, CORE),
    0x16a22a0: ("Debug.*3fmt17hd7b28aabe39ab3ccE", 20, 1, CORE),
    0x46dd7f0: ("Display.*3fmt17h15d81221511c89a9E", 19, 1, CORE),
    0x46ec7c0: ("42drop_in_place.*String.*17h85d45a05ca4204e4E", 21, 1, CORE),
    0x4592d30: ("String.*Write10write_char", 270, 1, "rust-alloc"),
    0x44dcd70: ("Write9write_fmt17h5b36d711238dd8a4E", 19, 2, CORE),
    0x4592ab0: ("fmtNtB5_5ErrorNtB5_5Debug3fmt", 25, 1, CORE),
    0x16a0ff0: ("111_.*spec_from_iter_nested", 347, 8, "rust-alloc"),
    0x169e930: ("String.*Display3fmt[.]llvm[.]", 20, 1, "rust-alloc"),
    0x44dbc00: ("Debug.*3fmt17hc266c12a2773554eE", 20, 1, CORE),
    0x46dcb90: ("Debug.*3fmt17he09395da4be3dba1E", 19, 1, CORE),
    0x168aa10: ("PadAdapter.*Write9write_fmt", 19, 2, CORE),
    0x4302fa0: ("10object_ref17h9ad1d3fbc6cfa41dE", 12, 1, VENDOR),
    0x4302fc0: ("12object_boxed17h76cc539734e5925fE", 11, 1, VENDOR),
    0x4303090: ("15object_downcast17hc262d3d9c9cdea57E", 33, 1, VENDOR),
    0x3f46d80: ("17object_drop_front17ha960d6c842a5dd05E", 72, 4, VENDOR),
    0x4302fb0: ("12no_backtrace17h7019c501c44739caE", 3, 0, VENDOR),
    0x1539230: ("62drop_in_place.*ParamType", 268, 9, CORE),
    0x3d91810: ("62drop_in_place.*ParamType", 268, 9, CORE),
    0x41c5490: ("5typed3key17h", 852, 4, None),
}
EDGES = {
    0x141e080: "grow_one", 0x141e251: "handle_alloc_error", 0x141e264: "handle_error",
    0x141e3a0: "format_inner", 0x14ceb60: "typed..Agent", 0x1536a90: "5curve17h",
    0x167fa70: "Formatter3pad", 0x1680500: "fmt5write",
    0x1680c30: "unwrap_failed", 0x1680cab: "panic_in_cleanup", 0x1689750: "Debug3fmt",
    0x169e950: "EIP712Domain9separator", 0x16a0510: "65drop_in_place",
    0x16a16f0: "join_generic_copy",
    0x36aa9a0: "5agent17h", 0x3bc9b20: "typed..Send", 0x3c267e0: "5multi17h",
    0x3d525a0: "Debug",
    0x41d4870: "11write_named", 0x4230c70: "ErrorImpl", 0x4232440: "std..io..error..Error",
    0x4303490: "4from17h", 0x43bd910: "do_reserve_and_handle",
    0x44e5db0: "6concat17h", 0x46ec7e0: "std..io..error..Error",
    0x16a1660: "Display", 0x16a22c0: "Display", 0x16a15e0: "65drop_in_place",
    0x3f80af0: "LazyLock",
    0x5cda910: "Hasher$GT$6update", 0x5cdad40: "Hasher$GT$8finalize",
    0x6355830: "_rjem_malloc", 0x635de30: "_rjem_sdallocx",
}
TABLES = {0x46697c: 9, 0x7be0b8: 9, 0x464548: 9, 0x7b9130: 9, 0x7c7d7c: 5, 0x7d8234: 6, 0x7d8264: 6}
POINTERS = {
    0x6484678: dict(zip(range(0, 48, 8), (
        0x3f46d10, 0x4302fa0, 0x4302fc0, 0x4303090, 0x3f46d80, 0x4302fb0))),
    0x648c4f0: {0: 0x44e1160, 24: 0x43cd070, 32: 0x43ccf60, 40: 0x44dcd70},
    0x64843e0: {0: 0x4233e10, 24: 0x4307640, 32: 0x16a0990, 40: 0x64843c0,
                48: 0x4307be0, 56: 0x4234640, 64: 0x4234530, 72: 0x4234540, 80: 0x42345c0},
    0x6484458: {0: 0x4230c70, 24: 0x3f46e70, 32: 0x3f46e90, 40: 0x6484438,
                48: 0x3f46e80, 56: 0x4234600, 64: 0x4234520, 72: 0x3f46bc0, 80: 0x42345d0},
    0x6484160: {0: 0x4232760, 24: 0x43021e0},
    0x6493700: {0: 0x46ec7c0, 24: 0x4592e40, 32: 0x4592d30, 40: 0x44dcd70},
    0x6493748: {24: 0x4592ab0},
    0x64078f8: {24: 0x1686bd0, 32: 0x1686b70, 40: 0x168aa10},
}


def definitions(directory):
    # ThinLTO can import a reference without its object definition.
    # Use the defining symbol's range, including offsets into pooled strings.
    functions, data = {}, {}
    for file in sorted(directory.glob("signing.*rcgu.o")):
        if not file.name.startswith(("signing.signing.", "signing.typed.", "signing.ethers_core-",
                                     "signing.anyhow-", "signing.core-")):
            continue
        obj = Object(file)
        strings = obj.bytes(".strtab")
        for off, info, _, idx, value, size in obj.symbols:
            if not idx or not size:
                continue
            sym = strings[off:].split(b"\0", 1)[0].decode()
            sec = obj.secs[idx]["name"]
            if info & 15 == 2 and not value and sec.startswith(".text."):
                if sec[6:].removeprefix("unlikely.") == sym and len(obj.bytes(sec)) == size:
                    functions.setdefault(sym, []).append((obj, sec, size))
            elif sym.startswith(("anon.", ".Lanon.")):
                data.setdefault(sym, []).append((obj, sec, value, size))
    return functions, data


def relocations(obj, name):
    return list(obj.relocs(name)) if ".rela"+name in obj.names else []


def select(funcs, pattern, size, count, required=None):
    found = []
    for sym, defs in funcs.items():
        if (required and required != sym) or not re.search(pattern, sym):
            continue
        for obj, sec, n in defs:
            if size == n and len(relocations(obj, sec)) == count:
                found.append((obj, sec, sym))
    require(len(found) == 1, (pattern, size, [s for _, _, s in found]))
    return found[0]


def edge(image, addr):
    start, end = image.exact_fde(addr)
    return dict(start=start, end=end, sha256=sha(read(image, start, end-start)))


def dispatch(raw, base, va, name, rels, size):
    offsets = []
    for i, (r, (disp,)) in enumerate(zip(rels, struct.iter_unpack("<i", raw), strict=True)):
        require((r["kind"], r["section"], r["offset"], r["value"]) == (2, name, 4*i, 0),
                "jump expression")
        offset = r["addend"]-4*i
        require(0 <= offset < size and va+offset == disp+base, "jump destination")
        offsets.append(offset)
    return offsets


def inspect_data(image, obj, sec, va, ref, data, chosen):
    a, name = ref["destination"], ref["section"]
    if a == 0x454e80:
        require(ref["symbol"].startswith(".LCPI"), "Anyhow type ID")
        offset = ref["value"]
        local = obj.bytes(name)[offset:offset+16]
        target = read(image, a, 16)
        require(len(local) == 16, "type ID size")
        return dict(source_type_id=local.hex(), target_type_id=target.hex(), equal=local == target)
    if ref["symbol"]:
        matches = data.get(ref["symbol"], [])
        if name:
            matches = [item for item in matches if item[0] is obj]
        require(len(matches) == 1, ("data symbol", hex(a), ref["symbol"], len(matches)))
        obj, name, start, size = matches[0]
        raw = obj.bytes(name)[start:start+size]
    else:
        raw = obj.bytes(name)
    links = relocations(obj, name)
    actual = read(image, a, len(raw))
    if a in TABLES:
        require(raw == bytes(TABLES[a]*4) and len(links) == TABLES[a], "jump extent")
        args = a, va, sec, links, SPEC[va][1]
        offsets = dispatch(actual, *args)
        for i in range(len(links)):
            mutated = bytearray(actual)
            mutated[i*4] ^= 1
            reject(dispatch, mutated, *args)
        return dict(target_hex=actual.hex(), offsets=offsets, relocations=links)
    if a in (0x6483fc8, 0x6493730):
        link, = links
        require(link["kind"] == 1 and link["offset"] == 0 and len(raw) == 24, "location pointer")
        n, line, col = struct.unpack_from("<QII", raw, 8)
        path = obj.bytes(link["section"])[link["value"]+link["addend"]:][:n].decode()
        target = image.location(a, image.relative())
        if a == 0x6483fc8:
            require(target == ("l1/src/action/rmp_signable.rs", 14, 55)
                    and path == str((HERE/"driver.rs").relative_to(ROOT))
                    and (HERE/"driver.rs").read_text().splitlines()[line-1][col-1:].startswith("unwrap()"),
                    "rmp source")
        else:
            require(raw == actual and path.endswith(target[0]) and target[1:] == (line, col)
                    and read(image, image.relative()[a], n) == path.encode(), "alloc source")
        return dict(target=target, source=(path, line, col))
    require(raw and raw == actual, ("data", hex(a)))
    if a == 0x6475948:
        link, = links
        text = obj.bytes(link["section"])
        require((link["kind"], link["offset"], link["addend"]) == (1, 0, 0)
                and raw == struct.pack("<QQ", 0, len(text))
                and text == read(image, image.relative()[a], len(text)) == b"HyperliquidTransaction:",
                "type name")
        return dict(text=text.decode(), address=image.relative()[a])
    require({r["offset"] for r in links} == POINTERS.get(a, {}).keys(), "vtable extent")
    for link in links:
        addr = image.relative()[a+link["offset"]]
        require((addr, link["kind"], link["value"], link["addend"]) ==
                (POINTERS[a][link["offset"]], 1, 0, 0), "pointer binding")
        if addr in (0x64843c0, 0x6484438):
            inner = link["section"]
            require(obj.bytes(inner) == read(image, addr, 32), "Display layout")
            methods = list(obj.relocs(inner))
            for item in methods:
                slot = item["offset"]
                require(slot in (0, 24) and item["kind"] == 1 and not item["addend"] and
                        image.relative()[addr+slot] == image.relative()[a+(32 if slot else 0)],
                        "Display method")
            require([m["offset"] for m in methods] == [0, 24], "Display slots")
            link["display"] = dict(address=addr, pointers=methods)
            continue
        if addr in chosen:
            require(symbol(link).split(".llvm.")[0] == chosen[addr][2].split(".llvm.")[0],
                    ("vtable method", hex(addr), symbol(link), chosen[addr][2]))
        link["target"] = edge(image, addr)
    return dict(bytes_hex=raw.hex(), pointers=links)


def extract(image, directory, fdes):
    funcs, data = definitions(directory)
    # Select the exact ThinLTO copy referenced from each vtable. Multiple
    # imported methods can have identical extents and mangled base names.
    required = {}
    for a, va in ((0x6493700, 0x46e2460), (0x6493748, 0x46e2460),
                  (0x64078f8, 0x43021e0), (0x6484678, 0x4303370)):
        obj, sec, _ = select(funcs, *SPEC[va][:3])
        for rel in obj.relocs(sec):
            pos = rel["offset"]
            if rel["kind"] != 2 or va+pos+struct.unpack("<i", read(image, va+pos, 4))[0]-rel["addend"] != a:
                continue
            if rel["symbol"]:
                (owner, table, _, _), = data[rel["symbol"]]
            else:
                owner, table = obj, rel["section"]
            for slot in owner.relocs(table):
                required[POINTERS[a][slot["offset"]]] = symbol(slot)
    chosen = {va: select(funcs, *spec[:3], required.get(va)) for va, spec in SPEC.items()}
    external = model.glob_dat_names(image)
    records, source, seen = [], bytearray(), set()
    for va, (obj, name, sym) in chosen.items():
        _, end = image.exact_fde(va)
        body = obj.bytes(name)
        target = read(image, va, end-va)
        require(len(body) == end-va, ("target extent", hex(va)))
        fields = relocations(obj, name)
        for r in fields:
            pos, kind = r["offset"], r["kind"]
            dest = va+pos+struct.unpack_from("<i", target, pos)[0]-r["addend"]
            r["destination"] = dest
            # The two 16-byte loads of the 26-byte domain name overlap by six bytes.
            addend = 6 if (va, pos) == (0x3bcae80, 0x30) else -4
            require(kind in (2, 4, 9) and r["addend"] == addend, ("relocation", hex(va), hex(pos)))
            if kind == 2 and dest not in (0x16a22a0, 0x46dd7f0, 0x169e930, 0x16a1660, 0x16a22c0):
                r["data"] = inspect_data(image, obj, name, va, r, data, chosen)
                continue
            require(r["value"] == 0, "call symbol offset")
            if dest in external:
                require(kind == 9 and external[dest] == symbol(r) == "memcpy", "memcpy")
            elif dest == 0x63f0a50:
                require(kind == 4 and symbol(r) == "_Unwind_Resume", "PLT")
                r["slot"] = resume(image)
            else:
                addr = image.relative()[dest] if kind == 9 else dest
                if addr in chosen:
                    # LLVM may promote the same Rust definition to a private copy.
                    # Check its full mangled Rust name, keeping both raw names.
                    require(symbol(r).split(".llvm.")[0] == chosen[addr][2].split(".llvm.")[0],
                            ("local symbol", hex(addr), symbol(r), chosen[addr][2]))
                else:
                    require(EDGES[addr] in symbol(r), ("external edge", hex(addr), symbol(r)))
                seen.add(addr)
                r["callee"] = edge(image, addr)
        bind(body, target, va, fields)
        result = byte_progress.compare(body, target, fields)
        require(result["relocation_qualified"], "code mismatch")
        mutated = bytearray(body)
        mutated[0] ^= 1
        reject(bind, mutated, target, va, fields)
        for r in fields:
            r["destination"] += 1
            reject(bind, body, target, va, fields)
            r["destination"] -= 1
        lsda = fdes[va]["lsda"]
        table = ".gcc_except_table."+sym
        require((table in obj.names) == (lsda is not None), ("LSDA presence", hex(va)))
        unwind = obj.bytes(table) if lsda is not None else b""
        require(not unwind or read(image, lsda, len(unwind)) == unwind, ("LSDA", hex(va)))
        records.append(dict(start=va, end=end, dependency=SPEC[va][3], symbol=sym,
                            target_hex=target.hex(), target_body_sha256=sha(target),
                            source_body_sha256=sha(body), source_offset=len(source),
                            relocations=fields, comparison=result, lsda=lsda, lsda_hex=unwind.hex()))
        source.extend(body)
    require(set(EDGES) <= seen, ("unvisited helper", set(EDGES)-seen))
    # Follow the actual symbol used by the caller. Selecting the smallest
    # write_named specialization would compare a different serializer.
    failures = []
    for va, caller, length in ((0x14ceb60, 0x46e1cb0, 1068),
                               (0x3bc9b20, 0x3bcae80, 1326),
                               (0x41d4870, INNER, 1197),
                               (0x169f9c0, 0x14ceb60, 2505)):
        if va == 0x169f9c0:
            # Both struct_hash bodies call this upstream field encoder.
            symbols = {symbol(r) for prev in failures[:2] for r in prev["relocations"]
                       if "18encode_eip712_type17h" in symbol(r)}
        else:
            symbols = {symbol(r) for prev in records if prev["start"] == caller
                       for r in prev["relocations"] if r.get("callee", {}).get("start") == va}
        sym, = symbols
        (obj, sec, n), = funcs[sym]
        require(n == length, (hex(va), "candidate extent", n))
        body = obj.bytes(sec)
        _, end = image.exact_fde(va)
        target = read(image, va, end-va)
        fields = relocations(obj, sec)
        result = None
        if n == len(target):
            result = byte_progress.compare(body, target, fields)
            require(not result["relocation_qualified"], "recheck improved candidate")
        failures.append(dict(start=va, end=end, caller=caller, symbol=sym,
                             target_hex=target.hex(), target_body_sha256=sha(target),
                             source_hex=body.hex(), source_body_sha256=sha(body),
                             relocations=fields, comparison=result))
    return records, source, failures


def struct_edges(image):
    # Link even the two rejected layouts to their type builders. The schema
    # and field encoder calls have different slots. Neither gets a byte mask.
    calls = []
    for slot, addr, sites in (
        (0x64e0130, 0x14cef90, [0x14ceb93]),
        (0x64e95b8, 0x3bca050, [0x3bc9b55]),
        (0x64e0138, 0x169f9c0, [0x14cec9b, 0x14cecf5, 0x3bc9cb1, 0x3bc9d11, 0x3bc9d52]),
        (0x64df720, 0x167fa70, [0x3bc9c74]),
    ):
        require(image.relative()[slot] == addr, "typed helper slot")
        for site in sites:
            raw = read(image, site, 6)
            op, disp = struct.unpack("<2si", raw)
            require(op == b"\xff\x15" and site+6+disp == slot, "typed helper call")
            calls.append(dict(site=site, instruction=raw.hex(), slot=slot, target=addr))
    strings = []
    for i, label in enumerate((b"Local", b"Sandbox", b"Testnet", b"Mainnet")):
        addr = image.relative()[0x6479890+8*i]
        length, = struct.unpack("<Q", read(image, 0x458700+8*i, 8))
        require(length == len(label) and read(image, addr, length) == label, "chain string")
        strings.append(dict(index=i, address=addr, length=length, label=label.decode()))
    return dict(calls=calls, chain_strings=strings)


def main():
    image = model.load_image(expected=SHA)
    _, rows = model.eh_frame_records(image.blob, image.sections)
    fdes = {row["start"]: row for row in rows if row["start"] in SPEC}
    one, two = [extract(image, BUILD/str(i), fdes) for i in (1, 2)]
    require(one == two, "different links")
    records, source, failures = one
    print(HERE.name, SHA)
    output = {"records.json": json.dumps(dict(target_sha256=SHA, records=records), indent=2)+"\n",
              "rebuilt.hex": source.hex()+"\n",
              "unmatched.json": json.dumps(dict(target_sha256=SHA, records=failures, edges=struct_edges(image)), indent=2)+"\n"}
    output["unmatched.hex"] = "".join(r["source_hex"] for r in failures if r["comparison"] is None)+"\n"
    for filename, content in output.items():
        file = HERE/filename
        if sys.argv[1:] == ["--write"]:
            file.write_text(content)
        require(portable(file.read_text()) == portable(content), "stale "+filename)
        print(filename, sha(file.read_bytes()))
    for r in records:
        c = r["comparison"]
        print(hex(r["start"]), c["raw_equal_bytes"], "/", c["bytes"], "raw,",
              c["equal_non_relocation_bytes"], "/", c["non_relocation_bytes"], "unmasked,",
              len(r["relocations"]), "fields,", len(r["lsda_hex"])//2, "LSDA bytes")
    for row in failures:
        c = row["comparison"]
        print("Unmatched", hex(row["start"]), len(row["source_hex"])//2, "source,",
              row["end"]-row["start"], "target,",
              "unequal extents" if c is None else
              str(len(c["non_relocation_difference_offsets"]))+" non-relocation differences")
    print("Two links. Rejected", len(records), "opcode changes,",
          sum(len(r["relocations"]) for r in records), "shifted bindings and",
          sum(TABLES.values()), "changed jump entries")


if __name__ == "__main__":
    main()
