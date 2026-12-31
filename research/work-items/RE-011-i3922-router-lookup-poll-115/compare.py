"""Replay or rebuild four complete FDEs reached by the node #115 method router."""
import argparse
from bisect import bisect_left
import json
from pathlib import Path
import struct
import sys

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.path.insert(0, str(HERE.parent / "RE-011-i3922-router-callees-115"))
from verify import (Image, check_data, controls, direct, elf, frame_size, helper, operand,
                    require, resolved, sha)

SHARD = ROOT / "research/byte-windows/evm-rpc-router-lookup-poll.json"
REL = "research/work-items/" + HERE.name
POLL, REQUEST, RESULT, EXT = 0x2E38640, 0x1D78410, 0x2DD99F0, 0x2DF9330
FREE, RESUME, PANIC = 0x635DE30, 0x63F0A50, 0x1680CAB
TABLE, LOCATION = 0x6163E8, 0x6452DA8
LABELS = {
    POLL: (3550, "method_router single-request lookup future poll", None),
    REQUEST: (367, "serde_json::from_str::<jsonrpsee_types::Request>", "vendored-crates"),
    RESULT: (121, "drop_in_place::<Result<jsonrpsee_types::Request, serde_json::Error>>", "rust-core"),
    EXT: (75, "drop_in_place::<http::Extensions>", "rust-core"),
}
CALLERS = {
    POLL: (0x2E3CB60, [0x2E3D46E, 0x2E3E745]),
    REQUEST: (POLL, [0x2E38853]),
    RESULT: (POLL, [0x2E38864, 0x2E38F00, 0x2E39404]),
    EXT: (POLL, [0x2E3931F, 0x2E393F0]),
}
# Referents after following GOT slots. The two Request destructors have distinct
# addresses, even though the complete bodies agree outside their relocations.
EDGES = {
    POLL: [TABLE, 0x1D78040, FREE, FREE, 0x2A030A0, FREE, REQUEST, RESULT, 0x1D782C0, FREE,
           0x2DF7230, FREE, 0x616787, 0x22D0150, 0x141E264, 0x2DF7230, FREE, 0x616792,
           0x22D0150, 0x6355830, "memcpy", 0x2F1F110, 0x29F5F00, 0x2F1B310, "bcmp",
           0x453CF0, 0x22D0150, FREE, FREE, FREE, FREE, FREE, 0x2A030A0, FREE, RESULT,
           0x2F1EFB0, 0x2F1F080, 0x453CF0, 0x22D0150, LOCATION, 0x1681E80, LOCATION,
           0x1681E60, 0x2DF9080, FREE, 0x2DF9080, RESUME, FREE, FREE, RESUME, FREE, FREE,
           RESUME, 0x2DEC8E0, EXT, FREE, 0x2DF9080, 0x2DF9080, FREE, 0x2DD6E40, EXT,
           RESULT, RESUME, PANIC],
    REQUEST: [0x1F1CE50, 0x1D75420, 0x1DAFF90, FREE, 0x1DAFF90, PANIC, FREE, RESUME],
    RESULT: [FREE, 0x2DFB120, 0x2DF7230, FREE, FREE, RESUME],
    EXT: [0x2A030A0, FREE, FREE, RESUME],
}
TAGS = {
    POLL: "method_router8dispatch0", REQUEST: "from_str 7request7Request",
    RESULT: "drop_in_place 6Result 7request7Request", EXT: "drop_in_place extensions10Extensions",
    FREE: "_rjem_sdallocx", RESUME: "_Unwind_Resume", PANIC: "panic_in_cleanup",
    0x1D78040: "from_str IgnoredAny", 0x1D782C0: "from_str InvalidRequest",
    0x2A030A0: "RawTable AnyClone", 0x2DF7230: "drop_in_place 2io5error5Error",
    0x22D0150: "MethodResponse5error ErrorObject", 0x141E264: "raw_vec12handle_error",
    0x6355830: "_rjem_malloc", "memcpy": "memcpy", "bcmp": "bcmp",
    0x2F1F110: "Params3new", 0x29F5F00: "Extensions6insert IpAddr", 0x2F1B310: "FxBuildHasher hash_one",
    0x2F1EFB0: "Id10into_owned", 0x2F1F080: "Params10into_owned",
    0x1681E80: "async_fn_resumed_panic", 0x1681E60: "async_fn_resumed",
    0x2DF9080: "drop_in_place params2Id", 0x2DEC8E0: "drop_in_place 3Pin",
    0x2DD6E40: "drop_in_place Option Cow RawValue", 0x1F1CE50: "deserialize_struct 7Request",
    0x1D75420: "peek_error", 0x1DAFF90: "drop_in_place 7request7Request",
    0x2DFB120: "drop_in_place 7request7Request",
}
STRINGS = {0x616787: b"Parse error", 0x616792: b"Invalid request", 0x453CF0: b"Method not found"}


def tagged(dest, name):
    return all(t in name for t in TAGS[dest].split())


def frame(image, va):
    # The poll has a multi-byte ULEB type-table offset. Preserve the complete
    # type and action bytes in addition to decoding each LSDA call-site record.
    hdr = image.section(".eh_frame_hdr")
    base = image.sec[".eh_frame_hdr"]["addr"]
    count, = struct.unpack_from("<I", hdr, 8)
    idx = bisect_left(range(count), va - base, key=lambda i: struct.unpack_from("<i", hdr, 12+8*i)[0])
    start, ptr = struct.unpack_from("<ii", hdr, 12 + 8*idx)
    require(hdr[:4] == bytes.fromhex("011b033b") and start + base == va, "FDE lookup")
    data = image.section(".eh_frame")
    address = image.sec[".eh_frame"]["addr"]
    pos = base + ptr - address
    length, back = struct.unpack_from("<II", data, pos)
    cie = elf.lsda.parse_cie(data, pos+12-back, address)
    fde, insn = elf.lsda.parse_fde(data, pos+8, cie, address)
    require(fde["entry"] == va and fde["lsda"], "FDE identity")
    fde["bytes"] = data[pos:pos+4+length].hex()
    fde["cfi"] = data[insn:pos+4+length].hex()
    lsda = fde["lsda"]["value"]
    table = elf.lsda.decode_lsda(image.section(".gcc_except_table"), lsda,
                                 image.sec[".gcc_except_table"]["addr"])
    h = table["header"]
    require(h["lpstart_encoding"] == 255, "LPStart")
    end = h["call_site_table_offset"] + h["call_site_table_length"]
    if h["ttype_offset"] is not None:
        offset, at = elf.lsda.read_uleb(image.read(lsda, 12), 2)
        require(offset + at >= end, "type table extent")
        end = offset + at
    table["bytes"] = image.read(lsda, end).hex()
    return dict(**fde, sites=table)


def calls(native, addr):
    caller, sites = CALLERS[addr]
    end = caller + frame_size(native, caller)
    require(all(caller <= pc and pc+5 <= end for pc in sites), "caller extent")
    return dict(start=caller, end=end, calls=[dict(pc=pc, bytes=direct(native, pc, addr)) for pc in sites])


def error_codes(native):
    # The selected error object carries the discriminant at +0x30. Follow
    # MethodResponse::error's own table to each MOV EBP, imm32.
    base = 0x5E9404
    read = native.read
    require(read(0x22D0160, 6) == bytes.fromhex("8b4a308b4234") and
            read(0x22D0166, 3) == bytes.fromhex("488d3d") and
            0x22D016D + struct.unpack("<i", read(0x22D0169, 4))[0] == base and
            read(0x22D016D, 10) == bytes.fromhex("4c63048f4901f841ffe0"), "error switch")
    rows = []
    for pc, index, code in ((0x2E38902, 0, -32700), (0x2E38A51, 2, -32600),
                            (0x2E38D38, 3, -32601), (0x2E3917E, 3, -32601)):
        require(read(pc, 8) == bytes.fromhex("c7442450") + struct.pack("<I", index), "selector")
        arm = base + struct.unpack("<i", read(base+4*index, 4))[0]
        require(read(arm, 5) == b"\xbd" + struct.pack("<i", code), "error code")
        rows.append(dict(pc=pc, selector=index, table=base, arm=arm, code=code))
    require(read(0x2E3903E, 9) == bytes.fromhex("41b800001000ff5028") and
            read(0x2E39133, 13) == bytes.fromhex("41b80000100031c941ff542428"), "callback arguments")
    return rows


def data_ref(image, dest, va, poll):
    if dest == TABLE:
        jumps = [va + off - poll for off in struct.unpack("<4i", image.read(va, 16))]
        require(jumps == [0x31, 0xB9F, 0xB92, 0xBF], "dispatch states")
        return jumps
    if dest == LOCATION:
        length, line, column = struct.unpack("<QII", image.read(va + 8, 16))
        path = image.read(image.slots[va], length).decode()
        if poll == POLL:
            require((path, line, column) == ("evm_rpc/src/method_router.rs", 198, 112), "poll location")
        else:
            require(path == "src/main.rs", "probe location")
        return dict(path=path, line=line, column=column)
    if dest in STRINGS:
        require(image.read(va, len(STRINGS[dest])) == STRINGS[dest], "error literal")
        return STRINGS[dest].decode()
    if dest == RESUME:
        check_data(image, dest, va)
    else:
        require(dest in TAGS, "unknown edge")


def objects(release):
    from elftools.elf.elffile import ELFFile

    functions = {}
    for file in sorted((release / "deps").glob("method_router-*.method_router.*.rcgu.o")):
        with file.open("rb") as stream:
            obj = ELFFile(stream)
            require(obj["e_type"] == "ET_REL" and obj["e_machine"] == "EM_X86_64", "object")
            for idx, sec in enumerate(obj.iter_sections()):
                if not sec.name.startswith(".text."):
                    continue
                candidates = [a for a, (size, _, _) in LABELS.items() if tagged(a, sec.name)
                              and sec["sh_size"] == size]
                if not candidates:
                    continue
                reloc = obj.get_section_by_name(".rela" + sec.name)
                require(reloc["sh_info"] == idx, "RELA owner")
                syms = obj.get_section(reloc["sh_link"])
                fn, = (s for s in syms.iter_symbols() if s["st_shndx"] == idx
                       and s["st_info"]["type"] == "STT_FUNC")
                require(fn["st_value"] == 0 and fn["st_size"] == sec["sh_size"], "STT_FUNC")
                fields = []
                for r in reloc.iter_relocations():
                    ref = syms.get_symbol(r["r_info_sym"])
                    fields.append(dict(offset=r["r_offset"], kind=r["r_info_type"], addend=r["r_addend"],
                                       symbol=ref.name or obj.get_section(ref["st_shndx"]).name))
                functions[file.name, fn.name] = (sec.data(), sorted(fields, key=lambda r: r["offset"]))
    return functions


def collect(native, directory):
    release = directory / "target/release"
    functions = objects(release)
    link = Image(release / "method_router")
    poll, = (v for n, k, _, v, z in link.syms if k == 2 and tagged(POLL, n) and z == LABELS[POLL][0])
    owner, = (file for file, sym in functions if sym == link.names[poll])
    refs = {POLL: poll}
    records, bodies = [], b""
    for addr, (size, _, _) in LABELS.items():
        # Select destructor copies by their actual direct call from dispatch
        # and by the caller's own codegen unit, never by first name match.
        va = refs[addr]
        name = link.names[va]
        require(tagged(addr, name), "linked function")
        file, = (file for file, sym in functions if sym == name and (addr == REQUEST or file == owner))
        code, fields = functions[file, name]
        require(len(code) == size and any(n == name and k == 2 and v == va and z == size
                                          for n, k, _, v, z in link.syms), "linked STT_FUNC")
        linked, target = link.read(va, size), native.read(addr, size)
        rel = [(off-va, info & 0xffffffff) for off, info, _ in struct.iter_unpack("<QQq", link.section(".rela.text"))
               if va <= off < va + size]
        require(sorted(rel) == [(r["offset"], r["kind"]) for r in fields], "link fields")
        edges = []
        for r, dest in zip(fields, EDGES[addr], strict=True):
            place = operand(linked, va, r)
            value = resolved(link, place, r)
            require(refs.setdefault(dest, value) == value, "same-link referent")
            data = data_ref(link, dest, value, poll)
            symbol = link.names.get(value, value if isinstance(value, str) else None)
            if dest in TAGS and dest != RESUME:
                require(r["symbol"].removeprefix(".text.") == symbol, ("link symbol", symbol, r))
            loc = operand(target, addr, r)
            edges.append(dict(offset=r["offset"], target_operand=loc, target=dest,
                              target_data=data_ref(native, dest, dest, POLL), source_operand=place,
                              source=value, source_symbol=symbol, source_data=data))
        records.append(dict(start=addr, end=addr+size, symbol=name, source_offset=len(bodies),
                            source_body_sha256=sha(code), target_body_sha256=sha(target),
                            linked_va=va, linked_bytes=linked.hex(), caller=calls(native, addr),
                            relocations=fields, bindings=edges, target_fde=frame(native, addr),
                            source_fde=frame(link, va), comparison=elf.bp.compare(code, target, fields)))
        bodies += code
    require(len(refs) == len(set(refs.values())), "referent bijection")
    auxiliary = [helper(native, link, dest, value) for dest, value in refs.items()
                 if dest in TAGS and dest not in LABELS and dest != RESUME and isinstance(dest, int)]
    return dict(target_sha256=elf.SHA256, records=records, error_codes=error_codes(native),
                auxiliary=auxiliary), bodies


def replay(native, doc, bodies):
    require(doc["target_sha256"] == elf.SHA256, "target")
    require(doc["error_codes"] == error_codes(native), "error selectors")
    require([r["start"] for r in doc["records"]] == list(LABELS), "record set")
    refs = {POLL: doc["records"][0]["linked_va"]}
    pos, windows = 0, []
    for i, row in enumerate(doc["records"]):
        addr = row["start"]
        size, label, dep = LABELS[addr]
        target = native.read(addr, size)
        code = bodies[pos:pos+size]
        require(row["source_offset"] == pos and row["end"] == addr+size, "extent")
        require(sha(target) == row["target_body_sha256"] and sha(code) == row["source_body_sha256"], "body")
        require(row["caller"] == calls(native, addr) and tagged(addr, row["symbol"]), "caller and symbol")
        va = row["linked_va"]
        linked = bytes.fromhex(row["linked_bytes"])
        require(refs[addr] == va, "same-link caller")
        fields = row["relocations"]
        score = elf.bp.compare(code, target, fields)
        require(score == row["comparison"] and score["relocation_qualified"], "body mismatch")
        require(elf.bp.compare(code, linked, fields)["relocation_qualified"], "link drift")
        nf, sf = frame(native, addr), row["source_fde"]
        require(nf == row["target_fde"] and nf["range"] == sf["range"] == size and sf["entry"] == va,
                "FDE range")
        require(nf["sites"] == sf["sites"], "LSDA tables")
        require(nf["cfi"] == sf["cfi"], "CFI")
        for field, edge, dest in zip(fields, row["bindings"], EDGES[addr], strict=True):
            off = field["offset"]
            require(off == edge["offset"] and code[off:off+4] == bytes(4) and field["addend"] == -4,
                    "unlinked field")
            loc = operand(target, addr, field)
            require(loc == edge["target_operand"] and resolved(native, loc, field) == edge["target"]
                    == dest, "target operand")
            require(edge["target_data"] == data_ref(native, dest, dest, POLL), "target data")
            require(operand(linked, va, field) == edge["source_operand"], "linked operand")
            if field["kind"] != 9:
                require(edge["source_operand"] == edge["source"], "direct destination")
            if dest in TAGS:
                require(tagged(dest, field["symbol"]), (dest, field["symbol"]))
                if dest != RESUME:
                    require(edge["source_symbol"] == field["symbol"].removeprefix(".text."), "symbol")
            if dest != LOCATION:
                require(edge["target_data"] == edge["source_data"], "literal or switch")
            require(refs.setdefault(dest, edge["source"]) == edge["source"], "shared referent")
        controls(row, code, target)
        print(f"{addr:#x}..{addr+size:#x} raw {score['raw_equal_bytes']}/{size} fields {len(fields)} "
              f"fixed {score['equal_non_relocation_bytes']}/{score['non_relocation_bytes']} "
              f"LSDA sites {len(nf['sites']['call_sites'])}")
        ev = REL + "/records.json"
        source_kind = {None: "first-party clean-room rebuild", "rust-core": "sysroot-crate rebuild",
                       "vendored-crates": "published-crate rebuild"}[dep]
        win = dict(id=f"node115-i3922-router-lookup-{addr:x}", label=f"{label} ({addr:#x})",
                   component="evm-rpc", target="node115", start=addr, end=addr+size, target_body_sha256=sha(target),
                   source=dict(path=REL + "/bodies.bin", encoding="binary", offset=pos, length=size,
                               body_sha256=sha(code)), source_kind=source_kind,
                   boundary_basis="Complete #115 FDE and equal-size Rust STT_FUNC, matching CFI and LSDA. "
                                  "Original ET_REL fields only. See compare.py for caller and destination checks.",
                   evidence=ev, relocations=dict(path=ev, pointer=["records", i, "relocations"]))
        if dep:
            win["dependency"] = dep
        if addr == REQUEST:
            win["dependency_identity"] = "vendored-crates:serde_json"
        if win["start"] == 0x2E38640:
            windows.append(win)
        pos += size
    require(pos == len(bodies) and len(refs) == len(set(refs.values())), "extent or destination alias")
    for h in doc["auxiliary"]:
        require(refs[h["target"]] == h["source"] and frame_size(native, h["target"]) == h["target_size"],
                "helper")
    print("Verified state table, both lookup callers, per-call destinations and error selectors")
    print(f"Rejected {pos} single-bit changes, all field omissions and short, long or shifted bodies")
    return dict(schema_version=1, windows=windows)


def half_limit(native, directory, doc):
    rebuilt = objects(directory / "target/release")
    code, fields = next(value for (_, sym), value in rebuilt.items() if tagged(POLL, sym))
    keys = ("offset", "kind", "addend")
    require([[f[k] for k in keys] for f in fields] ==
            [[f[k] for k in keys] for f in doc["records"][0]["relocations"]], "control fields")
    score = elf.bp.compare(code, native.read(POLL, LABELS[POLL][0]), fields)
    diff = score["non_relocation_difference_offsets"]
    require(diff == [2538, 2562, 2791, 2807] and not score["relocation_qualified"], "limit control")
    print("Half-limit control rejected", sha(code), "fixed differences", diff)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--build", type=Path, action="append", help="output of build.sh")
    parser.add_argument("--write", action="store_true")
    parser.add_argument("--half-limit", type=Path, help="control output from build.sh DIR half-limit")
    args = parser.parse_args()
    native = Image(elf.NODE, True)
    print(HERE.name, elf.SHA256)
    records, objects_file = HERE / "records.json", HERE / "bodies.bin"
    if args.build:
        require(len({p.resolve() for p in args.build}) == len(args.build), "build directories")
        doc, bodies = collect(native, args.build[0])
        for directory in args.build[1:]:
            require(collect(native, directory) == (doc, bodies), "independent build mismatch")
        print(f"Checked {len(args.build)} builds against their linked probes")
    else:
        require(not args.write, "--write requires --build")
        doc, bodies = json.loads(records.read_text()), objects_file.read_bytes()
    shard = replay(native, doc, bodies)
    if args.half_limit:
        half_limit(native, args.half_limit, doc)
    for path, data in ((records, (json.dumps(doc, indent=2, sort_keys=True) + "\n").encode()), (objects_file, bodies),
                       (SHARD, (json.dumps(shard, indent=2, sort_keys=True) + "\n").encode())):
        if args.write:
            path.write_bytes(data)
        if path == SHARD:
            live_shard, exp_shard = json.loads(path.read_bytes()), json.loads(data)
            require(live_shard.get("schema_version") == exp_shard["schema_version"], path.name)
            require(len(live_shard["windows"]) == len(exp_shard["windows"]), path.name)
            for live_w, exp_w in zip(live_shard["windows"], exp_shard["windows"], strict=True):
                cur = live_w
                while cur != exp_w and "prior_candidate" in cur:
                    cur = cur["prior_candidate"]
                require(cur == exp_w, path.name)
                require((live_w["start"], live_w["end"], live_w["target_body_sha256"]) ==
                        (exp_w["start"], exp_w["end"], exp_w["target_body_sha256"]), path.name)
        else:
            require(path.read_bytes() == data, path.name)
        print(sha(data), path.name)


if __name__ == "__main__":
    main()
