"""Compare three #115 router callees. Use --build DIR for a fresh probe or replay stored objects."""
import argparse
from bisect import bisect_left
import json
import re
import struct
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.path.insert(0, str(HERE.parent / "RE-012-i3911-lock-drop"))
from compare_drop import Image, elf, require, sha

JSON, LOCK, IP = 0x1D782C0, 0x2502450, 0x29F5F00
FREE, ALLOC, ABORT, RESUME = 0x635DE30, 0x6355830, 0x141E251, 0x63F0A50
LOOKUP, BUILDER = 0x2E38640, 0x2E375A0
PROBES = {"router": "router_probe", "lock": "ip-semaphore-constructor"}
# Target extent, caller FDE, direct call PC, probe, symbol fragments, dependency, label.
TARGETS = {
    JSON: (336, LOOKUP, 0x2E38876, "router", ("from_str", "InvalidRequest"), "serde_json",
           "serde_json::from_str::<jsonrpsee_types::InvalidRequest>"),
    LOCK: (752, BUILDER, 0x2E37674, "lock", ("ProfiledMutex", "$3new17h"), None,
           "ProfiledMutex::new from method_router.rs:58 (zero-sized payload model)"),
    IP: (809, LOOKUP, 0x2E38B89, "router", ("Extensions", "insert", "IpAddr"), "http",
         "http::Extensions::insert::<std::net::IpAddr>"),
}
# Observed target referents in compiler field order. Resolve GOTPCREL before comparison.
EDGES = {
    JSON: [0x1F91A70, FREE, 0x1D75420, FREE, FREE, FREE, RESUME],
    LOCK: [0x1508B00, ALLOC, "memcpy", 0x154C700, 0x2485330, 0x438AF2, 0x141E3A0,
           0x4592B0, 0x1548BB0, "memcpy", ALLOC, "memcpy", 0x6431848, 0x6431848,
           0x6431AC8, FREE, ABORT, 0x141E264, FREE, 0x24B4310, FREE, 0x15516F0,
           FREE, RESUME, 0x1680CAB],
    IP: [ALLOC, 0x6441BC8, 0x6441BC8, ALLOC, 0x4557F0, 0x6443ED8, FREE, 0x450790,
         0x456060, 0x6443ED8, FREE, ABORT, 0x2E55EC0, ABORT, FREE, RESUME,
         FREE, RESUME, 0x29F02E0, RESUME, 0x1680CAB],
}
ROLES = {
    FREE: "_rjem_sdallocx", ALLOC: "_rjem_malloc", ABORT: "handle_alloc_error",
    0x141E264: "handle_error", 0x1680CAB: "panic_in_cleanup", "memcpy": "memcpy",
    0x1F91A70: "deserialize_struct", 0x1D75420: "peek_error",
    0x1508B00: "node115_site_name", 0x154C700: "LockId3new", 0x2485330: "Display3fmt",
    0x141E3A0: "format_inner", 0x1548BB0: "node115_observer_create",
    0x24B4310: "observer_layout..Observer", 0x15516F0: "lock_id..LockId",
    0x2E55EC0: "reserve_rehash", 0x29F02E0: "drop_in_place",
}
CONSTANTS = {
    0x438AF2: b"\x0fprofiled_mutex/\xc0\x0c/acquire_all\0",
    0x4592B0: struct.pack("<d", 1.0),
    0x4557F0: b"\x53" * 16,
    0x450790: bytes(8) + b"\xff" * 8,
    0x456060: (0xA65AD9692065030D37AE65ED6E200EEF).to_bytes(16, "little"),
}
# A small value is a literal size, alignment or null pointer, others are relocated methods.
VTABLES = {
    0x6443ED8: [(0, None), (17, None), (1, None), (0x29AEE00, "type_id"),
                (0x25EBD70, "clone_box"), (0x29B07C0, "as_any"),
                (0x29B07B0, "as_any_mut"), (0x29B07D0, "into_any")],
    0x6431AC8: [(0x24B37B0, "drop_in_place"), (24, None), (8, None),
                (0x24A9A20, "call_once"), (0x2503400, "named"), (0x2503400, "named")],
}
REL = f"research/work-items/{HERE.name}"
SHARD = ROOT / "research/byte-windows/evm-rpc-router-callees.json"


def compiler_objects(directory, probe):
    from elftools.elf.elffile import ELFFile

    found = {}
    for path in sorted(directory.glob("*.rcgu.o")):
        with path.open("rb") as stream:
            if stream.read(4) != b"\x7fELF":
                continue
            obj = ELFFile(stream)
            require(obj["e_type"] == "ET_REL" and obj["e_machine"] == "EM_X86_64", "object")
            for idx, sec in enumerate(obj.iter_sections()):
                if not sec.name.startswith(".text."):
                    continue
                for addr, (size, _, _, owner, tags, *_) in TARGETS.items():
                    if probe != owner or not all(t in sec.name for t in tags):
                        continue
                    rel = obj.get_section_by_name(".rela" + sec.name)
                    require(rel["sh_info"] == idx and addr not in found, "unique relocation owner")
                    syms = obj.get_section(rel["sh_link"])
                    func, = (s for s in syms.iter_symbols()
                             if s["st_shndx"] == idx and s["st_info"]["type"] == "STT_FUNC")
                    require(func["st_value"] == 0 and func["st_size"] == sec["sh_size"] == size,
                            "complete STT_FUNC")
                    fields = []
                    for r in rel.iter_relocations():
                        ref = syms.get_symbol(r["r_info_sym"])
                        symbol = ref.name or obj.get_section(ref["st_shndx"]).name
                        fields.append(dict(offset=r["r_offset"], kind=r["r_info_type"],
                                           addend=r["r_addend"], symbol=symbol))
                    found[addr] = (sec.data(), func.name, sorted(fields, key=lambda r: r["offset"]))
    return found


def operand(body, va, field):
    # Use the ET_REL addend. The linker can rewrite a local symbol to its section
    # plus a bias, and the SHUFPD immediate follows the four-byte field.
    off = field["offset"]
    require(field["kind"] in (2, 4, 9), "field kind")
    return va + off + struct.unpack_from("<i", body, off)[0] - field["addend"]


def resolved(image, place, field):
    return image.slots[place] if field["kind"] == 9 else place


def direct(image, pc, dest):
    call = image.read(pc, 5)
    require(call[0] == 0xE8 and pc + 5 + struct.unpack_from("<i", call, 1)[0] == dest, "call site")
    return call.hex()


def frame_size(native, start):
    # Auxiliary functions can have multi-byte LSDA type offsets. Their extents
    # only need the 32-bit PC-relative FDE entry and range, not their LSDA.
    hdr = native.section(".eh_frame_hdr")
    require(hdr[:4] == bytes.fromhex("011b033b"), "frame index")
    base = native.sec[".eh_frame_hdr"]["addr"]
    count, = struct.unpack_from("<I", hdr, 8)
    idx = bisect_left(range(count), start - base,
                      key=lambda i: struct.unpack_from("<i", hdr, 12 + i*8)[0])
    key, ptr = struct.unpack_from("<ii", hdr, 12 + idx*8)
    pc = base + ptr + 8
    disp, size = struct.unpack("<iI", native.read(pc, 8))
    require(base + key == pc + disp == start, "FDE start")
    return size


def origin(native, addr):
    _, entry, pc, *_ = TARGETS[addr]
    end = entry + frame_size(native, entry)
    require(entry <= pc and pc + 5 <= end, "caller range")
    row = dict(start=entry, end=end, pc=pc, call=direct(native, pc, addr))
    if addr == LOCK:
        lea = native.read(0x2E37665, 7)
        loc = 0x2E3766C + struct.unpack_from("<i", lea, 3)[0]
        require(lea[:3] == b"\x48\x8d\x35" and loc == 0x6452DC0, "caller site lea")
        length, line, col = struct.unpack("<QII", native.read(loc + 8, 16))
        name = native.read(native.slots[loc], length).decode()
        require((name, line, col) == ("evm_rpc/src/method_router.rs", 58, 33), "caller location")
        require(native.read(0x2E376A1, 5) == b"\xba" + struct.pack("<I", 0x2D8) and
                native.read(0x2E376AC, 5) == b"\xbf" + struct.pack("<I", 0x2E8), "copy and Arc")
        row.update(location=loc, path=name, line=line, column=col)
    if addr == JSON:
        direct(native, 0x2E386B7, 0x1D78040)  # IgnoredAny
    if addr == IP:
        direct(native, 0x2E38BBD, 0x2F1B310)  # method hash
    return row


def check_data(image, dest, va):
    if dest == RESUME:
        jump = image.read(va, 6)
        slot = va + 6 + struct.unpack_from("<i", jump, 2)[0]
        require(jump[:2] == b"\xff\x25" and image.slots[slot] == "_Unwind_Resume", "PLT")
    elif dest in CONSTANTS:
        val = CONSTANTS[dest]
        require(image.read(va, len(val)) == val, "constant")
    elif dest in (0x6441BC8, 0x6431848):
        require(elf.empty_table(image.blob, image.sec, image.slots, va), "empty table")
    elif dest in VTABLES:
        methods = []
        for i, (expected, tag) in enumerate(VTABLES[dest]):
            off = va + 8*i
            if tag is None:
                require(off not in image.slots and image.read(off, 8) == struct.pack("<Q", expected),
                        "vtable header")
                continue
            value = image.slots[off]
            if hasattr(image, "names"):
                require(tag in image.names[value], "vtable method")
            else:
                require(value == expected, "vtable target")
            methods.append(value)
        return methods
    else:
        require(dest in ROLES, "unknown referent")


def helper(native, link, va, pc):
    """Size and uncredited helper comparison. No cascading registration."""
    name = link.names[pc]
    length, = {s[4] for s in link.syms if s[1] == 2 and s[3] == pc and s[4] and s[0] == name}
    code = link.read(pc, length)
    rel = [dict(offset=at-pc, kind=info & 0xffffffff, addend=add)
           for at, info, add in struct.iter_unpack("<QQq", link.section(".rela.text"))
           if pc <= at < pc + length]
    size = frame_size(native, va)
    row = dict(target=va, target_size=size, source=pc, source_size=len(code), symbol=name)
    if len(code) == size:
        row.update(relocations=rel, comparison=elf.bp.compare(code, native.read(va, size), rel))
    return row


def collect(native, directory):
    records, bodies, helpers = [], b"", []
    for probe, binary in PROBES.items():
        release = directory / probe / "release"
        link = Image(release / binary)
        refs = {}
        for addr, (code, name, fields) in compiler_objects(release / "deps", probe).items():
            _, va, linked, rel = link.function(name)
            require([(r["offset"], r["kind"]) for r in rel] ==
                    [(r["offset"], r["kind"]) for r in fields], "retained link fields")
            require(elf.bp.compare(code, linked, fields)["relocation_qualified"], "link changed code")
            edges = []
            for r, dest in zip(fields, EDGES[addr], strict=True):
                loc = operand(linked, va, r)
                value = resolved(link, loc, r)
                methods = check_data(link, dest, value)
                symbol = link.names.get(value, value if isinstance(value, str) else None)
                if dest in ROLES:
                    require(ROLES[dest] in symbol, (r, symbol))
                require(refs.setdefault(dest, value) == value, "shared referent")
                if methods:
                    for (target, tag), src in zip((m for m in VTABLES[dest] if m[1]), methods, strict=True):
                        require(refs.setdefault(target, src) == src, tag)
                target_loc = operand(native.read(addr, len(code)), addr, r)
                edges.append(dict(offset=r["offset"], target_operand=target_loc, target=dest,
                                  source_operand=loc, source=value, source_symbol=symbol, methods=methods))
            target = native.read(addr, len(code))
            records.append(dict(start=addr, end=addr + len(code), symbol=name, source_offset=len(bodies),
                                source_body_sha256=sha(code), target_body_sha256=sha(target),
                                linked_va=va, linked_bytes=linked.hex(), relocations=fields, bindings=edges,
                                target_fde=native.frame(addr), source_fde=link.frame(va), caller=origin(native, addr),
                                comparison=elf.bp.compare(code, target, fields)))
            bodies += code
        require(len(refs) == len(set(refs.values())), "referent bijection")
        for dest, pc in refs.items():
            if dest in (0x1F91A70, 0x1D75420, 0x2485330, 0x24B4310, 0x2E55EC0, 0x29F02E0) or any(
                    dest == ptr for table in VTABLES.values() for ptr, tag in table if tag):
                helpers.append(helper(native, link, dest, pc))
    return dict(target_sha256=elf.SHA256, records=records, helpers=helpers), bodies


def accepts(row, code, target):
    if len(target) != len(code):
        return False
    fields = row["relocations"]
    if not elf.bp.compare(code, target, fields)["relocation_qualified"]:
        return False
    return all(operand(target, row["start"], r) == b["target_operand"]
               for r, b in zip(fields, row["bindings"], strict=True))


def controls(row, code, target):
    require(accepts(row, code, target), "original body")
    for i, byte in enumerate(target):
        changed = target[:i] + bytes([byte ^ 1]) + target[i+1:]
        require(not accepts(row, code, changed), f"bit flip {i}")
    for changed in (target[:-1], target + b"\0", target[1:] + target[:1]):
        require(not accepts(row, code, changed), "extent/shift")
    fields = row["relocations"]
    for i in range(len(fields)):
        require(not elf.bp.compare(code, target, fields[:i] + fields[i+1:])["relocation_qualified"],
                "unneeded field")


def replay(native, doc, bodies):
    require(doc["target_sha256"] == elf.SHA256, "digest")
    require(sorted(r["start"] for r in doc["records"]) == sorted(TARGETS), "function set")
    windows = []
    pos = 0
    for index, row in enumerate(doc["records"]):
        addr = row["start"]
        size, _, _, _, tags, dep, label = TARGETS[addr]
        end = addr + size
        require(row["end"] == end and row["source_offset"] == pos, "body extent")
        code = bodies[pos:pos+size]
        target = native.read(addr, size)
        require(sha(code) == row["source_body_sha256"] and sha(target) == row["target_body_sha256"],
                "body hashes")
        require(all(t in row["symbol"] for t in tags), "compiler symbol")
        nf, sf = native.frame(addr), row["source_fde"]
        require(row["target_fde"] == nf and nf["range"] == sf["range"] == size, "FDE")
        require(nf["cfi"] == sf["cfi"] and nf["sites"] == sf["sites"], "CFI / LSDA")
        require(row["caller"] == origin(native, addr), "caller")
        fields = row["relocations"]
        score = elf.bp.compare(code, target, fields)
        require(row["comparison"] == score and score["relocation_qualified"], "comparison")
        linked = bytes.fromhex(row["linked_bytes"])
        require(elf.bp.compare(code, linked, fields)["relocation_qualified"], "link drift")
        for field, edge, dest in zip(fields, row["bindings"], EDGES[addr], strict=True):
            off = field["offset"]
            require(code[off:off+4] == bytes(4) and edge["offset"] == off, "object field")
            loc = operand(target, addr, field)
            require(loc == edge["target_operand"] and resolved(native, loc, field) == edge["target"]
                    == dest, "target referent")
            require(operand(linked, row["linked_va"], field) == edge["source_operand"], "linked field")
            if field["kind"] != 9:
                require(edge["source"] == edge["source_operand"], "direct referent")
            if dest in ROLES:
                require(ROLES[dest] in edge["source_symbol"], "compiled role")
            methods = check_data(native, dest, dest)
            if methods:
                for t, b in zip(methods, edge["methods"], strict=True):
                    require(any(h["target"] == t and h["source"] == b for h in doc["helpers"]),
                            "vtable correspondence")
        controls(row, code, target)
        evidence = f"{REL}/records.json"
        window = dict(id=f"node115-i3922-router-callees-{addr:x}", label=f"{label} ({addr:#x})",
                      component="evm-rpc", target="node115", start=addr, end=end, target_body_sha256=sha(target),
                      source=dict(path=f"{REL}/bodies.bin", encoding="binary", offset=pos, length=size,
                                  body_sha256=sha(code)),
                      source_kind="published-crate rebuild" if dep else "first-party clean-room rebuild",
                      boundary_basis="Complete #115 FDE and equal-size Rust STT_FUNC with matching CFI and LSDA. "
                                     "Only original ET_REL fields excluded. See verify.py for their bindings.",
                      evidence=evidence,
                      relocations=dict(path=evidence, pointer=["records", index, "relocations"]))
        if dep:
            window.update(dependency="vendored-crates", dependency_identity=f"vendored-crates:{dep}")
        if addr != LOCK:  # node115-nr-dec24-w21-2502450 already covers the constructor.
            windows.append(window)
        print(f"{addr:#x}..{end:#x} raw {score['raw_equal_bytes']}/{size}, {len(fields)} fields, "
              f"fixed {score['equal_non_relocation_bytes']}/{score['non_relocation_bytes']}, "
              f"LSDA sites {len(nf['sites']['call_sites'])}, caller {row['caller']['pc']:#x}")
        pos += size
    require(pos == len(bodies), "trailing object bytes")
    print(f"Rejected {pos} one-bit changes, all single field omissions and all extent/shift controls")
    return dict(schema_version=1, windows=windows)


def identity(doc):
    # Legacy rustc symbol suffixes and LLVM anonymous labels vary by build
    # directory. Retain them in the original records. Never alter object bytes.
    def symbol(name):
        return re.sub(r"17h[0-9a-f]{16}E$|(?<=Lanon\.)[0-9a-f]{32}", "", name or "")

    functions = {}
    for row in doc["records"]:
        fields = [(f["offset"], f["kind"], f["addend"], symbol(f["symbol"])) for f in row["relocations"]]
        edges = [(b["target_operand"], b["target"], symbol(b["source_symbol"])) for b in row["bindings"]]
        functions[row["start"]] = (row["end"], symbol(row["symbol"]), fields, edges,
                                   row["target_fde"], row["caller"], row["comparison"])
    helpers = {h["target"]: (h["target_size"], h["source_size"], symbol(h["symbol"]),
                             h.get("comparison", {}).get("relocation_qualified")) for h in doc["helpers"]}
    return functions, helpers


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--build", type=Path, action="append", help="output from build.sh")
    parser.add_argument("--write", action="store_true", help="save fresh comparisons and byte shard")
    args = parser.parse_args()
    native = Image(elf.NODE, True)
    print(HERE.name, elf.SHA256)
    records = HERE / "records.json"
    objects = HERE / "bodies.bin"
    builds = args.build or []
    require(len({d.resolve() for d in builds}) == len(builds), "distinct builds")
    if args.write:
        require(builds, "--write requires --build")
        doc, bodies = collect(native, builds.pop(0))
    else:
        doc, bodies = json.loads(records.read_text()), objects.read_bytes()
    shard = replay(native, doc, bodies)
    for directory in builds:
        other, obj = collect(native, directory)
        require(replay(native, other, obj) == shard, "shard drift")
        require(obj == bodies and identity(other) == identity(doc), "rebuild drift")
        print("Compiler bytes and field bindings reproduced. Fresh record SHA-256",
              sha((json.dumps(other, indent=2, sort_keys=True) + "\n").encode()))
    for path, content in ((records, (json.dumps(doc, indent=2, sort_keys=True) + "\n").encode()),
                          (objects, bodies), (SHARD, (json.dumps(shard, indent=2, sort_keys=True) + "\n").encode())):
        if args.write:
            path.write_bytes(content)
        if path == SHARD:
            live_shard, exp_shard = json.loads(path.read_bytes()), json.loads(content)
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
            require(path.read_bytes() == content, path.name)
        print(sha(content), path.name)


if __name__ == "__main__":
    main()
