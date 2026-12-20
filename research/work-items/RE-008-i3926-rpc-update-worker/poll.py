"""Prove which receive helper the tested queue uses and check every placement."""
import io
import json
from pathlib import Path
import struct
import sys

from elftools.elf.elffile import ELFFile

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.path.insert(0, str(ROOT / "tools"))
import unwind_compare_115 as elf
from byte_progress import compare, digest, require

START, END = 0x5AABB20, 0x5AABD15
CALL = 0x4FAFAB4
DESTRUCTORS = {70: 0x4E39140, 432: 0x5CDF410}
POP = 0x5819590
LOCATION = 0x64C6648
RESUME = 0x63F0A50
CONTEXT = -0x1130
# Offset in this instantiation -> (ELF type, symbol role, destination or TP offset).
FIELDS = {
    23: (22, "tokio7runtime7context7CONTEXT", CONTEXT),
    70: (2, "thread_local6native5eager7destroy", DESTRUCTORS[70]),
    79: (9, "10linux_like8register", 0x64E0510),
    167: (4, "list11Rx$LT$T$GT$3pop", POP),
    204: (9, "AtomicWaker15register_by_ref", 0x64E0518),
    225: (4, "list11Rx$LT$T$GT$3pop", POP),
    382: (2, "coop location", LOCATION),
    388: (9, "tokio7runtime7context5defer", 0x64E0520),
    408: (22, "tokio7runtime7context7CONTEXT", CONTEXT),
    432: (2, "thread_local6native5eager7destroy", DESTRUCTORS[432]),
    441: (9, "10linux_like8register", 0x64E0510),
    469: (9, "7process5abort", 0x64E02E8),
    483: (9, "RestoreOnPending", 0x64E0528),
    491: (4, "_Unwind_Resume", RESUME),
    497: (9, "panic_in_cleanup", 0x64DF4C0),
}
SLOTS = {0x64E0510: 0x5CA0D20, 0x64E0518: 0x5CE91B0, 0x64E0520: 0x5CF3B90,
         0x64E02E8: 0x5C9B050, 0x64E0528: 0x5CF2FF0, 0x64DF4C0: 0x1680CAB}


def displacement(raw, off):
    return struct.unpack_from("<i", raw, off)[0]


def read(image, section, va, length):
    pos = image._offset(section, va)
    image._offset(section, va + length - 1)
    return image.data[pos:pos+length]


def verify_location(image, addr):
    path = image.slots[addr]
    ptr = int(path, 16) if path.startswith("0x") else image.symbols[path]
    size, line, col = struct.unpack("<QII", read(image, ".data.rel.ro", addr + 8, 16))
    require((line, col) == (397, 13) and
            read(image, ".rodata", ptr, size).endswith(b"/src/task/coop/mod.rs"), "yield Location")


def verify_resume(image, addr):
    jump = read(image, ".plt", addr, 6)
    require(jump[:2] == b"\xff\x25", "resume jump")
    slot = addr + 6 + displacement(jump, 2)
    names = [n for n, _, _ in image._symtab(".dynsym", ".dynstr")]
    rela = image.secs[".rela.plt"]
    data = image.data[rela["offset"]:rela["offset"]+rela["size"]]
    require([names[k >> 32] for pos, k, add in struct.iter_unpack("<QQq", data)
             if pos == slot and k & 0xffffffff == 7 and not add] == ["_Unwind_Resume"], "resume import")


def tls(linked, symbol):
    binary = ELFFile(io.BytesIO(linked.data))
    segment, = [s for s in binary.iter_segments() if s["p_type"] == "PT_TLS"]
    sym, = binary.get_section_by_name(".symtab").get_symbol_by_name(symbol)
    require(sym["st_info"]["type"] == "STT_TLS" and sym["st_size"] == 80, "Tokio context")
    align = segment["p_align"]
    size = (segment["p_memsz"] + align - 1) // align * align
    return sym["st_value"] - size


def validate_target(node):
    site = node.body(CALL, 5)
    require(site[0] == 0xE8 and CALL + 5 + displacement(site, 1) == START, "worker caller")
    require(node.fdes[START]["end"] == END, "poll extent")
    for slot, va in SLOTS.items():
        require(node.slots[slot] == hex(va) and va in node.fdes, "GOT binding")
    for addr in DESTRUCTORS.values():
        require(node.frame(addr)["range"] == 71, "context destructor")
    verify_location(node, LOCATION)
    verify_resume(node, RESUME)
    # Bind the displacement independently of this worker, using two other
    # measured PollFn instantiations. Require each complete #115 body hash.
    reference = HERE.parent / "RE-012-node115-channel-forwarder-inlined/records.json"
    rows = {r["start"]: r for r in json.loads(reference.read_bytes())["records"]}
    for va in (0x2CDDEB0, 0x2CE0F40):
        row = rows[va]
        b = node.body(va, row["end"] - va)
        require(digest(b) == row["target_body_sha256"], "sibling helper")
        offsets = [r["offset"] for r in row["relocations"] if r["kind"] == 22]
        require(offsets == [20, 403] and
                all(displacement(b, off) == CONTEXT for off in offsets), "sibling TLS")


def place(source, records, start=START, bindings=None):
    """Apply compiler RELAs. IE-to-LE changes a register load to an immediate."""
    require(len(source) == END - START, "function length")
    require([row["offset"] for row in records] == list(FIELDS), "offsets")
    out = bytearray(source)
    for row in records:
        off = row["offset"]
        kind, name, dest = FIELDS[off]
        require((row["kind"], row["width"], row["addend"], row["role"], row["destination"]) ==
                (kind, 4, -4, name, dest) and source[off:off+4] == bytes(4), "ELF field")
        address = bindings[off] if bindings is not None else dest
        if kind == 22:
            require(row.get("relaxation") == "gottpoff-ie-le", "TLS relaxation")
            rex, opcode, modrm = source[off-3:off]
            require(rex == 0x4C and opcode == 0x8B and modrm & 0xC7 == 5, "TLS register")
            out[off-3:off] = bytes((0x49, 0xC7, 0xC0 | ((modrm >> 3) & 7)))
            value = address
        else:
            require("relaxation" not in row, "unexpected relaxation")
            value = address - start - off - 4
        struct.pack_into("<i", out, off, value)
    return bytes(out)


def from_receiver(folder):
    """Resolve the direct call in the real metered receiver, before matching any bytes."""
    functions = {}
    for path in sorted(folder.glob("check.check.*rcgu.o")):
        obj = elf.Object(path.read_bytes())
        for syms, sec, offset, size in obj.functions():
            if not offset and size == len(obj.section(sec)):
                for name in syms:
                    functions.setdefault(name, []).append((obj, sec))
    calls = []
    for name, items in functions.items():
        if "net_utils7channel17Receiver" in name and "4recv28_" in name:
            for obj, sec in items:
                for off, (kind, sym, add) in obj.relocations(sec).items():
                    dest = obj.symbol(sym)
                    if "PollFn" in dest and "4poll" in dest:
                        require((kind, add) == (4, -4) and obj.section(sec)[off-1] == 0xE8,
                                "receiver edge")
                        calls.append((name, off, dest))
    require(len(calls) == 1, "expected one metered receive poll binding")
    caller, off, callee = calls[0]
    (obj, sec), = functions[callee]
    return obj, sec, caller, off, callee


def inspect(folder, node):
    validate_target(node)
    obj, section, receiver, call_off, name = from_receiver(folder)
    local = elf.Image((folder / "check").read_bytes())
    pc, caller = local.symbols[name], local.symbols[receiver]
    require(caller + call_off + 4 + displacement(local.body(caller, call_off + 4), call_off) == pc,
            "linked receiver edge")
    raw = obj.section(section)
    source_frame = obj.frame(section, 0)
    frame = node.frame(START)
    require(not elf.differences(source_frame, frame) and
            not elf.differences(local.frame(pc), frame), "poll unwind")
    linked = local.body(pc, len(raw))
    symbols, locations, fields, bindings = {}, {}, [], {}
    for off, (kind, i, add) in sorted(obj.relocations(section).items()):
        want, role, dst = FIELDS[off]
        label = obj.symbol(i)
        require((kind, add) == (want, -4), "relocation kind")
        require(dst == LOCATION or role in label, f"symbol at {off}")
        require(symbols.setdefault(dst, label) == label, "split operand")
        actual = pc + off + 4 + displacement(linked, off)
        field = dict(offset=off, kind=kind, width=4, addend=add, role=role, destination=dst)
        if kind == 22:
            actual = tls(local, label)
            field["relaxation"] = "gottpoff-ie-le"
        elif kind == 9:
            require(local.slots[actual] == label, "linked GOT")
        elif dst == RESUME:
            verify_resume(local, actual)
        else:
            require(local.names[actual] == label, "linked symbol")
            if dst == LOCATION:
                verify_location(local, actual)
            elif off in DESTRUCTORS:
                require(not elf.differences(local.frame(actual), node.frame(dst)), "destructor frame")
        require(locations.setdefault(dst, actual) == actual, "split linked target")
        bindings[off] = actual
        fields.append(field)
    require(len(set(symbols.values())) == len(set(locations.values())) == len(symbols),
            "merged operands")
    target = node.body(START, END-START)
    require(place(raw, fields, pc, bindings) == linked, "independent link")
    require(place(raw, fields) == target, "target placement")
    counts = compare(raw, target, fields)
    require(counts["relocation_qualified"], "fixed differences")
    print(f"worker {CALL:#x} -> {START:#x}, metered receiver +{call_off:#x} -> PollFn")
    print("TLS offsets (local, node)", bindings[23], CONTEXT)
    print("pop lengths (local, node)", local.frame(bindings[167])["range"], node.frame(POP)["range"])
    return raw, dict(start=START, end=END, source_offset=0, source_body_sha256=digest(raw),
                     target_body_sha256=digest(target), relocations=fields, comparison=counts,
                     cie=frame["cie"].hex(), personality=frame["personality"],
                     cfa=frame["cfa"].hex(), table=frame["lsda"].hex(), sites=frame["sites"])
