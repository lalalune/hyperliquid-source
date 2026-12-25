"""RE-011 #3922. #115 log-size error object, code dispatch and caller proof. MIT."""
import argparse
import json
from pathlib import Path
import struct
import subprocess
import sys

from build import HERE, RUST, compile_probe, dependencies

sys.path.insert(0, "research/work-items/RE-011-i3922-call-result")
from check_result import (RESUME, byte_progress, check_plt, digest, direct,
                          readers, registry, require, unwind)

BIN, DOC = HERE / "error.bin", HERE / "records.json"
START, END, TABLE = 0x17024e0, 0x1702680, 0x47e0fc
POLL, COLLECT = 0x2a2cb70, 0x16bffa0
TYPES = ("DATA", "BORROWED_DATA", "OWNED_MSG")
# GOTPCREL slots, the imported memcpy slot, three PLT32 targets and the PC32 table.
GOT = {0x64df4a0: 0x635de30, 0x64df498: 0x141e264, 0x64df480: 0x6355830, 0x64df508: "memcpy"}
EDGES = [
    ("serde_json3raw12to_raw_value", 0x173eb20),
    ("drop_in_place$LT$core..result..Result$LT$alloc..boxed..Box$LT$serde_json..raw..RawValue", 0x1703f30),
    ("_rjem_sdallocx", 0x64df4a0),
    (".rodata.", TABLE),
    ("raw_vec12handle_error", 0x64df498),
    ("_rjem_malloc", 0x64df480),
    ("memcpy", 0x64df508),
    ("_rjem_sdallocx", 0x64df4a0),
    ("_Unwind_Resume", RESUME),
]


def roots(image):
    require(image.fdes[POLL] == 0x2a2f0c7 and image.fdes[COLLECT] == 0x16c0596
            and image.fdes[START] == END, "FDEs")
    require(image.relative[0x64458a0+24] == POLL, "getLogs handler table")
    site, slot = 0x2a2e341, 0x64e21c8
    require(image.read(site, 6, ".text") == b"\xff\x15" + struct.pack("<i", slot-site-6)
            and image.relative[slot] == COLLECT, "collector binding")
    calls = direct(image, COLLECT, START, 1)
    require(calls == [0x16c0497] and direct(image, 0x173f9b0, START, 1) == [0x173fa91],
            "collector and parameter error call sites")
    for pc, op, address, value in [
        (0x16c0449, "488d05", 0x4595c8, struct.pack("<Q", 1 << 20)),
        (0x16c0461, "488d35", 0x448d8a, b"\x16Exceeded max limit of \xc0\x00"),
        (0x16c047e, "488d15", 0x47c3cd, b"Response is too big"),
    ]:
        require(image.read(pc, 7, ".text") == bytes.fromhex(op) + struct.pack("<i", address-pc-7)
                and image.read(address, len(value), ".rodata") == value, "size or message")
    require(image.read(0x16c048a, 10, ".text") == b"\xb9" + struct.pack("<I", 19)
            + b"\xbe" + struct.pack("<i", -32008), "message length and error code")
    require(image.read(0x16c04da, 3, ".text") == b"\xc6\x07\x24", "boxed error tag")
    return dict(poll=POLL, slot=slot, site=site, collector=COLLECT,
                calls=calls, named_argument=0x173fa91, resume=check_plt(image))


def extract(objects):
    pointers, constructors = {}, {}
    for data in objects:
        obj = unwind.Object(data)
        for name_at, kind, sec, pos, size in obj.syms:
            tag = obj.text(name_at)
            if tag in TYPES and kind == 1 and sec:
                require(size == 8 and tag not in pointers, "named function pointer")
                k, sym, add = obj.relocations(sec)[pos]
                require((k, add) == (1, 0), "R_X86_64_64")
                pointers[tag] = obj.text(obj.syms[sym][0])
        for names, sec, pos, size in obj.functions():
            name = names[0]
            if "jsonrpsee_types5error11ErrorObject5owned" not in name:
                continue
            require(name not in constructors and pos == 0, "constructor section")
            body, mask = obj.body(sec, pos, size)
            fields, table = [], []
            for off, (k, index, add) in sorted(obj.relocations(sec).items()):
                string, _, section, base, _ = obj.syms[index]
                symbol = obj.text(string)
                if not symbol and k == 4:
                    symbol, = [n[0] for n, s, b, _ in obj.functions() if s == section and b == base]
                if k == 2:
                    require(base == 0 and obj.section(section) == bytes(16), "dispatch table")
                    symbol = obj.section_name(section)
                    require(symbol == ".rodata." + name, "dispatch section")
                    for at, (subkind, target, delta) in sorted(obj.relocations(section).items()):
                        _, _, dest, offset, _ = obj.syms[target]
                        require(subkind == 2 and dest == sec and offset == 0, "dispatch PC32")
                        table.append(dict(offset=at, kind=subkind, addend=delta))
                fields.append(dict(offset=off, kind=k, addend=add, symbol=symbol))
            require(sorted(mask) == [(f["offset"], 4) for f in fields], "RELA mask")
            constructors[name] = (body, fields, table, obj.frame(sec, pos))
    require(set(pointers) == set(TYPES) and set(pointers.values()) == set(constructors)
            and len(constructors) == 3, "monomorphization controls")
    return {key: (name, *constructors[name]) for key, name in pointers.items()}


def place(image, body, fields):
    placed = bytearray(body)
    for f, (part, ref) in zip(fields, EDGES, strict=True):
        offset = f["offset"]
        kind = 2 if ref == TABLE else 9 if ref in GOT else 4
        require((f["kind"], f["addend"]) == (kind, -4) and part in f["symbol"], "symbol binding")
        dest = GOT.get(ref, ref)
        if kind == 9:
            require((image.imports if dest == "memcpy" else image.relative)[ref] == dest,
                    "GOT destination")
        if dest not in ("memcpy", TABLE, RESUME):
            require(dest in image.fdes, "callee FDE")
        require(body[offset:offset+4] == bytes(4), "unplaced field")
        struct.pack_into("<i", placed, offset, ref-START-offset-4)
        f.update(reference=ref, destination=dest)
    return bytes(placed)


def dispatch(table):
    result = bytearray(16)
    require(len(table) == 4, "four code branches")
    for i, field in enumerate(table):
        at = field["offset"]
        require(field["kind"] == 2 and at == 4*i, "PC32 branch")
        struct.pack_into("<i", result, at, START + field["addend"] - TABLE - at)
    return bytes(result)


def verify(image, target, symbol, body, fields, table):
    code = image.read(START, END-START, ".text")
    stats = byte_progress.compare(body, code, fields)
    placed = place(image, body, fields)
    require(stats["relocation_qualified"] and placed == code, "constructor placement")
    jump = dispatch(table)
    require(jump == image.read(TABLE, 16, ".rodata"), "four error-code destinations")
    branches = [TABLE + i for i in struct.unpack("<4i", jump)]
    require(branches == [0x170256c, 0x17025cc, 0x17025a4, 0x17025b0], "jump destinations")
    same = [a for a, f in target.fdes.items() if f["end"]-a == len(body)]
    matches = [a for a in same if byte_progress.compare(
        body, image.read(a, len(body), ".text"), fields)["relocation_qualified"]]
    require(matches == [START], "ambiguous candidate")
    require(not byte_progress.compare(body, code, fields[1:])["relocation_qualified"], "missing field")
    require(not byte_progress.compare(body, bytes([code[0] ^ 1]) + code[1:],
                                      fields)["relocation_qualified"], "opcode")
    try:
        byte_progress.compare(body[:-1], code, fields)
    except ValueError:
        pass
    else:
        raise ValueError("short body")
    changed = bytearray(code)
    off = fields[0]["offset"]
    struct.pack_into("<i", changed, off, 0x1703f30 - START - off - 4)
    require(byte_progress.compare(body, changed, fields)["relocation_qualified"]
            and placed != changed, "redirected serialization")
    require(dispatch([dict(table[0], addend=table[0]["addend"]+1), *table[1:]]) != jump,
            "wrong table entry")
    frame = target.frame(START)
    return dict(start=START, end=END, symbol=symbol, source_offset=0, fde=target.fdes[START],
                source_body_sha256=digest(body), target_body_sha256=digest(code),
                placed_sha256=digest(placed), relocations=fields, table=table, dispatch=jump.hex(),
                branches=branches, cfa=frame["cfa"].hex(), cie=frame["cie"].hex(),
                lsda=frame["lsda"].hex(), personality=frame["personality"], sites=frame["sites"],
                filters=frame["filters"], matches=matches, equal_length=len(same), **stats)


def negative(name, body, fields):
    require(len(body) != END-START and "ErrorObject5owned" in name, "constructor control")
    return dict(symbol=name, body=body.hex(), length=len(body), relocations=fields)


def rebuild(work, target):
    args = dependencies(work)
    candidates = extract(compile_probe(work, args))
    require(candidates == extract(compile_probe(work, args)), "second build")
    symbol, body, fields, table, frame = candidates.pop("DATA")
    expected = target.frame(START)
    require(not unwind.differences(frame, expected) and frame["sites"] == expected["sites"]
            and frame["filters"] == expected["filters"], "unwind")
    controls = {key: negative(*value[:3]) for key, value in candidates.items()}
    print("Two independent compilations agree. Probe tests and unwind comparison passed.")
    return symbol, body, fields, table, controls


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--work", type=Path, default=Path("work/log-size-error"))
    parser.add_argument("--write", action="store_true")
    parser.add_argument("--rebuild", action="store_true")
    args = parser.parse_args()
    image, target = readers.Image(), unwind.load_target()
    require(digest(image.data) == digest(target.data) == readers.SHA, "node")
    callers = roots(image)
    if args.rebuild or args.write:
        compiler = subprocess.check_output(["rustc", "+1.95.0", "--version"], text=True).strip()
        symbol, body, fields, table, controls = rebuild(args.work.resolve(), target)
    else:
        doc = json.loads(DOC.read_bytes())
        row, = doc["records"]
        compiler, symbol, body = doc["compiler"], row["symbol"], BIN.read_bytes()
        fields, table = row["relocations"], row["table"]
        controls = {key: negative(c["symbol"], bytes.fromhex(c["body"]), c["relocations"])
                    for key, c in doc["controls"].items()}
    require({key: c["length"] for key, c in controls.items()} == {
        "BORROWED_DATA": 411, "OWNED_MSG": 338}, "control lengths")
    row = verify(image, target, symbol, body, fields, table)
    inputs = {f: digest((HERE / f).read_bytes()) for f in ("Cargo.toml", "Cargo.lock", "error.rs", "build.py")}
    doc = dict(packet=HERE.name, component="evm-rpc", issue=3922, target_sha256=readers.SHA,
               compiler=compiler, rustc_flags=RUST, inputs=inputs, callers=callers,
               records=[row], controls=controls)
    data = (json.dumps(doc, sort_keys=True, indent=1) + "\n").encode()
    if args.write:
        DOC.write_bytes(data)
        BIN.write_bytes(body)
    require(DOC.read_bytes() == data and BIN.read_bytes() == body, "packet drift")
    print(HERE.name, "node #115", readers.SHA, compiler)
    print(hex(START), hex(END), "bytes", len(body), "raw equal", row["raw_equal_bytes"],
          "non-relocation equal", row["equal_non_relocation_bytes"], "relocations", len(fields))
    print("LSDA rows", len(row["sites"]), "bytes", len(row["lsda"])//2,
          "unique match among", row["equal_length"], "equal-length FDEs")
    print("source", digest(body), "placed", row["placed_sha256"])
    print("Dispatch table", hex(TABLE), [hex(x) for x in row["branches"]])
    print("Rejected borrowed data (411 bytes), owned message (338 bytes), short extent, wrong opcode,")
    print("missing field, redirected serializer and incorrect jump table.")


if __name__ == "__main__":
    main()
