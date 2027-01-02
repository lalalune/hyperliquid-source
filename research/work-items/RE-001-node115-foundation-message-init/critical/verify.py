"""RE-001 #3906. Compare the compiled critical initializer and its unwind edges."""
import argparse
import json
from pathlib import Path
import runpy
import struct
import sys

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[3]
sys.path.insert(0, str(ROOT / "tools"))
from bole_rate115 import SHA256, load_image
from byte_progress import compare, digest, require

prior = runpy.run_path(str(HERE.parent / "verify.py"))
read, fields, destination = (prior[k] for k in ("read", "fields", "destination"))
START, END = 0x150C020, 0x150C1DE
# Offset, ELF relocation kind, #115 PC-relative destination. For the second
# half of the table descriptor, R_X86_64_PC32 has addend +12 instead of -4.
EDGES = [
    (14, 2, 0x63FC1B8), (22, 4, 0x154A360),
    (29, 2, 0x63FC1D0), (39, 4, 0x1549E20),
    (50, 9, 0x64DF480), (66, 2, 0x465B7C),
    (285, 2, 0x63FC200), (299, 2, 0x63FC210),
    (386, 9, 0x64DF498), (401, 4, 0x150C320),
    (409, 4, 0x150C3C0), (417, 9, 0x64DF4C0),
    (428, 4, 0x150C3C0), (436, 4, 0x63F0A50),
    (442, 9, 0x64DF4C0),
]
SLOTS = {
    0x64DF480: ("_rjem_malloc", 0x6355830),
    0x64DF498: ("5alloc7raw_vec12handle_error", 0x141E264),
    0x64DF4C0: ("4core9panicking16panic_in_cleanup", 0x1680CAB),
}
LABEL = b"N/A (non-production)"
TYPES = {22: b"alloc::vec::Vec<alloc::string::String>", 39: b"alloc::string::String"}


def check_edges(linked, masks):
    require(len(masks) == len(EDGES), "edge count")
    for field, (at, kind, address) in zip(masks, EDGES, strict=True):
        require(field == dict(offset=at, kind=kind, addend=12 if at == 299 else -4),
                f"relocation {at}")
        require(destination(START, linked, field) == address, f"destination {at}")


def check_data(label, descriptor, controls, lsda, expected):
    require(label == LABEL, "non-production label")
    require(descriptor == bytes(32) and controls == b"\xff" * 16, "empty table")
    require(len(lsda) == 44 and lsda == expected, "LSDA bytes")


def source_location(obj, section):
    zero, length, line, column = struct.unpack("<QQII", obj.data[section])
    (p, k, addend, (_, path, offset)), = obj.operands(section)
    require((zero, p, k, column) == (0, 0, 1, 13), "source Location")
    at = offset + addend
    require(0 <= at and at + length <= len(obj.data[path]), 'source path bounds')
    name = obj.data[path][at:at+length].decode()
    driver = HERE / "driver.rs"
    require(name == str(driver.relative_to(ROOT)) and
            driver.read_text().splitlines()[line-1][column-1:] == "load(),", "source call")
    return [name, line, column]


def unwind_resume(im, address):
    stub = read(im, address, 6)
    slot = address + 6 + struct.unpack_from("<i", stub, 2)[0]
    require(stub[:2] == b"\xff\x25" and slot == 0x64EE178, "PLT")
    table = im.named[".rela.plt"]
    data = read(im, table["address"], table["size"])
    (info, addend), = [(i, a) for v, i, a in struct.iter_unpack("<QQq", data) if v == slot]
    require(info & 0xffffffff == 7 and not addend, "JUMP_SLOT")
    symbol = im.named[".dynsym"]["address"] + (info >> 32) * 24
    index, = struct.unpack("<I", read(im, symbol, 4))
    name = read(im, im.named[".dynstr"]["address"] + index, 15)
    require(name == b"_Unwind_Resume\0", "PLT import")
    return slot


def cleanup(im, obj, section, target, previous):
    # Only the owner gets a new window. Check both old drop windows again
    # from this compilation, including the allocator destinations.
    row, = [r for r in previous["records"] if r["start"] == target]
    data = obj.data[section]
    require(im.exact_fde(target) == (target, row["end"]), "drop FDE")
    actual = read(im, target, row["end"] - target)
    masks = fields(obj, section)
    require(digest(data) == row["source_body_sha256"] and masks == row["relocations"] and
            compare(data, actual, masks) == row["comparison"], "drop body")
    for field, (_, _, _, (sym, _, _)) in zip(masks, obj.operands(section), strict=True):
        require(sym == "_rjem_sdallocx" and destination(target, actual, field) == 0x64DF4A0
                and im.relative()[0x64DF4A0] == 0x635DE30, "drop release")
    return digest(data)

def verify(im, directory):
    # Reuse the existing digest-specific tracker names, dataflow and
    # exception-region checks without changing that packet's negative.
    context = prior["context"](im)
    refs = im.relative()
    require(refs[0x64EFEB8] == START and im.exact_fde(START) == (START, END), "owner")
    linked = read(im, START, END - START)
    previous = json.loads((HERE.parent / "records.json").read_bytes())
    old = previous["negative"]
    require(old["target_body_sha256"] == digest(linked) and
            len(bytes.fromhex(old["source_hex"])) == 432, "preserve counterexample")

    index, _ = prior["scope"]["worker"]["release"]["inputs"](directory)
    symbol, = [n for n in index if "6driver5State10initialize17" in n]
    obj, section = index[symbol]
    raw = obj.data[section]
    masks = fields(obj, section)
    check_edges(linked, masks)
    metrics = compare(raw, linked, masks)
    require(metrics["relocation_qualified"] and metrics["raw_equal_bytes"] == 396, "owner code")
    table = ".gcc_except_table." + symbol
    lsda = obj.data[table]
    require(not list(obj.operands(table)), "LSDA relocations")
    target_table = read(im, context["lsda"], len(lsda))
    require([refs.get(i) for i in range(0x63FC200, 0x63FC220, 8)] ==
            [0x450150, None, None, None], "table pointer")
    node_data = (read(im, 0x465B7C, 20), read(im, 0x63FC200, 32), read(im, 0x450150, 16))
    check_data(*node_data, target_table, lsda)
    binds = []
    for (offset, kind, va), (_, _, addend, (name, key, value)) in zip(
            EDGES, obj.operands(section), strict=True):
        require(value == 0, "source symbol offset")
        row = dict(offset=offset, symbol=name, destination=va)
        if offset in (14, 29):
            src = source_location(obj, key)
            target = im.location(va, refs)
            require(target == ("base/src/crit_msg.rs", 766 + (offset == 29), 13), "tracker site")
            row.update(source_location=src, target_location=list(target))
        elif offset in TYPES:
            names = [obj.data.get(s) for _, _, _, (_, s, _) in obj.operands(key)]
            require("6driver4load17" in name and TYPES[offset] in names, "loader type")
            info = context["sources"][int(offset == 39)]
            require(info["start"] == va, "tracker target")
            row.update(source_type=TYPES[offset].decode(), tracker=info)
        elif offset == 66:
            require(obj.data[key] == LABEL and not list(obj.operands(key)), "label bytes")
            row.update(label=LABEL.decode())
        elif offset in (285, 299):
            (p, k, a, (_, controls, v)), = obj.operands(key)
            require((p, k, a, v) == (0, 1, 0, 0) and va - addend - 4 == 0x63FC200,
                    "empty table relocation")
            check_data(LABEL, obj.data[key], obj.data[controls], lsda, target_table)
            row.update(group=0x450150, data_offset=addend+4)
        elif kind == 9:
            suffix, resolved = SLOTS[va]
            require(name.endswith(suffix) and refs[va] == resolved, "GOT slot")
            row.update(resolved=resolved)
        elif offset == 436:
            require(name == "_Unwind_Resume", "unwind symbol")
            row.update(slot=unwind_resume(im, va))
        else:
            ty = "alloc..string" if offset == 401 else "alloc..vec..Vec"
            require("drop_in_place" in name and "driver..Cache$LT$" + ty in name, "drop type")
            row.update(source_body_sha256=cleanup(im, obj, key, va, previous))
        binds.append(row)
    require(binds[2]["source_location"][1] == binds[0]["source_location"][1] + 1, "locations")
    require(binds[6]["symbol"] == binds[7]["symbol"], "shared empty descriptor")
    require(binds[10]["symbol"] == binds[12]["symbol"], "nested drop reuse")
    doc = dict(target_sha256=SHA256, start=START, end=END, symbol=symbol,
               source_body_sha256=digest(raw), target_body_sha256=digest(linked),
               comparison=metrics, relocations=masks, bindings=binds,
               unwind=dict(address=context["lsda"], bytes=lsda.hex(), regions=context["regions"]),
               target_hex=linked.hex())
    return doc, raw


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("objects", type=Path)
    parser.add_argument("--save", action="store_true")
    args = parser.parse_args()
    record, code = verify(load_image(), args.objects)
    for file, content in [("records.json", (json.dumps(record, indent=2) + "\n").encode()),
                          ("bodies.bin", code)]:
        path = HERE / file
        if args.save:
            path.write_bytes(content)
        else:
            require(path.read_bytes() == content, file)
    print("node115", SHA256)
    print("0x150c020..0x150c1de", {k: v for k, v in record["comparison"].items()
                                 if not isinstance(v, list)})
    print("15 destinations, 44 LSDA bytes, six unwind regions, two previously credited drops")
