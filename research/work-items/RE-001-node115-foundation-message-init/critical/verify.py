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

EXPECTED_NEGATIVE_EXACT = ['staticlib with exported roots', '0x150c020 446 446 initialize', '534881ecc00000004889fb488d35000000004889e7e800000000488d3500000000488d7c2460e800000000bf14000000ff15000000004885c00f84370100000f1005000000000f1100c74010696f6e290f1004240f104c24100f105424200f105c24300f1143300f114b400f1153500f115b600f104424400f1143700f104424500f1183800000000f104424600f104c24700f109424800000000f109c24900000000f1183900000000f118ba00000000f1193b00000000f119bc00000000f108424a00000000f1183d00000000f108424b00000000f1183e000000066c78390010000000048c703140000004889430848c743101400000048b80000000000000080488983f0000000488983080100000f57c00f1183800100000f1005000000000f1183200100000f100d000000000f118b3001000048c743180000000048c743200100000048c74328000000000f118b500100000f1183400100000f118b700100000f1183600100004889d84881c4c00000005bc3bf01000000be14000000ff15000000000f0b4889c3488d7c2460e8000000004889e7e800000000eb11ff15000000004889c34889e7e8000000004889dfe800000000ff1500000000', "[{'offset': 14, 'kind': 2, 'addend': -4}, {'offset': 22, 'kind': 4, 'addend': -4}, {'offset': 29, 'kind': 2, 'addend': -4}, {'offset': 39, 'kind': 4, 'addend': -4}, {'offset': 50, 'kind': 9, 'addend': -4}, {'offset': 66, 'kind': 2, 'addend': -4}, {'offset': 285, 'kind': 2, 'addend': -4}, {'offset': 299, 'kind': 2, 'addend': 12}, {'offset': 386, 'kind': 9, 'addend': -4}, {'offset': 401, 'kind': 4, 'addend': -4}, {'offset': 409, 'kind': 4, 'addend': -4}, {'offset': 417, 'kind': 9, 'addend': -4}, {'offset': 428, 'kind': 4, 'addend': -4}, {'offset': 436, 'kind': 4, 'addend': -4}, {'offset': 442, 'kind': 9, 'addend': -4}]", '0x150c320 161 155 .text._ZN4core3ptr63drop_in_place$LT$driver..Cache$LT$alloc..string..String$GT$$GT$17h61f3bfb82dfaae5bE', '4157415641554154534889fb488b374885f6740c488b7b0831d2ff15000000004c8b73204c8b7b284d85ff74314d8d66084c8b2d00000000eb0f660f1f4400004983c42849ffcf7415498b7424f84885f674ed498b3c2431d241ffd5ebe2488b43184885c0741348c1e003488d34804c89f731d2ff150000000048837b480074164883c3484889df5b415c415d415e415fff25000000005b415c415d415e415fc3', "[{'offset': 28, 'kind': 9, 'addend': -4}, {'offset': 52, 'kind': 9, 'addend': -4}, {'offset': 118, 'kind': 9, 'addend': -4}, {'offset': 147, 'kind': 9, 'addend': -4}]", '0x150c3c0 273 267 .text._ZN4core3ptr86drop_in_place$LT$driver..Cache$LT$alloc..vec..Vec$LT$alloc..string..String$GT$$GT$$GT$17h91b617ca77834229E', '554157415641554154534883ec184889fb488b374885f6740c488b7b0831d2ff15000000004c8b732048895c2408488b432848894424104885c00f847f0000004531e44c8b2d00000000eb0e0f1f400049ffc44c3b64241074654b8d2ca4498b5cee104885db74384d8b7cee084983c708eb16666666662e0f1f8400000000004983c71848ffcb7417498b77f84885f674ee498b3f31d241ffd5ebe40f1f4000498d0cee488b014885c074a4488b790848c1e003488d344031d241ffd5eb91488b5c2408488b43184885c0741348c1e003488d34804c89f731d2ff150000000048837b4800741b4883c3484889df4883c4185b415c415d415e415f5dff25000000004883c4185b415c415d415e415f5dc3', "[{'offset': 33, 'kind': 9, 'addend': -4}, {'offset': 70, 'kind': 9, 'addend': -4}, {'offset': 220, 'kind': 9, 'addend': -4}, {'offset': 254, 'kind': 9, 'addend': -4}]"]

def negative_exact_mismatch(lines):
    return None if list(lines) == EXPECTED_NEGATIVE_EXACT else 'negative.log'


def verify(im, directory):
    from pathlib import Path as _ExactPath
    import json as _exact_json
    _exact_dir = _ExactPath(__file__).resolve().parent
    if negative_exact_mismatch(open(_exact_dir / 'negative.log').read().splitlines()):
        raise AssertionError('negative.log exact mismatch')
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
