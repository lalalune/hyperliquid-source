"""RE-005 #3912. Resolve the two equal cancellation serializers through their collection calls."""
import argparse
import json
from pathlib import Path
import struct
import sys

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.path.insert(0, str(ROOT / "tools"))
from byte_progress import compare, digest, require
from elf_index import sections
from fde_extents import eh_frame_records

SHA = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
ENDS = {
    0x36b3f80: 0x36b68fd,
    0x46c9950: 0x46c9b65, 0x419faa0: 0x419fe47, 0x46c9d50: 0x46c9f68,
    0x3c25890: 0x3c25ab4, 0x41a4110: 0x41a44b7, 0x3c24bf0: 0x3c24dbe,
    0x2eabb50: 0x2eabcde, 0x41c6610: 0x41c6824, 0x3d51450: 0x3d517d5,
}
# Nominal payload, slot, arm, payload writer, collection writer, item writer, item call fields.
CASES = (
    ("CancelByCloid", 4, 0x36b4eec, 0x46c9950, 0x419faa0, 0x46c9d50, (241, 298, 558, 604)),
    ("Cancel", 3, 0x36b53d9, 0x3c25890, 0x41a4110, 0x3c24bf0, (237, 298, 558, 604)),
)


def check_native(read, slot):
    def code(va, pattern):
        require(read(va, len(pattern)) == pattern, f"instruction {va:#x}")

    def rel(va, opcode=b"\xe8"):
        code(va, opcode)
        field = va + len(opcode)
        return field + 4 + struct.unpack("<i", read(field, 4))[0]

    # Dispatch table entries are signed displacements from the table, not from each slot.
    table = rel(0x36b3f9a, b"\x48\x8d\x05")
    require(table == 0x79a0cc, "table")
    code(0x36b3fa1, bytes.fromhex("48 63 0c 88 48 01 c1 ff e1"))
    for name, index, arm, writer, collection, item, calls in CASES:
        require(table + struct.unpack("<i", read(table + 4 * index, 4))[0] == arm, "slot")
        code(arm, bytes.fromhex("48 83 c6 08"))
        literals = ("Action", name, "type", name[0].lower() + name[1:])
        for j, text in enumerate(literals):
            site = arm + 4 + j * 21
            address = rel(site, b"\x48\x8d\x05")
            require(read(address, len(text)) == text.encode(), "arm string")
            code(site + 12, b"\x48\xc7\x44\x24" + bytes([16 * (j + 1)]) + struct.pack("<I", len(text)))
        require(rel(arm + 101) == writer, "payload call")
        # Both write 'cancels' and the optional 'f'. Follow their common wrapper.
        call = writer + (175 if index == 4 else 190)
        label = rel(call - 23, b"\x48\x8d\x15")
        require(read(label, 21) == b"UnvalidatedCollection", "wrapper")
        code(call - 11, bytes.fromhex("b9 15 00 00 00"))
        require(rel(call) == collection, "collection call")
        require(all(rel(collection + off - 1) == item for off in calls), "item call")

    code(0x46c99b9, bytes.fromhex("c6 04 31 a7"))
    code(0x46c99d1, bytes.fromhex("c7 44 31 03") + b"cels" + bytes.fromhex("c7 04 31") + b"canc")
    code(0x46c9a0b, bytes.fromhex("40 84 ed 0f 84 85 00 00 00"))
    code(0x46c9a44, bytes.fromhex("42 c6 04 38 66"))
    # The regular and alternate collection loops must agree about element width.
    for a, b, stride in ((0x419fbdc, 0x419fd23, 20), (0x41a424c, 0x41a4393, 16)):
        code(a, b"\x49\x83\xc4" + bytes([stride]))
        code(b, b"\x49\x83\xc6" + bytes([stride]))
    # Keep the item base in r15. Serializer byte +27 selects map 0x82 or array 0x92.
    for item in (0x46c9d50, 0x3c24bf0):
        code(item + 12, bytes.fromhex("49 89 d6 49 89 f7 48 89 fb 0f b6 6a 1b 48 8b 72 10"))
        code(item + 29, bytes.fromhex("40 80 f5 01 40 c0 e5 04 40 80 cd 82"))
        code(item + 65, bytes.fromhex("41 80 7e 1b 01 75"))
    code(0x46c9df7, bytes.fromhex("41 80 7e 1b 01 75 40"))
    # fixstr5 'asset' / 'cloid', dword at +16, then 16 bytes at +0.
    for marker, tail, word, key in ((0x46c9da4, 0x46c9dbc, 0x46c9dc1, b"asset"),
                                    (0x46c9e12, 0x46c9e2a, 0x46c9e2f, b"cloid")):
        index = b"\x30" if key == b"asset" else b"\x31"
        code(marker, b"\xc6\x04" + index + b"\xa5")
        code(tail, b"\xc6\x44" + index + b"\x04" + key[4:])
        code(word, b"\xc7\x04" + index + key[:4])
    code(0x46c9dda, bytes.fromhex("41 8b 57 10"))
    require(rel(0x46c9de4) == 0x3d51450, "asset integer writer")
    # rdi = scratch, esi = 34, ecx = 16, rdx = item, r8d = 0.
    code(0x46c9e51, bytes.fromhex("48 89 e7 be 22 00 00 00 b9 10 00 00 00 4c 89 fa 45 31 c0"))
    require(rel(0x46c9e64, b"\xff\x15") == 0x64e4d08, "hex slot")
    require(read(slot, 24) == struct.pack("<QQq", 0x64e4d08, 8, 0x2eabb50), "hex RELATIVE")
    code(0x46c9e6a, bytes.fromhex("4c 89 f7 48 89 c6"))
    require(rel(0x46c9e70) == 0x41c6610, "string writer")
    # Prefix, first nibble (skip disabled by r8d), lowercase alphabet, loop and slice return.
    code(0x2eabb62, bytes.fromhex("66 c7 07 30 78"))
    code(0x2eabb84, bytes.fromhex("45 84 d8 75 14"))
    alphabet = rel(0x2eabb89, bytes.fromhex("48 8d 05"))
    require(alphabet == rel(0x2eabbaa, bytes.fromhex("4c 8d 15")) == 0x455d40 and
            read(alphabet, 16) == b"0123456789abcdef", "hex alphabet")
    code(0x2eabc31, bytes.fromhex("41 c1 e9 04 47 0f b6 0c 11 46 88 4c 07 ff"))
    code(0x2eabc44, bytes.fromhex("83 e0 0f 42 0f b6 04 10 42 88 04 07"))
    code(0x2eabc50, bytes.fromhex("49 83 c0 02 49 ff c3 4c 39 d9 75 c4 49 ff c8 4d 89 c1"))
    code(0x2eabc67, bytes.fromhex("48 89 f8 4c 89 ca 59 c3"))
    # Successful 34-byte string path: 32 <= len < 256, marker d9 followed by the byte count.
    code(0x41c661b, bytes.fromhex("48 89 d3 49 89 f7 49 89 fe 41 89 dd"))
    code(0x41c6627, bytes.fromhex("83 fb 20 73 5c"))
    code(0x41c6688, bytes.fromhex("41 81 fd 00 01 00 00 0f 83 8d 00 00 00"))
    code(0x41c66a9, bytes.fromhex("42 c6 04 27 d9"))
    code(0x41c66be, bytes.fromhex("42 88 1c 27"))
    # The adjacent Cancel arm writes fixstr1 'a' and 'o' and calls the integer writer twice.
    for marker, key, char in ((0x3c24c44, 0x3c24c58, b"a"), (0x3c24ca1, 0x3c24cb5, b"o")):
        code(marker, bytes.fromhex("c6 04 31 a1"))
        code(key, bytes.fromhex("c6 04 31") + char)
    code(0x3c24c6d, bytes.fromhex("41 8b 57 08"))
    code(0x3c24cc0, bytes.fromhex("49 8b 17"))
    require(rel(0x3c24c77) == rel(0x3c24cc9) == 0x3d51450, "cancel integer writers")


def native():
    data = (ROOT / "artifacts/node/115/hl-node").read_bytes()
    require(digest(data) == SHA, "wrong target")
    print("node115", SHA)
    secs = sections(data)
    text, = [s for s in secs if s["name"] == ".text"]
    frames = eh_frame_records(data, secs)[1]

    def read(va, n):
        section, = [s for s in secs if s["type"] != 8 and s["flags"] & 2 and
                    s["address"] <= va and va + n <= s["address"] + s["size"]]
        off = section["offset"] + va - section["address"]
        return data[off:off + n]

    for start, end in ENDS.items():
        fde, = [f for f in frames if f["start"] == start]
        require(fde["end"] == end and text["address"] <= start and
                end <= text["address"] + text["size"], "extent")
        print("FDE", hex(fde["fde"]), hex(start), hex(end), end - start, digest(read(start, end - start)))
    rela, = [s for s in secs if s["name"] == ".rela.dyn"]
    rows = struct.iter_unpack("<QQq", read(rela["address"], rela["size"]))
    slot, = [rela["address"] + j * 24 for j, (addr, _, _) in enumerate(rows) if addr == 0x64e4d08]
    check_native(read, slot)
    for name, index, arm, writer, collection, item, offsets in CASES:
        print(name, index, hex(arm + 101), "->", hex(writer), "->", hex(collection), offsets, "->", hex(item))
    print("RELATIVE", hex(slot), "0x64e4d08 -> 0x2eabb50")
    print("named items: stride 20 asset/+16:u32 cloid/+0:16B -> 0x + 32 lowercase hex digits (d9 22)")
    print("sibling: stride 16 a/+8:u32 o/+0:u64")
    # Recheck the paths after changing individual bytes in memory, past the whole-node digest.
    for va in (0x79a0dc, 0x79d5ca, 0x79c734, 0x36b4f52, 0x46c9a00, 0x3c2594f, 0x419fb91,
               0x419fbdf, 0x41a424f, 0x46c9dc4, 0x46c9e2e, 0x46c9e55, 0x46c9e5a,
               0x46c9e63, 0x46c9e66, slot + 16, 0x46c9e71, 0x3c24cb8, 0x3c24cca, 0x46c99dc,
               0x46c9a48, 0x2eabb66, 0x455d40, 0x2eabc53, 0x41c6629, 0x41c66ad,
               0x46c9d78, 0x46c9dfc, 0x3c24c01):
        def mutate(start, n):
            out = bytearray(read(start, n))
            if start <= va < start + n:
                out[va - start] ^= 1
            return bytes(out)
        try:
            check_native(mutate, slot)
        except ValueError as error:
            print("rejected", hex(va), str(error))
        else:
            raise ValueError(f"undetected change at {va:#x}")
    return read


def compiler(read, directory):
    """Compare two nominal source types at the same VA, then follow each real object edge."""
    sys.path.insert(0, str(HERE.parent / "RE-010-alt-action-serializers"))
    from rebuild import TRIPLE, read_object

    print("build", directory.name)
    symbols = {}
    literals = {}
    for path in sorted((directory / TRIPLE / "release/deps").glob("wide-*.o")):
        obj = path.read_bytes()
        if obj[:4] != b"\x7fELF":
            continue
        require(obj[4:6] == b"\x02\x01" and struct.unpack_from("<HH", obj, 16) == (1, 62),
                "expected ELF64 little-endian x86-64 ET_REL")
        functions, data = read_object(path)
        literals.update(data)
        for name, body, refs in functions:
            if "Cancel" in name or "24serialize_newtype_struct" in name:
                require(name not in symbols, "duplicate definition " + name)
                symbols[name] = body, refs, path.name, digest(obj)

    def source(name):
        body, refs, path, sha = symbols[name]
        print("symbol", name)
        print("object", path, sha, "body", len(body), digest(body))
        return body, refs

    def edge(body, refs, offset):
        (field, (kind, symbol)), = [(f, w) for f, w in refs if f["offset"] == offset]
        require(field == dict(offset=offset, width=4, kind=4, addend=-4) and
                body[offset - 1] == 0xe8 and kind == "symbol" and symbol in symbols,
                "non-call or unresolved edge")
        return symbol

    def measure(body, refs, va, raw, equal, total):
        fields = [f for f, _ in refs]
        result = compare(body, read(va, ENDS[va] - va), fields)
        print("target", hex(va), "raw", result["raw_equal_bytes"], "/", len(body),
              "unmasked", result["equal_non_relocation_bytes"], "/", result["non_relocation_bytes"])
        print("raw differences", result["raw_difference_offsets"])
        print("unmasked differences", result["non_relocation_difference_offsets"])
        require((result["raw_equal_bytes"], result["equal_non_relocation_bytes"],
                 result["non_relocation_bytes"]) == (raw, equal, total), "byte comparison")
        require(result["relocation_qualified"] == (equal == total), "qualification")

    export = {}
    previous = None
    for name, index, _, _, collection, item, offsets in CASES:
        symbol, = [s for s, (b, *_) in symbols.items()
                   if f"..{name}Action$GT$9serialize17h" in s and len(b) == 533]
        caller, refs = source(symbol)
        require(digest(caller) == "52501f1ad81a3373fdfb0b5de58550a4ad72d2e592784d9fc6495d6e234b2afe",
                "caller bytes")
        require([f for f, _ in refs] == [
            dict(offset=o, width=4, kind=2 if o == 155 else 4, addend=-4)
            for o in (55, 155, 176, 310, 368, 404, 444, 480, 516)
        ], "payload relocations")
        label, = [w for f, w in refs if f["offset"] == 155]
        if label[0] == "symbol":
            label = literals[label[1]]
        require(label == ("bytes", b"UnvalidatedCollection".hex()), "source wrapper")
        measure(caller, refs, 0x46c9950, 499, 497, 497)
        helper = edge(caller, refs, 176)
        require("24serialize_newtype_struct17h" in helper, "collection writer")
        common = [w for f, w in refs if f["offset"] != 176]
        if previous:
            body, other, aliases = previous
            require(common == aliases, "other payload referents differ")
            require(caller == body and helper != other, "caller collision or destination lost")
        previous = caller, helper, common
        export[name] = dict(symbol=symbol, caller=caller.hex(), fields=[f for f, _ in refs],
                            collection_symbol=helper)

        body, refs = source(helper)
        require([f for f, _ in refs] == [
            dict(offset=o, width=4, kind=k, addend=-4) for o, k in (
                (offsets[0] - 69, 4), (offsets[0], 4), (298, 4), (372, 4), (420, 9),
                (558, 4), (604, 4), (760, 9), (791, 2), (869, 2), (875, 9), (893, 9),
                (923, 9), (931, 4))
        ], "collection relocations")
        measure(body, refs, collection, 885 if index == 4 else 881, 879, 879)
        wrong = 0x41a4110 if index == 4 else 0x419faa0
        measure(body, refs, wrong, 687 if index == 4 else 690, 685, 879)
        children = [edge(body, refs, off) for off in offsets]
        export[name].update(collection=body.hex(), collection_fields=[f for f, _ in refs],
                            items=children)
        require(children[0] == children[1] == children[2] != children[3], "item calls")
        for child in (children[0], children[3]):
            require(f"..types..{name}$GT$9serialize17h" in child, "wrong element type")
            candidate, _ = source(child)
            require(len(candidate) != ENDS[item] - item, "revisit item length control")
            print("item length mismatch", hex(item), len(candidate), "!=", ENDS[item] - item)
    print("identical payload bytes and eight other referents, distinct +176 symbol targets")
    return export


def binding(read, layouts):
    """Select the collection called by slot 4 despite identical unlinked payloads."""
    require(len(layouts) == 2 and layouts[0] != layouts[1], "expected both layouts")
    first = layouts[0]["CancelByCloid"]
    payload = bytes.fromhex(first["caller"])
    fields = first["fields"]
    require(digest(payload) == "52501f1ad81a3373fdfb0b5de58550a4ad72d2e592784d9fc6495d6e234b2afe",
            "unlinked payload")
    require(fields == [dict(offset=o, width=4, kind=2 if o == 155 else 4, addend=-4)
                       for o in (55, 155, 176, 310, 368, 404, 444, 480, 516)], "payload fields")
    target = read(0x46c9950, len(payload))
    result = compare(payload, target, fields)
    require(result["relocation_qualified"] and result["raw_equal_bytes"] == 499, "payload match")
    dest = 0x46c9950 + 180 + struct.unpack_from("<i", target, 176)[0]
    require(dest == 0x419faa0, "wrong collection")
    for layout in layouts:
        require(layout["Cancel"]["collection_symbol"] != layout["CancelByCloid"]["collection_symbol"],
                "collapsed collection symbols")
        for name, _, _, _, own, _, _ in CASES:
            row = layout[name]
            require(row["caller"] == first["caller"] and row["fields"] == fields, "payload collision")
            require(f"..{name}Action$GT$9serialize17h" in row["symbol"] and
                    "24serialize_newtype_struct17h" in row["collection_symbol"] and
                    len(row["items"]) == 4 and all(f"..types..{name}$GT$9serialize17h" in s
                                                   for s in row["items"]), "wrong compiler type")
            body = bytes.fromhex(row["collection"])
            for address in (0x419faa0, 0x41a4110):
                observed = compare(body, read(address, ENDS[address]-address), row["collection_fields"])
                require(observed["non_relocation_bytes"] == 879 and
                        observed["equal_non_relocation_bytes"] == (879 if address == own else 685),
                        "wrong collection comparison")
    return dict(target_sha256=SHA, start=0x46c9950, end=ENDS[0x46c9950], target_body_sha256=digest(target),
                source_body_sha256=digest(payload), relocations=fields, observed=result, builds=layouts)



if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("objects", type=Path, nargs="*", help="wide harness target directories")
    parser.add_argument("--bind", action="store_true", help="write the registration from two fresh layouts")
    args = parser.parse_args()
    read = native()
    builds = [compiler(read, directory) for directory in args.objects]
    if args.bind:
        require(len(set(p.resolve() for p in args.objects)) == 2, "distinct build directories")
        record = binding(read, builds)
        (HERE/"binding.json").write_text(json.dumps(record, indent=2)+"\n", encoding="utf-8")
        (HERE/"payload.hex").write_text(builds[0]["CancelByCloid"]["caller"]+"\n", encoding="utf-8")
