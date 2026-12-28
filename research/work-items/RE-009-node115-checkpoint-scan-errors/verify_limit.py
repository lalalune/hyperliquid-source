"""RE-009. Bind all nine checkpoint diagnostics to the existing #115 writer bodies."""
import json

from verify_scan import HERE, LITERALS, SHA256, at, compare, load_image, require, sha, signed, validate
from verify_selection import decoded

# Codes in each triple load the inner template, Display method and outer template.
SCANS = {
    0x4468e30: (0x41ca900, 0x7c7014, 0x6482698, 0x41c6bb0, 0x41c6cf0, [
        (0x4468edb, 0x4468ef6, 0x4468f02),
        (0x44694da, 0x4469501, 0x4469510),
        (0x446969a, 0x44696b5, 0x44696c1),
    ]),
    0x25d3f20: (0x2600610, 0x5f2605, 0x6433888, 0x25f79f0, 0x25f7d20, [
        (0x25d401e, 0x25d403c, 0x25d4048),
        (0x25d45fa, 0x25d4626, 0x25d4635),
        (0x25d47ba, 0x25d47d5, 0x25d47e1),
    ]),
    0x59ffa30: (0x582a220, 0x9365e2, 0x64b0ec0, 0x57d66c0, 0x57d6880, [
        (0x59ffb2e, 0x59ffb4c, 0x59ffb58),
        (0x5a0010a, 0x5a00136, 0x5a00145),
        (0x5a002ca, 0x5a002e5, 0x5a002f1),
    ]),
}


def bindings(data, base, fields):
    return all(base+offset+4+signed(data, offset) == addr for offset, addr in fields.items())


def verify():
    image = load_image()
    validate(image)
    rel = image.relative()
    require(rel[0x64e0120] == 0x1688720, "arguments")
    packet = HERE.parent / "RE-009-node115-abci-evm-filter-identity"
    rebuilt = {}
    for index, binary in [("compiled.json", "bodies.bin"), ("paired.json", "paired.bin")]:
        rows = json.loads((packet/index).read_text(encoding="utf-8"))
        require(rows["target_sha256"] == SHA256, "formatter target")
        raw = (packet/binary).read_bytes()
        for row in rows["records"]:
            start = row["source_offset"]
            rebuilt[row["start"]] = row, raw[start:start+row["source_length"]]

    functions = {0x14cd3b0: {}, 0x1688720: {19: 0x64df6f0}}
    for scan, (display, suffix, table, char, fmt, groups) in SCANS.items():
        require(at(image, suffix, 5) == b"[...]", "exhaustion marker")
        _, code = decoded(image, scan)
        by_address = {i.address: i for i in code}
        for sites, template in zip(groups, (0x433a07, 0x436987, 0x435937), strict=True):
            require(at(image, template, len(LITERALS[template])) == LITERALS[template], "template")
            for site, addr, reg in zip(sites, (template, display, 0x43b857), (5, 5, 53), strict=True):
                ins = by_address[site]
                require(ins.bytes[:3] == bytes([0x48, 0x8d, reg]) and ins.size == 7
                        and bindings(ins.bytes, site, {3: addr}), "scan formatter edge")
        require(at(image, table, 48) == bytes(8)+bytes([16])+bytes(7)+bytes([8])+bytes(31),
                "writer layout")
        require([rel[table+n] for n in (24, 32, 40)] == [0x14cd3b0, char, fmt], "writer methods")
        functions[display] = {26: 0x64e0120, 38: table, 45: 0x43b857, 61: 0x64df6f0, 103: suffix}
        functions[char] = {}
        functions[fmt] = {9: table, 15: 0x64df6f0}
        require(int.from_bytes(at(image, display+14, 4), "little") == 10_000, "budget")
        print(f"scan {scan:#x} -> {display:#x} table {table:#x} (3 diagnostics)")

    count = 0
    for va, fields in functions.items():
        record, source = rebuilt[va]
        body, _ = decoded(image, va)
        target = at(image, va, body["end"]-va)
        require(body["end"] == record["end"] and sha(target) == record["target_body_sha256"]
                and sha(source) == record["source_body_sha256"], "body provenance")
        masks = record["relocations"]
        require([r["offset"] for r in masks] == list(fields) and
                all(r["width"] == 4 and r["addend"] == -4 for r in masks), "writer relocations")

        def matches(data):
            return compare(source, data, masks)["relocation_qualified"] and bindings(data, va, fields)

        require(matches(target), f"writer identity {va:#x}")
        for n in range(len(target)):
            changed = bytearray(target)
            changed[n] ^= 1
            require(not matches(changed), "writer mutation")
            count += 1
    print(SHA256, len(functions), "shared formatter bodies,", count, "byte mutations rejected")


if __name__ == "__main__":
    verify()
