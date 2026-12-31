"""RE-010 #3925. Compare the alloc case conversions reached from name validation."""
import argparse
from hashlib import sha256
import json
from pathlib import Path
import struct
import sys

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.path.insert(0, str(ROOT / "tools"))
from elf_index import sections
from fde_extents import eh_frame_records

NODE = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
LOWER, UPPER = 0x141CC40, 0x141D8F0
BASES = {
    LOWER: ("lower", "RE-002-node115-thinlto-constant-references", "linked-comparison.json",
            "linked-code.bin", "2dc563915d1dbe6f1b4a38cbf41f1fbdaabf67b0da9bf739b0ac6d28c7d63ec1"),
    UPPER: ("upper", "RE-009-i3910-storage-relocations-wave4", "comparison.json",
            "placed.bin", "ad31ac135cacf590f4c50d8a734b2d23c2b8539fb7edf117c007f948f547c6ac"),
}


def require(ok, message):
    if not ok:
        raise ValueError(message)


def digest(data):
    return sha256(data).hexdigest()


def part(data, section):
    return data[section["offset"]:section["offset"] + section["size"]]


def extract(target):
    """Recover two complete STT_FUNC bodies, RELA entries and SIMD literal values."""
    path, = (target / "x86_64-unknown-linux-gnu/release/deps").glob(
        "hl_i3925_b1_bin-*.alloc-*.rcgu.o")
    obj = path.read_bytes()
    rows = sections(obj)
    by_name = {s["name"]: part(obj, s) for s in rows}
    strings = by_name[".strtab"]
    symbols = list(struct.iter_unpack("<IBBHQQ", by_name[".symtab"]))

    def label(symbol):
        off, info, _, idx, _, _ = symbol
        return rows[idx]["name"] if info & 15 == 3 else strings[off:strings.index(0, off)].decode()

    result = {}
    for va, (name, _, _, _, expected) in BASES.items():
        sym = "_RNvMs3_NtCslNYArtu3iFV_5alloc3stre12to_" + name + "case"
        function, = (s for s in symbols if label(s) == sym)
        _, info, _, index, value, size = function
        body = part(obj, rows[index])
        require(info & 15 == 2 and value == 0 and size == len(body)
                and digest(body) == expected, "wrong compiler body")
        fields = []
        rela = by_name[".rela" + rows[index]["name"]]
        for off, code, addend in struct.iter_unpack("<QQq", rela):
            symbol = symbols[code >> 32]
            ref = label(symbol)
            kind = code & 0xffffffff
            require(kind in (2, 4, 9) and addend == -4 and body[off:off+4] == bytes(4),
                    "unexpected relocation")
            field = dict(offset=off, kind=kind, addend=addend, symbol=ref)
            if ref.startswith(".LCPI"):
                literal = rows[symbol[3]]
                require(kind == 2 and literal["name"] == ".rodata.cst16", "bad literal")
                field["value"] = part(obj, literal)[symbol[4]:symbol[4]+16].hex()
            fields.append(field)
        result[hex(va)] = dict(symbol=sym, fields=fields, body=body.hex())
    return result


def base_inputs(va, raw):
    _, packet, report, image, expected = BASES[va]
    directory = HERE.parent / packet
    data = json.loads((directory / report).read_text())
    row, = [r for r in data["records"] if r["start"] == va]
    n, off = row["end"] - va, row["source_offset"]
    prior = (directory / image).read_bytes()[off:off+n]
    require(data["target_sha256"] == NODE and digest(prior) == row["source_body_sha256"]
            and digest(raw) == expected and len(raw) == n, "predecessor changed")
    return prior, row


def compare(probe):
    node = (ROOT / "artifacts/node/115/hl-node").read_bytes()
    require(digest(node) == NODE, "wrong node")
    secs = sections(node)
    fdes = {r["start"]: r["end"] for r in eh_frame_records(node, secs)[1]}
    by_name = {s["name"]: s for s in secs}
    text, ro = by_name[".text"], by_name[".rodata"]
    code = bytearray(part(node, text))
    literals = part(node, ro)

    def read(va, size):
        i = va - text["address"]
        require(0 <= i <= len(code)-size, "outside text")
        return bytes(code[i:i+size])

    # Withhold both case functions before selecting addresses.
    for va in BASES:
        i = va - text["address"]
        code[i:i+fdes[va]-va] = bytes(fdes[va]-va)

    # Check all three validator references against a disjoint Rust comparison and GOT relocation.
    validator = (HERE.parent / "RE-010-i3925-vaults-rename-exits/placed.bin").read_bytes()[640:]
    require(read(0x366B350, len(validator)) == validator and fdes[0x366B350] == 0x366B350+len(validator),
            "validator mismatch")
    refs = []
    for off in (58, 137, 179):
        opcode = bytes.fromhex("ff15" if off == 58 else "4c8b25")
        require(validator[off-len(opcode):off] == opcode, "wrong validator reference")
        slot = 0x366B350 + off + 4 + struct.unpack_from("<i", validator, off)[0]
        refs.append((hex(0x366B350 + off - len(opcode)), hex(slot)))
    require(validator[0xd3:0xd6] == bytes.fromhex("41ffd4"), "missing call r12")
    got = [v for v, kind, a in struct.iter_unpack("<QQq", part(node, by_name[".rela.dyn"]))
           if kind == 8 and a == LOWER]
    require(got == [0x64DF650] and all(s == hex(got[0]) for _, s in refs), "lowercase binding")

    # The same 16-byte pair is loaded by independent functions outside the withheld pair.
    witnesses = []
    for start, pos in ((0x1655020, 0x165504D), (0x2E4E5D0, 0x2E4E5FD), (0x4757090, 0x4757100)):
        block = read(pos, 16)
        require(start <= pos and pos + 16 <= fdes[start]
                and block[:4] == bytes.fromhex("660f6f0d") and block[8:12] == bytes.fromhex("660f6f15"),
                "expected adjacent MOVDQA XMM1 and XMM2 loads")
        addresses = [pos+i+4+struct.unpack_from("<i", block, i)[0] for i in (4, 12)]
        witnesses.append(dict(start=start, end=fdes[start], pos=pos, raw=block.hex(), refs=addresses))
    pair, = {tuple(w["refs"]) for w in witnesses}

    support = HERE.parent / "RE-002-node115-sysroot-call-link"
    helper = json.loads((support / "linked-comparison.json").read_text())["records"][0]
    linked = (support / "linked-code.bin").read_bytes()[helper["offset"]:][:helper["length"]]
    reserve = int(helper["id"].rsplit("-", 1)[1], 16)
    require(digest(linked) == helper["sha256"] and read(reserve, fdes[reserve]-reserve) == linked
            and code.count(linked) == 1, "reserve not unique")
    records, output = [], b""
    for va in BASES:
        src = probe[hex(va)]
        raw = bytes.fromhex(src["body"])
        prior, row = base_inputs(va, raw)
        require(row["end"] == fdes[va], "FDE length")
        placed = bytearray(raw)
        pending = {(r["offset"], r["kind"], r["addend"]) for r in row["relocations"]}
        fields = []
        for r in src["fields"]:
            off, kind, add = r["offset"], r["kind"], r["addend"]
            if (off, kind, add) not in pending:
                # Preserve only previously placed operands from the two compiler packets.
                placed[off:off+4] = prior[off:off+4]
                continue
            pending.remove((off, kind, add))
            if kind == 4:
                require(r["symbol"] == ".text.unlikely." + helper["source_symbol"]
                        and raw[off-1] == 0xe8, "reserve symbol")
                addr = reserve
            else:
                literal = bytes.fromhex(r["value"])
                require(kind == 2 and len(literal) == 16, "literal size")
                index = literals.find(literal)
                hits = []
                while index >= 0:
                    if (ro["address"]+index) % 16 == 0:
                        hits.append(ro["address"]+index)
                    index = literals.find(literal, index+1)
                if len(hits) == 1:
                    addr, = hits
                else:
                    addr, = set(hits).intersection(pair)
            require(prior[off:off+4] == bytes(4), "pending field not zero")
            struct.pack_into("<i", placed, off, addr + add - va - off)
            fields.append(dict(**r, destination=addr, displacement=addr+add-va-off))
        require(not pending and len(fields) == (9 if va == LOWER else 3), "missing field")
        require(all(placed[i] == byte for i, byte in enumerate(prior)
                    if not any(r["offset"] <= i < r["offset"]+4 for r in fields)), "unexpected edit")
        records.append(dict(id=row["id"], start=va, end=fdes[va], source_offset=len(output),
                            source_body_sha256=digest(placed), prior_sha256=digest(prior),
                            fields=fields, relocations=[]))
        output += placed

    # Only now compare against the two intact target ranges, without any masks.
    for row in records:
        va, n, off = row["start"], row["end"]-row["start"], row["source_offset"]
        target = part(node, text)[va-text["address"]:][:n]
        body = output[off:off+n]
        prior, _ = base_inputs(va, bytes.fromhex(probe[hex(va)]["body"]))
        require(body == target, "raw body comparison")
        # Check the raw comparator against a truncated section, altered instructions
        # and independently shifted relocation destinations.
        controls = [body[:-1], bytes([body[0] ^ 1]) + body[1:]]
        for f in row["fields"]:
            changed = bytearray(body)
            struct.pack_into("<i", changed, f["offset"], f["displacement"] + 1)
            controls.append(bytes(changed))
        require(all(digest(bad) != row["source_body_sha256"] and bad != target
                    for bad in controls), "corruption passed")
        row.update(target_body_sha256=digest(target), raw_equal_bytes=n,
                   before=sum(a == b for a, b in zip(prior, target, strict=True)))
        print(row["id"], "before", row["before"], "after", n, "of", n,
              "new placements", len(row["fields"]), len(controls), "negative controls passed")
    return output, dict(target_sha256=NODE, validator_references=refs, witnesses=witnesses, records=records)


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("build", type=Path, nargs="*")
    parser.add_argument("--write", action="store_true")
    args = parser.parse_args()
    if args.build:
        first, *others = [extract(path) for path in args.build]
        require(all(a == first for a in others), "compiler builds differ")
    else:
        require(not args.write, "regeneration requires compiler objects")
        first = json.loads((HERE / "compiler.json").read_text())
    print("node #115", NODE)
    if args.build:
        print("matching compiler object extractions", len(args.build))
    body, result = compare(first)
    for name, value in (("compiler.json", first), ("records.json", result), ("placed.bin", body)):
        data = value if isinstance(value, bytes) else (json.dumps(value, indent=2, sort_keys=True) + "\n").encode()
        if args.write:
            (HERE / name).write_bytes(data)
        else:
            require((HERE / name).read_bytes() == data, name + " drift")
        print(digest(data), name)


if __name__ == "__main__":
    main()
