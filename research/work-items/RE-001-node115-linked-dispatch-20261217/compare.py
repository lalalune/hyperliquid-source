"""Place four action wrappers, two filtered collectors and the EVM dispatcher."""
import hashlib
import json
from pathlib import Path
import re
import struct
import sys

HERE = Path(__file__).resolve().parent
ITEMS = HERE.parent
ROOT = ITEMS.parents[1]
sys.path.insert(0, str(ROOT / "tools"))
from bole_rate115 import load_image

NODE = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
RISK = ITEMS / "RE-007-node115-nested-key-iterator-source/filtered-vector"
EVM = ITEMS / "RE-011-i3918-precompile-routing"
WRAPPERS = {
    "referral-code": ((0x285C730, 0x5342CD0), 67, 0x64E6A38, 0x3C193D0),
    "set-referrer": ((0x23853B0, 0x532EC80), 75, 0x64E50B0, 0x3C17590),
}


def sha(data):
    return hashlib.sha256(data).hexdigest()


def require(condition, message):
    if not condition:
        raise ValueError(message)


def inputs():
    for name, (sites, offset, slot, writer) in WRAPPERS.items():
        folder = ITEMS / f"RE-010-node115-{name}-source/inner-wrappers"
        source = folder / "rebuilt.hex"
        code = bytes.fromhex(source.read_text(encoding="utf-8"))
        rows = json.loads((folder / "records.json").read_bytes())
        for site, row in zip(sites, rows, strict=True):
            require((row["start"], row["end"]) == (site, site + len(code)), "wrapper bounds")
            require(sha(code) == row["source_sha256"], "wrapper source")
            field, = row["relocations"]
            require((field["kind"], field["offset"], field["width"], field["addend"],
                     int(field["destination"], 0), int(field["linked"], 0))
                    == (9, offset, 4, -4, slot, writer), "writer GOTPCREL")
            require(code[offset-2:offset] == b"\xff\x15", "writer opcode")
            yield site, source, code, [(offset, 9, -4, slot)]

    source = RISK / "collector.bin"
    code = source.read_bytes()
    require(sha(code) == "3b1f8ee745d68928fce35bf85abf5191040d340cbda1e30369d1b851e31ca963",
            "collector section")
    # Keep the actual relocation kinds, offsets, symbols and addends from the object.
    refs = re.findall(r"^([a-f0-9]{16})\s+R_X86_64_(PLT32|GOTPCREL)\s+(\S+)-0x0000000000000004$",
                      (RISK / "results.txt").read_text(encoding="utf-8"), re.M)
    for site, walker in [(0x5B90730, 0x5ACEC10), (0x5B918F0, 0x5ACF070)]:
        selected = []
        bindings = [
            ("Iterator$GT$4next", walker), ("_rjem_malloc", 0x64DF480),
            ("memcpy", 0x64DF508), ("Iterator$GT$4next", walker),
            ("do_reserve_and_handle", 0x5963A10), ("handle_error", 0x64DF498),
            ("_rjem_sdallocx", 0x64DF4A0), ("_Unwind_Resume", 0x63F0A50),
        ]
        for (addr, kind, symbol), (key, dest) in zip(refs, bindings, strict=True):
            off = int(addr, 16)
            require(key in symbol, "collector symbol")
            direct = dest in (walker, 0x5963A10, 0x63F0A50)
            require(kind == ("PLT32" if direct else "GOTPCREL"), "collector relocation class")
            require(code[:off].endswith(b"\xe8" if direct else b"\xff\x15"), "collector opcode")
            selected.append((off, 4 if direct else 9, -4, dest))
        yield site, source, code, selected

    source = EVM / "bodies.bin"
    row = json.loads((EVM / "records.json").read_bytes())["records"][1]
    require((row["start"], row["source_offset"], row["length"]) == (0x38BE030, 179, 1124),
            "dispatcher extent")
    code = source.read_bytes()[179:179+1124]
    require(sha(code) == row["source_body_sha256"], "dispatcher source")
    selected = []
    for i, field in enumerate(row["relocations"]):
        expected = (2, 32*i-4) if i < 21 else (9, -4)
        require((field["type"], field["addend"]) == expected and field["width"] == 4,
                "dispatcher operand")
        selected.append((field["offset"], *expected, 0x646E4E0 if i < 21 else 0x64DFB50))
    require(len(selected) == 22, "dispatcher field count")
    yield 0x38BE030, source, code, selected


def place(site, code, fields):
    out = bytearray(code)
    previous = 0
    for off, kind, addend, dest in fields:
        require(kind in (2, 4, 9) and previous <= off <= len(code)-4, "field shape")
        require(code[off:off+4] == bytes(4), "expected RELA placeholder")
        struct.pack_into("<i", out, off, dest + addend - (site + off))
        previous = off + 4
    return bytes(out)


def imports(image):
    dynsym, strings = image.named[".dynsym"], image.named[".dynstr"]
    for name in (".rela.dyn", ".rela.plt"):
        sec = image.named[name]
        for pos in range(sec["offset"], sec["offset"] + sec["size"], 24):
            slot, info, addend = struct.unpack_from("<QQq", image.blob, pos)
            if slot not in (0x64DF508, 0x64DFB50, 0x64EE178):
                continue
            require(addend == 0, "dynamic addend")
            off, = struct.unpack_from("<I", image.blob, dynsym["offset"]+24*(info >> 32))
            symbol = image.blob[strings["offset"]+off:strings["offset"]+off+64].split(b"\0")[0]
            yield slot, info & 0xffffffff, symbol


def run():
    # Generate all candidate instructions from compiler sections before reading target code.
    cases = [(site, source, code, fields, place(site, code, fields))
             for site, source, code, fields in inputs()]
    image = load_image()
    require(sha(image.blob) == NODE, "node #115")
    print("node115", NODE)
    require(sorted(imports(image)) == [(0x64DF508, 6, b"memcpy"), (0x64DFB50, 6, b"memcmp"),
                                       (0x64EE178, 7, b"_Unwind_Resume")], "import slots")
    relative = image.relative()
    for slot, target in [(0x64E6A38, 0x3C193D0), (0x64E50B0, 0x3C17590),
                         (0x64DF480, 0x6355830), (0x64DF498, 0x141E264), (0x64DF4A0, 0x635DE30)]:
        require(relative[slot] == target, "relative slot")
    plt = image.offset(0x63F0A50)
    require(image.blob[plt:plt+2] == b"\xff\x25"
            and 0x63F0A56 + struct.unpack_from("<i", image.blob, plt+2)[0] == 0x64EE178,
            "resume stub")
    for callee in (0x3C193D0, 0x3C17590, 0x5ACEC10, 0x5ACF070, 0x5963A10):
        print("callee", *(hex(addr) for addr in image.exact_fde(callee)))
    text = image.named[".text"]
    lower = text["address"]
    upper = lower + text["size"]
    by_size = {}
    for va, end in sorted(image.fde_ends.items()):
        if lower <= va < end <= upper:
            by_size.setdefault(end-va, []).append(va)
    blob = bytearray()
    records = []
    for site, source, code, fields, linked in cases:
        start, end = image.exact_fde(site)
        require(end-start == len(code), "incomplete source function")
        off = image.offset(site)
        target = image.blob[off:off+len(code)]
        require(target == linked and code != target, f"bad placement {site:#x}")
        # Search complete equal-length FDEs again, recomputing S+A-P for each site.
        # Twin adapters must be reported as a set, even when the body hashes differ.
        candidates = by_size[len(code)]
        hits = []
        for va in candidates:
            file_pos = image.offset(va)
            if place(va, code, fields) == image.blob[file_pos:file_pos+len(code)]:
                hits.append(va)
        print("equal-length FDEs", len(candidates), "hits", *(hex(a) for a in hits))
        expected = sorted(addr for addr, _, raw, refs, _ in cases
                          if code == raw and fields == refs)
        require(hits == expected, "unexpected complete function assignment")
        for _, _, other, refs, _ in cases:
            if other == code and fields != refs:
                require(place(site, code, refs) != target, "sibling walker accepted")
        for i, (p, k, a, dest) in enumerate(fields):
            bad = fields.copy()
            bad[i] = (p, k, a, dest+1)
            require(place(site, code, bad) != target, "wrong binding accepted")
        for i in range(len(linked)):
            damaged = bytearray(linked)
            damaged[i] ^= 1
            require(damaged != target, "byte corruption accepted")
        equal = sum(a == b for a, b in zip(code, target, strict=True))
        print(hex(site), hex(end), "before", equal, "placed", len(code),
              "fields", len(fields), "byte controls", len(code), sha(linked))
        records.append(dict(start=site, end=end, source=str(source.relative_to(ROOT)),
                            unlinked_sha256=sha(code), equal_before=equal, fields=fields,
                            equal_length_fdes=len(candidates), complete_hits=hits,
                            offset=len(blob), linked_sha256=sha(linked), target_sha256=sha(target)))
        blob.extend(linked)
    print("complete bodies", len(records), "bytes", len(blob), "sha256", sha(blob))
    files = {"linked.hex": blob.hex()+"\n", "records.json": json.dumps(records, indent=2)+"\n"}
    for name, contents in files.items():
        path = HERE / name
        if sys.argv[1:] == ["--write"]:
            path.write_text(contents, encoding="utf-8")
        require(path.read_text(encoding="utf-8") == contents, f"archived {name} differs")


if __name__ == "__main__":
    run()
