"""Extract complete rustc input sections for RE-009 #3910. No reference image input."""
import argparse
import hashlib
import json
from pathlib import Path
import re
import struct

from elftools.elf.elffile import ELFFile


HERE = Path(__file__).resolve().parent


def require(value, note):
    if not value:
        raise ValueError(note)


def sha(b):
    return hashlib.sha256(b).hexdigest()


def word(b, i):
    return struct.unpack_from("<i", b, i)[0]


def label(s):
    return re.sub(r"17h[0-9a-f]{16}E(?:\.llvm\.[0-9]+)?$", "", s)


def section(elf, sym):
    code = elf.get_section(sym["st_shndx"])
    require(sym["st_value"] == 0 and len(code.data()) == sym["st_size"]
            and code.name == ".text."+sym.name, "whole function section")

    def refs(name):
        tab = elf.get_section_by_name(".rela"+name)
        symbols = elf.get_section(tab["sh_link"])
        out = {}
        for r in tab.iter_relocations():
            s = symbols.get_symbol(r["r_info_sym"])
            off = r["r_offset"]
            require(off not in out, "duplicate relocation")
            full = s.name or elf.get_section(s["st_shndx"]).name
            out[off] = (full, r["r_info_type"], r["r_addend"])
        return out

    def frame(i):
        return eh[i:i+4+word(eh, i)]

    fields = refs(code.name)
    table = refs(".eh_frame")
    eh = elf.get_section_by_name(".eh_frame").data()
    pos, = (off-8 for off, ref in table.items() if ref == (code.name, 2, 0))
    cie = pos+4-word(eh, pos+4)
    ls = ".gcc_except_table."+sym.name
    require(table[pos+17] == (ls, 2, 0) and not elf.get_section_by_name(".rela"+ls)
            and table[cie+19] == ("DW.ref.rust_eh_personality", 2, 0), "exception relocations")
    return dict(symbol=sym.name, body=code.data().hex(),
                fields=[[off, name, kind, addend] for off, (name, kind, addend) in sorted(fields.items())],
                cie=frame(cie).hex(), fde=frame(pos).hex(),
                lsda=elf.get_section_by_name(ls).data().hex())


def shortened(obj):
    """Remove only symbol suffixes after checking the full identities."""
    return dict(obj, symbol=label(obj["symbol"]),
                fields=[[off, label(name), kind, addend] for off, name, kind, addend in obj["fields"]])


def references(obj):
    return {x[0]: x[1].removeprefix(".text.") for x in obj["fields"]}


def objects(directory, pattern, lengths):
    result = []
    for path in sorted(directory.glob(pattern)):
        with path.open("rb") as f:
            if f.read(4) != b"\x7fELF":
                continue
            f.seek(0)
            elf = ELFFile(f)
            for sym in elf.get_section_by_name(".symtab").iter_symbols():
                size = sym["st_size"]
                if sym["st_info"]["type"] != "STT_FUNC" or size not in lengths:
                    continue
                if not any(token in sym.name for token in lengths[size]):
                    continue
                result.append((path, section(elf, sym)))
    return result


def one(items):
    x, = items
    return x


def select(items, length, token):
    return one((p, obj) for p, obj in items if len(obj["body"]) == 2*length and token in obj["symbol"])


def resolve(items, path, sym):
    hits = [(p, obj) for p, obj in items if obj["symbol"] == sym]
    return one([(p, obj) for p, obj in hits if p == path] or hits)


def projection(directory):
    guards = {190: ["InPlaceDstDataSrcBufDrop"], 194: ["adapters..map..Map", "into_iter..IntoIter"],
              514: ["in_place_collect"], 696: ["..EvmArchiveBlock"], 446: ["..BlockBody"],
              451: ["..BlockBody"], 192: ["..wire..ReceiptWire"], 94: ["..wire..SystemTxWire"],
              239: ["..wire..ReceiptWire"], 173: ["Vec$LT$T$C$A$GT$"], 297: ["wire..UniqueMap"],
              388: ["..Address"], 430: ["btree..map..IntoIter"]}
    a = objects(directory/"3", "*.rcgu.o", guards)
    b = objects(directory/"8", "*.rcgu.o", guards)
    path, root = select(a, 514, "SpecFromIter")
    p, alt = select(b, 514, "from_iter_in_place")
    main, other = references(root), references(alt)
    row_path, row = resolve(a, path, main[0x111])
    require(main[0x111] == main[0x1d0] == row["symbol"]
            and main[0x194] == main[0x1f0], "repeated projection references")
    result = {"projection": root, "row": row, "negative": alt}
    for off, role in ((0x194, "iterator"), (0x1e8, "guard")):
        _, obj = resolve(a, path, main[off])
        require(list(references(obj).values()).count(row["symbol"]) == 2, "shared row specialization")
        result[role] = obj
    pair_path, pair = select(a, 696, "$LP$u64")
    require("..checked..CheckedBlock" in pair["symbol"] and "..checked..CheckedBlock" in row["symbol"],
            "production types")
    result["pair"] = pair
    child = resolve(a, row_path, references(row)[0x2b])[1]
    require(len(child["body"]) == 2*451, "projection negative block-copy extent")
    result["long_block"] = child
    for off, name in [(0x2b, "block"), (0x4e, "receipt"), (0x85, "system"),
                      (0x14f, "tree"), (0x16e, "slices"), (0x23f, "receipts"),
                      (0x291, "systems"), (0x2a0, "map")]:
        _, obj = resolve(a, pair_path, references(pair)[off])
        result[name] = obj
    q, alt_row = resolve(b, p, one({v for v in other.values() if "..EvmArchiveBlock" in v
                                  and "drop_in_place$LT$node115_archive_block" in v}))
    require(alt_row["body"] == row["body"] and alt_row["lsda"] == row["lsda"],
            "alternate row")
    _, alt_block = resolve(b, q, references(alt_row)[0x2b])
    require(alt_block["body"] == result["block"]["body"], "alternate row block")
    return {role: shortened(obj) for role, obj in result.items()}


def existing_models():
    """Only object text and relocation offsets from the independent helper probes."""
    WORK = Path('research/work-items')

    def unique(items):
        return one(set(items))

    def prior(name):
        return json.loads((WORK/("RE-009-i3910-archive-"+name)/"census.json").read_bytes())

    release, system = prior("row-release"), prior("system-drop")
    out = {}
    for key, sizes in [("short_block", 429), ("receipt_loop", 407)]:
        row = one(x for x in release["archive_build"]["placements"]
                  if len(x["unplaced"]) == 2*sizes)
        out[key] = dict(raw=row["unplaced"], fields=[f["offset"] for f in row["fields"]])
    raw, offsets = unique((x["raw"], tuple(sorted(map(int, x["fields"]))))
                              for x in release["helpers"].values()
                              if len(x["raw"]) == 188 and "receipts..Receipt" in x["symbol"])
    out["writer_receipts"] = dict(raw=raw, fields=list(offsets))
    for key, n in (("item", 279), ("optional", 220), ("log", 57)):
        entries = [x for x in system["helpers"] if len(x["raw"]) == 2*n]
        require(len(entries) == 2, "system peer controls")
        raw, offsets = unique((x["raw"], tuple(sorted(map(int, x["fields"])))) for x in entries)
        out[key] = dict(raw=raw, fields=list(offsets))
    return out


def extract(root):
    result = projection(root)
    writer = objects(root/"writer/target/release/deps", "*.evm_block_node_176cc20.*rcgu.o",
                     {620: ["rows..BlockAndReceipts"], 555: ["rows..BlockAndReceipts"]})
    system = objects(root/"system/release/deps", "block_join*node115_archive_block*.rcgu.o",
                     {431: ["Vec$LT$T$C$A$GT$"]})
    result["writer"] = shortened(select(writer, 620, "BlockAndReceipts")[1])
    result["guard_drop"] = shortened(select(writer, 555, "BlockAndReceipts")[1])
    result["vector"] = shortened(select(system, 431, "4drop")[1])
    result["helper_models"] = existing_models()
    return result


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("root", type=Path)
    parser.add_argument("--record", action="store_true")
    opts = parser.parse_args()
    inputs = extract(opts.root)
    doc = json.dumps(inputs, indent=2)+"\n"
    dest = HERE/"objects.json"
    if opts.record:
        dest.write_text(doc, encoding="utf-8")
    original = json.loads(dest.read_bytes())
    # A different section order changes only the CIE back-reference. section()
    # checks its actual referent before an object can reach this comparison.
    for key, obj in inputs.items():
        if key == "helper_models":
            continue
        frame, baseline = obj["fde"], original[key]["fde"]
        if frame[8:16] != baseline[8:16]:
            print(key, "different object CIE distance", frame[8:16], "vs", baseline[8:16])
            obj["fde"] = frame[:8]+baseline[8:16]+frame[16:]
    require(inputs == original, "stale compiler inputs")
    print("PASS", len(inputs)-1, "compiler sections and", len(inputs["helper_models"]), "prior shapes", sha(doc.encode()))
