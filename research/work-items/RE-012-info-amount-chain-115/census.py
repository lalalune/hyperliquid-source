"""RE-012 #3921. Trace the compiled maxMarketOrderNtls amount calls on #115."""
import argparse
import io
import json
from pathlib import Path
import runpy
import struct

from elftools.elf.elffile import ELFFile

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
margin = runpy.run_path(str(HERE.parent / "RE-012-info-margin-rows-115/census.py"))
base, q, relocs = (margin[k] for k in ("base", "q", "relocs"))
sha, require = q["sha"], q["require"]
ALLOC, FREE, ERROR, COPY, RESUME, GROW = (margin[k] for k in ("ALLOC", "FREE", "ERROR", "COPY", "RESUME", "GROW"))
WINDOW_PREFIX = "node115-info-amount-chain-"
TEXT, WRITE, ESCAPE, LIST = 0x44A61D0, 0x2EDF980, 0x2ECABD0, 0x2EB1920
ROOTS = {TEXT: "Format quoted info amounts at precision ten", WRITE: "Serialize info amount via owned decimal string"}
HEX = ("17write_char_escape10HEX_DIGITS", 9, 0x64E13E0)
PLAN = {
    TEXT: (322, "format_amount", [("7Display3fmt", 9, 0x64E0A78), ("anon.", 2, 0x459898),
                                 ("12format_inner", 9, 0x64DF6E8), ALLOC, FREE, ERROR, FREE, RESUME]),
    WRITE: (227, "Amount", [("format_amount", 9, 0x64E5BD8), ("27format_escaped_str_contents", 4, ESCAPE),
                            FREE, GROW, GROW, FREE, RESUME]),
    ESCAPE: (552, "27format_escaped_str_contents", [("6ESCAPE", 9, 0x64E13D8), HEX, COPY, HEX,
                                                   GROW, GROW, HEX, GROW, COPY, GROW]),
    **{va: margin["PLAN"][va] for va in (GROW[2], 0x2EF3680)},
}


def objects(folder):
    found = {}
    for path in sorted(folder.glob("top.*.o")):
        elf = ELFFile(io.BytesIO(path.read_bytes()))
        for sym in elf.get_section_by_name(".symtab").iter_symbols():
            if sym["st_info"]["type"] not in ("STT_FUNC", "STT_OBJECT") or not sym["st_size"]:
                continue
            if not any(t in sym.name for t in ("collect_seq17", "Amount", "format_amount", HEX[0],
                                                "6ESCAPE", "27format_escaped_str_contents",
                                                GROW[0], "11finish_grow")):
                continue
            sec = elf.get_section(sym["st_shndx"])
            require(sym["st_value"] == 0 and sym["st_size"] == len(sec.data()), "symbol extent")
            require(sym.name not in found, "ambiguous object")
            found[sym.name] = (elf, sec)
    return found


def descriptor(obj):
    elf, sec = obj["format_amount"]
    sym = list(relocs(elf, sec.name))[1][4]
    require(sym["st_value"] == 0, "descriptor offset")
    return elf.get_section(sym["st_shndx"]).data()


def evidence(node, obj, rows):
    slots = {0x64E0A78: 0x1688740, 0x64DF6E8: 0x141E3A0, 0x64E5BD8: TEXT,
             0x64E13D8: 0x946DCC, 0x64E13E0: 0x946ECC}
    dyn = ELFFile(io.BytesIO(node.data)).get_section_by_name(".rela.dyn")
    require(sorted((a, k, v) for a, k, v in struct.iter_unpack("<QQq", dyn.data()) if a in slots)
            == sorted((a, 8, v) for a, v in slots.items()), "relative slots")
    data = descriptor(obj)
    require(data == node.read(0x459898, 8, ".rodata") == bytes.fromhex("c5200000700a0000"), "precision")
    tables = {}
    for f, n in zip(rows[ESCAPE]["fields"][:2], [256, 16], strict=True):
        addr = slots[int(f["dest"], 16)]
        raw = obj[f["symbol"]][1].data()
        require(node.read(addr, n, ".rodata") == raw, "escape table")
        tables[hex(addr)] = raw.hex()
    calls = {}
    for caller, site, dest in [(0x2F00C30, 0x2F00E58, 0x2EF6820), (0x2EF6820, 0x2EF6871, LIST),
                               (LIST, 0x2EB1A3D, WRITE), (LIST, 0x2EB1BD7, WRITE)]:
        ins, = [i for i in node.instructions(caller) if i.address == site]
        require(ins.mnemonic == "call" and ins.op_str == hex(dest), "incoming call")
        calls[hex(site)] = [hex(caller), hex(dest), ins.bytes.hex()]
    return dict(runtime=base["bindings"](node), slots={hex(k): hex(v) for k, v in slots.items()},
                descriptor=data.hex(), tables=tables, incoming=calls)


def negative(build, obj):
    nominal = obj["format_amount"][1].data()
    changed = {}
    for variant in ("short", "precision"):
        alt = objects(build / variant)
        raw = alt["format_amount"][1].data()
        diff = [i for i, (a, b) in enumerate(zip(nominal, raw, strict=True)) if a != b]
        if variant == "short":
            require(diff == [99, 100] and descriptor(alt) == descriptor(obj), "single-byte case")
        else:
            require(not diff and descriptor(alt) == bytes.fromhex("c520000070090000"), "precision control")
        changed[variant] = dict(raw=raw.hex(), descriptor=descriptor(alt).hex(), offsets=diff)
        print(variant, "body differences", diff, "descriptor", descriptor(alt).hex())
    return changed


def census(build):
    node = q["Image"](q["NODE"])
    obj = objects(build / "rows")
    name, = [s for s in obj if "collect_seq17" in s]
    elf, sec = obj[name]
    refs = list(relocs(elf, sec.name))
    writers = [s for _, k, s, add, _ in refs if k == 4 and "Amount" in s and add == -4]
    require(len(writers) == 2 and writers[0] == writers[1], "two tuple paths")
    require(len(sec.data()) == 1195 and len(node.code(LIST)) == 1131, "writer gap")
    mismatch = dict(symbol=name, raw=sec.data().hex(), target=node.code(LIST).hex(),
                    fde=node.frame(LIST), references=[r[:4] for r in refs])
    symbols = {WRITE: writers[0], TEXT: "format_amount"}
    rows = {}
    for va in (WRITE, TEXT, ESCAPE, GROW[2], 0x2EF3680):
        require(PLAN[va][1] in symbols[va], "symbol")
        row = base["compare"](node, *obj[symbols[va]], va, PLAN[va])
        require(row["unwind"]["cfi"] == row["unwind"]["target_cfi"], "exact CFI")
        rows[va] = dict(row, symbol=symbols[va])
        for f in row["fields"]:
            dest = int(f["dest"], 16)
            if dest == 0x64E5BD8:
                dest = TEXT
            if dest in PLAN:
                require(symbols.setdefault(dest, f["symbol"]) == f["symbol"], "same symbol")
    links = evidence(node, obj, rows)
    controls = negative(build, obj)
    blob = bytearray()
    for va in ROOTS:
        row = rows[va]
        raw = bytes.fromhex(row["raw"])
        mask = {i for f in row["fields"] for i in range(f["offset"], f["offset"]+4)}
        spans = [a for a, f in node.frames.items() if len(f) == 1 and f[0]["end"] - a == len(raw)]
        matches = [a for a in spans if all(i in mask or x == y for i, (x, y) in
                                         enumerate(zip(node.code(a), raw, strict=True)))]
        require(matches == ([TEXT] if va == TEXT else [0x24A5B60, WRITE, 0x57CDCF0]), "twin census")
        destinations = {}
        for a in matches:
            ends = [a + f["offset"] + 4 + struct.unpack_from("<i", node.code(a), f["offset"])[0]
                    for f in row["fields"]]
            destinations[hex(a)] = list(map(hex, ends))
            if va == WRITE:
                require(ends[0] == 0x64E5BD8 and ends[3] == ends[4], "shared formatter and reserve")
            require((destinations[hex(a)] == [f["dest"] for f in row["fields"]]) == (a == va),
                    "only selected site has the full helper bindings")
        row["twin_destinations"] = destinations
        print(hex(va), len(matches), "of", len(spans), "same-size FDEs, one with all bindings")
        row.update(start=va, end=int(row["end"], 16), label=ROOTS[va], source_offset=len(blob),
                   source_body_sha256=row.pop("raw_sha256"), relocations=row.pop("fields"),
                   examined=len(spans), matches=list(map(hex, matches)))
        blob.extend(raw)
    deps = ROOT / "src/node115-risk-question-entry"
    files = [deps / "Cargo.toml", deps / "Cargo.lock", HERE / "amount.rs", HERE / "ser.rs",
             HERE / "top.rs", HERE / "build.sh"]
    doc = dict(target_sha256=q["SHA"], records=[rows[v] for v in ROOTS],
               helpers=[r for a, r in rows.items() if a not in ROOTS], unmatched=mismatch,
               bindings=links, negative=controls,
               sources={str(p.relative_to(ROOT)): sha(p.read_bytes()) for p in files})
    print("node115", q["SHA"], "checked CFI, LSDA, data and edge controls")
    return (json.dumps(doc, indent=2, sort_keys=True) + "\n").encode(), bytes(blob)


def build_delta(records, bodies_sha, census_sha):
    path = HERE.relative_to(ROOT).as_posix()
    evidence, source = path + "/census.json", path + "/bodies.bin"
    windows = []
    for i, row in enumerate(records):
        va = row["start"]
        require(va == list(ROOTS)[i], "unexpected registration")
        windows.append(dict(id=WINDOW_PREFIX + format(va, "x"), component="info-api",
                            label=ROOTS[va], target="node115", start=va, end=row["end"],
                            target_body_sha256=row["target_sha256"], evidence=evidence,
                            source_kind="first-party clean-room rebuild",
                            boundary_basis="Full #115 FDE, maxMarketOrderNtls call path, rustc 1.95.0 symbol, CFI and LSDA",
                            source=dict(path=source, encoding="binary", offset=row["source_offset"],
                                        body_sha256=row["source_body_sha256"]),
                            relocations=dict(path=evidence, pointer=["records", i, "relocations"])))
    require(len(windows) == len(ROOTS), "missing registration")
    return dict(windows=windows, evidence_sha256={source: bodies_sha, evidence: census_sha})


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("build", type=Path)
    parser.add_argument("--write", action="store_true")
    args = parser.parse_args()
    report, bodies = census(args.build)
    for name, data in [("census.json", report), ("bodies.bin", bodies)]:
        if args.write:
            (HERE / name).write_bytes(data)
        require((HERE / name).read_bytes() == data, "replay drift " + name)
        print(name, sha(data))
