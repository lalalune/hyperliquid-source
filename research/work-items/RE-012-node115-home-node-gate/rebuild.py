"""Extract the compiled home-node gate from a build.sh object and compare it with node #115 0x4faca70.

  python3 -B rebuild.py --build OUT --write   refresh compiled.json, rebuilt.bin and comparison.json from build.sh OUT
  python3 -B rebuild.py --build OUT --check   require a fresh build to reproduce the committed files
  python3 -B rebuild.py --check               re-derive comparison.json from the committed compiled.json
The captured ELF is read as data only.
"""
import argparse
import hashlib
import importlib.util
import json
import re
import struct
import sys
from pathlib import Path

PACKET = Path(__file__).resolve().parent
ROOT = PACKET.parents[2]
sys.path.insert(0, str(ROOT / "tools"))
import byte_progress  # noqa: E402

SPEC = importlib.util.spec_from_file_location("home_node_gate_verify", PACKET / "verify.py")
VERIFY = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(VERIFY)
SYMBOL = re.compile(r"_ZN4node4node15check_home_node17h[0-9a-f]{16}E\Z")
KIND_NAMES = {2: "PC32", 4: "PLT32", 9: "GOTPCREL", 41: "GOTPCRELX", 42: "REX_GOTPCRELX"}
GOT_KINDS = (9, 41, 42)
NAMED = {
    r"btree..map..Iter.*Iterator.*4next": (False, 0x5138730),
    r"drop_in_place.*l1..Error": (False, 0x4f32560),
    r"2l17resolve": (True, 0x64e4f48),
    r"panicking9panic_fmt": (True, 0x64df6b8),
    r"Ipv4Addr.*Display": (True, 0x64e14e8),
    r"l1..Address.*Display": (True, 0x64ea6c8),
    r"RF\$T\$u20\$as\$u20\$core..fmt..Display": (False, 0x5616320),
}
DATA = {0x649f968: "static &str CONFIGURATION_ERROR", 0x432e72: "panic template",
        0x649f978: "Location node.rs:971:25", 0x649f990: "Location node.rs:991:37"}


def require(ok, message):
    if not ok:
        raise ValueError(message)


def extract(out):
    from elftools.elf.elffile import ELFFile
    from elftools.elf.relocation import RelocationSection
    found = []
    for path in sorted(Path(out).glob("target/release/deps/hl-*.rcgu.o")):
        with open(path, "rb") as handle:
            elf = ELFFile(handle)
            symtab = elf.get_section_by_name(".symtab")
            if symtab is None:
                continue
            for sym in symtab.iter_symbols():
                if (sym["st_info"]["type"] != "STT_FUNC" or sym["st_shndx"] == "SHN_UNDEF"
                        or not SYMBOL.search(sym.name)):
                    continue
                section = elf.get_section(sym["st_shndx"])
                body = section.data()[sym["st_value"]:sym["st_value"] + sym["st_size"]]
                rows = []
                for rel in elf.iter_sections():
                    if isinstance(rel, RelocationSection) and rel["sh_info"] == sym["st_shndx"]:
                        table = elf.get_section(rel["sh_link"])
                        for r in rel.iter_relocations():
                            offset = r["r_offset"] - sym["st_value"]
                            if 0 <= offset < len(body):
                                target = table.get_symbol(r["r_info_sym"])
                                name = target.name or elf.get_section(target["st_shndx"]).name
                                rows.append({"offset": offset, "kind": r["r_info_type"], "width": 4,
                                             "addend": r["r_addend"], "symbol": name})
                found.append((body, sorted(rows, key=lambda row: row["offset"])))
    require(len(found) == 1, "compiled gate not unique")
    body, rows = found[0]
    return {"body": body.hex(), "relocations": rows}


def label(symbol):
    symbol = re.sub(r"[.]llvm[.][0-9]+", "", symbol)
    symbol = re.sub(r"^anon[.][0-9a-f]{32}[.]", "anon.", symbol)
    return re.sub(r"17h[0-9a-f]{16}E$", "", symbol)


def bind(target, compiled):
    """Resolve every PC-relative field in the target; one compiler symbol and addend must give one address."""
    addresses, rows, hits = {}, [], set()
    for row in compiled["relocations"]:
        require(row["kind"] in KIND_NAMES, "unexpected relocation kind %r" % row["kind"])
        value, = struct.unpack_from("<i", target, row["offset"])
        destination = value + VERIFY.START + row["offset"] - row["addend"]
        key = (row["symbol"], row["addend"])
        require(addresses.setdefault(key, destination) == destination, "operand moved: " + label(row["symbol"]))
        named = [p for p in NAMED if re.search(p, row["symbol"])]
        require(len(named) <= 1, "ambiguous operand pattern")
        for pattern in named:
            got, address = NAMED[pattern]
            require((row["kind"] in GOT_KINDS) == got and destination == address,
                    label(row["symbol"]) + " expected at " + hex(address))
            hits.add(pattern)
        if not named:
            require(row["kind"] == 2 and destination in DATA, "unnamed operand " + hex(destination))
            hits.add(destination)
        where = ("GOT slot " if row["kind"] in GOT_KINDS else "") + hex(destination)
        rows.append({"offset": row["offset"], "kind": KIND_NAMES[row["kind"]], "symbol": label(row["symbol"]),
                     "target": where, "role": DATA.get(destination, "")})
    require(hits == set(NAMED) | set(DATA), "operand missing: " + repr((set(NAMED) | set(DATA)) - hits))
    distinct = {}
    for (symbol, addend), destination in addresses.items():
        require(distinct.setdefault(destination, (symbol, addend)) == (symbol, addend),
                "two compiler operands share " + hex(destination))
    return rows


def document(compiled):
    data = VERIFY.TARGET.read_bytes()
    require(hashlib.sha256(data).hexdigest() == VERIFY.TARGET_SHA256, "target SHA-256")
    target = VERIFY.Elf(data).read(VERIFY.START, VERIFY.END - VERIFY.START)
    source = bytes.fromhex(compiled["body"])
    result = byte_progress.compare(source, target, compiled["relocations"])
    keys = ("bytes", "raw_equal_bytes", "relocation_bytes", "non_relocation_bytes", "equal_non_relocation_bytes",
            "relocation_qualified")
    return {
        "target": {"start": hex(VERIFY.START), "end": hex(VERIFY.END), "bytes": len(target),
                   "body_sha256": hashlib.sha256(target).hexdigest()},
        "source_body_sha256": hashlib.sha256(source).hexdigest(),
        "comparison": {k: result[k] for k in keys},
        "operands": bind(target, compiled),
    }


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--build", type=Path)
    group = parser.add_mutually_exclusive_group(required=True)
    group.add_argument("--check", action="store_true")
    group.add_argument("--write", action="store_true")
    args = parser.parse_args()
    committed = json.loads((PACKET / "compiled.json").read_text(encoding="utf-8")) if (PACKET / "compiled.json").exists() else None
    compiled = extract(args.build) if args.build else committed
    if args.build and args.check:
        require(compiled == committed, "fresh build differs from compiled.json")
    out = document(compiled)
    text = json.dumps(out, indent=1) + chr(10)
    if args.write:
        (PACKET / "compiled.json").write_text(json.dumps(compiled, indent=1) + chr(10), encoding="utf-8")
        (PACKET / "rebuilt.bin").write_bytes(bytes.fromhex(compiled["body"]))
        (PACKET / "comparison.json").write_text(text, encoding="utf-8")
    else:
        require((PACKET / "comparison.json").read_text(encoding="utf-8") == text, "comparison.json differs")
        require((PACKET / "rebuilt.bin").read_bytes() == bytes.fromhex(compiled["body"]), "rebuilt.bin differs")
    print(json.dumps(out["comparison"]))


if __name__ == "__main__":
    sys.exit(main())
