#!/usr/bin/env python3
"""Static comparison for #3910 ArchiveIndex::block_number at ELF VA 0x2698b20.

The expected result is an explicit non-match: the independently authored read_u64
is 1,032 bytes versus the 1,041-byte target FDE, with 16 normalized diff lines.
A fresh-object run also rechecks the existing EvmTxLookup reader against #115.
No captured code is executed and no registry credit is claimed. MIT.
"""
import argparse, difflib, glob, hashlib, importlib.util, json, os, re, struct, subprocess, sys

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.abspath(os.path.join(HERE, "..", "..", ".."))
sys.path.insert(0, os.path.join(ROOT, "tools"))
from elf_index import sections, unwind_index  # noqa: E402

def _strict_object_pairs_265_0004(pairs):
    obj = {}
    for key, value in pairs:
        if key in obj:
            raise ValueError("duplicate JSON key: %r" % (key,))
        obj[key] = value
    return obj



TARGET = os.path.join(ROOT, "artifacts/node/115/hl-node")
TARGET_SHA256 = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
START, END = 0x2698B20, 0x2698F31
PAT = "5Table8read_u6417h"
BIN = os.path.join(HERE, "u64-rebuilt.bin")
RELS = os.path.join(HERE, "u64-relocations.json")
RECORD = os.path.join(HERE, "comparison.json")
OLD_PACKET = os.path.join(ROOT, "research/work-items/RE-009-node115-archive-index-read")
EXPECTED = {
    "target_bytes": 1041,
    "rebuilt_bytes": 1032,
    "target_instructions": 261,
    "rebuilt_instructions": 257,
    "matching_instructions": 255,
    "diff_lines": 16,
}
SIBLING_SHA256 = "bc1c6c7d6a7dbb81bb98cd2c7e9dcfd256ffd2851ed159d553a58427b0560dfc"


def sha(data):
    return hashlib.sha256(data).hexdigest()


def load_json(path):
    with open(path) as stream:
        return json.load(stream, object_pairs_hook=_strict_object_pairs_265_0004)


def objdump(args):
    return subprocess.run(
        ["objdump", "-D", "-M", "intel", "--no-show-raw-insn"] + args,
        capture_output=True, text=True, check=True,
    ).stdout.splitlines()


def norm(lines):
    out = []
    for line in lines:
        match = re.match(r"^\s*[0-9a-f]+:\t(.*)$", line)
        if not match:
            continue
        text = re.sub(r"#.*", "", match.group(1))
        text = re.sub(r"<[^>]*>", "", text)
        text = re.sub(r"[ \t]+", " ", text).strip()
        text = re.sub(r"^(j[a-z]+|call) (0x)?[0-9a-f]+$", r"\1 X", text)
        text = re.sub(r"rip\+0x[0-9a-f]+", "rip+X", text)
        out.append(text)
    return out


FILL_TEXT = b"failed to fill whole buffer"
FILL_OBJECT = struct.pack("<QQQ", 0, len(FILL_TEXT), 0x25)


def target_fill_error(data):
    # #115 text VA = offset + 0x1000, .data.rel.ro VA = offset + 0x2000.
    site = 0x2698D18
    offset = site - 0x1000
    descriptor = site + 7 + struct.unpack_from("<i", data, offset + 3)[0]
    if data[offset:offset + 3] != b"\x48\x8d\x05" or descriptor != 0x641CCB0:
        raise ValueError("read_u64 error descriptor reference")
    if data[descriptor - 0x2000:descriptor - 0x2000 + 24] != FILL_OBJECT:
        raise ValueError("read_u64 error descriptor contents")
    # Pinned .rela.dyn. The first qword is populated by R_X86_64_RELATIVE.
    slots = [(typ, addend) for dst, typ, addend in
             struct.iter_unpack("<QQq", data[27624:27624 + 1457352])
             if descriptor <= dst < descriptor + 24]
    if slots != [(8, 0x5C8728)] or data[0x5C8728:0x5C8728 + len(FILL_TEXT)] != FILL_TEXT:
        raise ValueError("read_u64 error descriptor text")


def fill_symbol(relocations):
    rows = [r for r in relocations if r["offset"] == 505]
    if len(rows) != 1 or rows[0]["type"] != 2 or rows[0]["addend"] != -4:
        raise ValueError("missing or ambiguous read_u64 PC32 error reference")
    name = rows[0]["symbol"]
    if not re.fullmatch(r"anon\.[a-f0-9]{32}\.4\.llvm\.[0-9]+", name):
        raise ValueError("wrong error descriptor symbol")
    return name


def fill_definitions(deps, name):
    from elftools.elf.elffile import ELFFile
    from elftools.elf.relocation import RelocationSection

    # ThinLTO can define this object in a different unit from the caller.
    for path in sorted(glob.glob(os.path.join(deps, "*.rcgu.o*"))):
        with open(path, "rb") as stream:
            if stream.read(4) != b"\x7fELF" or name.encode() + b"\0" not in stream.read():
                continue
            stream.seek(0)
            elf = ELFFile(stream)
            symbols = elf.get_section_by_name(".symtab")
            for sym in symbols.get_symbol_by_name(name) or []:
                index = sym["st_shndx"]
                if index == "SHN_UNDEF":
                    continue
                section = elf.get_section(index)
                if (sym["st_value"], sym["st_size"], section.name) != (0, 24, ".data.rel.ro." + name):
                    raise ValueError("wrong error descriptor extent")
                links = []
                for rels in elf.iter_sections():
                    if not isinstance(rels, RelocationSection) or rels["sh_info"] != index:
                        continue
                    for rel in rels.iter_relocations():
                        target = symbols.get_symbol(rel["r_info_sym"])
                        if (rel["r_offset"], rel["r_info_type"], rel["r_addend"]) != (0, 1, 0):
                            raise ValueError("wrong error text relocation")
                        if target.name != name.replace(".4.llvm.", ".3.llvm."):
                            raise ValueError("wrong error text symbol")
                        start = target["st_value"]
                        literal = elf.get_section(target["st_shndx"]).data()
                        links.append(literal[start:start + target["st_size"]])
                yield section.data(), links


def verify_fill(definitions):
    if list(definitions) != [(FILL_OBJECT, [FILL_TEXT])]:
        raise ValueError("missing, ambiguous or changed error descriptor")


def normalized_symbol(symbol):
    symbol = re.sub(r"17h[0-9a-f]{16}E", "17hE", symbol)
    symbol = re.sub(r"\.llvm\.\d+", ".llvm.N", symbol)
    symbol = re.sub(r"^\.Lanon\.[0-9a-f]+\.(\d+)$", r".Lanon.HASH.\1", symbol)
    symbol = re.sub(
        r"^anon\.[0-9a-f]{32}\.(\d+)\.llvm\.N$",
        r"anon.HASH.\1.llvm.N",
        symbol,
    )
    return symbol


def normalized_relocation(record):
    keys = ("offset", "type", "addend", "rodata_hex")
    out = {key: record[key] for key in keys if key in record}
    out["symbol"] = normalized_symbol(record["symbol"])
    return out


def object_body(deps, pattern):
    from elftools.elf.elffile import ELFFile
    from elftools.elf.relocation import RelocationSection

    hits = []
    for path in sorted(glob.glob(os.path.join(deps, "*.rcgu.o*"))):
        with open(path, "rb") as stream:
            if stream.read(4) != b"\x7fELF":
                continue
            stream.seek(0)
            elf = ELFFile(stream)
            symtab = elf.get_section_by_name(".symtab")
            for index, section in enumerate(elf.iter_sections()):
                if not (section.name.startswith(".text.") and pattern in section.name):
                    continue
                relocations = []
                for relsec in elf.iter_sections():
                    if isinstance(relsec, RelocationSection) and relsec["sh_info"] == index:
                        for rel in relsec.iter_relocations():
                            symbol = symtab.get_symbol(rel["r_info_sym"])
                            name = symbol.name or elf.get_section(symbol["st_shndx"]).name
                            record = {
                                "offset": rel["r_offset"], "type": rel["r_info_type"],
                                "addend": rel["r_addend"], "symbol": name,
                            }
                            if name.startswith(".Lanon"):
                                data = elf.get_section(symbol["st_shndx"]).data()
                                size = symbol["st_size"] or len(data) - symbol["st_value"]
                                record["rodata_hex"] = data[symbol["st_value"]:symbol["st_value"] + size].hex()
                            relocations.append(record)
                hits.append((section.name, section.data(), sorted(relocations, key=lambda row: row["offset"])))
    if len(hits) != 1:
        raise ValueError(f"{pattern}: expected one section, found {len(hits)}")
    return hits[0]


def fde_bounds(data):
    usecs, entries = unwind_index(data)
    row = next((entry for entry in entries if entry["start"] == START), None)
    if row is None:
        raise ValueError(f"no FDE starts at {START:#x}")
    eh = next(section for section in usecs if section["name"] == ".eh_frame")
    offset = eh["offset"] + row["fde"] - eh["address"]
    begin = row["fde"] + 8 + struct.unpack_from("<i", data, offset + 8)[0]
    end = begin + struct.unpack_from("<I", data, offset + 12)[0]
    if (begin, end) != (START, END):
        raise ValueError(f"unexpected FDE bounds {begin:#x}..{end:#x}")
    return begin, end


def target_body_and_norm(data):
    text = next(section for section in sections(data) if section["name"] == ".text")
    fde_bounds(data)
    body = data[text["offset"] + START - text["address"]:text["offset"] + END - text["address"]]
    instructions = norm(objdump([
        f"--start-address={START:#x}", f"--stop-address={END:#x}", TARGET,
    ]))
    return body, instructions


def comparison(target, model):
    matcher = difflib.SequenceMatcher(None, target, model, autojunk=False)
    matching = sum(block.size for block in matcher.get_matching_blocks())
    diff = [line for line in difflib.unified_diff(target, model, lineterm="", n=0)
            if line[:1] in "+-" and line[:3] not in ("+++", "---")]
    return matching, diff


def load_old_matcher():
    path = os.path.join(OLD_PACKET, "match.py")
    spec = importlib.util.spec_from_file_location("archive_index_tx_match", path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def check_sibling(deps, data):
    matcher = load_old_matcher()
    _, body, relocations = matcher.object_body(deps)
    if sha(body) != SIBLING_SHA256:
        raise ValueError("EvmTxLookup rebuilt body changed")
    record = matcher.check(body, relocations, data)
    expected = {
        "bytes": 950, "rebuilt_bytes": 950, "raw_equal_bytes": 815,
        "masked_bytes": 140, "unmasked_equal": True, "relocations_bound": 34,
    }
    for key, value in expected.items():
        if record[key] != value:
            raise ValueError(f"EvmTxLookup {key}: {record[key]!r} != {value!r}")
    if len(record["relocations"]) != 35:
        raise ValueError("EvmTxLookup relocation count changed")
    unbound = [row["destination"] for row in record["relocations"] if not row["bound"]]
    if unbound != ["0x1a17fb0"]:
        raise ValueError(f"EvmTxLookup unbound destinations changed: {unbound}")
    return {key: record[key] for key in expected} | {
        "relocations": 35, "unbound_destinations": unbound,
        "rebuilt_sha256": sha(body),
    }


def run(args):
    with open(TARGET, "rb") as stream:
        data = stream.read()
    if sha(data) != TARGET_SHA256:
        raise ValueError("wrong #115 target digest")
    target, target_norm = target_body_and_norm(data)
    target_fill_error(data)
    archived_fill = fill_symbol(load_json(RELS))
    if args.static:
        with open(BIN, "rb") as stream:
            body = stream.read()
        model_norm = norm(objdump(["-b", "binary", "-m", "i386:x86-64", BIN]))
        relocations = load_json(RELS)
        sibling = load_json(RECORD)["sibling"]
    else:
        name, body, relocations = object_body(args.deps, PAT)
        model_norm = norm(objdump(["-j", name, os.path.join(args.deps, args.object)]))
        sibling = check_sibling(args.deps, data)
    matching, diff = comparison(target_norm, model_norm)
    record = {
        "status": "unmatched",
        "target": "node115",
        "target_sha256": TARGET_SHA256,
        "coordinate_system": "ELF virtual address; complete FDE",
        "start": START,
        "end": END,
        "target_body_sha256": sha(target),
        "rebuilt_sha256": sha(body),
        "target_bytes": len(target),
        "rebuilt_bytes": len(body),
        "target_instructions": len(target_norm),
        "rebuilt_instructions": len(model_norm),
        "matching_instructions": matching,
        "diff_lines": len(diff),
        "raw_equal_zip_positions": sum(a == b for a, b in zip(target, body)),
        "relocations": len(relocations),
        "sibling": sibling,
    }
    for key, value in EXPECTED.items():
        if record[key] != value:
            raise ValueError(f"{key}: {record[key]!r} != expected unmatched value {value!r}")
    if not args.static and not args.write:
        committed_body = open(BIN, "rb").read()
        if body != committed_body:
            raise ValueError("fresh u64 object differs from u64-rebuilt.bin")
        fresh_fill = fill_symbol(relocations)
        verify_fill(fill_definitions(args.deps, fresh_fill))
        # Preserve the raw ledger. Only compare this one verified endpoint
        # using its archived spelling, including its ordinal and relocation.
        relocations = [dict(row, symbol=archived_fill) if row["offset"] == 505 else row
                       for row in relocations]
        committed_relocations = [normalized_relocation(row) for row in load_json(RELS)]
        if [normalized_relocation(row) for row in relocations] != committed_relocations:
            raise ValueError("fresh u64 relocations differ beyond compiler metadata hashes")
    if args.write:
        with open(BIN, "wb") as stream:
            stream.write(body)
        with open(RELS, "w") as stream:
            json.dump(relocations, stream, indent=1)
            stream.write("\n")
        with open(RECORD, "w") as stream:
            json.dump(record, stream, indent=1)
            stream.write("\n")
    committed_record = load_json(RECORD)
    if committed_record != record:
        raise ValueError("comparison.json does not reproduce")
    print("u64 reader: UNMATCHED, no registry credit")
    print("target %#x..%#x: %d B, %d instructions" % (START, END, len(target), len(target_norm)))
    print("rebuilt: %d B, %d instructions; matching %d; normalized diff lines %d" % (
        len(body), len(model_norm), matching, len(diff)))
    print("rebuilt sha256 %s" % sha(body))
    for line in diff:
        print("  " + line)
    print("EvmTxLookup sibling: 950 B, unmasked equal, 34/35 relocations bound; unbound 0x1a17fb0")
    return 0


def main(argv=None):
    parser = argparse.ArgumentParser()
    parser.add_argument("--static", action="store_true")
    parser.add_argument("--write", action="store_true")
    parser.add_argument("deps", nargs="?")
    parser.add_argument("object", nargs="?")
    args = parser.parse_args(argv)
    if not args.static and (not args.deps or not args.object):
        parser.error("fresh-object mode needs DEPS and the archive-block rcgu object")
    if args.static and (args.deps or args.object or args.write):
        parser.error("--static cannot be combined with object arguments or --write")
    try:
        return run(args)
    except (OSError, ValueError, subprocess.CalledProcessError) as error:
        print("ERROR:", error)
        return 1


if __name__ == "__main__":
    sys.exit(main())
