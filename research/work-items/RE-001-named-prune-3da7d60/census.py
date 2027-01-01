"""RE-001 #3914. Static parent, named expiry predicate and removal fold, Linux node #115."""
import argparse
import importlib.util
import json
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
reader = HERE.parent / "RE-001-agent-approve-3be8990/census.py"
spec = importlib.util.spec_from_file_location("primary", reader)
primary = importlib.util.module_from_spec(spec)
spec.loader.exec_module(primary)
from byte_progress import compare, digest, require

Image, dest = primary.Image, primary.dest
SHA = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
PARENT, FILTER, FOLD = 0x3d97260, 0x3da7d60, 0x3d3a760
GROW, FREE, MOVE, CMP = 0x64e9588, 0x64df4a0, 0x64df568, 0x64dfb50
ERROR, MALLOC, RESUME = 0x64df498, 0x64df480, 0x63f0a50
IMPORTS = {MOVE: "memmove", CMP: "memcmp"}
SLOTS = {GROW: 0x43bc600, FREE: 0x635de30, ERROR: 0x141e264, MALLOC: 0x6355830}
NAMES = {PARENT: "10retain_mut17", FILTER: "retain_in_order28_", FOLD: "4fold17",
         0x4716520: "8index_of17", 0x3d83c80: "Bucket", 0x370e9c0: "12insert_entry17",
         GROW: "8grow_one17", FREE: "_rjem_sdallocx", ERROR: "12handle_error",
         MALLOC: "_rjem_malloc", RESUME: "_Unwind_Resume", **IMPORTS}
# Probe displacements, in instruction order. Two early calls move by one byte.
SITES = {
    PARENT: {0x37: FILTER, 0x5e: 0x3d83c80, 0xcc: FILTER, 0x109: FREE,
             0x125: FREE, 0x15b: MOVE, 0x16a: RESUME},
    FILTER: {0x24: 0x4716520, 0xd2: GROW, 0x108: FREE, 0x1bc: GROW,
             0x1f9: FREE, 0x25f: ERROR, 0x292: MALLOC, 0x358: FOLD,
             0x378: ERROR, 0x3a1: MOVE, 0x3cc: FREE, 0x3d4: RESUME},
    FOLD: {0x2f: CMP, 0x85: 0x370e9c0, 0x184: FREE, 0x1bf: FREE, 0x1c7: RESUME},
}
SIZES = {PARENT: 366, FILTER: 984, FOLD: 459}


def metadata(image, addr, key):
    f = image.extent(addr, SIZES[key])
    header = image.read(f["lsda"], 4)
    require(header == bytes([255, 255, 1, {PARENT: 17, FILTER: 23, FOLD: 11}[key]]), "LSDA")
    f["lsda_hex"] = image.read(f["lsda"], 4 + header[3]).hex()
    f["personality_slot"] = dest(bytes.fromhex(f["cie_hex"]), f["cie"], 19) - 4
    f["personality"] = image.relative[f["personality_slot"]]
    return f


def imported(img, slot, name):
    rel, = [r for r in img.elf.get_section_by_name(".rela.dyn").iter_relocations()
            if r["r_offset"] == slot]
    require(rel["r_info_type"] == 6 and
            img.elf.get_section_by_name(".dynsym").get_symbol(rel["r_info_sym"]).name == name,
            "import mismatch")


def check_call(body, base, offset, endpoint, indirect):
    opcode = b"\xff\x15" if indirect else b"\xe8"
    if indirect and offset == 0x2f:
        opcode = bytes.fromhex("4c8b25")
        require(body[0x10a:0x10d] == bytes.fromhex("41ffd4"), "memcmp through r12")
    require(body[offset-len(opcode):offset] == opcode, f"call opcode {base:x}+{offset:x}")
    require(dest(body, base, offset) == endpoint, "callee changed")


def controls(source, target, fields, va):
    for i in range(len(target)):
        changed = bytearray(target)
        changed[i] ^= 1
        require(not compare(source, changed, fields)["relocation_qualified"] or
                any(dest(changed, va, o) != x for o, x in SITES[va].items()), "undetected flip")
    for bad in (source[:-1], source + b"\0"):
        try:
            compare(bad, target, fields)
        except ValueError:
            continue
        raise ValueError("extent accepted")
    return dict(byte_flips=len(target), extent_changes=2)


def inspect(node, path):
    probe = Image(path)
    syms = probe.elf.get_section_by_name(".symtab")
    funcs = [s for s in syms.iter_symbols() if s["st_info"]["type"] == "STT_FUNC"]
    rels = list(probe.elf.get_section_by_name(".rela.text").iter_relocations())
    personality, = [s for s in funcs if s.name == "rust_eh_personality"]
    extents = {f["start"]: f["end"] for f in node.fdes}
    edges, records, bodies = {}, [], bytearray()
    for va, size in SIZES.items():
        fn, = [s for s in funcs if NAMES[va] in s.name and s["st_size"] == size]
        start = fn["st_value"]
        require(edges.setdefault(va, start) == start, "wrong child")
        a, b = node.read(va, size), probe.read(start, size)
        t, p = metadata(node, va, va), metadata(probe, start, va)
        require(t["personality"] == 0x5cad7b0 and p["personality"] == personality["st_value"], "personality")
        for key in ("cie_hex", "fde_hex", "lsda_hex"):
            x, y = bytes.fromhex(t[key]), bytes.fromhex(p[key])
            if key == "cie_hex":
                require(x[:19]+x[23:] == y[:19]+y[23:], "CIE")
            elif key == "fde_hex":
                require(x[12:17] == y[12:17] and x[21:].rstrip(b"\0") == y[21:].rstrip(b"\0"), "CFI")
            else:
                require(len(x) == len(y) and [i for i in range(len(x)) if x[i] != y[i]] ==
                        ([5, 9] if va == FILTER else []), "LSDA drift")
        rows = []
        for r in rels:
            off = r["r_offset"] - start
            if not 0 <= off < size:
                continue
            x = SITES[va][off]
            toff = off + int(va == FILTER and off in (0xd2, 0x108))
            y = dest(b, start, off)
            indirect = x in SLOTS or x in IMPORTS
            kind = 9 if indirect else 4
            require(r["r_info_type"] == kind and r["r_addend"] == -4, "relocation")
            check_call(a, va, toff, x, indirect)
            check_call(b, start, off, y, indirect)
            require(edges.setdefault(x, y) == y, "inconsistent destination")
            sym = syms.get_symbol(r["r_info_sym"])
            require(NAMES[x] in sym.name, "symbol")
            row = dict(offset=off, target_offset=toff, width=4, type=kind, addend=-4,
                       target_va=hex(x), probe_va=hex(y), symbol=sym.name, symbol_size=sym["st_size"])
            if x in IMPORTS:
                for image, slot in [(node, x), (probe, y)]:
                    imported(image, slot, NAMES[x])
            elif x == RESUME:
                row.update(node_slot=hex(primary.resume(node, x)), probe_slot=hex(primary.resume(probe, y)))
            else:
                if x in SLOTS:
                    require(node.relative[x] == SLOTS[x], "node slot")
                    x, y = SLOTS[x], probe.relative[y]
                    row.update(node_helper=hex(x), probe_helper=hex(y))
                require(sym["st_value"] == y, "symbol address")
                row["target_size"] = extents[x] - x
                if x == 0x4716520:
                    jump = probe.read(y, 5)
                    lookup, = [s for s in funcs if s["st_value"] == dest(jump, y, 1)
                               and "12get_index_of17" in s.name]
                    require(jump[0] == 0xe9 and sym["st_size"] == 5, "lookup thunk")
                    row.update(thunk_target=hex(lookup["st_value"]), lookup_size=lookup["st_size"])
            rows.append(row)
        require(sorted(r["offset"] for r in rows) == sorted(SITES[va]), "relocation coverage")
        aligned = [r for r in rows if r["offset"] == r["target_offset"]]
        result = compare(b, a, aligned)
        if va != FILTER:
            require(result["relocation_qualified"], "dependency mismatch")
            tests = controls(b, a, rows, va)
        else:
            require(not result["relocation_qualified"] and a[:0x24] == b[:0x24] and
                    a[0x28:0x68] == b[0x28:0x68], "closure prefix")
            diff = result["non_relocation_difference_offsets"]
            require((min(diff), max(diff)) == (104, 303), "closure residue")
            tests = dict(rejected=True)
            for r in rows:
                try:
                    check_call(a, va, r["target_offset"], int(r["target_va"], 16)+1, r["type"] == 9)
                except ValueError:
                    continue
                raise ValueError("wrong destination passed")
            tests["redirected_calls"] = len(rows)
        records.append(dict(start=va, end=va+size, symbol=fn.name, source_offset=len(bodies),
                            target_body_sha256=digest(a), source_body_sha256=digest(b),
                            target_fde=t, source_fde=p, calls=rows, comparison=result, controls=tests))
        bodies.extend(b)
    require(len(edges) == len(set(edges.values())), "unexpected alias")
    return records, bytes(bodies), digest(probe.elf.get_section_by_name(".text").data())


WINDOW_PREFIX = "node115-i3914-named-prune-fold-"


def build_delta(records, bodies_sha, census_sha):
    rec = records[2]
    require(rec["start"] == FOLD and rec["comparison"]["relocation_qualified"], "fold")
    if rec["end"] - FOLD != SIZES[FOLD]:
        raise ValueError('fold record length ' + str(rec["end"] - FOLD) + ' != ' + str(SIZES[FOLD]))
    path = HERE.relative_to(ROOT).as_posix()
    binary, evidence = path + "/bodies.bin", path + "/census.json"
    window = dict(
        id=WINDOW_PREFIX + "3d3a760", component="l1-shared", dependency="rust-alloc", target="node115",
        label="alloc IntoIter<Address>::fold extending agent removal set (0x3d3a760)",
        start=FOLD, end=rec["end"], target_body_sha256=rec["target_body_sha256"],
        source=dict(path=binary, encoding="binary", offset=rec["source_offset"], length=SIZES[FOLD],
                    body_sha256=rec["source_body_sha256"]),
        source_kind="Rust 1.95.0 alloc Vec into iterator fold over 20-byte addresses",
        boundary_basis="Full node115 FDE and linked Rust symbol and FDE, five checked .rela.text fields",
        evidence=evidence, relocations=dict(path=evidence, pointer=["records", 2, "calls"]))
    return dict(windows=[window], evidence_sha256={binary: bodies_sha, evidence: census_sha})


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("directory", type=Path)
    parser.add_argument("--write", action="store_true")
    args = parser.parse_args()
    node = Image(ROOT / "artifacts/node/115/hl-node")
    require(digest(node.data) == SHA, "target")
    callers = [(0x3be8064, 0x3ed3100), (0x3ed3120, PARENT),
               (0x3d96fd6, FOLD), (0x3d97199, FOLD)]
    for addr, target in callers:
        check_call(node.read(addr, 5), addr, 1, target, False)
    first, second = [inspect(node, args.directory/d/"release/pending_prune") for d in ("first", "second")]
    require(first == second, "build drift")
    records, bodies, text_sha = first
    doc = dict(target_sha256=SHA, text_sha256=text_sha, callers=callers, records=records)
    for name, data in [("bodies.bin", bodies), ("census.json", (json.dumps(doc, indent=2)+"\n").encode())]:
        path = HERE / name
        if args.write:
            path.write_bytes(data)
        require(path.read_bytes() == data, name+" drift")
    print(SHA, "two builds agree", text_sha)
    for r in records:
        m = r["comparison"]
        print(hex(r["start"]), m["raw_equal_bytes"], "/", m["bytes"], "raw,",
              m["equal_non_relocation_bytes"], "/", m["non_relocation_bytes"], "outside aligned fields",
              r["controls"])


if __name__ == "__main__":
    main()
