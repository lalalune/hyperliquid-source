"""Compare the Foundation crate's actual packer with its #115 code, data and unwind edges."""
import hashlib
import json
from pathlib import Path
import struct
import subprocess
import sys
import tempfile

ROOT = Path.cwd()
sys.path.insert(0, str(ROOT / "tools"))
from elf_index import sections, unwind_index
from fde_extents import eh_frame_records
from freeze_snapshot_115 import read_va, relative_relocations

DIGEST = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
START = 0x15472B0
END = 0x1547309
PACKER = "21short_string_pack_rec17h"
CALLS = {24: (0x64E0FE0, START, PACKER), 72: (0x64DF620, 0x1680CBF, "panic_bounds_check"),
         85: (0x64DF870, 0x1681DC0, "panic_const_mul_overflow")}
LOCATIONS = {60: (0x63FDC68, 9), 79: (0x63FDC80, 28)}


def require(test, message):
    if not test:
        raise ValueError(message)


def record(block, start):
    size, = struct.unpack_from("<I", block, start)
    require(0 <= start and start + 4 + size <= len(block), 'truncated record')
    return block[start:start + 4 + size]


def compare_code(source, target, offsets):
    require(len(source) == len(target), "body extent")
    mask = {i for pos in offsets for i in range(pos, pos + 4)}
    require(all(source[i] == target[i] for i in range(len(source)) if i not in mask),
            "difference outside relocation operands")


def compare_unwind(src_cie, src_fde, dst_cie, dst_fde):
    require(src_cie == dst_cie, "CIE difference")
    # Relative CIE distance and initial PC occupy bytes 4..12 of these DWARF32 FDEs.
    require(src_fde[:4] == dst_fde[:4] and src_fde[12:] == dst_fde[12:], "FDE difference")


def check_call(kind, symbol, ref, links, expected, self_symbol):
    slot, entry, name = expected
    require(kind == 9 and ref == slot and links.get(ref) == entry, "call slot or target")
    if entry == START:
        require(symbol == self_symbol, "recursive symbol")
    else:
        require(symbol.endswith(name), "source helper symbol")


def compare(obj, target, meta):
    secs = sections(obj)
    payload = {s["name"]: obj[s["offset"]:s["offset"] + s["size"]] for s in secs if s["type"] != 8}
    rels = {secs[entry["SectionIndex"]]["name"]: [r["Relocation"] for r in entry["Relocs"]]
            for entry in meta["Relocations"]}
    sym, = (s["Symbol"] for s in meta["Symbols"] if PACKER in s["Symbol"]["Name"]["Name"]
            and s["Symbol"]["Type"]["Name"] == "Function")
    text = sym["Section"]["Name"]
    source = payload[text]
    require(sym["Value"] == 0 and sym["Size"] == len(source), "source symbol extent")
    original = read_va(target, START, END - START)
    links = relative_relocations(target)
    rows = rels[".rela" + text]
    offsets = [r["Offset"] for r in rows]
    require(sorted(offsets) == sorted(CALLS.keys() | LOCATIONS.keys()), "relocation table")
    require(len(source) == END - START, "packer symbol size")
    compare_code(source, original, offsets)
    edges = []
    for r in rows:
        pos = r["Offset"]
        symbol = r["Symbol"]["Name"]
        require(r["Addend"] % (1 << 64) == (1 << 64) - 4, "PC-relative addend")
        ref = START + pos + 4 + struct.unpack_from("<i", original, pos)[0]
        edge = {"operand_offset": pos, "kind": r["Type"]["Name"], "target_reference": hex(ref)}
        if pos in CALLS:
            check_call(r["Type"]["Value"], symbol, ref, links, CALLS[pos], sym["Name"]["Name"])
            edge.update(source_symbol=symbol, target_entry=hex(links[ref]))
        else:
            addr, expected_col = LOCATIONS[pos]
            require(ref == addr and r["Type"]["Value"] == 2, "location reference")
            raw = payload[symbol]
            ptr, size, line, col = struct.unpack("<QQII", raw)
            path_reloc, = rels[".rela" + symbol]
            require(ptr == 0 and path_reloc["Offset"] == 0 and path_reloc["Type"]["Value"] == 1,
                    "location filename relocation")
            path_offset = path_reloc["Addend"]
            path = payload[path_reloc["Symbol"]["Name"]][path_offset:path_offset + size]
            raw_target = read_va(target, addr, 24)
            _, size_target, line_target, col_target = struct.unpack("<QQII", raw_target)
            target_path = read_va(target, links[addr], size_target)
            require((target_path, line_target, col_target) == (b"base/src/short_string.rs", 52, expected_col),
                    "target panic location")
            edge.update(source_location=[path.decode(), line, col],
                        target_location=[target_path.decode(), line_target, col_target],
                        source_record=raw.hex(), target_record=raw_target.hex(), target_path_va=hex(links[addr]))
        edges.append(edge)

    target_secs, index = unwind_index(target)
    frame_address, = (f["fde"] for f in index if f["start"] == START)
    _, fdes = eh_frame_records(target, target_secs)
    indexed = {(row["start"], row["fde"]) for row in index}
    for start, end in ((0x1680CBF, 0x1680CFC), (0x1681DC0, 0x1681DD9)):
        helper, = (f for f in fdes if f["start"] == start and (start, f["fde"]) in indexed)
        require(helper["end"] == end, "core helper indexed extent")
    fde, = (f for f in fdes if f["fde"] == frame_address)
    require((fde["start"], fde["end"], fde["lsda"]) == (START, END, None), "target frame")
    frame_rel, = (r for r in rels[".rela.eh_frame"] if r["Symbol"]["Name"] == text)
    require(frame_rel["Type"]["Value"] == 2 and frame_rel["Addend"] == 0, "source frame association")
    frames = payload[".eh_frame"]
    frame_pos = frame_rel["Offset"] - 8
    src_fde = record(frames, frame_pos)
    cie_pos = frame_pos + 4 - struct.unpack_from("<I", src_fde, 4)[0]
    src_cie = record(frames, cie_pos)
    def target_record(va):
        length, = struct.unpack("<I", read_va(target, va, 4))
        return read_va(target, va, 4 + length)
    dst_fde, dst_cie = target_record(frame_address), target_record(fde["cie"])
    compare_unwind(src_cie, src_fde, dst_cie, dst_fde)
    def changed(data, offset):
        copy = bytearray(data)
        copy[offset] ^= 1
        return bytes(copy)
    controls = []
    for name, check, args in [
        ("body opcode", compare_code, (source, changed(original, 0), offsets)),
        ("changed recursive target", check_call,
         (9, sym["Name"]["Name"], CALLS[24][0], {CALLS[24][0]: END}, CALLS[24], sym["Name"]["Name"])),
        ("CIE return register", compare_unwind, (src_cie, src_fde, changed(dst_cie, 14), dst_fde)),
        ("unwind CFA offset", compare_unwind, (src_cie, src_fde, dst_cie, changed(dst_fde, 19))),
    ]:
        try:
            check(*args)
        except ValueError:
            controls.append(name)
        else:
            raise ValueError("missed corruption: " + name)
    return {"target_sha256": DIGEST, "start": hex(START), "end": hex(END),
            "crate_source_sha256": hashlib.sha256((ROOT / "src/node115-base/src/short_string.rs").read_bytes()).hexdigest(),
            "source_body": source.hex(), "target_body": original.hex(),
            "raw_equal_bytes": sum(a == b for a, b in zip(source, original, strict=True)),
            "edges": edges, "source_cie": src_cie.hex(), "target_cie": dst_cie.hex(),
            "source_fde": src_fde.hex(), "target_fde": dst_fde.hex(),
            "target_cie_va": hex(fde["cie"]), "target_fde_va": hex(frame_address), "negative_controls": controls}


def core_helpers(obj, target):
    data = obj.read_bytes()
    meta = metadata(obj)
    secs = sections(data)
    rels = {secs[entry["SectionIndex"]]["name"]: entry["Relocs"] for entry in meta["Relocations"]}
    links = relative_relocations(target)
    reports = []
    for suffix, start, size, references in [
        ("18panic_bounds_check", 0x1680CBF, 61,
         {32: ("Display3fmt", 0x64E0A98, 0x1689420), 51: (None, 0x4400EF, None),
          57: ("9panic_fmt", 0x64DF6B8, 0x1680E80)}),
        ("24panic_const_mul_overflow", 0x1681DC0, 25,
         {10: (None, 0x46EAF9, None), 21: ("9panic_fmt", 0x64DF6B8, 0x1680E80)}),
    ]:
        sym, = (item["Symbol"] for item in meta["Symbols"] if item["Symbol"]["Type"]["Name"] == "Function"
                and item["Symbol"]["Name"]["Name"].endswith(suffix))
        sec = secs[sym["Section"]["Value"]]
        require(sym["Value"] == 0 and sec["size"] == sym["Size"] == size, "core function extent")
        source = data[sec["offset"]:sec["offset"] + size]
        original = read_va(target, start, size)
        rows = [r["Relocation"] for r in rels[".rela" + sec["name"]]]
        require(sorted(r["Offset"] for r in rows) == sorted(references), "core relocations")
        compare_code(source, original, references)
        edges = []
        for r in rows:
            pos = r["Offset"]
            name, expected, entry = references[pos]
            dest = start + pos + 4 + struct.unpack_from("<i", original, pos)[0]
            require(dest == expected and r["Addend"] % (1 << 64) == (1 << 64) - 4, "core reference")
            objsym = meta["Symbols"][r["Symbol"]["Value"]]["Symbol"]
            if name is None:
                require(r["Type"]["Value"] == 2, "core literal relocation")
                section = secs[objsym["Section"]["Value"]]
                begin = section["offset"] + objsym["Value"]
                length = section["size"] if objsym["Type"]["Name"] == "Section" else objsym["Size"]
                literal = data[begin:begin + length]
                expected_size = 55 if start == 0x1680CBF else 33
                require(length == expected_size and read_va(target, dest, length) == literal, "diagnostic data")
                edges.append({"operand_offset": pos, "target_literal_va": hex(dest), "literal_hex": literal.hex()})
            else:
                require(r["Type"]["Value"] == 9 and objsym["Name"]["Name"].endswith(name)
                        and links[dest] == entry, "core GOT destination")
                edges.append({"operand_offset": pos, "source_symbol_suffix": name,
                              "target_got": hex(dest), "target_entry": hex(entry)})
        reports.append({"symbol_suffix": suffix, "start": hex(start), "end": hex(start + size),
                        "source_body": source.hex(), "target_body": original.hex(),
                        "raw_equal_bytes": sum(a == b for a, b in zip(source, original, strict=True)),
                        "edges": edges})
    return reports


def metadata(obj):
    meta, = json.loads(subprocess.check_output(["llvm-readobj", "--elf-output-style=JSON",
                                               "--relocations", "--expand-relocs", "--symbols", obj]))
    return meta


def build_core(cache, temp):
    # Use the same authenticated rust-src and offline Cargo recipe as the core diagnostics packet.
    import importlib.util

    script = ROOT / "research/work-items/RE-002-node115-umodti3-source-build/build.py"
    spec = importlib.util.spec_from_file_location("release_build", script)
    build = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(build)
    library = build.sources(cache, temp, "1.95.0", False)
    build.BUILD_STD = "-Zbuild-std=core"
    build.MANIFEST = build.MANIFEST.replace("codegen-units = 256", "codegen-units = 1")
    capture = build.capture

    def with_frame_pointers(args, **kwargs):
        if "build" in args:
            kwargs["env"]["CARGO_ENCODED_RUSTFLAGS"] += "\x1f-Cforce-frame-pointers=yes"
        return capture(args, **kwargs)

    build.capture = with_frame_pointers
    work = temp / "core-job"
    build.cargo_job(work, cache, library, "1.95.0", False)
    archive, = (work / "target/x86_64-unknown-linux-gnu/release/deps").glob("libcore-*.rlib")
    members = subprocess.check_output(["ar", "t", archive], text=True).splitlines()
    obj_member, = (member for member in members if member.endswith(".o"))
    obj = temp / "core.o"
    obj.write_bytes(subprocess.check_output(["ar", "p", archive, obj_member]))
    return obj


def main():
    if len(sys.argv) != 2:
        raise SystemExit("Usage: verify.py PATH_TO_PROVISIONED_RUST_SOURCE_CACHE")
    target = (ROOT / "artifacts/node/115/hl-node").read_bytes()
    require(hashlib.sha256(target).hexdigest() == DIGEST, "target digest")
    with tempfile.TemporaryDirectory() as temp:
        subprocess.run(["cargo", "+1.95.0", "rustc", "--release", "--locked", "--offline", "--lib",
                        "--manifest-path", "src/node115-base/Cargo.toml", "--target-dir", temp,
                        "--target", "x86_64-unknown-linux-gnu", "--", "-C", "overflow-checks=yes",
                        "-C", "codegen-units=1", "--emit=obj"], check=True)
        obj, = (Path(temp) / "x86_64-unknown-linux-gnu/release/deps").glob("node115_base-*.o")
        packer = compare(obj.read_bytes(), target, metadata(obj))
        core = build_core(Path(sys.argv[1]).resolve(), Path(temp))
        packer["source_built_core_helpers"] = core_helpers(core, target)
        print(json.dumps(packer, indent=2))


if __name__ == "__main__":
    main()
