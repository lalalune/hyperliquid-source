"""Rebuild Rayon's collection step under both upper ReassessFees handlers."""
import argparse
import io
import json
import os
from pathlib import Path
import re
import struct
import subprocess
import sys
import tempfile

import capstone
import elftools
from elftools.elf.elffile import ELFFile

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.path.insert(0, str(ROOT / "tools"))
from byte_progress import compare, digest, require
import unwind_compare_115 as unwind

WINDOW_PREFIX = "node115-reassess-collect-"
SHA = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
CARGO = ["cargo", "+1.95.0", "rustc", "--quiet", "--locked", "--offline", "--release",
         "-j4", "--lib", "--", "-Csave-temps", "-Ccodegen-units=7",
         "-Cllvm-args=--import-instr-limit=60"]
LOCATION = b"/rustc/59807616e1fa2540724bfbac14d7976d7e4a3860/library/core/src/iter/traits/accum.rs"
# collector -> (driver, bridge, selector)
PATHS = {0x5b33240: (0x54c6f10, 0x5b3cdf0, 0x54c4510),
         0x5b33d50: (0x54c7b10, 0x5b359e0, 0x54c2af0)}
# RELA offset, type, symbol fragment, destination (None selects the instance).
FIELDS = [
    (87, 4, "FnOnce9call_once", 0x5bbd780),
    (109, 9, "global_registry", 0x64e4e70),
    (179, 4, "bridge_producer_consumer6helper", None),
    (251, 2, ".data.rel.ro.", 0x64bcae8),
    (257, 9, "panic_const_add_overflow", 0x64df520),
    (330, 9, "_rjem_je_sdallocx", 0x64df4a0),
    (520, 9, "memcpy", 0x64df508),
    (538, 9, "_rjem_je_sdallocx", 0x64df4a0),
    (592, 4, "do_reserve_and_handle", 0x5963a10),
    (817, 4, "do_reserve_and_handle", 0x5963a10),
    (855, 4, "drop_in_place$LT$alloc..vec..Vec", 0x5b0f530),
    (865, 4, "linked_list..LinkedList", 0x567a600),
    (880, 4, "drop_in_place$LT$alloc..vec..Vec", 0x5b0f530),
    (888, 4, "_Unwind_Resume", 0x63f0a50),
    (901, 4, "linked_list..LinkedList", 0x567a600),
    (911, 4, "drop_in_place$LT$alloc..vec..Vec", 0x5b0f530),
    (919, 4, "_Unwind_Resume", 0x63f0a50),
    (925, 9, "panic_in_cleanup", 0x64df4c0),
]
SLOTS = {0x64e4e70: 0x5bbc210, 0x64df520: 0x1681da0, 0x64df4a0: 0x635de30,
         0x64df4c0: 0x1680cab, 0x64bcae8: 0x43dae7}


def location(raw, name):
    require(raw == struct.pack("<QQII", 0, len(LOCATION), 204, 1) and name == LOCATION,
            "sum overflow Location")


def build():
    with tempfile.TemporaryDirectory(dir=ROOT / "work") as tmp:
        env = dict(os.environ, CARGO_TARGET_DIR=tmp,
                   RUSTFLAGS=f"-C link-arg=-Wl,--unresolved-symbols=ignore-all --remap-path-prefix={ROOT}=/src")
        subprocess.run(CARGO, cwd=HERE, env=env, check=True)
        found = []
        for obj in sorted(Path(tmp, "release/deps").glob("reassess_collect.reassess_collect.*.rcgu.o")):
            blob = obj.read_bytes()
            elf = ELFFile(io.BytesIO(blob))
            for sym in elf.get_section_by_name(".symtab").iter_symbols():
                if not sym.name.startswith("_ZN5rayon4iter13from_par_iter16collect_extended17h"):
                    continue
                if sym["st_shndx"] == "SHN_UNDEF":
                    continue
                idx = sym["st_shndx"]
                text = elf.get_section(idx)
                body = text.data()
                require(sym["st_info"]["type"] == "STT_FUNC" and sym["st_value"] == 0 and
                        sym["st_size"] == len(body) == 929 and text.name == ".text." + sym.name,
                        f"collector extent {len(body)}")
                table = elf.get_section_by_name(".rela" + text.name)
                require(table["sh_info"] == idx, "text RELA")
                fields = []
                for r in table.iter_relocations():
                    ref = elf.get_section(table["sh_link"]).get_symbol(r["r_info_sym"])
                    name = ref.name or elf.get_section(ref["st_shndx"]).name
                    if r["r_offset"] == 251:
                        loc = elf.get_section(ref["st_shndx"])
                        require(ref["st_value"] == 0 and loc.name == name, "Location base")
                        refs = elf.get_section_by_name(".rela" + name)
                        pointer, = refs.iter_relocations()
                        require(refs["sh_info"] == ref["st_shndx"] and
                                pointer["r_offset"] == 0 and pointer["r_info_type"] == 1, "file RELA")
                        target = elf.get_section(refs["sh_link"]).get_symbol(pointer["r_info_sym"])
                        off = target["st_value"] + pointer["r_addend"]
                        location(loc.data(), elf.get_section(target["st_shndx"]).data()[off:off+len(LOCATION)])
                    fields.append(dict(offset=r["r_offset"], width=4, kind=r["r_info_type"],
                                       addend=r["r_addend"], symbol=name))
                found.append((body, fields, unwind.Object(blob).frame(idx, 0), sym.name))
        result, = found
        return result


def extent(im, start, size):
    require(im.fdes[start]["end"] == start + size, "FDE")
    data = im.body(start, size)
    decoder = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    require(sum(ins.size for ins in decoder.disasm(data, start)) == size, "decode")
    return data


def dest(data, start, offset):
    return start + offset + 4 + struct.unpack_from("<i", data, offset)[0]


def anchors(im):
    for slot, value in SLOTS.items():
        require(im.slots[slot] == hex(value), "slot")
        if slot != 0x64bcae8:
            require(value in im.fdes, "GOT function")
    off = im._offset(".data.rel.ro", 0x64bcae8)
    name = im._offset(".rodata", 0x43dae7)
    location(im.data[off:off+24], im.data[name:name+len(LOCATION)])
    at = im._offset(".plt", 0x63f0a50)
    stub = im.data[at:at+6]
    require(stub[:2] == b"\xff\x25" and dest(stub, 0x63f0a50, 2) == 0x64ee178, "resume PLT")
    elf = ELFFile(io.BytesIO(im.data))
    for section, va, kind, symbol in [(".rela.plt", 0x64ee178, 7, "_Unwind_Resume"),
                                      (".rela.dyn", 0x64df508, 6, "memcpy")]:
        table = elf.get_section_by_name(section)
        r, = [r for r in table.iter_relocations() if r["r_offset"] == va]
        require(r["r_info_type"] == kind and r["r_addend"] == 0 and
                elf.get_section(table["sh_link"]).get_symbol(r["r_info_sym"]).name == symbol,
                "external slot")
    edges = []
    for start, (driver, bridge, selector) in PATHS.items():
        for parent, size, field, target in [(driver, 3067, 861, start), (driver, 3067, 877, 0x4dbfd70),
                                             (bridge, 1430, 356, selector)]:
            data = extent(im, parent, size)
            require(data[field-1] == 232 and dest(data, parent, field) == target and target in im.fdes,
                    "direct edge")
            edges.append(dict(parent=parent, end=parent+size, site=parent+field-1, target=target,
                              window=data[field-12:field+4].hex()))
    return edges


def check(start, body, fields, data):
    bridge = PATHS[start][1]
    for field, (i, kind, name, addr) in zip(fields, FIELDS, strict=True):
        require((field["offset"], field["kind"], field["width"], field["addend"]) ==
                (i, kind, 4, -4) and name in field["symbol"], "relocation role")
        require(body[i:i+4] == bytes(4) and dest(data, start, i) == (addr or bridge), "binding")
    metrics = compare(body, data, fields)
    require(metrics["relocation_qualified"], "body")
    return metrics


def controls(start, body, fields, data):
    for i in range(len(data)):
        bad = data[:i] + bytes([data[i] ^ 1]) + data[i+1:]
        try:
            check(start, body, fields, bad)
        except ValueError:
            continue
        raise ValueError("accepted target mutation")
    for i in range(len(fields)):
        bad = list(fields)
        bad[i] = dict(fields[i], symbol="unrelated")
        try:
            check(start, body, bad, data)
        except ValueError:
            continue
        raise ValueError("accepted symbol mutation")


def build_delta(records, bodies_sha, census_sha):
    base = HERE.relative_to(ROOT).as_posix()
    bodies, census = base + "/bodies.bin", base + "/census.json"
    windows = []
    for i, row in enumerate(records):
        start = row["start"]
        windows.append(dict(
            id=WINDOW_PREFIX + format(start, "x"), label=f"ReassessFees Rayon collect_extended {start:#x}",
            component="foundation", dependency="vendored-crates",
            target="node115", start=start, end=row["end"], target_body_sha256=row["target_body_sha256"],
            boundary_basis="Complete #115 FDE, driver and bridge edges, matching FUNC and unwind",
            source_kind="Rayon 1.10.0 vendored rebuild", evidence=census,
            source=dict(path=bodies, encoding="binary", offset=0, body_sha256=row["source_body_sha256"]),
            relocations=dict(path=census, pointer=["records", i, "relocations"])))
    return dict(windows=windows, evidence_sha256={bodies: bodies_sha, census: census_sha})


def summarize(frame):
    return {k: v.hex() if isinstance(v, bytes) else v for k, v in frame.items()}


def archive_signature(data):
    # Cargo path dependencies change compiler-generated identifiers across
    # checkouts. Keep symbol spelling, suffix kind and repeated-use identity.
    doc = json.loads(data)
    ids = {}

    def index(match):
        key = match.group()
        return f"<{ids.setdefault(key, len(ids))}>"

    for record in doc["records"]:
        for entry in [record, *record["relocations"]]:
            name = re.sub(r"(?<=17h)[0-9a-f]{16}(?=E(?:\.llvm\.[0-9]+)?$)", index, entry["symbol"])
            name = re.sub(r"(?<=\.llvm\.)[0-9]+$", index, name)
            entry["symbol"] = re.sub(r"(?<=\.Lanon\.)[0-9a-f]{32}(?=\.[0-9]+$)", index, name)
    return doc


def main(write):
    (ROOT / "work").mkdir(exist_ok=True)
    im = unwind.load_target()
    require(digest(im.data) == SHA, "node identity")
    print(HERE.name, SHA)
    print(subprocess.check_output(["rustc", "+1.95.0", "-V"], text=True).strip(),
          "capstone", capstone.__version__, "pyelftools", elftools.__version__)
    edges = anchors(im)
    built = build()
    require(built == build(), "repeat build")
    body, fields, frame, symbol = built
    records = []
    for start, (driver, bridge, selector) in PATHS.items():
        data = extent(im, start, len(body))
        target_frame = im.frame(start)
        require(unwind.cause(frame, target_frame) == "equal" and
                frame["sites"] == target_frame["sites"] and len(frame["sites"]) == 10, "frame")
        metrics = check(start, body, fields, data)
        for _, kind, _, addr in FIELDS:
            if kind == 4 and addr != 0x63f0a50:
                require((addr or bridge) in im.fdes, "call target")
        print(hex(driver), "->", hex(start), "->", hex(bridge), "->", hex(selector),
              "raw", metrics["raw_equal_bytes"], "/", len(body), "outside",
              metrics["equal_non_relocation_bytes"], "/", metrics["non_relocation_bytes"],
              "frame equal")
        controls(start, body, fields, data)
        wrong, = [b for _, b, _ in PATHS.values() if b != bridge]
        swapped = data[:179] + struct.pack("<i", wrong - start - 183) + data[183:]
        require(compare(body, swapped, fields)["relocation_qualified"], "swap control setup")
        try:
            check(start, body, fields, swapped)
        except ValueError as error:
            require(str(error) == "binding", "wrong failure")
        else:
            raise ValueError("accepted bridge swap")
        records.append(dict(start=start, end=start+len(body), symbol=symbol, relocations=fields,
                            targets=[addr or bridge for _, _, _, addr in FIELDS],
                            target_hex=data.hex(), target_body_sha256=digest(data),
                            source_offset=0, source_body_sha256=digest(body), comparison=metrics,
                            target_frame=summarize(target_frame)))
    print("Rejected", len(records)*len(body), "byte flips,", len(records)*len(fields),
          "symbol substitutions and both bridge swaps")
    doc = dict(node_sha256=SHA, edges=edges, slots=SLOTS, location=LOCATION.decode(),
               frame=summarize(frame), records=records)
    for path, data in [(HERE / "bodies.bin", body),
                       (HERE / "census.json", (json.dumps(doc, indent=2)+"\n").encode())]:
        if write:
            path.write_bytes(data)
        archived = path.read_bytes()
        if path.name == "census.json":
            require(archive_signature(archived) == archive_signature(data), "archive census.json")
        else:
            require(archived == data, "archive " + path.name)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--write", action="store_true")
    main(parser.parse_args().write)
