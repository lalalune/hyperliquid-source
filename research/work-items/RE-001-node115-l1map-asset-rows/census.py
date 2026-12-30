"""RE-001 #3906. Asset row builder. Adapted from MIT RE-010-node115-reassess-rows."""
import argparse
import io
import json
import os
from pathlib import Path
import shutil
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

WINDOW_PREFIX = "node115-asset-map-rows-"
SHA = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
BASE = HERE.parent / "RE-010-i3919-exchange-l1map-from-rows/probe"
CARGO = ["cargo", "+1.95.0", "rustc", "--quiet", "--release", "--offline", "--locked",
         "-j4", "-p", "exch", "--lib", "--", "-Csave-temps"]
LINK = "-C link-arg=-Wl,--unresolved-symbols=ignore-all"
SIZES = {"upper": 275, "dedup": 461, "ring": 297}
MARKERS = {"upper": "9from_rows17h", "dedup": "8dedup_by17h",
           "ring": "drop_in_place$LT$alloc..collections..vec_deque..VecDeque"}
CALLS = [(0x44789d0, 2715, 0x4478aa4, 0x3cc5ab0)]
# RELA field, symbol fragment, linked destination. GOT references resolved separately.
FREE = "_rjem_sdallocx"
RESUME = "_Unwind_Resume"
DROP_VEC = "drop_in_place$LT$alloc..vec..Vec"
DRIFT = "driftsort_main"
RING = MARKERS["ring"]
FIELDS = {
    0x3cc5ab0: ("upper", [(45, "8dedup_by", 0x3d9adb0), (107, "9from_iter", 0x3895120),
                         (164, "9shrink_to", 0x4566240), (210, "insertion_sort_shift_left", 0x436cfe0),
                         (226, DRIFT, 0x64e8ff0), (244, RING, 0x3cfd330), (252, RESUME, 0x63f0a50),
                         (263, DROP_VEC, 0x3cf8bd0), (271, RESUME, 0x63f0a50)]),
    0x3d9adb0: ("dedup", [(i, FREE, 0x64df4a0) for i in (204, 224)]),
    0x3cfd330: ("ring", [(i, FREE, 0x64df4a0) for i in (122, 198, 247)]),
}


def build(words):
    with tempfile.TemporaryDirectory(dir=ROOT / "work") as tmp:
        path = Path(tmp) / "probe"
        shutil.copytree(BASE, path, ignore=shutil.ignore_patterns("target"))
        base = path / "base/src/lib.rs"
        base.write_text(base.read_text().replace("u64, (u64, String)", f"[u8; 20], Vec<[u64; {words}]>"))
        driver = (HERE / "upper.rs").read_text().replace("[u64; 9]", f"[u64; {words}]")
        (path / "exch/src/lib.rs").write_text(driver)
        subprocess.run(CARGO, cwd=path, env=dict(os.environ, RUSTFLAGS=LINK,
                       CARGO_TARGET_DIR=str(path / "target")), check=True)
        found = {}
        for obj in sorted((path / "target/release/deps").glob("exch.exch.*.rcgu.o")):
            data = obj.read_bytes()
            elf = ELFFile(io.BytesIO(data))
            for symbol in elf.get_section_by_name(".symtab").iter_symbols():
                if symbol["st_info"]["type"] != "STT_FUNC" or not symbol["st_size"]:
                    continue
                idx = symbol["st_shndx"]
                section = elf.get_section(idx)
                for role in MARKERS:
                    if MARKERS[role] not in section.name:
                        continue
                    body = section.data()
                    require(symbol["st_value"] == 0 and len(body) == symbol["st_size"] and
                            section.name == ".text." + symbol.name, "symbol extent")
                    table = elf.get_section_by_name(".rela" + section.name)
                    require(table["sh_info"] == idx, "RELA section")
                    fields = []
                    for r in table.iter_relocations():
                        sym = elf.get_section(table["sh_link"]).get_symbol(r["r_info_sym"])
                        name = sym.name or elf.get_section(sym["st_shndx"]).name
                        fields.append(dict(offset=r["r_offset"], width=4, kind=r["r_info_type"],
                                           addend=r["r_addend"], symbol=name))
                    frame = unwind.Object(data).frame(idx, 0)
                    row = body, fields, frame, symbol.name
                    require(found.setdefault(role, row) == row, "ambiguous " + role)
        require(found.keys() == MARKERS.keys(), f"unexpected roles {list(found)}")
        return found


def extent(im, start, size):
    require(im.fdes[start]["end"] == start + size, "FDE")
    data = im.body(start, size)
    decoder = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    require(sum(ins.size for ins in decoder.disasm(data, start)) == size, "decode")
    return data


def dest(data, start, offset):
    return start + offset + 4 + struct.unpack_from("<i", data, offset)[0]


def anchors(im):
    records = []
    for parent, size, site, target in CALLS:
        data = extent(im, parent, size)
        i = site - parent
        require(data[i] == 232 and dest(data, parent, i+1) == target, "builder call")
        require(data[i-13:i].hex() == "488dbc24e0000000488d742460", "output and input headers")
        records.append(dict(parent=parent, site=site, target=target, window=data[i-16:i+37].hex()))
    for slot, linked in [(0x64df4a0, 0x635de30), (0x64e8ff0, 0x36e3c10)]:
        require(im.slots[slot] == hex(linked), "GOT resolution")
    at = im._offset(".plt", 0x63f0a50)
    stub = im.data[at:at+6]
    require(stub[:2] == b"\xff\x25" and dest(stub, 0x63f0a50, 2) == 0x64ee178, "resume PLT")
    elf = ELFFile(io.BytesIO(im.data))
    table = elf.get_section_by_name(".rela.plt")
    r, = [r for r in table.iter_relocations() if r["r_offset"] == 0x64ee178]
    require(r["r_info_type"] == 7 and r["r_addend"] == 0 and
            elf.get_section(table["sh_link"]).get_symbol(r["r_info_sym"]).name == RESUME, "resume slot")
    return records


def check(start, body, fields, data):
    role, specs = FIELDS[start]
    require(len(body) == len(data) == SIZES[role], "extent")
    for field, (offset, symbol, address) in zip(fields, specs, strict=True):
        kind = 9 if symbol in (FREE, DRIFT) else 4
        require((field["offset"], field["kind"], field["width"], field["addend"]) ==
                (offset, kind, 4, -4) and symbol in field["symbol"], "relocation role")
        require(body[offset:offset+4] == bytes(4) and dest(data, start, offset) == address, "binding")
    metrics = compare(body, data, fields)
    require(metrics["relocation_qualified"], "body")
    return metrics


def controls(start, body, fields, data):
    mutations = (data[:i] + bytes([data[i] ^ 1]) + data[i+1:] for i in range(len(data)))
    for bad in (data[:-1], data + bytes(1), data[1:] + data[:1], *mutations):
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
        role = row["role"]
        start = row["start"]
        dep = {"ring": "rust-core", "dedup": "rust-alloc"}.get(role)
        windows.append(dict(
            id=WINDOW_PREFIX + format(start, "x"), label=f"Asset map {role} for 48-byte rows {start:#x}",
            component="foundation", dependency=dep,
            target="node115", start=start, end=row["end"], target_body_sha256=row["target_body_sha256"],
            boundary_basis="Complete #115 FDE, asset collection edges, matching Rust FUNC and unwind",
            source_kind="Rust 1.95.0 layout monomorphization" if dep else "first-party clean-room rebuild",
            evidence=census, source=dict(path=bodies, encoding="binary", offset=row["source_offset"],
                                         body_sha256=row["source_body_sha256"]),
            relocations=dict(path=census, pointer=["records", i, "relocations"])))
    windows[0].pop("dependency")
    return dict(windows=windows, evidence_sha256={bodies: bodies_sha, census: census_sha})


def summarize(frame):
    return {k: v.hex() if isinstance(v, bytes) else v for k, v in frame.items()}


def main(write):
    (ROOT / "work").mkdir(exist_ok=True)
    im = unwind.load_target()
    require(digest(im.data) == SHA, "node identity")
    print(HERE.name, SHA, flush=True)
    print(subprocess.check_output(["rustc", "+1.95.0", "-V"], text=True).strip(),
          "capstone", capstone.__version__, "pyelftools", elftools.__version__, flush=True)
    callers = anchors(im)
    print("RUSTFLAGS", LINK, "command", *CARGO, flush=True)
    for source in [HERE / "upper.rs", *sorted(p for p in BASE.rglob("*") if p.is_file() and "target" not in p.parts)]:
        print(digest(source.read_bytes()), source.relative_to(ROOT), flush=True)
    built = build(9)
    require(built == build(9), "repeat build")
    negative = build(8)
    records, bodies, offsets = [], b"", {}
    for start, (role, specs) in FIELDS.items():
        body, fields, frame, symbol = built[role]
        other = negative[role][0]
        print("64-byte control", role, len(other), digest(other), flush=True)
        require((body == other) == (role == "upper"), "wrong stride control")
        data = extent(im, start, len(body))
        target_frame = im.frame(start)
        cause = unwind.cause(frame, target_frame)
        metrics = check(start, body, fields, data)
        print(hex(start), role, len(body), "raw", metrics["raw_equal_bytes"], "outside",
              metrics["equal_non_relocation_bytes"], "/", metrics["non_relocation_bytes"],
              "frame", cause, "differences", metrics["non_relocation_difference_offsets"], flush=True)
        for _, name, addr in specs:
            if name not in (FREE, DRIFT, RESUME):
                require(addr in im.fdes, "direct target")
        row = dict(start=start, end=start+len(body), role=role, symbol=symbol, relocations=fields,
                   target_hex=data.hex(), target_body_sha256=digest(data), source_body_sha256=digest(body),
                   expected=specs, comparison=metrics, frame=summarize(frame), target_frame=summarize(target_frame))
        for field, (_, _, address) in zip(fields, specs, strict=True):
            print(" ", field["offset"], field["kind"], field["symbol"], hex(address), flush=True)
        if role == "upper":
            for i, helper in [(0, "dedup"), (5, "ring")]:
                require(fields[i]["symbol"].removeprefix(".text.") == built[helper][3], "helper identity")
        require(cause == "equal", "frame")
        controls(start, body, fields, data)
        if body not in offsets:
            offsets[body] = len(bodies)
            bodies += body
        records.append(dict(row, source_offset=offsets[body]))
    print("Rejected", sum(r["end"]-r["start"] for r in records), "byte flips and",
          sum(len(r["relocations"]) for r in records), "symbol substitutions", flush=True)
    doc = dict(node_sha256=SHA, callers=callers, records=records)
    for path, data in [(HERE / "bodies.bin", bodies),
                       (HERE / "census.json", (json.dumps(doc, indent=2)+"\n").encode())]:
        if write:
            path.write_bytes(data)
        require(path.read_bytes() == data, "archive " + path.name)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--write", action="store_true")
    main(parser.parse_args().write)
