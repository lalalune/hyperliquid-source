"""RE-010 #3924. ReassessFees row builders and their Vec and VecDeque operations."""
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

WINDOW_PREFIX = "node115-reassess-rows-"
SHA = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
BASE = HERE.parent / "RE-010-i3919-exchange-l1map-from-rows/probe"
CARGO = ["cargo", "+1.95.0", "rustc", "--quiet", "--release", "--offline", "--locked",
         "-j4", "-p", "exch", "--lib", "--", "-Csave-temps"]
LINK = "-C link-arg=-Wl,--unresolved-symbols=ignore-all"
TYPES = "[u8; 20], Vec<[u64; 19]>"
SIZES = {"upper": 275, "central": 314, "dedup": 460, "ring": 296}
MARKERS = {"upper": "9from_rows17h", "central": ".text.central", "dedup": "8dedup_by17h",
           "ring": "drop_in_place$LT$alloc..collections..vec_deque..VecDeque"}
CALLS = [(0x2bed270, 2610, 0x2bed5bb, 0x2d55bf0),
         (0x54c6f10, 3067, 0x54c727c, 0x4dbfd70), (0x54c7b10, 3067, 0x54c7e7c, 0x4dbfd70)]
# RELA field, symbol fragment, linked destination. GOT references resolved separately.
FREE = "_rjem_sdallocx"
RESUME = "_Unwind_Resume"
DROP_VEC = "drop_in_place$LT$alloc..vec..Vec"
DRIFT = "driftsort_main"
RING = MARKERS["ring"]
FIELDS = {
    0x4dbfd70: ("upper", [(45, "8dedup_by", 0x5b2e160), (107, "9from_iter", 0x516a5e0),
                         (164, "9shrink_to", 0x580a550), (210, "insertion_sort_shift_left", 0x53e7f20),
                         (226, DRIFT, 0x64e8140), (244, RING, 0x4decfa0), (252, RESUME, 0x63f0a50),
                         (263, DROP_VEC, 0x4deaf70), (271, RESUME, 0x63f0a50)]),
    0x231a7a0: ("dedup", [(i, FREE, 0x64df4a0) for i in (203, 223)]),
    0x5b2e160: ("dedup", [(i, FREE, 0x64df4a0) for i in (203, 223)]),
    0x2de20b0: ("ring", [(i, FREE, 0x64df4a0) for i in (122, 197, 246)]),
    0x4decfa0: ("ring", [(i, FREE, 0x64df4a0) for i in (122, 197, 246)]),
}
CENTRAL = [(36, "6gather", 0x231f240), (76, "8dedup_by", 0x231a7a0),
           (142, "9from_iter", 0x23b4050), (200, "9shrink_to", 0x24d4570),
           (247, "insertion_sort_shift_left", 0x26cbd50), (263, DRIFT, 0x64e8140),
           (281, DROP_VEC, 0x2ddd520), (289, RESUME, 0x63f0a50),
           (302, RING, 0x2de20b0), (310, RESUME, 0x63f0a50)]


def build(profile):
    with tempfile.TemporaryDirectory(dir=ROOT / "work") as tmp:
        path = Path(tmp) / "probe"
        shutil.copytree(BASE, path, ignore=shutil.ignore_patterns("target"))
        base = path / "base/src/lib.rs"
        code = base.read_text(encoding="utf-8").replace("u64, (u64, String)", TYPES)
        if profile == "central":
            code = code.replace("        #[inline]\n", "        #[inline(always)]\n")
        base.write_text(code, encoding="utf-8")
        shutil.copyfile(HERE / (profile + ".rs"), path / "exch/src/lib.rs")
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
                for role in (profile, "dedup", "ring"):
                    if MARKERS[role] not in section.name or symbol["st_size"] != SIZES[role]:
                        continue
                    body = section.data()
                    require(symbol["st_value"] == 0 and len(body) == SIZES[role] and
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
        require(profile in found, f"missing {profile}, found {list(found)}")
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
        if target == 0x4dbfd70:
            require(data[i-11:i].hex() == "488dbc24b00000004c89f6", "upper arguments")
        else:
            require(data[i-16:i].hex() == "488dbc2400010000488db42480000000", "central arguments")
        records.append(dict(parent=parent, site=site, target=target, window=data[i-16:i+37].hex()))
    for slot, linked in [(0x64df4a0, 0x635de30), (0x64e8140, 0x4f42680)]:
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


def check(start, body, fields, data, negative=False):
    specs = CENTRAL if negative else FIELDS[start][1]
    for j, (field, (offset, symbol, address)) in enumerate(zip(fields, specs, strict=True)):
        actual = symbol
        if negative and j in (6, 8):
            actual = RING if j == 6 else DROP_VEC
        kind = 9 if symbol in (FREE, DRIFT) else 4
        require((field["offset"], field["kind"], field["width"], field["addend"]) ==
                (offset, kind, 4, -4) and actual in field["symbol"], "relocation role")
        require(body[offset:offset+4] == bytes(4) and dest(data, start, offset) == address, "binding")
    metrics = compare(body, data, fields)
    if negative:
        require(metrics["non_relocation_difference_offsets"] == [279, 300], "central residual")
    else:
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
        role = row["role"]
        start = row["start"]
        dep = {"ring": "rust-core", "dedup": "rust-alloc"}.get(role)
        windows.append(dict(
            id=WINDOW_PREFIX + format(start, "x"), label=f"ReassessFees {role} for 48-byte rows {start:#x}",
            component="foundation" if dep else "action-dispatch", dependency=dep,
            target="node115", start=start, end=row["end"], target_body_sha256=row["target_body_sha256"],
            boundary_basis="Complete #115 FDE, reassess fees edges, matching Rust FUNC and unwind",
            source_kind="Rust 1.95.0 layout monomorphization" if dep else "first-party clean-room rebuild",
            evidence=census, source=dict(path=bodies, encoding="binary", offset=row["source_offset"],
                                         body_sha256=row["source_body_sha256"]),
            relocations=dict(path=census, pointer=["records", i, "relocations"])))
    return dict(windows=windows, evidence_sha256={bodies: bodies_sha, census: census_sha})


def summarize(frame):
    return {k: v.hex() if isinstance(v, bytes) else v for k, v in frame.items()}


def main(write):
    (ROOT / "work").mkdir(exist_ok=True)
    im = unwind.load_target()
    require(digest(im.data) == SHA, "node identity")
    print(HERE.name, SHA)
    print(subprocess.check_output(["rustc", "+1.95.0", "-V"], text=True).strip(),
          "capstone", capstone.__version__, "pyelftools", elftools.__version__)
    callers = anchors(im)
    built = {}
    for profile in ("upper", "central"):
        built[profile] = build(profile)
        require(built[profile] == build(profile), "repeat build")
    records, bodies, offsets = [], b"", {}
    for start, (role, specs) in {**FIELDS, 0x2d55bf0: ("central", CENTRAL)}.items():
        negative = role == "central"
        profile = "central" if start < 0x4000000 else "upper"
        body, fields, frame, symbol = built[profile][role]
        data = extent(im, start, len(body))
        target_frame = im.frame(start)
        cause = unwind.cause(frame, target_frame)
        metrics = check(start, body, fields, data, negative)
        print(hex(start), role, len(body), "raw", metrics["raw_equal_bytes"], "outside",
              metrics["equal_non_relocation_bytes"], "/", metrics["non_relocation_bytes"],
              "frame", cause, "differences", metrics["non_relocation_difference_offsets"])
        for _, name, addr in specs:
            if name not in (FREE, DRIFT, RESUME):
                require(addr in im.fdes, "direct target")
        row = dict(start=start, end=start+len(body), role=role, symbol=symbol, relocations=fields,
                   target_hex=data.hex(), target_body_sha256=digest(data), source_body_sha256=digest(body),
                   expected=specs, comparison=metrics, frame=summarize(frame), target_frame=summarize(target_frame))
        if negative:
            require(frame["sites"] != target_frame["sites"] and cause in ("cfa-and-table", "call-site-ranges"),
                    "negative LSDA")
            residual = dict(row, source_hex=body.hex(), registered=False)
            continue
        require(cause == "equal", "frame")
        controls(start, body, fields, data)
        if body not in offsets:
            offsets[body] = len(bodies)
            bodies += body
        records.append(dict(row, source_offset=offsets[body]))
    print("Rejected", sum(r["end"]-r["start"] for r in records), "byte flips and",
          sum(len(r["relocations"]) for r in records), "symbol substitutions")
    doc = dict(node_sha256=SHA, callers=callers, records=records, residual=residual)
    for path, data in [(HERE / "bodies.bin", bodies),
                       (HERE / "census.json", (json.dumps(doc, indent=2)+"\n").encode())]:
        if write:
            path.write_bytes(data)
        require(path.read_bytes() == data, "archive " + path.name)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--write", action="store_true")
    main(parser.parse_args().write)
