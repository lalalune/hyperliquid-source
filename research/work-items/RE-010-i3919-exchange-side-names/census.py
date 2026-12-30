"""RE-010 #3919. Static #115 side-name comparisons."""
import argparse
import json
from pathlib import Path
import struct
import subprocess
import sys
import tempfile

from elftools.elf.elffile import ELFFile

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.path.insert(0, str(ROOT / "tools"))
from bole_rate115 import load_image
from byte_progress import compare, digest, require
from fde_extents import eh_frame_records

TARGET = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
WINDOW_PREFIX = "node115-i3919-side-names-"
# start, end, field, kind, destination, excluded twin
CASES = {
    "combine": (0x22f8ff0, 0x22f9170, 301, 4, 0x2308120, 0x50ece90),
    "same_names": (0x2e2fb30, 0x2e2fb9d, 33, 9, 0x64df9f8, 0x4fb35f0),
}


def frame(blob, p):
    size, = struct.unpack_from("<I", blob, p)
    return blob[p:p+size+4]


def build(folder, source):
    folder.mkdir()
    (folder / "probe.rs").write_text(source, encoding="utf-8")
    subprocess.run(["rustc", "+1.95.0", "--crate-type=cdylib", "--edition=2024", "-Copt-level=3",
                    "-Coverflow-checks=yes", "--emit=obj", "probe.rs", "-o", "probe.o"],
                   cwd=folder, check=True)
    with (folder / "probe.o").open("rb") as stream:
        elf = ELFFile(stream)
        symbols = elf.get_section_by_name(".symtab")
        eh = elf.get_section_by_name(".eh_frame").data()
        rels = elf.get_section_by_name(".rela.eh_frame")
        result = {}
        for name in CASES:
            sym, = symbols.get_symbol_by_name(name)
            idx = sym["st_shndx"]
            sec = elf.get_section(idx)
            require(sym["st_info"]["type"] == "STT_FUNC" and sym["st_value"] == 0
                    and sym["st_size"] == sec.data_size, "whole function")
            rel, = elf.get_section_by_name(".rela" + sec.name).iter_relocations()
            dest = symbols.get_symbol(rel["r_info_sym"])
            if name == "combine":
                drop, = [s for s in symbols.iter_symbols() if s["st_shndx"] == dest["st_shndx"]
                         and s["st_info"]["type"] == "STT_FUNC"]
                require(dest["st_info"]["type"] == "STT_SECTION"
                        and drop["st_value"] == 0 and "probe..Error$u20$as$u20$core..ops..drop..Drop" in drop.name,
                        "error drop section")
                role = drop.name
            else:
                require(dest["st_shndx"] == "SHN_UNDEF" and dest.name == "bcmp", "external bcmp")
                role = dest.name
            ref, = [r for r in rels.iter_relocations()
                    if symbols.get_symbol(r["r_info_sym"])["st_shndx"] == idx]
            require(ref["r_info_type"] == 2 and ref["r_addend"] == 0, "frame PC32")
            p = ref["r_offset"] - 8
            fde = frame(eh, p)
            cie = frame(eh, p + 4 - struct.unpack_from("<I", fde, 4)[0])
            result[name] = (sec.data(), (rel["r_offset"], rel["r_info_type"], rel["r_addend"], role), fde, cie)
        result["size_only"] = elf.get_section_by_name(".text.same_sizes").data()
        return result


def length_error_cleanup(im):
    # Only these blocks are reachable for this caller's second error.
    blocks = {}
    for va, raw in [(0x2308120, "415653500fb7073def0000007f2e"),
                    (0x230815c, "3d5f0100007f530510ffffff83f8190f8703010000"),
                    (0x2308274, "4883c4085b415ec3")]:
        p = im.offset(va)
        data = im.blob[p:p+len(raw)//2]
        require(data.hex() == raw, "cleanup block")
        blocks[hex(va)] = data.hex()
    require(im.exact_fde(0x2308120) == (0x2308120, 0x23082ff), "cleanup FDE")
    p = im.offset(0x2c5f02d)
    site = im.blob[p:im.offset(0x2c5f053)]
    require(site.hex() == "49837f7065b958010000baa2010000bea20100000f43f1498d7f784983bf88000000650f43d1",
            "length comparisons and tag selects")
    error, = struct.unpack_from("<I", site, 6)
    require(0xef < error <= 0x15f and error - 0xf0 > 0x19, "second error bypasses jump table")
    return dict(tag=error, path=blocks)


def callers(im):
    base, text = im.text_bytes()
    hits = []
    for op in (b"\xe8", b"\xe9"):
        at = text.find(op)
        while 0 <= at <= len(text)-5:
            site = base + at
            dest = site + 5 + struct.unpack_from("<i", text, at+1)[0]
            if dest in (0x2e2fb30, 0x22f8ff0, 0x2c5ecb0):
                hits.append((op.hex(), site, dest, im.fde(site)))
            at = text.find(op, at+1)
    require(hits == [
        ("e8", 0x294dfad, 0x2c5ecb0, (0x294df30, 0x294e1c5)),
        ("e8", 0x2c59d0d, 0x2c5ecb0, (0x2c59960, 0x2c5bac0)),
        ("e8", 0x2c5f07a, 0x22f8ff0, (0x2c5ecb0, 0x2c5f36f)),
        ("e8", 0x2c5f0c1, 0x2e2fb30, (0x2c5ecb0, 0x2c5f36f)),
    ], "caller chain")
    with (ROOT / "artifacts/node/115/hl-node").open("rb") as stream:
        elf = ELFFile(stream)
        rel = elf.get_section_by_name(".rela.dyn")
        item, = [r for r in rel.iter_relocations() if r["r_offset"] == 0x64df9f8]
        sym = elf.get_section(rel["sh_link"]).get_symbol(item["r_info_sym"])
        require((item["r_info_type"], item["r_addend"], sym.name, sym["st_shndx"])
                == (6, 0, "bcmp", "SHN_UNDEF"), "GLOB_DAT")
    p = im.offset(0x2c5f029)
    return dict(calls=hits, site_hex=im.blob[p:im.offset(0x2c5f0ce)].hex(),
                error_drop=length_error_cleanup(im), got=[0x64df9f8, "GLOB_DAT", "bcmp"])


def unwind(im, row, fde, cie):
    target = frame(im.blob, im.offset(row["fde"]))
    require(row["lsda"] is None and cie == frame(im.blob, im.offset(row["cie"])), "CIE/LSDA")
    require(fde[8:12] == bytes(4), "initial pc")
    placed = bytearray(fde)
    struct.pack_into("<Ii", placed, 4, row["fde"] + 4 - row["cie"], row["start"] - row["fde"] - 8)
    require(placed == target, "placed FDE")
    return dict(addresses=row, cie=cie.hex(), source=fde.hex(), placed=placed.hex(), target=target.hex())


def inspect(im, rows, name, built, offset):
    start, end, off, kind, dest, twin = CASES[name]
    body, op, fde, cie = built
    require(im.exact_fde(start) == (start, end) and len(body) == end-start, "extent")
    require(op[:3] == (off, kind, -4) and body[off:off+4] == bytes(4), "RELA")
    masks = [dict(offset=off, width=4, kind=kind, addend=-4)]
    placed = bytearray(body)
    struct.pack_into("<i", placed, off, dest - start - off - 4)

    def read(va):
        p = im.offset(va)
        return im.blob[p:p+len(body)]

    target = read(start)
    def matches(data, operand):
        field, typ, addend, symbol = operand
        if (field, typ, addend) != (off, kind, -4):
            return False
        if name == "combine":
            if "probe..Error$u20$as$u20$core..ops..drop..Drop" not in symbol:
                return False
        elif symbol != "bcmp":
            return False
        return placed == data

    require(matches(target, op), "placed text")
    for bit in range(len(body)*8):
        bad = bytearray(target)
        bad[bit//8] ^= 1 << (bit%8)
        require(not matches(bad, op), "bit control")
    require(not matches(target, (*op[:3], "wrong")) and not matches(target[:-1], op)
            and not matches(target + b"\xcc", op), "symbol/extent controls")

    def outside(blob):
        return blob[:off] + blob[off+4:]

    copies = [r["start"] for r in rows if r["end"]-r["start"] == len(body)
              and outside(read(r["start"])) == outside(body)]
    require(sorted(copies) == [start, twin] and read(twin) != placed, "twin")
    other = twin + off + 4 + struct.unpack_from("<i", read(twin), off)[0]
    row, = [r for r in rows if r["start"] == start]
    frames = unwind(im, row, fde, cie)
    metrics = compare(body, target, masks)
    print(hex(start), name, "raw", metrics["raw_equal_bytes"], "outside", metrics["equal_non_relocation_bytes"],
          "placed", len(body), "FDE", len(fde), "bit flips rejected", len(body)*8,
          "unclaimed", hex(twin), "operand points to", hex(other))
    return dict(start=start, end=end, symbol=name, source_offset=offset, source_body_sha256=digest(body),
                target_body_sha256=digest(target), target_hex=target.hex(), comparison=metrics,
                relocations=masks, operand=op, destination=dest, unwind=frames,
                twin=dict(start=twin, destination=other, sha256=digest(read(twin))))


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--save", action="store_true")
    args = parser.parse_args()
    im = load_image(expected=TARGET)
    print("node115", TARGET)
    edges = callers(im)
    source = (HERE / "probe.rs").read_text(encoding="utf-8")
    with tempfile.TemporaryDirectory(dir=ROOT / "work") as tmp:
        a = build(Path(tmp) / "a", source)
        require(a == build(Path(tmp) / "b", source), "two builds")
        wrong = source.replace("(Err(first), Err(_)) => Err(first)", "(Err(_), Err(last)) => Err(last)")
        other = build(Path(tmp) / "last", wrong)["combine"][0]
    require((len(other), len(a["size_only"])) == (423, 53), "source controls")
    print("two builds agree, negative controls last error", len(other), "length only", len(a["size_only"]))
    rows = eh_frame_records(im.blob)[1]
    records, bodies = [], b""
    for name in CASES:
        records.append(inspect(im, rows, name, a[name], len(bodies)))
        bodies += a[name][0]
    doc = dict(target_sha256=TARGET, records=records, xrefs=edges,
               controls=dict(last_error=other.hex(), length_only=a["size_only"].hex()))
    for name, data in [("census.json", (json.dumps(doc, indent=2)+"\n").encode()), ("bodies.bin", bodies)]:
        if args.save:
            (HERE/name).write_bytes(data)
        require((HERE/name).read_bytes() == data, name)


def build_delta(records, bodies_sha, census_sha):
    packet = HERE.relative_to(ROOT).as_posix()
    bodies, census = packet + "/bodies.bin", packet + "/census.json"
    windows = []
    for i, r in enumerate(records):
        start, end = r["start"], r["end"]
        label = ["Combine two outcome side-name validation results", "Slice equality over outcome side names"][i]
        windows.append(dict(id=WINDOW_PREFIX + format(start, "x"), component="exchange",
                            dependency=[None, "rust-core"][i], target="node115", start=start, end=end, label=label,
                            source=dict(path=bodies, encoding="binary", offset=r["source_offset"],
                                        length=end-start, body_sha256=r["source_body_sha256"]),
                            source_kind="Rust 1.95.0 side-name comparison probe",
                            boundary_basis="Complete #115 FDE, direct call from 0x2c5ecb0 and complete STT_FUNC",
                            target_body_sha256=r["target_body_sha256"], evidence=census,
                            relocations=dict(path=census, pointer=["records", i, "relocations"])))
    return dict(windows=windows, evidence_sha256={bodies: bodies_sha, census: census_sha})


if __name__ == "__main__":
    main()
