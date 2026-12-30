"""RE-010 #3919. Shared destructor of a 648-byte record element."""
import argparse
from importlib.util import module_from_spec, spec_from_file_location
import json
import os
from pathlib import Path
import shutil
import struct
import subprocess
import tempfile

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
BASE = ROOT / "research/work-items/RE-010-i3919-exchange-event-append"
spec = spec_from_file_location("event", BASE / "census.py")
event = module_from_spec(spec)
spec.loader.exec_module(event)
c, require = event.c, event.require
START = 0x23023a0
WINDOW_PREFIX = "node115-i3919-entry-drop-"
FIELDS = {START: [(o, 9, "_rjem_sdallocx", 0x64df4a0) for o in (39, 80, 116, 163)]}


def plain_frame(blob, offset, size):
    n, = struct.unpack_from("<I", blob, offset)
    require(struct.unpack_from("<IB", blob, offset + 12) == (size, 0), "FDE without LSDA")
    return blob[offset:offset+4+n]


def build(directory, probe):
    subprocess.run(["cargo", "+1.95.0", "rustc", "-j", "4", "--quiet", "--release", "--offline",
                    "--locked", "--manifest-path", probe / "Cargo.toml", "-p", "exch", "--lib",
                    "--target-dir", directory, "--", "-Csave-temps"],
                   env=dict(os.environ, RUSTFLAGS="-C link-arg=-Wl,--unresolved-symbols=ignore-all"),
                   check=True)
    found = []
    for obj in sorted((directory/"release/deps").glob("exch.exch.*rcgu.o")):
        with obj.open("rb") as stream:
            elf = c.ELFFile(stream)
            table = elf.get_section_by_name(".symtab")
            for sym in table.iter_symbols():
                if not sym["st_size"] or "drop_in_place$LT$exch..Entry$GT$" not in sym.name:
                    continue
                idx = sym["st_shndx"]
                sec = elf.get_section(idx)
                require(sym["st_info"]["type"] == "STT_FUNC" and sym["st_value"] == 0
                        and sym["st_size"] == sec.data_size, "source extent")
                ops = [(r["r_offset"], r["r_info_type"], r["r_addend"], table.get_symbol(r["r_info_sym"]).name)
                       for r in elf.get_section_by_name(".rela"+sec.name).iter_relocations()]
                refs = [r for r in elf.get_section_by_name(".rela.eh_frame").iter_relocations()
                        if table.get_symbol(r["r_info_sym"])["st_shndx"] == idx]
                ref, = refs
                require((ref["r_info_type"], ref["r_addend"]) == (2, 0), "FDE PC32")
                at = ref["r_offset"] - 8
                eh = elf.get_section_by_name(".eh_frame").data()
                fde = plain_frame(eh, at, len(sec.data()))
                pos = at + 4 - struct.unpack_from("<I", fde, 4)[0]
                found.append(((sym.name, sec.data(), ops), eh[pos:pos+24], fde))
    result, = found
    return result


def callers(im):
    base, text = im.text_bytes()
    hits = {}
    for opcode in (b"\xe8", b"\xe9"):
        i = text.find(opcode)
        while 0 <= i < len(text)-4:
            if base+i+5+struct.unpack_from("<i", text, i+1)[0] == START:
                hits[base+i] = dict(parent=im.fde(base+i), context=text[i-12:i+15].hex())
            i = text.find(opcode, i+1)
    require(len(hits) == 29, "call candidates")
    parent = 0x22feb40
    for site in (0x22feb90, 0x22febf3):
        require(hits[site]["parent"] == im.exact_fde(parent), "record dispatcher")
    p = im.offset(parent)
    table = parent+50+struct.unpack_from("<i", im.blob, p+46)[0]
    require(table == 0x5e9d2c, "table address")
    entries = [table+v for v in struct.unpack_from("<8i", im.blob, im.offset(table))]
    require(entries[3] == 0x22febe0 and entries[4] == entries[6] == 0x22feb7b
            and entries[5] == 0x22feb95, "tag dispatch")
    require(im.blob[p+184:p+191].hex() == "4981c788020000", "stride")
    return dict(candidates=hits, table=table, targets=entries, dispatcher=im.blob[p:p+224].hex())


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--save", action="store_true")
    args = parser.parse_args()
    im = c.load_image(expected=c.TARGET)
    print("node115", c.TARGET)
    refs = callers(im)
    require(im.relative()[0x64df4a0] == 0x635de30, "deallocator")
    with tempfile.TemporaryDirectory(dir=ROOT/"work") as tmp:
        d = Path(tmp)
        result = build(d/"first", HERE/"probe")
        require(result == build(d/"second", HERE/"probe"), "two builds")
        func, cie, fde = result
        probe = d/"probe"
        shutil.copytree(HERE/"probe", probe)
        base = probe/"base/src/lib.rs"
        base.write_text(base.read_text(encoding="utf-8").replace("../../../../", str(HERE.parent)+"/"), encoding="utf-8")
        path = probe/"exch/src/lib.rs"
        path.write_text(path.read_text(encoding="utf-8").replace("[u64; 4]", "[u64; 2]"), encoding="utf-8")
        bad, _, _ = build(d/"wrong", probe)
    print("two builds agree, direct candidates", len(refs["candidates"]))
    rows = c.eh_frame_records(im.blob)[1]
    record = event.check(im, START, {START: func}, rows, FIELDS)
    _, body, ops = func
    require(len(body) == 175 and len(set(s for _, _, _, s in ops)) == 1, "allocator symbol")
    record["source_offset"] = 0
    row, = [r for r in rows if r["start"] == START]
    target = plain_frame(im.blob, im.offset(row["fde"]), len(body))
    p = im.offset(row["cie"])
    require(cie == im.blob[p:p+24] and row["lsda"] is None, "CIE and LSDA")
    placed = bytearray(fde)
    require(placed[8:12] == bytes(4), "FDE slot")
    struct.pack_into("<Ii", placed, 4, row["fde"]+4-row["cie"], START-row["fde"]-8)
    require(placed == target, "placed FDE")
    print("CIE", len(cie), "FDE", len(fde), "no LSDA")
    record["frames"] = dict(addresses=row, cie=cie.hex(), fde=fde.hex(), target=target.hex())
    require(ops == bad[2] and len(body) == len(bad[1]), "control shape")
    diff = [(i, x, y) for i, (x, y) in enumerate(zip(body, bad[1])) if x != y]
    print("16-byte row control", diff)
    require(len(diff) == 4 and all((x, y) == (5, 4) for _, x, y in diff), "stride control")
    doc = dict(target_sha256=c.TARGET, records=[record], references=refs, deallocator=0x635de30,
               wrong_stride=dict(body=bad[1].hex(), operands=bad[2], diff=diff))
    for filename, data in (("bodies.bin", body), ("census.json", (json.dumps(doc, indent=2)+"\n").encode())):
        if args.save:
            (HERE/filename).write_bytes(data)
        require((HERE/filename).read_bytes() == data, "archive " + filename)


def build_delta(records, bodies_sha, census_sha):
    packet = HERE.relative_to(ROOT).as_posix()
    path, evidence = packet + "/bodies.bin", packet + "/census.json"
    row, = records
    window = dict(id=WINDOW_PREFIX+"23023a0", component="exchange", dependency="rust-core",
                  target="node115", start=START, end=row["end"],
                  label="drop_in_place of a 648-byte record element with two 296-byte halves",
                  source=dict(path=path, encoding="binary", offset=0, length=row["end"]-START,
                              body_sha256=row["source_body_sha256"]),
                  source_kind="Rust 1.95.0 record element destructor with independent layout",
                  boundary_basis="Complete #115 FDE and STT_FUNC, tag 5 loop at 0x22febf3",
                  target_body_sha256=row["target_body_sha256"], evidence=evidence,
                  relocations=dict(path=evidence, pointer=["records", 0, "relocations"]))
    return dict(windows=[window], evidence_sha256={path: bodies_sha, evidence: census_sha})


if __name__ == "__main__":
    main()
