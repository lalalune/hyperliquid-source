"""RE-010 #3919. Reproduce the outcome settlement pair clone."""
import argparse
import json
from pathlib import Path
import shutil
import os
import subprocess
import struct
import sys
import tempfile
from importlib.util import module_from_spec, spec_from_file_location

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
spec = spec_from_file_location("vote", HERE.parent / "RE-010-i3919-exchange-vote-fold/census.py")
c = module_from_spec(spec)
spec.loader.exec_module(c)
require = c.require
c.START = START = 0x2b931d0
c.END = END = 0x2b932a9
c.FIELDS = (
    (47, 9, "_rjem_malloc", 0x64df480),
    (70, 9, "memcpy", 0x64df508),
    (92, 9, "_rjem_malloc", 0x64df480),
    (115, 9, "memcpy", 0x64df508),
    (167, 9, "raw_vec12handle_error", 0x64df498),
    (181, 9, "raw_vec12handle_error", 0x64df498),
    (205, 9, "_rjem_sdallocx", 0x64df4a0),
    (213, 4, "_Unwind_Resume", 0x63f0a50),
)
WINDOW_PREFIX = "node115-i3919-outcome-clone-"


def build(out, probe):
    subprocess.run(["cargo", "+1.95.0", "rustc", "-j", "3", "--quiet", "--release",
                    "--offline", "--locked", "--manifest-path", probe / "Cargo.toml",
                    "-p", "exch", "--lib", "--target-dir", out, "--", "-Csave-temps"],
                   env=dict(os.environ, RUSTFLAGS="-C link-arg=-Wl,--unresolved-symbols=ignore-all"),
                   check=True)
    copies = []
    for path in sorted((out / "release/deps").glob("exch.exch.*rcgu.o")):
        with path.open("rb") as stream:
            elf = c.ELFFile(stream)
            for sym in elf.get_section_by_name(".symtab").iter_symbols():
                if sym["st_info"]["type"] != "STT_FUNC" or not sym["st_size"]:
                    continue
                if "9duplicate" not in sym.name:
                    continue
                sec = elf.get_section(sym["st_shndx"])
                rel = elf.get_section_by_name(".rela" + sec.name)
                table = elf.get_section(rel["sh_link"])
                ops = [(r["r_offset"], r["r_info_type"], r["r_addend"],
                        table.get_symbol(r["r_info_sym"]).name) for r in rel.iter_relocations()]
                require(sym["st_size"] == sec.data_size and sym["st_value"] == 0, "function extent")
                lsda = elf.get_section_by_name(".gcc_except_table." + sym.name)
                reloc = elf.get_section_by_name(".rela.eh_frame")
                syms = elf.get_section(reloc["sh_link"])
                refs = {syms.get_symbol(r["r_info_sym"])["st_shndx"]: r["r_offset"]
                        for r in reloc.iter_relocations() if r["r_info_type"] == 2 and not r["r_addend"]}
                at = refs[sym["st_shndx"]] - 8
                require(refs[elf.get_section_index(lsda.name)] == at + 17, "LSDA reference")
                fde = c.frame(elf.get_section_by_name(".eh_frame").data(), at, sec.data_size)
                eh = elf.get_section_by_name(".eh_frame").data()
                cie_at = at + 4 - struct.unpack_from("<I", fde, 4)[0]
                cie = eh[cie_at:cie_at + 32]
                require(cie[:13] == bytes.fromhex("1c00000000000000017a504c52"), "zPLR CIE")
                require(cie[18:23] == b"\x9b" + bytes(4), "indirect personality")
                slot = "DW.ref.rust_eh_personality"
                require(refs[elf.get_section_index(".data." + slot)] == cie_at + 19, "CIE PC32")
                personality = elf.get_section_by_name(".rela.data." + slot)
                entry, = personality.iter_relocations()
                require((entry["r_offset"], entry["r_info_type"], entry["r_addend"]) == (0, 1, 0)
                        and elf.get_section(personality["sh_link"]).get_symbol(
                            entry["r_info_sym"]).name == "rust_eh_personality", "personality ABS64")
                copies.append((sym.name, sec.data(), ops, fde, lsda.data(), cie))
    copy, = copies
    return copy


def unwind(im, cie, fde, lsda):
    row, = [r for r in c.eh_frame_records(im.blob)[1] if r["start"] == START]
    target = c.frame(im.blob, im.offset(row["fde"]), END-START)
    p = im.offset(row["lsda"])
    table = c.decode(lsda)
    require(table == c.decode(im.blob[p:p+64]) and table[1][1] == [171, 14, 187, 0], "LSDA")
    slot = 0x64efa28
    require(im.relative()[slot] == 0x5cad7b0, "personality")
    a, b = c.place_unwind(cie, fde, row, slot)
    p = im.offset(row["cie"])
    require(im.blob[p:p+len(a)] == a, "CIE")
    require(len(b) == len(target)+4 and b[4:] == target[4:] + bytes(4), "FDE padding")
    for field in ("fde", "lsda", "cie"):
        change = {**row, field: row[field]+4}
        require(c.place_unwind(cie, fde, change, slot)[1][4:-4] != target[4:], "accepted shift")
    print("CIE", len(a), "FDE", len(b), "vs", len(target), "LSDA", table)
    return dict(addresses=row, source=fde.hex(), placed=b.hex(), target=target.hex(),
                cie=cie.hex(), placed_cie=a.hex(), table=table)


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--save", action="store_true")
    args = parser.parse_args()
    im = c.load_image(expected=c.TARGET)
    print("node115", c.TARGET)
    probe = HERE / "probe"
    with tempfile.TemporaryDirectory(dir=ROOT / "work") as tmp:
        d = Path(tmp)
        result = build(d / "a", probe)
        require(result == build(d / "b", probe), "two builds")
        name, body, ops, fde, lsda, cie = result
        bad = d / "plain"
        shutil.copytree(probe, bad)
        shared = bad / "base/src/lib.rs"
        shared.write_text(shared.read_text(encoding="utf-8").replace("../../../../", str(HERE.parent) + "/"), encoding="utf-8")
        src = bad / "exch/src/lib.rs"
        src.write_text(src.read_text(encoding="utf-8").replace("pub Text, pub Text", "pub String, pub String"), encoding="utf-8")
        _, negative, bad_ops, _, _, _ = build(d / "negative", bad)
    require(im.exact_fde(START) == (START, END), "FDE")
    target = im.blob[im.offset(START):im.offset(END)]
    masks = c.validate(body, ops, target)
    metrics = c.compare(body, target, masks)
    rejected = c.controls(body, ops, target)
    print(hex(START), len(body), "two builds agree, raw equal", metrics["raw_equal_bytes"],
          "outside relocations", metrics["equal_non_relocation_bytes"], "placed", len(body), rejected)
    require(ops == bad_ops and len(negative) == len(body), "plain control operands")
    diff = [i for i in range(len(body)) if negative[i] != body[i]]
    require(len(diff) == 28 and diff[0] == 11, "plain control")
    outside = [i for i in range(len(body)) if all(not o <= i < o+4 for o, *_ in ops)]
    copies = []
    for r in c.eh_frame_records(im.blob)[1]:
        if r["end"] - r["start"] != len(body):
            continue
        q = im.offset(r["start"])
        if all(im.blob[q+i] == body[i] for i in outside):
            copies.append(r["start"])
    require(copies == [START, 0x5468e80], str(copies))
    twin = copies[1]
    alias = im.blob[im.offset(twin):im.offset(twin)+len(body)]
    dests = [twin + o + 4 + struct.unpack_from("<i", alias, o)[0] for o, *_ in ops]
    require(alias != target, "twin placement")
    print("plain differences", len(diff), "unclaimed", hex(twin), [hex(x) for x in dests])
    frames = unwind(im, cie, fde, lsda)
    slots = {0x64df480: 0x6355830, 0x64df498: 0x141e264, 0x64df4a0: 0x635de30,
             0x64e7dc8: 0x3675dd0}
    rel = im.relative()
    require(all(rel[k] == v for k, v in slots.items()), "GOT bindings")
    with (ROOT / "artifacts/node/115/hl-node").open("rb") as stream:
        elf = c.ELFFile(stream)
        section = elf.get_section_by_name(".rela.dyn")
        item, = [r for r in section.iter_relocations() if r["r_offset"] == 0x64df508]
        symbol = elf.get_section(section["sh_link"]).get_symbol(item["r_info_sym"])
        require((item["r_info_type"], item["r_addend"], symbol.name) == (6, 0, "memcpy"), "memcpy slot")
    base, text = im.text_bytes()
    hits = []
    for op in (b"\xe8", b"\xe9"):
        at = text.find(op)
        while 0 <= at <= len(text)-5:
            if base+at+5+struct.unpack_from("<i", text, at+1)[0] == START:
                hits.append((op.hex(), base+at, im.fde(base+at)))
            at = text.find(op, at+1)
    require(hits == [("e8", 0x2c5ff6e, (0x2c5fa80, 0x2c607db)),
                     ("e8", 0x2c60c88, (0x2c607e0, 0x2c60f5f))], "clone calls")
    chain = []
    for (_, site, caller), next_site in zip(hits, (0x2c5ff80, 0x2c60c93)):
        q = im.offset(next_site)
        require(im.blob[q:q+2] == b"\xff\x15" and
                next_site + 6 + struct.unpack_from("<i", im.blob, q+2)[0] == 0x64e7dc8, "check pair")
        chain.append(dict(site=site, caller=caller, next_site=next_site,
                          context=im.blob[im.offset(site)-20:q+18].hex()))
    record = dict(start=START, end=END, source_offset=0, symbol=name, source_body_sha256=c.digest(body),
                  target_body_sha256=c.digest(target), target_hex=target.hex(), comparison=metrics,
                  relocations=masks, operands=ops, destinations=c.FIELDS, rejected=rejected,
                  xrefs=chain, slots=slots, unwind=frames, twin=dict(start=twin, destinations=dests),
                  plain=dict(source_hex=negative.hex(), differences=diff))
    data = json.dumps(dict(target_sha256=c.TARGET, records=[record]), indent=2) + "\n"
    for path, raw in [(HERE / "census.json", data.encode()), (HERE / "bodies.bin", body)]:
        if args.save:
            path.write_bytes(raw)
        require(path.read_bytes() == raw, "archive changed " + path.name)


def build_delta(records, bodies_sha, census_sha):
    packet = HERE.relative_to(ROOT).as_posix()
    path, evidence = packet + "/bodies.bin", packet + "/census.json"
    row, = records
    window = dict(id=WINDOW_PREFIX + "2b931d0", component="exchange", dependency="rust-core",
                  target="node115", start=START, end=END, label="Clone the owned outcome name and description",
                  source=dict(path=path, encoding="binary", offset=0, length=END-START, body_sha256=bodies_sha),
                  source_kind="Rust 1.95.0 derived Clone of two wrapped Strings",
                  boundary_basis="Complete #115 FDE, two direct calls before 0x3675dd0 and complete STT_FUNC",
                  target_body_sha256=row["target_body_sha256"], evidence=evidence,
                  relocations=dict(path=evidence, pointer=["records", 0, "relocations"]))
    return dict(windows=[window], evidence_sha256={path: bodies_sha, evidence: census_sha})


if __name__ == "__main__":
    main()
