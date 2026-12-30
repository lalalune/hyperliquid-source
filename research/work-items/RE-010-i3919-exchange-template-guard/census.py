"""Static #115 comparison of the outcome dispatcher's +0x38 string check."""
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
WINDOW_PREFIX = "node115-i3919-template-guard-"
START, END = 0x3675d70, 0x3675dca
SLOT = 0x64e7db0


def frame(blob, p):
    size, = struct.unpack_from("<I", blob, p)
    return blob[p:p+size+4]


def build(path, src, place=True):
    path.mkdir()
    (path / "probe.rs").write_text(src, encoding="utf-8")
    opts = ["-Cllvm-args=-disable-block-placement"] if place else []
    subprocess.run(["rustc", "+1.95.0", "--crate-type=cdylib", "--edition=2024", "-Copt-level=3",
                    "-Coverflow-checks=yes", *opts, "--emit=obj", "probe.rs", "-o", "probe.o"],
                   cwd=path, check=True)
    with (path / "probe.o").open("rb") as stream:
        elf = ELFFile(stream)
        symbols = elf.get_section_by_name(".symtab")
        sym, = symbols.get_symbol_by_name("validate")
        idx = sym["st_shndx"]
        sec = elf.get_section(idx)
        require(sym["st_info"]["type"] == "STT_FUNC" and sym["st_value"] == 0
                and sym["st_size"] == sec.data_size == END - START, "function extent")
        rel, = elf.get_section_by_name(".rela" + sec.name).iter_relocations()
        ref = symbols.get_symbol(rel["r_info_sym"])
        literal = elf.get_section(ref["st_shndx"])
        require(ref["st_info"]["type"] == "STT_SECTION" and ref["st_value"] == 0
                and literal.name.startswith(".rodata.") and literal.data_size == 42, "string section")
        op = (rel["r_offset"], rel["r_info_type"], rel["r_addend"])
        eh = elf.get_section_by_name(".eh_frame").data()
        r, = elf.get_section_by_name(".rela.eh_frame").iter_relocations()
        require(symbols.get_symbol(r["r_info_sym"])["st_shndx"] == idx
                and r["r_info_type"] == 2 and r["r_addend"] == 0, "frame PC32")
        p = r["r_offset"] - 8
        fde = frame(eh, p)
        cie = frame(eh, p + 4 - struct.unpack_from("<I", fde, 4)[0])
        return sec.data(), op, literal.data(), fde, cie


def callers(im):
    with (ROOT / "artifacts/node/115/hl-node").open("rb") as stream:
        elf = ELFFile(stream)
        rows = elf.get_section_by_name(".rela.dyn").iter_relocations()
        r, = [r for r in rows if r["r_offset"] == SLOT]
        require((r["r_info_type"], r["r_info_sym"], r["r_addend"]) == (8, 0, START), "RELATIVE")
    base, text = im.text_bytes()
    hits = []
    for op in (b"\xff\x15", b"\xff\x25", b"\xe8", b"\xe9"):
        at = text.find(op)
        while 0 <= at <= len(text)-len(op)-4:
            site = base + at
            field = at + len(op)
            dest = base + field + 4 + struct.unpack_from("<i", text, field)[0]
            if dest == (SLOT if len(op) == 2 else START):
                hits.append((op.hex(), site, im.fde(site)))
            at = text.find(op, at+1)
    require(hits == [
        ("ff15", 0x2c5a4e1, (0x2c59960, 0x2c5bac0)),
        ("ff15", 0x55d0a11, (0x55cfe90, 0x55d1ff0)),
        ("ff15", 0x55d2b71, (0x55d1ff0, 0x55d4150)),
    ], "caller census")
    contexts = []
    for _, site, _ in hits:
        p = im.offset(site)
        code = im.blob[p-12:p+19]
        require(code[:12].hex() == "4989cd488d7138488d7c2410"
                and code[18:].endswith(bytes.fromhex("66817c2410a2010f85cf020000")), "field and tag")
        contexts.append(code.hex())
    return dict(slot=SLOT, relative=START, calls=hits, contexts=contexts)


def owned_build(path, source):
    path.mkdir()
    base = HERE.parent / "RE-010-i3919-exchange-l1map-try-collect-outlined/probe/base/src/lib.rs"
    (path / "owned.rs").write_text(source.replace("../RE-010-", str(base.parents[4]) + "/RE-010-"), encoding="utf-8")
    subprocess.run(["rustc", "+1.95.0", "--crate-type=cdylib", "--edition=2024", "-Copt-level=3",
                    "-Coverflow-checks=yes", "--emit=obj", "owned.rs", "-o", "owned.o"],
                   cwd=path, check=True)
    with (path / "owned.o").open("rb") as stream:
        elf = ELFFile(stream)
        syms = elf.get_section_by_name(".symtab")
        sym, = syms.get_symbol_by_name("check_pair")
        idx = sym["st_shndx"]
        sec = elf.get_section(idx)
        require(sym["st_info"]["type"] == "STT_FUNC" and sym["st_value"] == 0
                and sym["st_size"] == sec.data_size == 185, "owned pair extent")
        ops = []
        for r in elf.get_section_by_name(".rela" + sec.name).iter_relocations():
            ref = syms.get_symbol(r["r_info_sym"])
            require(ref["st_shndx"] == "SHN_UNDEF" and ref.name == "_rjem_sdallocx", "sized free")
            ops.append((r["r_offset"], r["r_info_type"], r["r_addend"]))
        require(ops == [(off, 9, -4) for off in (49, 109, 137)], "three GOTPCREL operands")
        r, = [r for r in elf.get_section_by_name(".rela.eh_frame").iter_relocations()
              if syms.get_symbol(r["r_info_sym"])["st_shndx"] == idx]
        require(r["r_info_type"] == 2 and r["r_addend"] == 0, "owned frame PC32")
        p = r["r_offset"] - 8
        eh = elf.get_section_by_name(".eh_frame").data()
        fde = frame(eh, p)
        cie = frame(eh, p + 4 - struct.unpack_from("<I", fde, 4)[0])
        return sec.data(), ops, fde, cie


def owned(im, rows, offset):
    start, end = 0x3675dd0, 0x3675e89
    require(im.exact_fde(start) == (start, end), "owned pair FDE")
    src = (HERE / "owned.rs").read_text(encoding="utf-8")
    controls = {}
    with tempfile.TemporaryDirectory(dir=ROOT / "work") as tmp:
        d = Path(tmp)
        a = owned_build(d / "a", src)
        require(a == owned_build(d / "b", src), "two owned builds")
        body, ops, fde, cie = a
        for limit, off in [(100, 37), (3000, 82)]:
            alt = owned_build(d / str(limit), src.replace(f", {limit})", f", {limit-1})"))[0]
            diff = [i for i in range(len(body)) if body[i] != alt[i]]
            require(diff == [off] and body[off] == alt[off]+1, str(diff))
            controls[str(limit-1)] = alt.hex()
    rel = im.relative()
    slot, = [va for va, dest in rel.items() if dest == 0x635de30]
    require(slot == 0x64df4a0 and rel[0x64e7dc8] == start, "release and validator slots")
    target = im.blob[im.offset(start):im.offset(end)]
    placed = bytearray(body)
    masks = []
    for off, kind, addend in ops:
        require(body[off:off+4] == bytes(4), "zero addend field")
        struct.pack_into("<i", placed, off, slot + addend - start - off)
        masks.append(dict(offset=off, width=4, kind=kind, addend=addend))
    require(placed == target, "complete placed pair")
    for bit in range(len(body)*8):
        bad = bytearray(target)
        bad[bit//8] ^= 1 << (bit % 8)
        require(bad != placed, "pair bit control")
    outside = [i for i in range(len(body)) if all(not o <= i < o+4 for o, _, _ in ops)]
    copies = [r["start"] for r in rows if r["end"]-r["start"] == len(body)
              and all(im.blob[im.offset(r["start"])+i] == body[i] for i in outside)]
    require(copies == [start], "pair twins")
    row, = [r for r in rows if r["start"] == start]
    raw = frame(im.blob, im.offset(row["fde"]))
    require(row["lsda"] is None and cie == frame(im.blob, im.offset(row["cie"])), "owned CIE")
    fixed = bytearray(fde)
    struct.pack_into("<Ii", fixed, 4, row["fde"] + 4 - row["cie"], start - row["fde"] - 8)
    require(fixed == raw and fde[8:12] == bytes(4), "complete placed FDE")
    base, text = im.text_bytes()
    sites = []
    at = text.find(b"\xff\x15")
    while 0 <= at <= len(text)-6:
        site = base + at
        if site + 6 + struct.unpack_from("<i", text, at+2)[0] == 0x64e7dc8:
            sites.append(dict(site=site, caller=im.fde(site), context=text[at-20:at+24].hex()))
        at = text.find(b"\xff\x15", at+1)
    require([x["site"] for x in sites] == [
        0x2c5aef8, 0x2c5ff80, 0x2c60c93, 0x55d1428, 0x55d3588,
        0x55dbb57, 0x55dc7b7, 0x55dd3c3, 0x55ddb43], "owned pair calls")
    require(sites[1]["caller"] == (0x2c5fa80, 0x2c607db)
            and sites[1]["context"].startswith("0000e85d32f3ff488d7c2410488db42420010000"),
            "clone feeds check_pair")
    metrics = compare(body, target, masks)
    print(hex(start), "two builds agree, raw", metrics["raw_equal_bytes"], "outside",
          metrics["equal_non_relocation_bytes"], "placed", len(body), "placed FDE", len(raw))
    print("9 GOT calls, unique normalized FDE, 1480 bit flips rejected, limits +37 and +82")
    return body, dict(start=start, end=end, symbol="check_pair", source_offset=offset,
                      source_body_sha256=digest(body), target_body_sha256=digest(target),
                      target_hex=target.hex(), comparison=metrics, relocations=masks,
                      release=[slot, rel[slot]], entry_slot=0x64e7dc8, xrefs=sites, controls=controls,
                      unwind=dict(addresses=row, cie=cie.hex(), source=fde.hex(),
                                  placed=fixed.hex(), target=raw.hex()))


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--save", action="store_true")
    args = parser.parse_args()
    im = load_image(expected=TARGET)
    print("node115", TARGET)
    require(im.exact_fde(START) == (START, END), "target extent")
    src = (HERE / "probe.rs").read_text(encoding="utf-8")
    with tempfile.TemporaryDirectory(dir=ROOT / "work") as tmp:
        d = Path(tmp)
        a = build(d / "one", src)
        require(a == build(d / "two", src), "two builds")
        body, op, msg, fde, cie = a
        other = build(d / "default", src, False)[0]
        require(other != body, "default layout control")
        changes = {}
        for old, new, off in [("<= 100", "<= 99", 10), ("template:", "template;", 53)]:
            alt = build(d / str(off), src.replace(old, new))[0]
            diff = [i for i, (x, y) in enumerate(zip(body, alt)) if x != y]
            require(diff == [off] and body[off] - alt[off] == (1 if off == 10 else -1), str(diff))
            changes[new] = alt.hex()
    require(op == (73, 2, -4) and body[73:77] == bytes(4), "PC32")
    require(im.blob.count(msg) == 1, "unique message")
    with (ROOT / "artifacts/node/115/hl-node").open("rb") as stream:
        ro = ELFFile(stream).get_section_by_name(".rodata")
        pos = ro.data().index(msg)
        dest = ro["sh_addr"] + pos
    require(dest == 0x79d2e2, "message VA")
    target = im.blob[im.offset(START):im.offset(END)]
    masks = [dict(offset=73, width=4, kind=2, addend=-4)]

    def placed(va):
        return body[:73] + struct.pack("<i", va - START - 77) + body[77:]

    expected = placed(dest)
    require(expected == target and placed(dest+1) != target, "message binding")
    for i in range(8*len(target)):
        bad = bytearray(target)
        bad[i//8] ^= 1 << (i % 8)
        require(bad != expected, "bit flip")
    rows = eh_frame_records(im.blob)[1]
    row, = [r for r in rows if r["start"] == START]
    copies = []
    for r in rows:
        if r["end"] - r["start"] == len(body):
            p = im.offset(r["start"])
            if im.blob[p:p+73] == body[:73] and im.blob[p+77:p+90] == body[77:]:
                copies.append(r["start"])
    require(copies == [START], "normalized twins")
    require(row["lsda"] is None and cie == frame(im.blob, im.offset(row["cie"])), "CIE/LSDA")
    raw = frame(im.blob, im.offset(row["fde"]))
    fixed = bytearray(fde)
    struct.pack_into("<Ii", fixed, 4, row["fde"] + 4 - row["cie"], START - row["fde"] - 8)
    require(len(raw) == 20 and len(fixed) == 24 and fixed[4:] == raw[4:] + bytes(4), "FDE padding")
    edges = callers(im)
    metrics = compare(body, target, masks)
    print(hex(START), "two builds agree, raw", metrics["raw_equal_bytes"], "outside",
          metrics["equal_non_relocation_bytes"], "placed", len(target), "literal", hex(dest), len(msg))
    print("calls", [hex(s) for _, s, _ in edges["calls"]], "CIE", len(cie), "placed FDE equal after length", len(raw)-4, "extra nops", len(fde)-len(raw))
    print("only normalized FDE, 720 bit flips rejected, limit +10 and separator +53")
    record = dict(start=START, end=END, symbol="validate", source_offset=0, source_body_sha256=digest(body),
                  target_body_sha256=digest(target), target_hex=target.hex(), comparison=metrics,
                  relocations=masks, message=msg.decode(), destination=dest, xrefs=edges,
                  unwind=dict(addresses=row, cie=cie.hex(), source=fde.hex(), placed=fixed.hex(), target=raw.hex()))
    pair, second = owned(im, rows, len(body))
    doc = dict(target_sha256=TARGET, records=[record, second], controls=dict(default=other.hex(), changes=changes))
    for name, data in [("census.json", (json.dumps(doc, indent=2)+"\n").encode()), ("bodies.bin", body + pair)]:
        if args.save:
            (HERE/name).write_bytes(data)
        require((HERE/name).read_bytes() == data, name)


def build_delta(records, bodies_sha, census_sha):
    packet = HERE.relative_to(ROOT).as_posix()
    bodies, census = packet + "/bodies.bin", packet + "/census.json"
    windows = []
    for i, r in enumerate(records):
        start, end = r["start"], r["end"]
        label = ["Outcome deployment +0x38 name and namespace check",
                 "Outcome owned name and description length validation"][i]
        windows.append(dict(id=WINDOW_PREFIX + format(start, "x"), component="exchange",
                            target="node115", start=start, end=end, label=label,
                            source=dict(path=bodies, encoding="binary", offset=r["source_offset"],
                                        length=end-start, body_sha256=r["source_body_sha256"]),
                            source_kind="Rust 1.95.0 outcome validation probe",
                            boundary_basis="Complete #115 FDE, dispatcher GOT calls and complete STT_FUNC",
                            target_body_sha256=r["target_body_sha256"], evidence=census,
                            relocations=dict(path=census, pointer=["records", i, "relocations"])))
    return dict(windows=windows, evidence_sha256={bodies: bodies_sha, census: census_sha})


if __name__ == "__main__":
    main()
