"""Node #115 vote_global String validation inside Map::try_fold. Static only."""
import argparse
import json
import os
from pathlib import Path
import struct
import subprocess
import sys

from elftools.elf.elffile import ELFFile

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
WORK = ROOT / "work/exchange115/vote-fold"
sys.path.insert(0, str(ROOT / "tools"))
from bole_rate115 import load_image
from byte_progress import compare, digest, require
from fde_extents import eh_frame_records, uleb

TARGET = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
START, END = 0x294C420, 0x294C647
WINDOW_PREFIX = "node115-i3919-vote-fold-"
FIELDS = (
    (0x139, 4, "10dying_next", 0x2441910),
    (0x1c2, 9, "_rjem_sdallocx", 0x64df4a0),
    (0x1d1, 4, "exch..Error$u20$as$u20$core..ops..drop..Drop", 0x29ec3c0),
    (0x223, 4, "_Unwind_Resume", 0x63f0a50),
)


def build(name, probe):
    out = WORK / name
    subprocess.run(["cargo", "+1.95.0", "rustc", "-j", "5", "--quiet", "--release",
                    "--offline", "--locked", "--manifest-path", probe / "Cargo.toml",
                    "-p", "exch", "--lib", "--target-dir", out, "--", "-Csave-temps"],
                   env=dict(os.environ, RUSTFLAGS="-C link-arg=-Wl,--unresolved-symbols=ignore-all"),
                   check=True)
    folds, callers = [], []
    for path in sorted((out / "release/deps").glob("exch.exch.*rcgu.o")):
        with path.open("rb") as stream:
            elf = ELFFile(stream)
            for sym in elf.get_section_by_name(".symtab").iter_symbols():
                if sym["st_info"]["type"] != "STT_FUNC" or not sym["st_size"]:
                    continue
                if "8try_fold" not in sym.name and "SpecFromIter" not in sym.name:
                    continue
                sec = elf.get_section(sym["st_shndx"])
                rel = elf.get_section_by_name(".rela" + sec.name)
                table = elf.get_section(rel["sh_link"])
                ops = [(r["r_offset"], r["r_info_type"], r["r_addend"],
                        table.get_symbol(r["r_info_sym"]).name) for r in rel.iter_relocations()]
                if "SpecFromIter" in sym.name:
                    refs = [op for op in ops if "8try_fold" in op[3]]
                    if refs:
                        callers.append((sym.name, sec.data(), refs))
                    continue
                require(sym["st_size"] == sec.data_size and sym["st_value"] == 0, "function extent")
                lsda = elf.get_section_by_name(".gcc_except_table." + sym.name)
                reloc = elf.get_section_by_name(".rela.eh_frame")
                syms = elf.get_section(reloc["sh_link"])
                refs = {syms.get_symbol(r["r_info_sym"])["st_shndx"]: r["r_offset"]
                        for r in reloc.iter_relocations() if r["r_info_type"] == 2 and not r["r_addend"]}
                at = refs[sym["st_shndx"]] - 8
                require(refs[elf.get_section_index(lsda.name)] == at + 17, "LSDA reference")
                fde = frame(elf.get_section_by_name(".eh_frame").data(), at, sec.data_size)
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
                folds.append((sym.name, sec.data(), ops, fde, lsda.data(), cie))
    fold, = folds
    caller, = callers
    require(len(caller[2]) == 2 and all(op[1:] == (4, -4, fold[0]) for op in caller[2]), "caller")
    return fold, caller


def frame(data, at, size):
    n, = struct.unpack_from("<I", data, at)
    require(struct.unpack_from("<IB", data, at + 12) == (size, 4), "FDE")
    return data[at:at + 4 + n]


def decode(data):
    require(data[:3] == b"\xff\xff\x01", "LSDA encoding")
    n, at = uleb(data, 3, len(data))
    stop = at + n
    rows = []
    while at < stop:
        row = []
        for _ in range(4):
            value, at = uleb(data, at, stop)
            row.append(value)
        rows.append(row)
    return data[:stop].hex(), rows


def validate(body, ops, target):
    require(len(body) == len(target) == END - START and len(ops) == len(FIELDS), "extent or count")
    placed = bytearray(body)
    masks = []
    for (off, kind, addend, symbol), (at, typ, role, dest) in zip(ops, FIELDS):
        require((off, kind, addend) == (at, typ, -4) and role in symbol, "operand")
        require(body[off:off+4] == bytes(4), "unplaced operand")
        struct.pack_into("<i", placed, off, dest + addend - START - off)
        masks.append(dict(offset=off, width=4, kind=kind, addend=addend))
    require(placed == target, "placed code")
    return masks


def controls(body, ops, target):
    def reject(data, rels):
        try:
            validate(body, rels, data)
        except ValueError:
            return
        raise ValueError("accepted mutation")
    for i in range(len(body)):
        data = bytearray(target)
        data[i] ^= 1
        reject(data, ops)
    for i in range(len(ops)):
        changed = list(ops)
        changed[i] = (*ops[i][:3], "wrong")
        reject(target, changed)
    reject(target[:-1], ops)
    reject(target + b"\xcc", ops)
    return dict(byte_flips=len(body), symbols=len(ops), extents=2)


def place_unwind(cie, fde, row, slot):
    """Keep the original object length and trailing CFI nops visible."""
    a, b = bytearray(cie), bytearray(fde)
    struct.pack_into("<i", a, 19, slot - row["cie"] - 19)
    require(b[8:12] == b[17:21] == bytes(4), "unplaced FDE")
    struct.pack_into("<Ii", b, 4, row["fde"] + 4 - row["cie"], START - row["fde"] - 8)
    struct.pack_into("<i", b, 17, row["lsda"] - row["fde"] - 17)
    return bytes(a), bytes(b)


def main():
    import tempfile
    import shutil
    parser = argparse.ArgumentParser()
    parser.add_argument("--save", action="store_true")
    args = parser.parse_args()
    im = load_image(expected=TARGET)
    print("node115", TARGET)
    probe = HERE / "probe"
    pair = build("a", probe)
    require(pair == build("b", probe), "build disagreement")
    (name, body, ops, fde, lsda, cie), (caller, parent, refs) = pair
    require(im.exact_fde(START) == (START, END), "fold extent")
    require(im.relative()[0x64df4a0] == 0x635de30, "sized free slot")
    pos = im.offset(START)
    target = im.blob[pos:pos + END - START]
    masks = validate(body, ops, target)
    metrics = compare(body, target, masks)
    rejected = controls(body, ops, target)
    print(hex(START), len(body), "two builds agree, raw equal", metrics["raw_equal_bytes"],
          "outside relocations", metrics["equal_non_relocation_bytes"], "placed", len(body), rejected)
    chain = []
    for site, dest in [(0x28d2835, 0x27854b0), (0x278550f, 0x2cfcf00), (0x2cfcf3e, 0x237d110),
                       (0x237d135, START), (0x237d3aa, START)]:
        p = im.offset(site)
        require(im.blob[p] == 0xe8 and site + 5 + struct.unpack_from("<i", im.blob, p+1)[0] == dest,
                "direct call")
        chain.append(dict(site=hex(site), caller=im.fde(site), callee=im.exact_fde(dest)))
    require(chain[-1]["caller"] == chain[-2]["caller"] == (0x237d110, 0x237d7f1), "parent")
    require(chain[0]["caller"][0] == 0x28cd7a0 and
            all(x["callee"] == y["caller"] for x, y in zip(chain[:3], chain[1:4])), "handler chain")
    base, text = im.text_bytes()
    hits = []
    at = text.find(b"\xe8")
    while 0 <= at <= len(text) - 5:
        if base + at + 5 + struct.unpack_from("<i", text, at+1)[0] == START:
            hits.append(base + at)
        at = text.find(b"\xe8", at + 1)
    require(hits == [0x237d135, 0x237d3aa], "unexpected E8 candidate")
    print("SpecFromIter unmatched", len(parent), "vs", 0x237d7f1 - 0x237d110)
    row, = [r for r in eh_frame_records(im.blob)[1] if r["start"] == START]
    linked = frame(im.blob, im.offset(row["fde"]), len(body))
    ptr = im.offset(row["lsda"])
    tables = [decode(lsda), decode(im.blob[ptr:ptr+64])]
    require(tables[0] == tables[1] and tables[0][1][1] == [461, 8, 526, 0], "cleanup")
    require(fde[21:] == linked[21:] + bytes(4), "CFI or padding")
    slot = 0x64efa28
    require(im.relative()[slot] == 0x5cad7b0, "personality binding")
    p = im.offset(row["cie"])
    actual_cie = im.blob[p:p+len(cie)]
    a, b = place_unwind(cie, fde, row, slot)
    require(a == actual_cie and b[4:-4] == linked[4:], "placed unwind fields")
    require(place_unwind(cie, fde, row, slot + 8)[0] != actual_cie, "shifted personality")
    for field in ("cie", "lsda", "fde"):
        changed = dict(row)
        changed[field] += 4
        require(place_unwind(cie, fde, changed, slot)[1][4:-4] != linked[4:], "shifted " + field)
    print("placed CIE", len(a), "personality", hex(slot), "->", hex(im.relative()[slot]),
          "FDE", len(b), "vs", len(linked), "equal excluding length and nops", len(linked)-4)
    print("LSDA", tables, "CFI after nop padding", fde[21:].rstrip(b"\0") == linked[21:].rstrip(b"\0"))
    with tempfile.TemporaryDirectory(dir=WORK) as tmp:
        bad = Path(tmp) / "probe"
        shutil.copytree(probe, bad)
        shared = bad / "base/src/lib.rs"
        shared.write_text(shared.read_text(encoding="utf-8").replace("../../../../", str(HERE.parent) + "/"), encoding="utf-8")
        src = bad / "exch/src/lib.rs"
        src.write_text(src.read_text(encoding="utf-8").replace("<= 100", "<= 99"), encoding="utf-8")
        (_, negative, bad_ops, _, _, _), _ = build("negative", bad)
        require(negative != body, "accepted 99 byte limit")
        diff = [i for i, (a, b) in enumerate(zip(body, negative)) if a != b]
        require(len(negative) == len(body) and diff == [152, 378] and
                [(body[i], negative[i]) for i in diff] == [(100, 99), (101, 100)], "both thresholds")
        print("99 byte control", len(negative), diff[:12])
    record = dict(start=START, end=END, source_offset=0, symbol=name, source_body_sha256=digest(body),
                  target_body_sha256=digest(target), target_hex=target.hex(), comparison=metrics,
                  relocations=masks, operands=ops, destinations=FIELDS, rejected=rejected,
                  xrefs=chain, caller=dict(symbol=caller, source_hex=parent.hex(), calls=refs),
                  unwind=dict(addresses=row, source=fde.hex(), target=linked.hex(), tables=tables,
                              cie_source=cie.hex(), cie_target=actual_cie.hex(), placed_fde=b.hex(),
                              personality_slot=slot, personality=im.relative()[slot]),
                  negative=dict(source_hex=negative.hex(), ops=bad_ops, differences=diff))
    data = json.dumps(dict(target_sha256=TARGET, records=[record]), indent=2) + "\n"
    for path, raw in [(HERE / "census.json", data.encode()), (HERE / "bodies.bin", body)]:
        if args.save:
            path.write_bytes(raw)
        require(path.read_bytes() == raw, "archive changed " + path.name)


def build_delta(records, bodies_sha, census_sha):
    packet = HERE.relative_to(ROOT).as_posix()
    path, evidence = packet + "/bodies.bin", packet + "/census.json"
    row, = records
    window = dict(id=WINDOW_PREFIX + "294c420", component="exchange", dependency="rust-core",
                  target="node115", start=START, end=END, label="Map::try_fold with vote_global String key length check",
                  source=dict(path=path, encoding="binary", offset=0, length=END-START, body_sha256=bodies_sha),
                  source_kind="Rust 1.95.0 core iterator with independent vote key validation",
                  boundary_basis="Complete #115 FDE, two direct calls from 0x237d110 and complete STT_FUNC",
                  target_body_sha256=row["target_body_sha256"], evidence=evidence,
                  relocations=dict(path=evidence, pointer=["records", 0, "relocations"]))
    return dict(windows=[window], evidence_sha256={path: bodies_sha, evidence: census_sha})


if __name__ == "__main__":
    main()
