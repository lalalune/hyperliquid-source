"""RE-010 #3919. Reproduce the outcome settlement row conversion fold."""
import argparse
import json
from pathlib import Path
import shutil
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
c.WORK = ROOT / "work/exchange115/outcome-fold"
c.START = START = 0x294df30
c.END = END = 0x294e1c5
c.FIELDS = (
    (40, 4, "Iterator$GT$4next", 0x238a340),
    (99, 4, "Iterator$GT$4next", 0x238a340),
    (126, 4, "exch9transform", 0x2c5ecb0),
    (371, 4, "exch..E$u20$as$u20$core..ops..drop..Drop", 0x29ec3c0),
    (657, 4, "_Unwind_Resume", 0x63f0a50),
)
WINDOW_PREFIX = "node115-i3919-outcome-fold-"


def callers(im):
    base, text = im.text_bytes()
    hits = []
    at = text.find(b"\xe8")
    while 0 <= at <= len(text)-5:
        if base + at + 5 + struct.unpack_from("<i", text, at+1)[0] == START:
            hits.append(base+at)
        at = text.find(b"\xe8", at+1)
    require(hits == [0x2360b6f, 0x2360caf], "fold callers")
    edges = []
    for site, parent, dest in [
        (0x2c5b781, 0x2c59960, 0x2784fc0),
        (0x278502a, 0x2784fc0, 0x2cfb5e0),
        (0x2cfb62a, 0x2cfb5e0, 0x2360b40),
        *((site, 0x2360b40, START) for site in hits),
        *((START+off-1, START, dest) for off, _, _, dest in c.FIELDS),
    ]:
        p = im.offset(site)
        require(im.fde(site) == im.exact_fde(parent), "caller FDE")
        require(im.blob[p] == 0xe8 and site+5+struct.unpack_from("<i", im.blob, p+1)[0] == dest,
                "call target")
        if dest == 0x63f0a50:
            q = im.offset(dest)
            require(im.blob[q:q+2] == b"\xff\x25", "PLT jump")
            slot = dest + 6 + struct.unpack_from("<i", im.blob, q+2)[0]
            with (ROOT / "artifacts/node/115/hl-node").open("rb") as stream:
                elf = c.ELFFile(stream)
                rel = elf.get_section_by_name(".rela.plt")
                entry, = [r for r in rel.iter_relocations() if r["r_offset"] == slot]
                sym = elf.get_section(rel["sh_link"]).get_symbol(entry["r_info_sym"]).name
                require(entry["r_info_type"] == 7 and sym == "_Unwind_Resume", "PLT slot")
            edges.append(dict(site=site, caller=im.fde(site), plt=dest, slot=slot, symbol=sym))
        else:
            edges.append(dict(site=site, caller=im.fde(site), callee=im.exact_fde(dest)))
    return edges


def unwind(im, cie, fde, lsda):
    row, = [r for r in c.eh_frame_records(im.blob)[1] if r["start"] == START]
    target = c.frame(im.blob, im.offset(row["fde"]), END-START)
    p = im.offset(row["lsda"])
    table = c.decode(lsda)
    require(table == c.decode(im.blob[p:p+64]) and table[1][1] == [367, 8, 551, 0], "LSDA")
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
    require(im.exact_fde(START) == (START, END), "extent")
    edges = callers(im)
    first = c.build("a", HERE / "probe")
    require(first == c.build("b", HERE / "probe"), "two builds")
    (name, body, ops, fde, lsda, cie), (caller, parent, refs) = first
    require(ops[0][3] == ops[1][3], "iterator symbol")
    start = im.offset(START)
    target = im.blob[start:start+END-START]
    masks = c.validate(body, ops, target)
    metrics = c.compare(body, target, masks)
    rejected = c.controls(body, ops, target)
    print(hex(START), len(body), "two builds agree, raw equal", metrics["raw_equal_bytes"],
          "outside relocations", metrics["equal_non_relocation_bytes"], "placed", len(body), rejected)
    frames = unwind(im, cie, fde, lsda)
    with tempfile.TemporaryDirectory(dir=c.WORK) as tmp:
        alt = Path(tmp) / "probe"
        shutil.copytree(HERE / "probe", alt)
        shared = alt / "base/src/lib.rs"
        shared.write_text(shared.read_text(encoding="utf-8").replace("../../../../", str(HERE.parent) + "/"), encoding="utf-8")
        src = alt / "exch/src/lib.rs"
        s = src.read_text(encoding="utf-8")
        src.write_text(s[:s.index("    it.map")] + "    it.map(move |row| transform(ctx, row)).collect()\n}\n", encoding="utf-8")
        (_, other, fields, _, _, _), _ = c.build("forward", alt)
        require(len(other) != len(body), "forwarding control")
    extent = im.exact_fde(0x2360b40)
    print("forwarded", len(other), "parent unmatched", len(parent), "vs", extent[1]-extent[0])
    record = dict(start=START, end=END, source_offset=0, source_body_sha256=c.digest(body),
                  target_body_sha256=c.digest(target), target_hex=target.hex(), symbol=name,
                  comparison=metrics, relocations=masks, operands=ops, destinations=c.FIELDS,
                  rejected=rejected, xrefs=edges, unwind=frames,
                  caller=dict(symbol=caller, source_hex=parent.hex(), calls=refs),
                  forwarded=dict(source_hex=other.hex(), operands=fields))
    raw = json.dumps(dict(target_sha256=c.TARGET, records=[record]), indent=2) + "\n"
    for filename, data in [("census.json", raw.encode()), ("bodies.bin", body)]:
        if args.save:
            (HERE / filename).write_bytes(data)
        require((HERE / filename).read_bytes() == data, filename)


def build_delta(records, bodies_sha, census_sha):
    c.HERE = HERE
    c.WINDOW_PREFIX = WINDOW_PREFIX
    delta = c.build_delta(records, bodies_sha, census_sha)
    window, = delta["windows"]
    window.update(id=WINDOW_PREFIX + "294df30", label="Map::try_fold over outcome settlement rows",
                  source_kind="Rust 1.95.0 core iterator with independent outcome row projection",
                  boundary_basis="Complete #115 FDE, both calls from 0x2360b40 and complete STT_FUNC")
    return delta


if __name__ == "__main__":
    main()
