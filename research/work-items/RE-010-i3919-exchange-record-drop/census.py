"""RE-010 #3919. Which destructor consumes an installed tag-seven event?"""
import argparse
from importlib.util import module_from_spec, spec_from_file_location
import json
from pathlib import Path
import shutil
import struct
import tempfile

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
BASE = ROOT / "research/work-items/RE-010-i3919-exchange-event-append"
spec = spec_from_file_location("event", BASE / "census.py")
event = module_from_spec(spec)
spec.loader.exec_module(event)
c, require = event.c, event.require
START = 0x230e2d0
WINDOW_PREFIX = "node115-i3919-record-drop-"
FREE = (9, "_rjem_sdallocx", 0x64df4a0)
TREE = (4, "BTreeMap", 0x24722c0)
FIELDS = {START: [(62, *FREE), (83, *FREE), (92, *TREE), (111, *TREE),
                  (128, *FREE), (149, *FREE), (170, *FREE), (198, *FREE),
                  (221, *TREE), (229, *event.RESUME), (235, *event.PANIC)]}


def build(directory):
    # Replay the original negative control without changing that packet.
    probe = directory / "probe"
    shutil.copytree(BASE/"probe", probe)
    base = probe/"base/src/lib.rs"
    base.write_text(base.read_text(encoding="utf-8").replace("../../../../", str(BASE.parent)+"/"), encoding="utf-8")
    src = probe/"exch/src/lib.rs"
    text = src.read_text(encoding="utf-8").split("use std::mem::ManuallyDrop;")[0]
    src.write_text(text.replace("ManuallyDrop<Row>", "Row").replace("ManuallyDrop<Details>", "Details"), encoding="utf-8")
    names = {START: event.NAMES[event.EVENT]}
    return event.build(directory/"build", probe, names)


def dispatch(im):
    sites = {0x230831a: 0x2308300, 0x2308358: 0x2308300, 0x22fce2a: 0x22fcdc0,
             0x22febaa: 0x22feb40, 0x230833d: 0x2308300}
    base, text = im.text_bytes()
    found = []
    for op in (b"\xe8", b"\xe9"):
        i = text.find(op)
        while 0 <= i < len(text)-4:
            if base+i+5+struct.unpack_from("<i", text, i+1)[0] == START:
                found.append(base+i)
            i = text.find(op, i+1)
    require(found == list(sites), "unexpected E8/E9 candidates")
    chain = []
    edges = [(parent, site, START) for site, parent in sites.items()]
    edges += [(0x2c5d0f0, 0x2c5d495, 0x2c8a810), (0x2c8a810, 0x2c8a840, 0x22feb40),
              (0x2c8a810, 0x2c8a8a0, 0x22feb40), (0x233c970, 0x233ca4a, 0x2308300)]
    for parent, site, dest in edges:
        pos = im.offset(site)
        require(im.exact_fde(parent) == im.fde(site), "parent")
        require(im.blob[pos] == (233 if site in list(sites)[2:] else 232)
                and site+5+struct.unpack_from("<i", im.blob, pos+1)[0] == dest, "edge")
        chain.append(dict(parent=im.fde(site), site=site, dest=im.exact_fde(dest),
                          bytes=im.blob[pos-16:pos+5].hex()))
    tables = []
    for start, table in [(0x22fcdc0, 0x5e9d0c), (0x22feb40, 0x5e9d2c)]:
        p, q = im.offset(start), im.offset(table)
        require(start+50+struct.unpack_from("<i", im.blob, p+46)[0] == table, "table PC32")
        entries = [table+v for v in struct.unpack_from("<8i", im.blob, q)]
        require(entries[7-2] == start+85 and entries[6-2] == entries[8-2] != entries[5], "tag seven")
        require(all(im.fde(dest) == im.exact_fde(start) for dest in entries), "local cases")
        tables.append(dict(start=start, dispatch=im.blob[p:p+111].hex(), table=table,
                           raw=im.blob[q:q+32].hex(), targets=entries))
        print(hex(start), hex(table), "tag 7", hex(entries[5]), "tail", hex(start+106))
    return chain, tables


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--save", action="store_true")
    args = parser.parse_args()
    im = c.load_image(expected=c.TARGET)
    print("node115", c.TARGET)
    chain, tables = dispatch(im)
    slots = {0x64df4a0: 0x635de30, 0x64df4c0: 0x1680cab, 0x64efa28: 0x5cad7b0}
    rel = im.relative()
    require(all(rel[k] == v for k, v in slots.items()), "relative relocations")
    with tempfile.TemporaryDirectory(dir=ROOT/"work") as tmp:
        first = build(Path(tmp)/"a")
        require(first == build(Path(tmp)/"b"), "two clean builds")
    funcs, frames = first
    name, body, ops = funcs[START]
    old = json.loads((BASE/"census.json").read_text(encoding="utf-8"))["automatic_drop"]
    require(body.hex() == old["source_hex"] and [list(r) for r in ops] == old["operands"],
            "archived negative")
    require(len(body) == 239 and old["end"]-old["start"] == 238, "negative control extent")
    require(len({s for _, _, _, s in ops if "BTreeMap" in s}) == 1, "same tree symbol")
    print("two clean builds and original negative agree", len(body), "vs", hex(old["start"]), 238)
    rows = c.eh_frame_records(im.blob)[1]
    row, = [r for r in rows if r["start"] == START]
    record = event.check(im, START, funcs, [row], FIELDS)
    record["source_offset"] = 0
    record["frames"] = event.frames(im, START, row, *frames[START], sizes=(32, 20))
    outside = [i for i in range(len(body)) if all(not o <= i < o+4 for o, *_ in ops)]
    copies = {}
    for candidate in rows:
        a = candidate["start"]
        if candidate["end"]-a != len(body):
            continue
        p = im.offset(a)
        if all(im.blob[p+i] == body[i] for i in outside):
            dest = [a+o+4+struct.unpack_from("<i", im.blob, p+o)[0] for o, *_ in ops]
            expected = [d if a == START or d != TREE[2] else 0x5242f10 for *_, d in FIELDS[START]]
            require(dest == expected, "twin bindings")
            copies[a] = dest
            print("outside match", hex(a), "tree", hex(dest[2]))
    require(set(copies) == {START, 0x4e517c0, 0x5955290}, "twin list")
    doc = dict(target_sha256=c.TARGET, records=[record], all_bindings=copies,
               slots=slots, tables=tables, edges=chain, tree=im.exact_fde(TREE[2]))
    for filename, data in (("bodies.bin", body), ("census.json", (json.dumps(doc, indent=2)+"\n").encode())):
        if args.save:
            (HERE/filename).write_bytes(data)
        require((HERE/filename).read_bytes() == data, "archived " + filename)


def build_delta(records, bodies_sha, census_sha):
    packet = HERE.relative_to(ROOT).as_posix()
    path, evidence = packet + "/bodies.bin", packet + "/census.json"
    row, = records
    window = dict(id=WINDOW_PREFIX+"230e2d0", component="exchange", dependency="rust-core",
                  target="node115", start=START, end=row["end"],
                  label="drop_in_place of the tag-seven event payload in an exchange record",
                  source=dict(path=path, encoding="binary", offset=0, length=row["end"]-START,
                              body_sha256=row["source_body_sha256"]),
                  source_kind="Rust 1.95.0 automatic event destructor with independent layout",
                  boundary_basis="Complete #115 FDE and STT_FUNC, tag 7 tail at 0x22febaa",
                  target_body_sha256=row["target_body_sha256"], evidence=evidence,
                  relocations=dict(path=evidence, pointer=["records", 0, "relocations"]))
    return dict(windows=[window], evidence_sha256={path: bodies_sha, evidence: census_sha})


if __name__ == "__main__":
    main()
