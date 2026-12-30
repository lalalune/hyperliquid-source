"""RE-010 #3919. Preserve capacity while dropping the old record slice."""
import argparse
from importlib.util import module_from_spec, spec_from_file_location
import json
from pathlib import Path
import struct
import tempfile

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
RECORDS = HERE.parent/"RE-010-i3919-exchange-flush-records"
spec = spec_from_file_location("dispatch", RECORDS/"census.py")
dispatch = module_from_spec(spec)
spec.loader.exec_module(dispatch)
event, c, require = dispatch.event, dispatch.c, dispatch.require
WINDOW_PREFIX = "node115-i3919-record-clear-"
START, DROP = 0x241b0a0, 0x242b530


def build(directory, probe):
    refs = {}

    def collect(elf, table, sym, sec):
        if sym.name != "clear":
            return
        for r in elf.get_section_by_name(".rela"+sec.name).iter_relocations():
            ref = table.get_symbol(r["r_info_sym"])
            if ref["st_info"]["type"] == "STT_SECTION":
                require(not ref.name and not ref["st_value"], "section symbol")
                refs[r["r_offset"]] = elf.get_section(ref["st_shndx"]).name.removeprefix(".text.")

    funcs, frames = event.build(directory, probe, {START:"clear", DROP:"drop_in_place$LT$exch..Record$GT$"}, collect)
    name, body, ops = funcs[START]
    require(name == "clear", "symbol")
    for i, (off, kind, add, label) in enumerate(ops):
        if not label:
            ops[i] = off, kind, add, refs[off]
    return funcs, frames


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--save", action="store_true")
    args = parser.parse_args()
    im = c.load_image(expected=c.TARGET)
    print("node115", c.TARGET)
    slots = {0x64df4c0:0x1680cab, 0x64efa28:0x5cad7b0}
    rel = im.relative()
    require(all(rel[k] == v for k,v in slots.items()), "slots")
    site = 0x2c243e7
    parent = im.exact_fde(0x2c22790)
    pos = im.offset(site)
    require(im.fde(site) == parent and im.blob[pos-8:pos+1].hex() == "488dbc24b8040000e8"
            and site+5+struct.unpack_from("<i",im.blob,pos+1)[0] == START, "call and argument")
    record = json.loads((RECORDS/"census.json").read_text(encoding="utf-8"))
    require(record["target_sha256"] == c.TARGET, "record digest")
    with tempfile.TemporaryDirectory(dir=ROOT/"work") as tmp:
        d = Path(tmp)
        probe = dispatch.prepare(d, 0)
        path = probe/"exch/src/lib.rs"
        source = path.read_text(encoding="utf-8").replace("#[cfg(extra_case)]", "") + (HERE/"clear.rs").read_text(encoding="utf-8")
        path.write_text(source, encoding="utf-8")
        funcs, frames = build(d/"first", probe)
        require((funcs,frames) == build(d/"second",probe), "two builds")
        path.write_text(source.replace("DELTA: usize = 0", "DELTA: usize = 8"), encoding="utf-8")
        bad, _ = build(d/"wrong",probe)
    rows = c.eh_frame_records(im.blob)[1]
    fields = {START:[(49,4,"exch..Record",DROP), (96,4,"exch..Record",DROP), (109,*event.RESUME),
                     (115,*event.PANIC)]}
    rows_at_start = [r for r in rows if r["start"] == START]
    rec = event.check(im, START, funcs, rows_at_start, fields)
    twins = {}
    _, raw, ops = funcs[START]
    outside = [i for i in range(len(raw)) if not any(o <= i < o+4 for o,*_ in ops)]
    for row in rows:
        a = row["start"]
        if row["end"]-a != len(raw):
            continue
        q = im.offset(a)
        if all(im.blob[q+i] == raw[i] for i in outside):
            twins[a] = [a+o+4+struct.unpack_from("<i",im.blob,q+o)[0] for o,*_ in ops]
    require(twins == {START:[DROP,DROP,0x63f0a50,0x64df4c0],
                      0x593d760:[0x5948db0,0x5948db0,0x63f0a50,0x64df4c0]}, "distinct twin")
    rec["all_candidates"] = twins
    print("other candidate 0x593d760 calls 0x5948db0 twice")
    rec["source_offset"] = 0
    row, = [r for r in rows if r["start"] == START]
    rec["frames"] = event.frames(im, START, row, *frames[START], (24,12))
    name, body, ops = funcs[START]
    wrong = bad[START][1]
    diff = [(i,a,b) for i,(a,b) in enumerate(zip(body,wrong,strict=True)) if a != b]
    require([r[:3] for r in ops] == [r[:3] for r in bad[START][2]], "control shape")
    print("two builds agree, 696-byte control",diff)
    require(diff == [(41,200,184),(88,200,184)], "element stride")
    original, = [r for r in record["records"] if r["start"] == DROP]
    symbol, drop, links = funcs[DROP]
    require(c.digest(drop) == original["source_body_sha256"] and symbol == original["symbol"], "same object body")
    require([x[:3] for x in links] == [tuple(x[:3]) for x in original["operands"]], "same relocation shape")
    print("both loop calls",hex(DROP),len(drop),c.digest(drop))
    doc = dict(target_sha256=c.TARGET, records=[rec], slots=slots, caller=parent, site=site,
               context=im.blob[pos-43:pos+10].hex(), control=dict(body=wrong.hex(), diff=diff, ops=bad[START][2]),
               drop=dict(address=DROP, symbol=symbol, source=c.digest(drop), fields=links))
    for path,data in [(HERE/"bodies.bin",body),(HERE/"census.json",(json.dumps(doc,indent=2)+"\n").encode())]:
        if args.save:
            path.write_bytes(data)
        require(path.read_bytes() == data, "archive "+path.name)


def build_delta(records, bodies_sha, census_sha):
    packet = HERE.relative_to(ROOT).as_posix()
    path, evidence = packet+"/bodies.bin", packet+"/census.json"
    row, = records
    window = dict(id=WINDOW_PREFIX+"241b0a0", component="exchange", dependency="rust-alloc",
                  target="node115", start=START, end=row["end"],
                  label="Vec::clear of 712-byte exchange records with unwind loop",
                  source=dict(path=path, encoding="binary", offset=0, length=row["end"]-START,
                              body_sha256=row["source_body_sha256"]),
                  source_kind="Rust 1.95.0 Vec::clear over eight-slot record model",
                  boundary_basis="Complete #115 FDE and STT_FUNC, E8 at 0x2c243e7",
                  target_body_sha256=row["target_body_sha256"], evidence=evidence,
                  relocations=dict(path=evidence, pointer=["records",0,"relocations"]))
    return dict(windows=[window], evidence_sha256={path:bodies_sha, evidence:census_sha})


if __name__ == "__main__":
    main()
