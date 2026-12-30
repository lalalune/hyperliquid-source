"""RE-010 #3919, static question value cleanup behind register_question."""
import argparse
from importlib.util import module_from_spec, spec_from_file_location
import json
from pathlib import Path
import shutil
import struct
import tempfile

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
spec = spec_from_file_location("event", HERE.parent / "RE-010-i3919-exchange-event-append/census.py")
event = module_from_spec(spec)
spec.loader.exec_module(event)
c, require = event.c, event.require

WINDOW_PREFIX = "node115-i3919-question-drop-"
DROP, NEXT, TREE = 0x3d11a40, 0x390d330, 0x392f8e0
NAMES = {DROP: "drop_in_place$LT$exch..Question$GT$"}
FIELDS = {DROP: [
    (28, 9, "_rjem_sdallocx", 0x64df4a0), (49, 9, "_rjem_sdallocx", 0x64df4a0),
    (151, 4, "dying_next", NEXT), (180, 4, "BTreeMap", TREE), (195, 4, "BTreeMap", TREE),
    (203, *event.RESUME), (209, *event.PANIC),
]}


def build(directory):
    helpers = {}

    def observe(elf, table, sym, sec):
        if "dying_next" not in sym.name and "BTreeMap" not in sym.name:
            return
        require(sym["st_value"] == 0 and sym["st_size"] == sec.data_size, "helper extent")
        ops = [(r["r_offset"], r["r_info_type"], r["r_addend"], table.get_symbol(r["r_info_sym"]).name)
               for r in elf.get_section_by_name(".rela" + sec.name).iter_relocations()]
        helpers[sym.name] = sec.data(), ops

    functions, frames = event.build(directory, HERE / "probe", NAMES, observe)
    return functions, frames, helpers


def residuals(im, edges, helpers):
    require(edges[3][3] == edges[4][3], "tree symbols")
    out = []
    for dest, name in [(NEXT, edges[2][3]), (TREE, edges[3][3])]:
        body, ops = helpers[name]
        _, end = im.exact_fde(dest)
        target = im.blob[im.offset(dest):im.offset(dest)+end-dest]
        require(all(k in (2, 4, 9) for _, k, _, _ in ops), "helper field width")
        offsets = {i for o, *_ in ops for i in range(o, o+4)}
        diff = None if len(body) != len(target) else [
            i for i in range(len(body)) if i not in offsets and body[i] != target[i]]
        print("unclaimed helper", hex(dest), len(body), "vs", len(target), "outside differences", diff)
        require(len(body) != len(target) or diff, "review newly matched helper")
        out.append(dict(address=dest, symbol=name, target_hex=target.hex(), source_hex=body.hex(),
                        operands=ops, differences=diff))
    return out


def callers(im):
    expected = {0x3c06556: 0x3c05bf0, 0x3c06870: 0x3c05bf0,
                0x3c07d17: 0x3c07ba0, 0x3c07dcd: 0x3c07ba0}
    base, text = im.text_bytes()
    found = []
    for op in (b"\xe8", b"\xe9"):
        i = text.find(op)
        while 0 <= i <= len(text)-5:
            if base+i+5+struct.unpack_from("<i", text, i+1)[0] == DROP:
                require(op == b"\xe8", "unexpected tail jump")
                found.append(base+i)
            i = text.find(op, i+1)
    require(found == list(expected), "direct references")
    refs = []
    for site, parent in expected.items():
        require(im.fde(site) == im.exact_fde(parent), "parent extent")
        pos = im.offset(site)
        refs.append(dict(parent=im.fde(site), site=site, context=im.blob[pos-24:pos+12].hex()))
    for site, slot in [(0x2c5d14a, 0x64e7df8), (0x2c5d28b, 0x64e7e00)]:
        pos = im.offset(site)
        require(im.fde(site) == im.exact_fde(0x2c5d0f0) and im.blob[pos:pos+2] == b"\xff\x15"
                and site+6+struct.unpack_from("<i", im.blob, pos+2)[0] == slot, "registration site")
        refs.append(dict(parent=im.fde(site), site=site, slot=slot, context=im.blob[pos-24:pos+12].hex()))
    return refs


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--save", action="store_true")
    args = parser.parse_args()
    im = c.load_image(expected=c.TARGET)
    print("node115", c.TARGET)
    slots = {0x64e7df8: 0x3c08a60, 0x64e7e00: 0x3c07ba0, 0x64df4a0: 0x635de30,
             0x64df4c0: 0x1680cab, 0x64efa28: 0x5cad7b0}
    rel = im.relative()
    require(all(rel[k] == v for k, v in slots.items()), "relative relocations")
    refs = callers(im)
    with tempfile.TemporaryDirectory(dir=ROOT / "work") as tmp:
        d = Path(tmp)
        result = build(d/"a")
        require(result == build(d/"b"), "two builds")
        funcs, unwind, helpers = result
        alt = d/"probe"
        shutil.copytree(HERE/"probe", alt)
        shared = alt/"base/src/lib.rs"
        shared.write_text(shared.read_text(encoding="utf-8").replace("../../../../", str(HERE.parent)+"/"), encoding="utf-8")
        src = alt/"exch/src/lib.rs"
        src.write_text(src.read_text(encoding="utf-8").split("#[unsafe(no_mangle)]\npub fn drain")[0], encoding="utf-8")
        wrong, _ = event.build(d/"bad", alt, NAMES)
    print("two clean builds agree")
    rows = c.eh_frame_records(im.blob)[1]
    record = event.check(im, DROP, funcs, rows, FIELDS, expected_copies=6)
    record["source_offset"] = 0
    print("copies", [hex(addr) for addr in record["copies"]])
    row, = [r for r in rows if r["start"] == DROP]
    record["frames"] = event.frames(im, DROP, row, *unwind[DROP], sizes=(36, 22))
    _, body, edges = funcs[DROP]
    _, bad, bad_ops = wrong[DROP]
    print("without first set iterator consumer", len(bad))
    require(len(bad) == 105, "negative control")
    doc = dict(target_sha256=c.TARGET, records=[record], slots=slots, xrefs=refs,
               helpers=residuals(im, edges, helpers), negative=dict(source_hex=bad.hex(), operands=bad_ops))
    for name, raw in [("census.json", (json.dumps(doc, indent=2)+"\n").encode()), ("bodies.bin", body)]:
        if args.save:
            (HERE/name).write_bytes(raw)
        require((HERE/name).read_bytes() == raw, "archive " + name)


def build_delta(records, bodies_sha, census_sha):
    packet = HERE.relative_to(ROOT).as_posix()
    path, evidence = packet + "/bodies.bin", packet + "/census.json"
    row, = records
    window = dict(id=WINDOW_PREFIX + format(DROP, "x"), component="exchange", dependency="rust-core",
                  target="node115", start=DROP, end=row["end"], label="Question payload drop during registration",
                  source=dict(path=path, encoding="binary", offset=0, length=row["end"]-DROP,
                              body_sha256=row["source_body_sha256"]),
                  source_kind="Rust 1.95.0 drop_in_place for independently modeled question payload",
                  boundary_basis="Complete #115 FDE and STT_FUNC, apply via 0x2c5d28b and 0x3c07d17",
                  target_body_sha256=row["target_body_sha256"], evidence=evidence,
                  relocations=dict(path=evidence, pointer=["records", 0, "relocations"]))
    return dict(windows=[window], evidence_sha256={path: bodies_sha, evidence: census_sha})


if __name__ == "__main__":
    main()
