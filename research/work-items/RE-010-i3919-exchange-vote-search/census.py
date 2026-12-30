"""RE-010 #3919. Static #115 vote deque search comparison. MIT."""
import importlib.util
import json
import struct
import subprocess
import sys
import tempfile
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
COMMON = HERE.parent/"RE-010-i3919-exchange-scan-map/census.py"
spec = importlib.util.spec_from_file_location("scan_comparison", COMMON)
c = importlib.util.module_from_spec(spec)
spec.loader.exec_module(c)
require = c.require
WINDOW_PREFIX = "node115-i3919-vote-search-"
SEARCH, CMP = 0x24c7fa0, 0x24a8b30
c.FIELDS[SEARCH] = [(off, 4, "7compare17", CMP) for off in (67, 202, 238, 347, 384)]


def compile_search(d, text):
    src = d/"search.rs"
    out = d/"search.o"
    src.write_text(text, encoding="utf-8")
    subprocess.run(["rustc", "+1.95.0", "--edition=2024", "--crate-type=lib", "--emit=obj",
                    "-Copt-level=3", "-Ccodegen-units=1", "-Coverflow-checks=yes",
                    src.name, "-o", out.name], cwd=d, check=True)
    with out.open("rb") as f:
        elf = c.ELFFile(f)
        tab = elf.get_section_by_name(".symtab")
        sym, = tab.get_symbol_by_name("search")
        require(sym["st_info"]["type"] == "STT_FUNC", "search symbol")
        return c.read_symbol(elf, tab, sym)


def links(im, rows):
    def raw(a, n):
        p = im.offset(a)
        return im.blob[p:p+n]

    base, text = im.text_bytes()
    calls = []
    for op in (b"\xe8", b"\xe9"):
        p = text.find(op)
        while 0 <= p < len(text)-4:
            if base+p+5+struct.unpack_from("<i", text, p+1)[0] == SEARCH:
                parent, = [a for a, r in rows.items() if a <= base+p < r["end"]]
                calls.append((hex(base+p), op.hex(), hex(parent), hex(rows[parent]["end"])))
            p = text.find(op, p+1)
    require([(site, kind) for site, kind, *_ in calls] == [(s, "e8") for s in
            ("0x28ac030", "0x28ac28d", "0x28b080d", "0x28b143d", "0x2dbb72d")], "search calls")
    print("direct candidates", calls)
    require(rows[0x28abef0]["end"] == 0x28ac489 and rows[CMP]["end"] == 0x24a99a0, "FDEs")
    regions = {}
    for start, size, key in [(0x28ac020, 91, 424), (0x28ac27d, 81, 152)]:
        b = raw(start, size)
        require(b[:16] == b"\x48\x8d\xbc\x24"+struct.pack("<I", key+240)
                + b"\x48\x8d\xb4\x24"+struct.pack("<I", key), "map and query")
        require(b[16] == 232 and start+21+struct.unpack_from("<i", b, 17)[0] == SEARCH
                and b.endswith(bytes.fromhex("4869ca300100004c8d24084981c4f0000000")), "result stride")
        regions[hex(start)] = b.hex()
    order = raw(CMP+8, 42)
    require(order.hex() == ("488b0e4883e914b84d000000480f42c8488b174883ea14480f42d04839d1"
                            "0f9cc20f9fc00f8580050000") and raw(0x24a90e2, 2) == b"\x28\xd0",
            "stored tag minus query tag")
    return dict(calls=calls, regions=regions, unequal_tag=order.hex(), comparator=rows[CMP])


def build_delta(records, bodies_sha, census_sha):
    path = HERE.relative_to(ROOT).as_posix()
    evidence, body = path+"/census.json", path+"/bodies.bin"
    row, = records
    require((row["start"], row["end"]) == (SEARCH, SEARCH+433), "range")
    window = dict(id=WINDOW_PREFIX+"24c7fa0", target="node115", component="exchange",
                  dependency="rust-alloc", label="Global vote deque binary search (0x24c7fa0)",
                  start=SEARCH, end=SEARCH+433, target_body_sha256=row["target_body_sha256"],
                  source_kind="Rust 1.95.0 alloc VecDeque::binary_search_by",
                  source=dict(path=body, offset=0, length=433, encoding="binary",
                              body_sha256=row["source_body_sha256"]),
                  boundary_basis="Exact #115 FDE, removal xrefs, complete STT_FUNC and placed unwind",
                  evidence=evidence, relocations=dict(path=evidence, pointer=["records", 0, "relocations"]))
    return dict(windows=[window], evidence_sha256={body: bodies_sha, evidence: census_sha})


def main():
    im = c.load_image(expected=c.TARGET)
    print("node115", c.TARGET)
    rows = {r["start"]: r for r in c.eh_frame_records(im.blob)[1]}
    refs = links(im, rows)
    text = (HERE/"search.rs").read_text(encoding="utf-8")
    with tempfile.TemporaryDirectory(dir=ROOT/"work") as tmp:
        d = Path(tmp)
        func = compile_search(d, text)
        require(func == compile_search(d, text), "rebuild")
        record = c.check(im, rows, SEARCH, func)
        record["source_offset"] = 0
        reverse = compile_search(d, text.replace("compare(key, k)", "compare(k, key)"))
        wide = compile_search(d, text.replace("pub struct Group(", "pub struct Group(pub u64, "))
    mask = {i for off, *_ in func[2] for i in range(off, off+4)}
    matches = []
    for a, r in rows.items():
        if r["end"]-a != len(func[1]):
            continue
        p = im.offset(a)
        if all(i in mask or im.blob[p+i] == x for i, x in enumerate(func[1])):
            matches.append(hex(a))
    print("equal outside fields", matches)
    require(matches == ["0x24c7fa0", "0x4555d80", "0x57fa7e0"], "copies")
    alternatives = []
    for a, dest in [(0x4555d80, 0x452b0a0), (0x57fa7e0, 0x57d5580)]:
        p = im.offset(a)
        refs_alt = [a+off+4+struct.unpack_from("<i", im.blob, p+off)[0] for off, *_ in func[2]]
        require(refs_alt == [dest]*5 and dest in rows and dest != CMP, "different comparator")
        print("uncounted", hex(a), "five calls to", hex(dest))
        alternatives.append(dict(row=rows[a], comparator=rows[dest], destinations=refs_alt))
    controls = {}
    for name, alt in [("reverse", reverse), ("wide", wide)]:
        changed = [i for i, (x, y) in enumerate(zip(func[1], alt[1])) if x != y]
        print(name, len(alt[1]), len(changed), changed[:20])
        require(len(alt[1]) == 433 and alt[2] == func[2] and not mask.intersection(changed), "same operands")
        require(len(changed) == 19 if name == "reverse" else changed == [135, 191, 224, 282, 335, 369],
                "control")
        controls[name] = dict(body=alt[1].hex(), operands=alt[2], changed=changed)
    doc = dict(target_sha256=c.TARGET, records=[record], links=refs, alternatives=alternatives, controls=controls)
    for path, data in [(HERE/"bodies.bin", func[1]), (HERE/"census.json", (json.dumps(doc, indent=2)+"\n").encode())]:
        if sys.argv[1:] == ["--save"]:
            path.write_bytes(data)
        require(path.read_bytes() == data, "archive "+path.name)


if __name__ == "__main__":
    main()
