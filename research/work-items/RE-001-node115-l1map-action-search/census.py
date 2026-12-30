"""RE-001 #3906. Adapted from RE-010-i3919-exchange-vote-search. MIT."""
import importlib.util
import json
import struct
import subprocess
import sys
import tempfile
from pathlib import Path

import capstone

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
COMMON = HERE.parent/"RE-010-i3919-exchange-scan-map/census.py"
spec = importlib.util.spec_from_file_location("scan_comparison", COMMON)
c = importlib.util.module_from_spec(spec)
spec.loader.exec_module(c)
require = c.require
WINDOW_PREFIX = "node115-foundation-action-search-"
SEARCH, CMP = 0x4555d80, 0x452b0a0
c.FIELDS[SEARCH] = [(off, 4, "7compare17", CMP) for off in (67, 202, 238, 347, 384)]


def compile_search(d, text):
    src = d/"search.rs"
    out = d/"search.o"
    src.write_text(text)
    subprocess.run(["rustc", "+1.95.0", "--edition=2024", "--crate-type=lib", "--emit=obj",
                    "-Copt-level=3", "-Ccodegen-units=1", "-Coverflow-checks=yes",
                    src.name, "-o", out.name], cwd=d, check=True)
    with out.open("rb") as f:
        elf = c.ELFFile(f)
        tab = elf.get_section_by_name(".symtab")
        sym, = tab.get_symbol_by_name("search")
        require(sym["st_info"]["type"] == "STT_FUNC", "search symbol")
        func = c.read_symbol(elf, tab, sym)
        callee, = {op[3] for op in func[2]}
        comp, = tab.get_symbol_by_name(callee)
        sec = elf.get_section(comp["st_shndx"])
        require(comp["st_size"] == sec.data_size and not comp["st_value"], "comparator extent")
        require(sec.data_size != 2603, "unexpected comparator extent")
        print("open comparator", sec.data_size, c.digest(sec.data()), "target", 2603, flush=True)
        return func


def links(im, rows):
    def raw(a, n):
        p = im.offset(a)
        return im.blob[p:p+n]

    base, text = im.text_bytes()
    calls = []
    for op in (b"\xe8", b"\xe9"):
        p = text.find(op)
        while 0 <= p <= len(text)-5:
            if base+p+5+struct.unpack_from("<i", text, p+1)[0] == SEARCH:
                parent, = [a for a, r in rows.items() if a <= base+p < r["end"]]
                calls.append((hex(base+p), op.hex(), hex(parent), hex(rows[parent]["end"])))
            p = text.find(op, p+1)
    require([(site, kind) for site, kind, *_ in calls] == [("0x3cc87e5", "e8")], "search caller")
    decoder = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    regions = {}
    for start, length, edges in [
        (0x3691520, 0xb94, {0x3691900: 0x3cc87b0}),
        (0x3cc87b0, 826, {0x3cc87e5: SEARCH, 0x3cc8947: 0x35bfc20, 0x3cc8973: 0x35bfc20}),
        (SEARCH, 433, {SEARCH+off-1: CMP for off, *_ in c.FIELDS[SEARCH]}),
        (CMP, 2603, {}), (0x35bfc20, 3072, {}),
    ]:
        require(rows[start]["end"] == start+length, "FDE "+hex(start))
        body = raw(start, length)
        ins = {i.address: i for i in decoder.disasm(body, start)}
        require(sum(i.size for i in ins.values()) == length, "decode")
        for site, target in edges.items():
            op = ins[site]
            require(op.bytes[0] == 232 and op.op_str == hex(target), "wrong callee")
            print(hex(start), hex(site), op.bytes.hex(), hex(target), flush=True)
            regions[hex(site)] = op.bytes.hex()
    def pin(a, expected):
        data = bytes.fromhex(expected)
        require(raw(a, len(data)) == data, "layout or order at "+hex(a))
        regions[hex(a)] = expected
        print(hex(a), expected, flush=True)

    pin(0x36918d9, "488d9c24d0000000bab00000004889df4c89ceff1516dce402488dbc24580300004c89e64889da")
    pin(0x3691905, "498d4515483984245803000075254c8ba424600300004d85e40f8419020000488b84247003000048c1e0074901c4")
    pin(0x3691b3d, "488b8c2468030000488b842470030000483b41180f837704000048034110488b1131f64839d0480f43f2488b49084829f04869c0300100004c8d24014981c4b0000000")
    pin(0x3cc87c1, "4989d64989f74889fb49bd000000000000008031c0483b060f80370100004c89ff4c89f6")
    pin(0x3cc8924, "bab00000004c89f6ff15d66b81024d8b67084d85e4745b498b6f10488d7424304c89e7")
    pin(0x35bfc3b, "4c8db7800500000fb7871a0d000048898424f80000004869c0b0000000")
    pin(CMP+0x11, "488b1648b9f3ffffffffffff7f4c8d0c0a488d41194839c241ba050000004d0f46ca4c8b074d8d1c084939c04d0f46da4d39d9410f9cc20f9fc0755e488d0570862afc4e630c884901c141ffe1")
    pin(CMP+0x5e, "488b46104989f6488b4e18488b77104889fb488b57184989cf4929d7480f42d14889c7ff15294afb01489885c04c0f45f84d85ff0f98c10f9fc00f8530090000410fb646202a4320e9250900004428d0e91d090000")
    pin(0x452ba6e, "28c84881c4a8000000")
    jt = CMP+0x54+struct.unpack("<i", raw(CMP+0x50, 4))[0]
    targets = [jt+d for d in struct.unpack("<7i", raw(jt, 28))]
    require(jt == 0x7d3764 and targets[3:5] == [CMP+0x5e]*2, "shared equal-rank path")
    require(CMP+0x87+struct.unpack("<i", raw(CMP+0x83, 4))[0] == 0x64dfb50, "memcmp slot")
    with (ROOT/"artifacts/node/115/hl-node").open("rb") as f:
        elf = c.ELFFile(f)
        syms = elf.get_section_by_name(".dynsym")
        slots = {r["r_offset"]: syms.get_symbol(r["r_info_sym"]).name
                 for r in elf.get_section_by_name(".rela.dyn").iter_relocations()
                 if r["r_info_type"] == 6 and r["r_offset"] in (0x64df508, 0x64dfb50)}
        require(slots == {0x64df508: "memcpy", 0x64dfb50: "memcmp"}, "dynamic symbols")
    require(0x36918f2+struct.unpack("<i", raw(0x36918ee, 4))[0] == 0x64df508, "caller memcpy")
    require(0x3cc8932+struct.unpack("<i", raw(0x3cc892e, 4))[0] == 0x64df508, "entry memcpy")
    return dict(calls=calls, regions=regions, table=hex(jt), targets=list(map(hex, targets)),
                comparator=rows[CMP], slots=slots)


def build_delta(records, bodies_sha, census_sha):
    path = HERE.relative_to(ROOT).as_posix()
    evidence, body = path+"/census.json", path+"/bodies.bin"
    row, = records
    require((row["start"], row["end"]) == (SEARCH, SEARCH+433), "range")
    window = dict(id=WINDOW_PREFIX+"4555d80", target="node115", component="foundation",
                  dependency="rust-alloc", label="L1Map deque search, 176-byte key and 128-byte value (layout model)",
                  start=SEARCH, end=SEARCH+433, target_body_sha256=row["target_body_sha256"],
                  source_kind="Rust 1.95.0 alloc VecDeque::binary_search_by",
                  source=dict(path=body, offset=0, length=433, encoding="binary",
                              body_sha256=row["source_body_sha256"]),
                  boundary_basis="Exact #115 FDE, entry xrefs, complete STT_FUNC and placed unwind",
                  evidence=evidence, relocations=dict(path=evidence, pointer=["records", 0, "relocations"]))
    return dict(windows=[window], evidence_sha256={body: bodies_sha, evidence: census_sha})


def main():
    im = c.load_image(expected=c.TARGET)
    print("RE-001 #3906 node115", c.TARGET, "capstone", capstone.__version__, flush=True)
    subprocess.run(["rustc", "+1.95.0", "-Vv"], check=True)
    for path in (HERE/"search.rs", COMMON):
        print(path.relative_to(ROOT), c.digest(path.read_bytes()), flush=True)
    rows = {r["start"]: r for r in c.eh_frame_records(im.blob)[1]}
    refs = links(im, rows)
    text = (HERE/"search.rs").read_text()
    with tempfile.TemporaryDirectory(dir=ROOT/"work") as tmp:
        d = Path(tmp)
        (d/"first").mkdir()
        func = compile_search(d/"first", text)
        require(func == compile_search(d, text), "rebuild")
        record = c.check(im, rows, SEARCH, func)
        record["source_offset"] = 0
        prefix = text.split("#[cfg(test)]")[0]
        shifted = prefix.replace("[u8; 143]", "[u8; 207]").replace("[u64; 16]", "[u64; 8]")
        require(compile_search(d, shifted)[1] == func[1], "equal stride, different key split")
        print("same-stride control: 240 + 64 emits identical unplaced search", flush=True)
        reverse = compile_search(d, text.replace("compare(key, k)", "compare(k, key)"))
        wide = compile_search(d, text.replace("pub [u64; 16]", "pub [u64; 17]"))
    mask = {i for off, *_ in func[2] for i in range(off, off+4)}
    matches = []
    for a, r in rows.items():
        if r["end"]-a != len(func[1]):
            continue
        p = im.offset(a)
        if all(i in mask or im.blob[p+i] == x for i, x in enumerate(func[1])):
            matches.append(hex(a))
    print("equal outside fields", matches, flush=True)
    require(matches == ["0x24c7fa0", "0x4555d80", "0x57fa7e0"], "copies")
    alternatives = []
    for a, dest in [(0x24c7fa0, 0x24a8b30), (0x57fa7e0, 0x57d5580)]:
        p = im.offset(a)
        refs_alt = [a+off+4+struct.unpack_from("<i", im.blob, p+off)[0] for off, *_ in func[2]]
        require(im.blob[p:p+433] != bytes.fromhex(record["target_hex"]), "different placed bytes")
        require(refs_alt == [dest]*5 and dest in rows and dest != CMP, "different comparator")
        print("uncounted", hex(a), "five calls to", hex(dest), flush=True)
        alternatives.append(dict(row=rows[a], comparator=rows[dest], destinations=refs_alt))
    controls = {}
    for name, alt in [("reverse", reverse), ("wide", wide)]:
        changed = [i for i, (x, y) in enumerate(zip(func[1], alt[1])) if x != y]
        print(name, len(alt[1]), len(changed), changed[:20], flush=True)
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
