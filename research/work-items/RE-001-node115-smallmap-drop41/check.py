"""RE-001 #3929, check the drop reached by SmallMap::deserialize at 0x2d5b830."""
import csv
import json
from pathlib import Path
import struct
import sys


def _strict_all(iterable):
    """strict-all: like all(), but an empty iterable is False, not vacuously True."""
    items = list(iterable)
    return bool(items) and all(items)


P = Path(__file__).resolve().parent.relative_to(Path.cwd())
ITEMS = Path("research/work-items")
sys.path.insert(0, str(ITEMS/"RE-009-node115-abci-config-readers"))
import harness as h
import byte_progress as bp
import unwind_compare_115 as unwind
from vaults_registry_i3925 import load, upsert_windows

VA = 0x2de5620
NAME = "core::ptr::drop_in_place<Result<SmallMap<[u8;20],[u8;21]>,serde_json::Error>>"
DEST = [0x64df4a0, 0x2479680, 0x2df7230, 0x64df4a0, 0x64df4a0, 0x63f0a50]


# Same instruction normalization as RE-001-node115-foundation-smallmap-result-drops/build.py (MIT).
def multiset(code):
    """Instructions of a body as a multiset; rip-relative operands and branch targets masked, all immediates and
    displacements (node layout constants) kept. Equal multisets tolerate instruction scheduling order only."""
    from capstone import Cs, CS_ARCH_X86, CS_MODE_64
    md = Cs(CS_ARCH_X86, CS_MODE_64)
    return sorted((i.mnemonic, 'RIP' if 'rip' in i.op_str else 'REL' if i.mnemonic.startswith('j') or i.mnemonic == 'call' else i.op_str)
                  for i in md.disasm(code, 0))


def resolve(code, va, field):
    pos = field["offset"]
    assert field["addend"] == -4
    return va + pos + 4 + struct.unpack_from("<i", code, pos)[0]


def extract(directory, image):
    root = Path(directory)
    funcs = {}
    for p in sorted((root/"target/release/deps").glob("smallmap_drops-*.smallmap_drops.*.rcgu.o")):
        if p.read_bytes()[:4] != b"\x7fELF":
            continue
        for f in h.functions([p], ""):
            assert f.name not in funcs
            funcs[f.name] = f, p
    raw = image.body(VA, 173)
    target = image.frame(VA)
    assert target["range"] == 173
    models = []
    for ty in ("Ahj14_Ahj15_", "Ahj15_Ahj14_", "Ahj14_Ahj16_"):
        (f, p), = [(f, p) for f, p in funcs.values() if "8SmallMap"+ty in f.name
                   and "6result6Result" in f.name and "serde_json5error5Error" in f.name]
        obj = unwind.Object(p.read_bytes())
        refs = [dict(r, symbol=x["symbol"]) for r, x in zip(f.relocations, f.fields, strict=True)]
        assert [x["kind"] for x in refs] == [9,4,4,9,9,4]
        names, = [names for names, section, _, _ in obj.functions() if section == f.fields[2]["section"]]
        refs[2]["symbol"], = names
        assert "3std2io5error5Error" in refs[2]["symbol"]
        assert all(refs[i]["symbol"] == "sdallocx" for i in (0,3,4))
        assert refs[5]["symbol"] == "_Unwind_Resume"
        assert "8BTreeMap"+ty in refs[1]["symbol"]
        helper, _ = funcs[refs[1]["symbol"]]
        tree = image.body(DEST[1], image.frame(DEST[1])["range"])
        assert len(helper.body) == len(tree) == 845
        hc = bp.compare(helper.body, tree, helper.relocations)
        same = multiset(helper.body) == multiset(tree)
        models.append(dict(symbol=f.name, length=len(f.body), tree=helper.name, tree_sha256=bp.digest(helper.body),
                           tree_raw=hc["raw_equal_bytes"], tree_qualified=hc["relocation_qualified"],
                           tree_instruction_multiset=same))
        if ty == "Ahj14_Ahj16_":
            assert len(f.body) == 169 and not same
            continue
        assert same
        for field, addr in zip(refs, DEST, strict=True):
            assert resolve(raw, VA, field) == addr
            field["destination"] = addr
        frame = obj.frame(f.index, 0)
        assert unwind.cause(frame, target) == "equal"
        assert unwind.cause(dict(frame, range=172), target) == "range"
        if ty == "Ahj15_Ahj14_":
            assert f.body == body and f.relocations == primary.relocations
            continue
        primary, body, fields = f, f.body, refs
    def accepts(code):
        return (bp.compare(body, code, primary.relocations)["relocation_qualified"]
                and [resolve(code, VA, r) for r in fields] == DEST)
    assert accepts(raw)
    for i in range(173):
        bad = bytearray(raw)
        bad[i] ^= 1
        assert not accepts(bad)
    record = dict(start=VA, end=VA+173, source_offset=0, source_body_sha256=bp.digest(body),
                  target_body_sha256=bp.digest(raw), target_hex=raw.hex(), relocations=fields,
                  comparison=bp.compare(body, raw, primary.relocations), models=models, unwind="equal",
                  fde=target["fde"], cfa=target["cfa"].hex(), cie=target["cie"].hex(), lsda=target["lsda"].hex())
    return body, record, bp.digest((root/"src/main.rs").read_bytes())


def inspect():
    data = h.NODE.read_bytes()
    assert bp.digest(data) == h.SHA256
    image = unwind.Image(data, unwind.TARGET_NAMES)
    with (ITEMS/"RE-001-node115-fde-residual-ledger-s3/residual.tsv").open() as src:
        row, = [r for r in csv.reader(src, delimiter="\t") if r[0] == hex(VA)]
        assert row[1:4] == [hex(VA+173), "173", "0x284254"] and not row[-1]
    caller = 0x2d5b830
    code = image.body(caller, image.frame(caller)["range"])
    model = json.loads((ITEMS/"RE-001-node115-foundation-small-map-json-wave4/records.json").read_text())["models"][14]
    assert bp.compare(bytes.fromhex(model["body"]), code, model["fields"])["relocation_qualified"]
    calls = [f for f in model["fields"] if f.get("role") == "drop Result<SmallMap>"]
    assert [caller+r["offset"]-1 for r in calls] == list(range(0x2d5beb8,0x2d5bee6,15))
    assert _strict_all(code[r["offset"]-1] == 0xe8 and resolve(code, caller, r) == VA for r in calls)
    canon = image.body(0x2de44b0, image.frame(0x2de44b0)["range"])
    assert [resolve(canon, 0x2de44b0, dict(offset=i,addend=-4)) for i in (65,115,138,157,165)] == DEST[:1]+DEST[2:]
    assert Path(sys.argv[1]).resolve() != Path(sys.argv[2]).resolve()
    body, record, sha = extract(sys.argv[1], image)
    assert (body, record, sha) == extract(sys.argv[2], image)
    return body, dict(target_sha256=h.SHA256, records=[record], rust_sha256=sha, caller=caller, calls=calls)
def register(doc, body, report):
    assert P.parent == ITEMS
    key = "node115-smallmap-drop41-2de5620"
    src, ev = str(P/"bodies.bin"), str(P/"comparison.json")
    r, = doc["records"]
    for w in load()["windows"]:
        if w["target"] == "node115" and w["start"] < VA+173 and w["end"] > VA:
            assert w["id"] == key
    window = dict(id=key, component="foundation", dependency="rust-core", target="node115",
                  start=VA, end=VA+173, evidence=ev, label=NAME+" (layout representatives)",
                  boundary_basis="Complete FDE, four caller sites, STT_FUNC and unwind comparison",
                  source_kind="Rust 1.95.0 ThinLTO Result drop",
                  source=dict(path=src, offset=0, length=173, encoding="binary", body_sha256=bp.digest(body)),
                  target_body_sha256=r["target_body_sha256"],
                  relocations=dict(path=ev, pointer=["records", 0, "relocations"]))
    upsert_windows([window], shard="research/byte-windows/dep-rust-core-02.json",
                   evidence={src: bp.digest(body), ev: bp.digest(report)})


if __name__ == "__main__":
    assert __debug__ and sys.argv[3:] in ([], ["--write"], ["--register"])
    body, doc = inspect()
    report = (json.dumps(doc, indent=1)+"\n").encode()
    for name, content in [("bodies.bin", body), ("comparison.json", report)]:
        if "--write" in sys.argv:
            (P/name).write_bytes(content)
        assert (P/name).read_bytes() == content
        print(name, bp.digest(content))
    print("Linux x86-64 #115", doc["target_sha256"])
    r = doc["records"][0]
    print(hex(VA), r["comparison"]["raw_equal_bytes"], "raw,", r["comparison"]["equal_non_relocation_bytes"],
          "stable, unwind", r["unwind"])
    print("Both builds agree. Byte mutations, 42-byte layout and shortened frame rejected.")
    if "--register" in sys.argv:
        register(doc, body, report)
