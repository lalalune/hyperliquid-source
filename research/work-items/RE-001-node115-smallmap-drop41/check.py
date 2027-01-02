"""RE-001 #3929, check the drop reached by SmallMap::deserialize at 0x2d5b830."""
import csv
import json
from pathlib import Path
import struct
import sys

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
    if not (field["addend"] == -4):
        raise AssertionError()
    return va + pos + 4 + struct.unpack_from("<i", code, pos)[0]


def extract(directory, image):
    root = Path(directory)
    funcs = {}
    for p in sorted((root/"target/release/deps").glob("smallmap_drops-*.smallmap_drops.*.rcgu.o")):
        if p.read_bytes()[:4] != b"\x7fELF":
            continue
        for f in h.functions([p], ""):
            if not (f.name not in funcs):
                raise AssertionError()
            funcs[f.name] = f, p
    raw = image.body(VA, 173)
    target = image.frame(VA)
    if not (target["range"] == 173):
        raise AssertionError()
    models = []
    for ty in ("Ahj14_Ahj15_", "Ahj15_Ahj14_", "Ahj14_Ahj16_"):
        (f, p), = [(f, p) for f, p in funcs.values() if "8SmallMap"+ty in f.name
                   and "6result6Result" in f.name and "serde_json5error5Error" in f.name]
        obj = unwind.Object(p.read_bytes())
        refs = [dict(r, symbol=x["symbol"]) for r, x in zip(f.relocations, f.fields, strict=True)]
        if not ([x["kind"] for x in refs] == [9,4,4,9,9,4]):
            raise AssertionError()
        names, = [names for names, section, _, _ in obj.functions() if section == f.fields[2]["section"]]
        refs[2]["symbol"], = names
        if not ("3std2io5error5Error" in refs[2]["symbol"]):
            raise AssertionError()
        if not (all(refs[i]["symbol"] == "sdallocx" for i in (0,3,4))):
            raise AssertionError()
        if not (refs[5]["symbol"] == "_Unwind_Resume"):
            raise AssertionError()
        if not ("8BTreeMap"+ty in refs[1]["symbol"]):
            raise AssertionError()
        helper, _ = funcs[refs[1]["symbol"]]
        tree = image.body(DEST[1], image.frame(DEST[1])["range"])
        if not (len(helper.body) == len(tree) == 845):
            raise AssertionError()
        hc = bp.compare(helper.body, tree, helper.relocations)
        same = multiset(helper.body) == multiset(tree)
        models.append(dict(symbol=f.name, length=len(f.body), tree=helper.name, tree_sha256=bp.digest(helper.body),
                           tree_raw=hc["raw_equal_bytes"], tree_qualified=hc["relocation_qualified"],
                           tree_instruction_multiset=same))
        if ty == "Ahj14_Ahj16_":
            if not (len(f.body) == 169 and not same):
                raise AssertionError()
            continue
        if not (same):
            raise AssertionError()
        for field, addr in zip(refs, DEST, strict=True):
            if not (resolve(raw, VA, field) == addr):
                raise AssertionError()
            field["destination"] = addr
        frame = obj.frame(f.index, 0)
        if not (unwind.cause(frame, target) == "equal"):
            raise AssertionError()
        if not (unwind.cause(dict(frame, range=172), target) == "range"):
            raise AssertionError()
        if ty == "Ahj15_Ahj14_":
            if not (f.body == body and f.relocations == primary.relocations):
                raise AssertionError()
            continue
        primary, body, fields = f, f.body, refs
    def accepts(code):
        return (bp.compare(body, code, primary.relocations)["relocation_qualified"]
                and [resolve(code, VA, r) for r in fields] == DEST)
    if not (accepts(raw)):
        raise AssertionError()
    for i in range(173):
        bad = bytearray(raw)
        bad[i] ^= 1
        if not (not accepts(bad)):
            raise AssertionError()
    record = dict(start=VA, end=VA+173, source_offset=0, source_body_sha256=bp.digest(body),
                  target_body_sha256=bp.digest(raw), target_hex=raw.hex(), relocations=fields,
                  comparison=bp.compare(body, raw, primary.relocations), models=models, unwind="equal",
                  fde=target["fde"], cfa=target["cfa"].hex(), cie=target["cie"].hex(), lsda=target["lsda"].hex())
    return body, record, bp.digest((root/"src/main.rs").read_bytes())


def inspect():
    data = h.NODE.read_bytes()
    if not (bp.digest(data) == h.SHA256):
        raise AssertionError()
    image = unwind.Image(data, unwind.TARGET_NAMES)
    with (ITEMS/"RE-001-node115-fde-residual-ledger-s3/residual.tsv").open() as src:
        row, = [r for r in csv.reader(src, delimiter="\t") if r[0] == hex(VA)]
        if not (row[1:4] == [hex(VA+173), "173", "0x284254"] and not row[-1]):
            raise AssertionError()
    caller = 0x2d5b830
    code = image.body(caller, image.frame(caller)["range"])
    model = json.loads((ITEMS/"RE-001-node115-foundation-small-map-json-wave4/records.json").read_text())["models"][14]
    if not (bp.compare(bytes.fromhex(model["body"]), code, model["fields"])["relocation_qualified"]):
        raise AssertionError()
    calls = [f for f in model["fields"] if f.get("role") == "drop Result<SmallMap>"]
    if not ([caller+r["offset"]-1 for r in calls] == list(range(0x2d5beb8,0x2d5bee6,15))):
        raise AssertionError()
    if not (all(code[r["offset"]-1] == 0xe8 and resolve(code, caller, r) == VA for r in calls)):
        raise AssertionError()
    canon = image.body(0x2de44b0, image.frame(0x2de44b0)["range"])
    if not ([resolve(canon, 0x2de44b0, dict(offset=i,addend=-4)) for i in (65,115,138,157,165)] == DEST[:1]+DEST[2:]):
        raise AssertionError()
    if not (Path(sys.argv[1]).resolve() != Path(sys.argv[2]).resolve()):
        raise AssertionError()
    body, record, sha = extract(sys.argv[1], image)
    if not ((body, record, sha) == extract(sys.argv[2], image)):
        raise AssertionError()
    return body, dict(target_sha256=h.SHA256, records=[record], rust_sha256=sha, caller=caller, calls=calls)
def register(doc, body, report):
    if not (P.parent == ITEMS):
        raise AssertionError()
    key = "node115-smallmap-drop41-2de5620"
    src, ev = str(P/"bodies.bin"), str(P/"comparison.json")
    r, = doc["records"]
    for w in load()["windows"]:
        if w["target"] == "node115" and w["start"] < VA+173 and w["end"] > VA:
            if not (w["id"] == key):
                raise AssertionError()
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
    if not (__debug__ and sys.argv[3:] in ([], ["--write"], ["--register"])):
        raise AssertionError()
    body, doc = inspect()
    report = (json.dumps(doc, indent=1)+"\n").encode()
    for name, content in [("bodies.bin", body), ("comparison.json", report)]:
        if "--write" in sys.argv:
            (P/name).write_bytes(content)
        if not ((P/name).read_bytes() == content):
            raise AssertionError()
        print(name, bp.digest(content))
    print("Linux x86-64 #115", doc["target_sha256"])
    r = doc["records"][0]
    print(hex(VA), r["comparison"]["raw_equal_bytes"], "raw,", r["comparison"]["equal_non_relocation_bytes"],
          "stable, unwind", r["unwind"])
    print("Both builds agree. Byte mutations, 42-byte layout and shortened frame rejected.")
    if "--register" in sys.argv:
        register(doc, body, report)
