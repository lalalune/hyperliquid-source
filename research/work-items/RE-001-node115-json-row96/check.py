"""RE-001 #3929, check the drop reached by SmallMap::deserialize at 0x2d69d40."""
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

VA = 0x2df3bf0
NAME = "core::ptr::drop_in_place<Result<L1Map<K,V>,serde_json::Error>>, 96-byte deque row"
DEST = [0x64df4a0, 0x24fc670, 0x24829f0, 0x2df7230, 0x64df4a0, 0x64df4a0, 0x63f0a50]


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
    raw = image.body(VA, 302)
    target = image.frame(VA)
    if not (target["range"] == 302):
        raise AssertionError()
    models = []
    samples = sorted((name, f, p) for name, (f,p) in funcs.items()
                     if "5L1Map" in name and "serde_json5error5Error" in name)
    if not (len(samples) == 4):
        raise AssertionError()
    for name, f, p in samples:
        if not ("13drop_in_place" in name and "6result6Result" in name):
            raise AssertionError()
        models.append(dict(symbol=name, length=len(f.body), sha256=bp.digest(f.body)))
        if "5L1MapAxj4_" in name:
            if not (len(f.body) == (294 if "3vec3Vec" in name else 198)):
                raise AssertionError()
            continue
        if not ("5L1MapAxj3_" in name and len(f.body) == 302):
            raise AssertionError()
        obj = unwind.Object(p.read_bytes())
        refs = [dict(r, symbol=x["symbol"]) for r, x in zip(f.relocations, f.fields, strict=True)]
        if not ([x["kind"] for x in refs] == [9,4,4,4,9,9,4]):
            raise AssertionError()
        names, = [names for names, section, _, _ in obj.functions() if section == f.fields[3]["section"]]
        refs[3]["symbol"], = names
        if not ("3std2io5error5Error" in refs[3]["symbol"]):
            raise AssertionError()
        if not (all(refs[i]["symbol"] == "sdallocx" for i in (0,4,5))):
            raise AssertionError()
        if not (refs[6]["symbol"] == "_Unwind_Resume"):
            raise AssertionError()
        if not ("8VecDeque" in refs[1]["symbol"] and "8IntoIter" in refs[2]["symbol"]):
            raise AssertionError()
        helpers = []
        for r, addr in zip(refs[1:3], DEST[1:3]):
            helper, _ = funcs[r["symbol"]]
            helpers.append(dict(symbol=helper.name, length=len(helper.body), target=addr,
                                target_length=image.frame(addr)["range"]))
        models[-1]["helpers"] = helpers
        for field, addr in zip(refs, DEST, strict=True):
            if not (resolve(raw, VA, field) == addr):
                raise AssertionError()
            field["destination"] = addr
        frame = obj.frame(f.index, 0)
        if not (unwind.cause(frame, target) == "equal"):
            raise AssertionError()
        if not (unwind.cause(dict(frame, range=301), target) == "range"):
            raise AssertionError()
        if "6string6String" in name:
            if not (f.body == body and f.relocations == primary.relocations):
                raise AssertionError()
            continue
        if not ("3vec3Vec" in name):
            raise AssertionError()
        primary, body, fields = f, f.body, refs

    def accepts(code):
        return (bp.compare(body, code, primary.relocations)["relocation_qualified"]
                and [resolve(code, VA, r) for r in fields] == DEST)
    if not (accepts(raw)):
        raise AssertionError()
    for i in range(302):
        bad = bytearray(raw)
        bad[i] ^= 1
        if not (not accepts(bad)):
            raise AssertionError()
    record = dict(start=VA, end=VA+302, source_offset=0, source_body_sha256=bp.digest(body),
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
        if not (row[1:4] == [hex(VA+302), "302", "0x2858dc"] and not row[-1]):
            raise AssertionError()
    caller = 0x2d69d40
    code = image.body(caller, image.frame(caller)["range"])
    model = json.loads((ITEMS/"RE-002-node115-elf-json-small-map/records.json").read_text())["models"][99]
    if not (bp.compare(bytes.fromhex(model["body"]), code, model["fields"])["relocation_qualified"]):
        raise AssertionError()
    calls = [f for f in model["fields"] if f.get("role") == "drop Result<SmallMap>"]
    if not ([caller+r["offset"]-1 for r in calls] == list(range(0x2d6a411,0x2d6a43f,15))):
        raise AssertionError()
    if not (all(code[r["offset"]-1] == 0xe8 and resolve(code, caller, r) == VA for r in calls)):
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
    key = "node115-json-row96-2df3bf0"
    src, ev = str(P/"bodies.bin"), str(P/"comparison.json")
    r, = doc["records"]
    for w in load()["windows"]:
        if w["target"] == "node115" and w["start"] < VA+302 and w["end"] > VA:
            if not (w["id"] == key):
                raise AssertionError()
    window = dict(id=key, component="foundation", dependency="rust-core", target="node115",
                  start=VA, end=VA+302, evidence=ev, label=NAME+" (layout representatives)",
                  boundary_basis="Complete FDE, four caller sites, STT_FUNC and unwind comparison",
                  source_kind="Rust 1.95.0 ThinLTO Result drop",
                  source=dict(path=src, offset=0, length=302, encoding="binary", body_sha256=bp.digest(body)),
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
    print("Both builds agree. Byte mutations, 104-byte layout and shortened frame rejected.")
    if "--register" in sys.argv:
        register(doc, body, report)
