"""RE-001 #3929, check the cleanup guard of LinkedList<Vec<Entry>> at 0x2df1660."""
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

VA = 0x2df1660
PARENT = 0x2e4bdc0
NAME = "core::ptr::drop_in_place of LinkedList<Vec<Entry>> DropGuard, 80-byte entries"
DEST = [0x64df4a0, 0x2315b70, 0x64df4a0, 0x64df4a0, 0x63f0a50]


def resolve(code, va, field):
    pos = field["offset"]
    assert field["addend"] == -4
    return va + pos + 4 + struct.unpack_from("<i", code, pos)[0]


def extract(directory, image):
    root = Path(directory)
    p, = root.glob("batch.batch.*.rcgu.o")
    obj = unwind.Object(p.read_bytes())
    funcs = h.functions([p], "10LinkedList")
    f, = [x for x in funcs if "9DropGuard" in x.name and "5EntryE" in x.name]
    wider, = [x for x in funcs if "9DropGuard" in x.name and "5EntryyE" in x.name]
    owner, = [x for x in funcs if "9DropGuard" not in x.name and "5EntryE" in x.name]
    assert "13drop_in_place" in f.name and "3vec3Vec" in f.name
    assert len(wider.body) == 185
    assert len(owner.body) == 226 and image.frame(PARENT)["range"] == 227

    def symbol(fn, i):
        field = fn.fields[i]
        if field["symbol"]:
            return field["symbol"]
        names, = [names for names, idx, _, _ in obj.functions() if idx == field["section"]]
        name, = names
        return name

    assert symbol(owner, 4) == f.name
    assert symbol(owner, 1) == symbol(f, 1)
    assert "panic_in_cleanup" in symbol(owner, 6)
    vec, = [x for x in h.functions([p], "3vec") if x.name == symbol(f, 1)]
    assert "4Drop4drop" in vec.name
    assert len(vec.body) == 378 and image.frame(DEST[1])["range"] == 379
    assert owner.body[-5] == 0xe8
    raw = image.body(VA, 193)
    target = image.frame(VA)
    assert len(f.body) == target["range"] == 193
    refs = [dict(r, symbol=symbol(f, i)) for i,r in enumerate(f.relocations)]
    assert [x["kind"] for x in refs] == [9,4,9,9,4]
    assert all(refs[i]["symbol"] == "sdallocx" for i in (0,2,3))
    assert refs[4]["symbol"] == "_Unwind_Resume"
    for field, addr in zip(refs, DEST, strict=True):
        assert resolve(raw, VA, field) == addr
        field["destination"] = addr
    frame = obj.frame(f.index, 0)
    assert unwind.cause(frame, target) == "equal"
    assert unwind.cause(dict(frame, range=192), target) == "range"
    body, fields, primary = f.body, refs, f
    models = dict(guard=f.name, wider=wider.name, wider_length=len(wider.body),
                  parent=owner.name, parent_length=len(owner.body), parent_hex=owner.body.hex(),
                  parent_fields=[dict(r, symbol=symbol(owner,i)) for i,r in enumerate(owner.relocations)],
                  vec=vec.name, vec_length=len(vec.body), vec_hash=bp.digest(vec.body), vec_target_length=image.frame(DEST[1])["range"])

    def accepts(code):
        return (bp.compare(body, code, primary.relocations)["relocation_qualified"]
                and [resolve(code, VA, r) for r in fields] == DEST)
    assert accepts(raw)
    for i in range(193):
        bad = bytearray(raw)
        bad[i] ^= 1
        assert not accepts(bad)
    record = dict(start=VA, end=VA+193, source_offset=0, source_body_sha256=bp.digest(body),
                  target_body_sha256=bp.digest(raw), target_hex=raw.hex(), relocations=fields,
                  comparison=bp.compare(body, raw, primary.relocations), models=models, unwind="equal",
                  fde=target["fde"], cfa=target["cfa"].hex(), cie=target["cie"].hex(), lsda=target["lsda"].hex())
    return body, record, bp.digest((root/"main.rs").read_bytes())


def inspect():
    data = h.NODE.read_bytes()
    assert bp.digest(data) == h.SHA256
    image = unwind.Image(data, unwind.TARGET_NAMES)
    with (ITEMS/"RE-001-node115-fde-residual-ledger-s3/residual.tsv").open() as src:
        row, = [r for r in csv.reader(src, delimiter="\t") if r[0] == hex(VA)]
        assert row[1:4] == [hex(VA+193), "193", "0x2854ac"] and not row[-1]
    caller = 0x229b990
    packet = ITEMS/"RE-002-rayon-list-complete"
    model, = [r for r in json.loads((packet/"records.json").read_text())["records"]
              if r["start"] == caller and r.get("relocation_qualified")]
    off = model["source_offset"]
    src = (packet/"bodies.bin").read_bytes()[off:off+model["source_length"]]
    code = image.body(caller, image.frame(caller)["range"])
    assert model["stride"] == 80 and bp.digest(src) == model["source_body_sha256"]
    assert bp.compare(src, code, model["relocations"])["relocation_qualified"]
    call, = [r for r in model["relocations"] if r["destination"] == hex(PARENT)]
    assert "LinkedList" in call["symbol"] and resolve(code, caller, call) == PARENT
    assert call["offset"] == 226 and code[225] == 0xe8
    parent = image.body(PARENT, image.frame(PARENT)["range"])
    calls = {0x2e4be34:DEST[1], 0x2e4be90:VA, 0x2e4be98:DEST[-1]}
    for site, dest in calls.items():
        assert parent[site-PARENT] == 0xe8
        assert resolve(parent, PARENT, dict(offset=site-PARENT+1, addend=-4)) == dest
    assert parent[-6:-4] == b"\xff\x15"
    assert resolve(parent, PARENT, dict(offset=223, addend=-4)) == 0x64df4c0
    assert Path(sys.argv[1]).resolve() != Path(sys.argv[2]).resolve()
    body, record, sha = extract(sys.argv[1], image)
    assert (body, record, sha) == extract(sys.argv[2], image)
    return body, dict(target_sha256=h.SHA256, records=[record], rust_sha256=sha, caller=caller, calls=calls, parent_hex=parent.hex())


def register(doc, body, report):
    assert P.parent == ITEMS
    key = "node115-list-guard-2df1660"
    src, ev = str(P/"bodies.bin"), str(P/"comparison.json")
    r, = doc["records"]
    for w in load()["windows"]:
        if w["target"] == "node115" and w["start"] < VA+193 and w["end"] > VA:
            assert w["id"] == key
    window = dict(id=key, component="info-api", dependency="rust-core", target="node115",
                  start=VA, end=VA+193, evidence=ev, label=NAME+" (layout representatives)",
                  boundary_basis="Complete FDE, Rayon and list calls, STT_FUNC and unwind comparison",
                  source_kind="Rust 1.95.0 fat LTO guard drop",
                  source=dict(path=src, offset=0, length=193, encoding="binary", body_sha256=bp.digest(body)),
                  target_body_sha256=r["target_body_sha256"],
                  relocations=dict(path=ev, pointer=["records", 0, "relocations"]))
    upsert_windows([window], shard="research/byte-windows/dep-rust-core-02.json",
                   evidence={src: bp.digest(body), ev: bp.digest(report)})


if __name__ == "__main__":
    assert __debug__ and sys.argv[3:] in ([], ["--write"], ["--register"])
    body, doc = inspect()
    report = (json.dumps(doc, indent=1, sort_keys=True)+"\n").encode()
    for name, content in [("bodies.bin", body), ("comparison.json", report)]:
        if "--write" in sys.argv:
            (P/name).write_bytes(content)
        assert (P/name).read_bytes() == content
        print(name, bp.digest(content))
    print("Linux x86-64 #115", doc["target_sha256"])
    r = doc["records"][0]
    print(hex(VA), r["comparison"]["raw_equal_bytes"], "raw,", r["comparison"]["equal_non_relocation_bytes"],
          "stable, unwind", r["unwind"])
    print("Both builds agree. Byte mutations, 88-byte layout and shortened frame rejected.")
    if "--register" in sys.argv:
        register(doc, body, report)
