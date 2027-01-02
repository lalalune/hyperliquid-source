"""RE-001 #3929. Reference Debug for a 40-byte hybrid map entry."""
import csv
import io
import json
from pathlib import Path
import runpy
import struct
import sys
import tempfile
from elftools.elf.elffile import ELFFile

P = Path(__file__).resolve().parent.relative_to(Path.cwd())
ITEMS = Path("research/work-items")
BASE = ITEMS/"RE-001-node115-residual-map-debug"
probe = runpy.run_path(str(BASE/"check.py"))
from vaults_registry_i3925 import load, upsert_windows
import unwind_compare_115 as unwind
import byte_progress as bp

VA = 0x3c4c600
DEST = [0x46eadb, 0x6482160, 0x6482180, 0x64e1ec0, 0x37cb5f0,
        0x46e84c, 0x46e84f, 0x6407830, 0x64df6b8]
NAME = "<&M<Key16, Value24> as core::fmt::Debug>::fmt"


def compile_case(out):
    out.mkdir()
    src = (BASE/"mapfmt.rs").read_text()
    src = src.replace("type Rounds =", "layout!(Key16: [u64;2], Value24: [u64;3]);\ntype Rounds =")
    src = src.replace("retain!(Ip,", "retain!(Key16, Value24, &M<Key16, Value24>),\n        retain!(Ip,")
    (out/"mapfmt.rs").write_text(src)
    build = probe["build"]
    build.__globals__.update(P=out, CASES=probe["CASES"]+[NAME])
    sym, body, refs = build(out)[NAME]
    frames = []
    for path in out.glob("mapfmt.mapfmt*.rcgu.o"):
        obj = unwind.Object(path.read_bytes())
        for names, section, offset, size in obj.functions():
            if sym in names:
                frames.append(obj.frame(section, offset))
    frame, = frames
    return sym, body, refs, frame, bp.digest(src.encode())


def inspect():
    data = Path("artifacts/node/115/hl-node").read_bytes()
    if not (bp.digest(data) == probe["SHA"]):
        raise AssertionError()
    elf = ELFFile(io.BytesIO(data))
    rel = probe["relatives"](elf)
    read = probe["read"]
    image = unwind.Image(data, unwind.TARGET_NAMES)
    with (ITEMS/"RE-001-node115-fde-residual-ledger-s3/residual.tsv").open() as src:
        row, = [r for r in csv.reader(src, delimiter="\t") if r[0] == hex(VA)]
        if not (row[1:4] == [hex(VA+519), "519", ""] and not row[-1]):
            raise AssertionError()
    with tempfile.TemporaryDirectory(dir="work") as tmp:
        result = compile_case(Path(tmp)/"a")
        if not (result == compile_case(Path(tmp)/"b")):
            raise AssertionError()
    sym, body, refs, frame, source_hash = result
    target = image.frame(VA)
    if not (target["range"] == 519 and target["lsda"] is None):
        raise AssertionError()
    status = unwind.cause(frame, target)
    if not (status in ("equal", "padding")):
        raise AssertionError()
    if not (unwind.cause(dict(frame, range=518), target) == "range"):
        raise AssertionError()
    xref = read(elf, 0x41ca197, 7)
    if not (xref[:3] == b"\x48\x8d\x05" and struct.unpack_from("<i", xref, 3)[0]+0x41ca19e == VA):
        raise AssertionError()
    if not (image.frame(0x41ca180)["range"] > 30):
        raise AssertionError()
    raw = read(elf, VA, 519)
    if not ([r["type"] for r in refs] == [2,2,2,9,4,2,2,2,9]):
        raise AssertionError()
    matches = probe["matches"]
    if not (matches(VA, body, raw, refs, DEST)):
        raise AssertionError()
    if not (not matches(VA, body, raw, refs, [DEST[0], DEST[2], DEST[1], *DEST[3:]])):
        raise AssertionError()
    if not ("Iter<Key16, Value24>" in refs[4]["demangled"]):
        raise AssertionError()
    if not ("DebugMap>::entry" in refs[3]["demangled"]):
        raise AssertionError()
    if not (image.frame(DEST[4])["range"] > 0):
        raise AssertionError()
    if not (rel[DEST[3]] == 0x167e3c0 and rel[DEST[8]] == 0x1680e80):
        raise AssertionError()
    for i, ty, method in [(1, "Key16", 0x38db300), (2, "Value24", 0x3d817b0)]:
        if not (refs[i]["method"] == f"<&{ty} as core::fmt::Debug>::fmt"):
            raise AssertionError()
        if not (struct.unpack("<QQQ", read(elf, DEST[i], 24)) == (0, 8, 8)):
            raise AssertionError()
        if not (rel[DEST[i]+24] == method and image.frame(method)["range"] > 0):
            raise AssertionError()
        refs[i]["node_method"] = method
    for i in (0,5,6):
        literal = refs[i]["literal"].encode()
        if not (read(elf, DEST[i], len(literal)) == literal):
            raise AssertionError()
    if not (refs[7]["location"] == probe["location"](elf, rel, DEST[7])):
        raise AssertionError()
    for i in range(519):
        bad = bytearray(raw)
        bad[i] ^= 1
        if not (not matches(VA, body, bad, refs, DEST)):
            raise AssertionError()
    for entry, dest in zip(refs, DEST, strict=True):
        entry["destination"] = dest
    record = dict(start=VA, end=VA+519, symbol=sym, source_offset=0, source_body_sha256=bp.digest(body),
                  target_body_sha256=bp.digest(raw), target_hex=raw.hex(), xref=xref.hex(), xref_va=0x41ca197,
                  relocations=refs, comparison=bp.compare(body, raw, refs), unwind=status, fde=target["fde"],
                  cfa=target["cfa"].hex(), object_cfa=frame["cfa"].hex(), cie=target["cie"].hex())
    return body, dict(target_sha256=probe["SHA"], records=[record], flags=probe["FLAGS"], rust_sha256=source_hash)


def register(doc, body, report):
    if not (P.parent == ITEMS):
        raise AssertionError()
    key = "node115-debug-map-ref-3c4c600"
    src, ev = str(P/"bodies.bin"), str(P/"comparison.json")
    r, = doc["records"]
    for w in load()["windows"]:
        if w["target"] == "node115" and w["start"] < VA+519 and w["end"] > VA:
            if not (w["id"] == key):
                raise AssertionError()
    window = dict(id=key, component="foundation", dependency="rust-core", target="node115",
                  start=VA, end=VA+519, evidence=ev, label=NAME+" (layout representatives)",
                  boundary_basis="Complete FDE, address load, STT_FUNC and unwind comparison",
                  source_kind="Rust 1.95.0 ThinLTO reference Debug",
                  source=dict(path=src, offset=0, length=519, encoding="binary", body_sha256=bp.digest(body)),
                  target_body_sha256=r["target_body_sha256"],
                  relocations=dict(path=ev, pointer=["records", 0, "relocations"]))
    upsert_windows([window], shard="research/byte-windows/dep-rust-core-02.json",
                   evidence={src: bp.digest(body), ev: bp.digest(report)})


if __name__ == "__main__":
    if not (__debug__ and sys.argv[1:] in ([], ["--write"], ["--register"])):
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
    print("Both builds agree. Byte mutations, swapped tables and shortened frame rejected.")
    if "--register" in sys.argv:
        register(doc, body, report)
