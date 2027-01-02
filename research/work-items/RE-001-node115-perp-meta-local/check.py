"""RE-001 #3929. MessagePack PerpMeta placement under the meta key."""
import csv
import json
from pathlib import Path
import struct
import sys

import capstone

HERE = Path(__file__).resolve().parent.relative_to(Path.cwd())
ITEMS = Path("research/work-items")
sys.path.insert(0, str(ITEMS/"RE-009-node115-abci-config-readers"))
import harness as h
import unwind_compare_115 as unwind
from vaults_registry_i3925 import load, upsert_windows

A = 0x3c408d0
SIZE = 1047
PARENT = 0x4481380


def inspect(node, image, root):
    files = sorted((root/"target/release/deps").glob("perp_asset_bin-*.perp_asset-*.rcgu.o"))
    functions = [f for f in h.functions(files, "8PerpMeta") if len(f.body) == SIZE and "9serialize" in f.name]
    fn, = [f for f in functions if "StructMapConfig" in f.name]
    other, = [f for f in functions if "StructMapConfig" not in f.name]
    if not (other.body == fn.body and "collect_seq" in fn.fields[4]["symbol"]):
        raise AssertionError()
    if not ("PerpAssetInfo" in fn.fields[0]["symbol"]):
        raise AssertionError()
    if not ([r["start"] for r in h.census(node, fn)] == [A]):
        raise AssertionError()
    with (ITEMS/"RE-001-node115-fde-residual-ledger-s3/residual.tsv").open() as src:
        row, = [r for r in csv.reader(src, delimiter="\t") if r[0] == hex(A)]
        if not (row[1:4] == [hex(A+SIZE), str(SIZE), ""] and not row[-1]):
            raise AssertionError()
    target = image.frame(A)
    if not (target["range"] == SIZE and target["lsda"] is None):
        raise AssertionError()
    frames = []
    for path in files:
        obj = unwind.Object(path.read_bytes())
        for names, section, offset, size in obj.functions():
            if fn.name in names:
                frames.append(obj.frame(section, offset))
    frame, = frames
    if not (unwind.cause(frame, target) == "equal"):
        raise AssertionError()
    if not (unwind.cause(dict(frame, range=SIZE-1), target) == "range"):
        raise AssertionError()
    cs = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    edges = []
    for start, site, dst in [(PARENT, 0x448143f, A), (0x414d3e0, 0x414d4a4, 0x44a5a70),
                             (0x4173730, 0x41737d8, 0x3d50540), (0x4173730, 0x41738ab, 0x41c4830)]:
        code = node.read(start, image.frame(start)["range"])
        ops = {i.address:i for i in cs.disasm(code, start)}
        if not (ops[site].mnemonic == "call" and ops[site].op_str == hex(dst)):
            raise AssertionError()
        edges.append(dict(parent=start, site=site, destination=dst, call=ops[site].bytes.hex()))
    if not (node.read(0x4481427, 7) == bytes.fromhex("c70431")+b"meta"):
        raise AssertionError()
    if not (node.read(0x4173909, 4) == bytes.fromhex("488d4848")):
        raise AssertionError()
    if not (node.read(0x7bbef3, 26) == b"marginTableIdToMarginTable"):
        raise AssertionError()
    if not (node.read(0x7bbf0d, 15) == b"collateralToken"):
        raise AssertionError()
    if not (node.read(0x7bbf1c, 19) == b"collateralTokenName"):
        raise AssertionError()
    raw = node.read(A, SIZE)
    record = h.match(node, A, fn)
    if not (record["consistent"] and record["comparison"]["equal_non_relocation_bytes"] == 975):
        raise AssertionError()
    dests = [0x414d3e0, 0x3d51450, 0x7bbef3, 0x7bbef3, 0x4173730, 0x7bbf0d, 0x41c6610,
             0x3d51450, 0x7bbf1c, 0x41c6610, 0x41c6610] + [0x43bd910]*7
    placed = bytearray(fn.body)
    for field, binding, dest in zip(fn.fields, record["bindings"], dests, strict=True):
        pos = field["offset"]
        add = field["addend"]
        if not (field["kind"] in (2, 4) and add == (6 if pos == 334 else -4)):
            raise AssertionError()
        if not (dest+add+4 == int(binding["node"], 16)):
            raise AssertionError()
        if field["kind"] == 4:
            if not (image.frame(dest)["range"] > 0):
                raise AssertionError()
        else:
            if not (binding["literal"]):
                raise AssertionError()
        struct.pack_into("<i", placed, pos, dest+add-A-pos)
    if not (placed == raw):
        raise AssertionError()
    for i in range(SIZE):
        bad = bytearray(raw)
        bad[i] ^= 1
        if not (bad != placed):
            raise AssertionError()
    prior = (ITEMS/"RE-004-node115-perp-asset-writers/bodies.bin").read_bytes()[:SIZE]
    if not (h.sha(prior) == "b85d127b8f020bcde901fd798c4ce8e97cf85ae00b41829643eb50a58706df6c"):
        raise AssertionError()
    diff = [i for i in range(SIZE) if fn.body[i] != prior[i]]
    if not (diff == [284, 285] and prior[284:286] == b"\x01\x75" and fn.body[284:286] == b"\x00\x74"):
        raise AssertionError()
    record.update(source_offset=0, target_hex=raw.hex(), other_config_symbol=other.name,
                  prior_differences=diff, edges=edges, caller_hex=node.read(0x448140f, 53).hex(),
                  fde=target["fde"], cie=frame["cie"].hex(), cfa=frame["cfa"].hex())
    return fn.body, dict(target_sha256=h.SHA256, records=[record])


def register(doc, body, report):
    if not (HERE.parent == ITEMS):
        raise AssertionError()
    key = "node115-perp-meta-local-3c408d0"
    src, ev = str(HERE/"bodies.bin"), str(HERE/"comparison.json")
    r, = doc["records"]
    for w in load()["windows"]:
        if w["target"] == "node115" and w["start"] < r["end"] and w["end"] > A:
            if not (w["id"] == key):
                raise AssertionError()
    window = dict(id=key, component="assets", target="node115",
                  start=A, end=r["end"], evidence=ev, label="PerpMeta MessagePack with margin table sequence",
                  boundary_basis="Complete FDE, meta caller, STT_FUNC and matching unwind",
                  source_kind="Rust 1.95.0 ThinLTO derived PerpMeta Serialize",
                  source=dict(path=src, offset=0, length=SIZE, encoding="binary", body_sha256=h.sha(body)),
                  target_body_sha256=r["target_body_sha256"],
                  relocations=dict(path=ev, pointer=["records", 0, "relocations"]))
    upsert_windows([window], shard="research/byte-windows/fp-assets.json",
                   evidence={src: h.sha(body), ev: h.sha(report)})


if __name__ == "__main__":
    if not (__debug__ and sys.argv[3:] in ([], ["--write"], ["--register"])):
        raise AssertionError()
    left, right = map(Path, sys.argv[1:3])
    if not (left.resolve() != right.resolve()):
        raise AssertionError()
    node = h.Node()
    image = unwind.Image(node.data, unwind.TARGET_NAMES)
    body, doc = inspect(node, image, left)
    if not ((body, doc) == inspect(node, image, right)):
        raise AssertionError()
    report = h.dump(doc)
    for name, content in [("bodies.bin", body), ("comparison.json", report)]:
        if sys.argv[3:] == ["--write"]:
            (HERE/name).write_bytes(content)
        if not ((HERE/name).read_bytes() == content):
            raise AssertionError()
        print(name, h.sha(content))
    print("Linux x86-64 #115", h.SHA256)
    print(hex(A), hex(A+SIZE), doc["records"][0]["comparison"])
    print("Two builds agree. Byte mutations, prior writer and shorter FDE rejected.")
    if sys.argv[3:] == ["--register"]:
        register(doc, body, report)
