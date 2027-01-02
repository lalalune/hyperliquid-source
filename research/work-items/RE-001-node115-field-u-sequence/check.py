"""RE-001 #3929. Two field-u L1Map placements with MessagePack sequence edges."""
import csv
import json
from pathlib import Path
import runpy
import sys

HERE = Path(__file__).resolve().parent.relative_to(Path.cwd())
ITEMS = Path("research/work-items")
base = runpy.run_path(str(ITEMS/"RE-001-node115-l1map-serialize-s208/compare.py"))
R = base["R"]
import unwind_compare_115 as unwind
from vaults_registry_i3925 import load, upsert_windows

ROWS = {
    0x2d57710: (0x23f9df0, 0x23fa0c0, 0x2267cb0, 0x2291e00),
    0x2d57e20: (0x23fa660, 0x23fa930, 0x21faaa0, 0x228ff80),
}


def call(ops, address, dest):
    op = ops[address]
    if not (op.mnemonic == "call" and op.op_str == hex(dest)):
        raise AssertionError()
    return dict(site=address, destination=dest, raw=op.bytes.hex())


def inspect(im, image, root):
    (path, name, body, fields), = base["extract"](root/"target")
    (rel, (kind, symbol)), = fields
    if not (kind == "symbol" and "Serializer$GT$11collect_seq" in symbol):
        raise AssertionError()
    if not (len(body) == 228 and rel == dict(offset=215, width=4, kind=4, addend=-4)):
        raise AssertionError()
    obj = unwind.Object(path.read_bytes())
    frame, = [obj.frame(s, o) for names, s, o, _ in obj.functions() if name in names]
    with (ITEMS/"RE-001-node115-fde-residual-ledger-s3/residual.tsv").open() as src:
        scope = {r[0]: r[1:] for r in csv.reader(src, delimiter="\t") if not r[-1]}
    records = []
    for start, (parent, site, dest, pair) in ROWS.items():
        if not (scope[hex(start)][:3] == [hex(start+228), "228", ""]):
            raise AssertionError()
        native = im.body(start)
        actual = image.frame(start)
        if not (actual["range"] == 228 and actual["lsda"] is None):
            raise AssertionError()
        status = unwind.cause(frame, actual)
        if not (status in ("equal", "padding")):
            raise AssertionError()
        if not (unwind.cause(dict(frame, range=227), actual) == "range"):
            raise AssertionError()
        if not (len(im.body(parent)) == 1013 and len(im.body(dest)) == 1451):
            raise AssertionError()
        ops = {i.address: i for i in base["instructions"](im, parent)}
        k = site-40
        if not (ops[k].mnemonic == "lea" and im.operand(k, 3) == 0x5ed2d8):
            raise AssertionError()
        if not (im.at(0x5ed2d8, 1) == b"u" and ops[k+7].op_str == "edx, 1"):
            raise AssertionError()
        if not (ops[site-14].op_str == "rsi, [rsp + 0x90]"):
            raise AssertionError()
        edges = [call(ops, site-25, 0x25e8750), call(ops, site, start)]
        local = {i.address: i for i in base["instructions"](im, start)}
        edges.append(call(local, start+214, dest))
        sub = {i.address: i for i in base["instructions"](im, dest)}
        for delta, target in [(0xa9, 0x25e7940), (0x203, 0x2386e50), (0x24e, pair)]:
            edges.append(call(sub, dest+delta, target))
        if not (sub[dest+0x1ce].op_str == "rax, [r13 + 0xd0]"):
            raise AssertionError()
        if not (sub[dest+0x1dd].op_str == "rbx, [r13 + 8]"):
            raise AssertionError()
        stats = base["masked_compare"](body, native, [rel])
        if not (stats["relocation_qualified"] and stats["equal_non_relocation_bytes"] == 224):
            raise AssertionError()
        placed = base["link"](start, body, [dict(rel, destination=dest)])
        if not (placed == native):
            raise AssertionError()
        for other in (dest+1, 0x22487c0):
            if not (base["link"](start, body, [dict(rel, destination=other)]) != native):
                raise AssertionError()
        for i in range(228):
            damaged = bytearray(native)
            damaged[i] ^= 1
            if not (base["masked_compare"](body, damaged, [rel])["relocation_qualified"] == (215 <= i < 219)):
                raise AssertionError()
            if not (placed != damaged):
                raise AssertionError()
        records.append(dict(source_offset=0, source_body_sha256=R.digest(body), start=start, end=start+228, target_body_sha256=R.digest(native),
                            target_hex=native.hex(), parent=parent, caller_hex=im.at(k,45).hex(),
                            collector_hex=im.at(dest+0x1ce, 19).hex(), edges=edges,
                            relocations=[rel], comparison=stats, unwind=status, fde=actual["fde"],
                            compiled_cfa=frame["cfa"].hex(), target_cfa=actual["cfa"].hex()))
    return body, dict(target_sha256=R.SHA, symbol=name, callee=symbol, records=records)


def register(doc, body, report):
    if not (HERE.parent == ITEMS):
        raise AssertionError()
    ev = str(HERE/"comparison.json")
    src = str(base["HERE"].relative_to(Path.cwd())/"unlinked.bin")
    windows = []
    existing = load()["windows"]
    for i, r in enumerate(doc["records"]):
        a = r["start"]
        key = f"node115-field-u-sequence-{a:x}"
        for w in existing:
            if w["target"] == "node115" and w["start"] < r["end"] and w["end"] > a:
                if not (w["id"] == key):
                    raise AssertionError()
        windows.append(dict(id=key, component="foundation", target="node115",
                            start=a, end=r["end"], evidence=ev,
                            label=f"L1Map field u, 208-byte pairs to collect_seq at {r['edges'][2]['destination']:#x} [same body as 0x2d56200]",
                            boundary_basis="Complete FDE, direct caller and post-ThinLTO STT_FUNC",
                            source_kind="Rust 1.95.0 ThinLTO L1Map::serialize",
                            source=dict(path=src, offset=0, length=228, encoding="binary",
                                        body_sha256=R.digest(body)),
                            target_body_sha256=r["target_body_sha256"],
                            relocations=dict(path=ev, pointer=["records", i, "relocations"])))
    upsert_windows(windows, shard="research/byte-windows/fp-foundation.json",
                   evidence={src: R.digest(body), ev: R.digest(report)})


if __name__ == "__main__":
    if not (__debug__ and sys.argv[3:] in ([], ["--write"], ["--register"])):
        raise AssertionError()
    data = R.NODE.read_bytes()
    if not (R.digest(data) == R.SHA):
        raise AssertionError()
    im, image = R.Image(data), unwind.Image(data, unwind.TARGET_NAMES)
    left, right = map(Path, sys.argv[1:3])
    if not (left.resolve() != right.resolve()):
        raise AssertionError()
    body, doc = inspect(im, image, left)
    if not ((body, doc) == inspect(im, image, right)):
        raise AssertionError()
    if not (body == (base["HERE"]/"unlinked.bin").read_bytes()):
        raise AssertionError()
    report = (json.dumps(doc, indent=2)+"\n").encode()
    if sys.argv[3:] == ["--write"]:
        (HERE/"comparison.json").write_bytes(report)
    if not ((HERE/"comparison.json").read_bytes() == report):
        raise AssertionError()
    print("Linux x86-64 #115", R.SHA)
    print("unlinked", R.digest(body), "comparison", R.digest(report))
    for r in doc["records"]:
        print(hex(r["start"]), hex(r["end"]), r["comparison"]["raw_equal_bytes"],
              "raw, 224/224 stable, unwind", r["unwind"])
    print("Two builds agree. All byte, shorter frame and redirected call controls rejected.")
    if sys.argv[3:] == ["--register"]:
        register(doc, body, report)
