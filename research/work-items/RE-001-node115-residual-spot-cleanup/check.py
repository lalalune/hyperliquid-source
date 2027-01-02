"""#3929. Spot payload drop glue. Two placements share all eight bindings."""
import csv
import json
from pathlib import Path
import runpy
import sys

HERE = Path(__file__).resolve().parent.relative_to(Path.cwd())
ITEMS = Path("research/work-items")
field = runpy.run_path(str(ITEMS/"RE-001-node115-residual-spot-fields/check.py"))
prior, reader, sha = field["prior"], field["reader"], field["sha"]
decode, body = field["decode"], field["body"]
from byte_progress import compare
import unwind_compare_115 as unwind
from vaults_registry_i3925 import load, upsert_windows

PRIMARY, TWIN = 0x2c89630, 0x2ddcbf0
ROWS = {PRIMARY: [(0x2bedf20, 0x2bee38d), (0x2bedf20, 0x2bee4b0)],
        TWIN: [(0x2d1d880, 0x2d1e7f7), (0x2d21c80, 0x2d22590)]}
DEALLOC, ENTRY, ITER = 0x64df4a0, 0x23023a0, 0x24432e0


def get(root):
    matches = []
    for obj in (root/"target/release/deps").glob("node_runtime*.rcgu.o"):
        data = obj.read_bytes()
        if data.startswith(b"\x7fELF"):
            for sym, code, ops in reader.Object(data).functions():
                if "S584" in sym and "drop_in_place" in sym:
                    matches.append((sym, code, ops, data))
    f, = matches
    return f


def inspect(t, root):
    image = unwind.Image(t.b, unwind.TARGET_NAMES)
    with (ITEMS/"RE-001-node115-fde-residual-ledger-s3/residual.tsv").open() as f:
        scope = {r[0]: r for r in csv.reader(f, delimiter="\t") if not r[-1]}
    sym, code, ops, obj = get(root)
    mask = prior["fields"](ops)
    control = compare(code, body(t, 0x2c85af0), mask)
    if not (control["non_relocation_difference_offsets"] == [59, 79]):
        raise AssertionError()
    records = []
    for a, calls in ROWS.items():
        raw = body(t, a)
        if not (scope[hex(a)][1:4] == [hex(a+584), "584", ""] and len(raw) == 584):
            raise AssertionError()
        callers = []
        for parent, site in calls:
            op = decode(t, parent)[site]
            if not (op.mnemonic == "call" and op.op_str == hex(a)):
                raise AssertionError()
            callers.append(dict(start=parent, end=t.fde[parent], site=site, call=op.bytes.hex()))
        stats = compare(code, raw, mask)
        if not (stats["relocation_qualified"] and stats["equal_non_relocation_bytes"] == 552):
            raise AssertionError()
        bound, fields, placed = [], set(), bytearray(code)
        dests = [ENTRY, DEALLOC, DEALLOC, DEALLOC, ITER, DEALLOC, ITER, DEALLOC]
        for (q, kind, add, callee), dest in zip(ops, dests, strict=True):
            if not (kind == (9 if dest == DEALLOC else 4) and add == -4 and code[q:q+4] == bytes(4)):
                raise AssertionError()
            if not ({ENTRY: "NoUnw648", ITER: "IntoIter", DEALLOC: "_rjem_sdallocx"}[dest] in callee):
                raise AssertionError()
            if not (t.dest(a, dict(offset=q, addend=add)) == dest):
                raise AssertionError()
            placed[q:q+4] = (dest-a-q+add).to_bytes(4, "little", signed=True)
            bound.append(dict(offset=q, symbol=callee, target=dest))
            fields.update(range(q, q+4))
        if not (placed == raw and t.b.count(raw) == 1):
            raise AssertionError()
        for j in range(584):
            bad = bytearray(raw)
            bad[j] ^= 1
            if not (compare(code, bad, mask)["relocation_qualified"] == (j in fields)):
                raise AssertionError()
            if j in fields:
                q, = [op[0] for op in ops if op[0] <= j < op[0]+4]
                dest, = [r["target"] for r in bound if r["offset"] == q]
                if not (a+q+4+int.from_bytes(bad[q:q+4], "little", signed=True) != dest):
                    raise AssertionError()
        records.append(dict(start=a, end=t.fde[a], callers=callers,
                            source_offset=0, source_body_sha256=sha(code), symbol=sym,
                            target_body_sha256=sha(raw), target_hex=raw.hex(), relocations=mask,
                            bindings=bound, comparison=stats,
                            frame=prior["frame"](obj, sym, image.frame(a))))
    if not (records[0]["bindings"] == records[1]["bindings"]):
        raise AssertionError()
    return code, dict(target_sha256=reader.SHA, records=records, control_632=control)


def register(doc, files):
    if not (HERE.parent == ITEMS):
        raise AssertionError()
    src, ev = map(str, files)
    existing = load()["windows"]
    windows = []
    for i, r in enumerate(doc["records"]):
        a = r["start"]
        key = f"node115-residual-spot-cleanup-{a:x}"
        for w in existing:
            if w["target"] == "node115" and w["start"] < r["end"] and w["end"] > a:
                if not (w["id"] == key):
                    raise AssertionError()
        label = "Spot payload drop_in_place with 648-byte entries"
        if a == TWIN:
            label += " [FDE twin of 0x2c89630, same eight bindings]"
        windows.append(dict(id=key, component="exchange", dependency="rust-core", target="node115",
                            start=a, end=r["end"], evidence=ev, label=label,
                            boundary_basis="Complete FDE, direct callers, STT_FUNC and matching unwind",
                            source_kind="Rust 1.95.0 ThinLTO compiler drop glue",
                            source=dict(path=src, offset=0, length=584, encoding="binary",
                                        body_sha256=r["source_body_sha256"]),
                            target_body_sha256=r["target_body_sha256"],
                            relocations=dict(path=ev, pointer=["records", i, "relocations"])))
    upsert_windows(windows, shard="research/byte-windows/dep-rust-core-02.json",
                   evidence={str(p): sha(b) for p, b in files.items()})


if __name__ == "__main__":
    if not (__debug__ and sys.argv[3:] in ([], ["--write"], ["--register"])):
        raise AssertionError()
    t = reader.Target()
    left, right = map(Path, sys.argv[1:3])
    if not (left.resolve() != right.resolve()):
        raise AssertionError()
    blob, doc = inspect(t, left)
    if not ((blob, doc) == inspect(t, right)):
        raise AssertionError()
    files = {HERE/"bodies.bin": blob, HERE/"comparison.json": (json.dumps(doc, indent=2)+"\n").encode()}
    for path, data in files.items():
        if sys.argv[3:]:
            path.write_bytes(data)
        if not (path.read_bytes() == data):
            raise AssertionError()
        print(sha(data), path.name)
    print("Linux x86-64 #115", reader.SHA)
    for r in doc["records"]:
        s = r["comparison"]
        print(hex(r["start"]), hex(r["end"]), s["raw_equal_bytes"], "raw,",
              s["equal_non_relocation_bytes"], "outside", len(r["bindings"]), "operands")
    print("Both builds agree. Stable mutations, call redirects, shorter frames rejected.")
    if sys.argv[3:] == ["--register"]:
        register(doc, files)
