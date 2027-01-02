"""RE-001 #3929. Compare the 96- and 80-byte L1Map split instances."""
import csv
import json
from pathlib import Path
import runpy
import sys

import capstone

HERE = Path(__file__).resolve().parent.relative_to(Path.cwd())
ITEMS = Path("research/work-items")
prior = runpy.run_path(str(ITEMS/"RE-001-node115-fee-volume-writers/census.py"))
from byte_progress import compare
import unwind_compare_115 as unwind
from vaults_registry_i3925 import load, upsert_windows

sha, reader = prior["sha"], prior["reader"]
MD = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
CASES = {
    0x2dd0650: (6, 0x28ad910, 0x1cd2110, 0x1cd03e0, 0x24c4810, 0x23805e0, 0x2480960, 0x2df3600),
    0x2dd1180: (4, 0x28ac490, 0x1cd17c0, 0x1cd0030, 0x24c4620, 0x23766d0, 0x2484180, 0x2def990),
    0x2dd1680: (4, 0x28aced0, 0x1cd17c0, 0x1cd0030, 0x24c4620, 0x236f460, 0x2483f20, 0x2df1730),
}


def get(root, words):
    funcs = []
    for obj in sorted((root/f"row{words}/objects").glob("*.rcgu.o")):
        data = obj.read_bytes()
        for name, code, ops in reader.Object(data).functions():
            if "L1Map" in name and "9split_off" in name:
                funcs.append((name, code, ops, data))
    f, = funcs
    return f


def frame(obj, sym, target):
    oi = unwind.Object(obj)
    r, = [oi.frame(sc, off) for names, sc, off, _ in oi.functions() if sym in names]
    status = unwind.cause(r, target)
    if not (status in ("equal", "padding") and r["lsda"] == target["lsda"]):
        raise AssertionError()
    if not (unwind.cause(dict(r, range=r["range"]-1), target) == "range"):
        raise AssertionError()
    return dict(status=status, source_cfa=r["cfa"].hex(), target_cfa=target["cfa"].hex(),
                cie=r["cie"].hex(), lsda=r["lsda"].hex(), personality=r["personality"])


def inspect(t, root):
    image = unwind.Image(t.b, unwind.TARGET_NAMES)
    with (ITEMS/"RE-001-node115-fde-residual-ledger-s3/residual.tsv").open() as f:
        rows = {r[0]: r for r in csv.reader(f, delimiter="\t") if not r[-1]}
    sources = {n: get(root, n) for n in (6, 4)}
    blob = sources[6][1] + sources[4][1]
    records = []
    for a, (words, parent, split, calc, part, vec, drop, cleanup) in CASES.items():
        if not (t.fde[a] == a+1276 and rows[hex(a)][1:3] == [hex(a+1276), "1276"] and rows[hex(a)][3]):
            raise AssertionError()
        caller = {i.address: i for i in MD.disasm(t.read(parent, t.fde[parent]-parent), parent)}
        call = caller[parent+64]
        if not (call.mnemonic == "call" and call.op_str == hex(a)):
            raise AssertionError()
        if not (caller[parent+44].op_str == "rsi, 0x18"):
            raise AssertionError()
        raw = t.read(a, 1276)
        sym, code, ops, obj = sources[words]
        mask = prior["fields"](ops)
        stats = compare(code, raw, mask)
        if not (len(code) == len(raw) and stats["relocation_qualified"]):
            raise AssertionError()
        wrong = sources[10-words]
        if not (not compare(wrong[1], raw, prior["fields"](wrong[2]))["relocation_qualified"]):
            raise AssertionError()
        if not (not compare(code, t.read(0x3cecbf0, 1276), mask)["relocation_qualified"]):
            raise AssertionError()
        dests = [split, calc, part, 0x64df498, 0x64df480, vec, drop, vec, drop, 0x64df508,
                 0x64df508, 0x617363, 0x6451d08, 0x64df6b8, 0x642fb90, 0x64df830,
                 0x64df498, cleanup, 0x63f0a50, 0x64df4c0]
        bound, fields, placed = [], set(), bytearray(code)
        kinds = [4, 4, 4, 9, 9, 4, 4, 4, 4, 9, 9, 2, 2, 9, 2, 9, 9, 4, 4, 9]
        for (q, kind, add, callee), dest, expected in zip(ops, dests, kinds, strict=True):
            if not (kind == expected and add == -4 and code[q:q+4] == bytes(4)):
                raise AssertionError()
            if kind == 4:
                if not (code[q-1] == 0xe8 and (dest in t.fde or dest == 0x63f0a50)):
                    raise AssertionError()
            if not (t.dest(a, dict(offset=q, addend=add)) == dest):
                raise AssertionError()
            placed[q:q+4] = (dest-a-q+add).to_bytes(4, "little", signed=True)
            bound.append(dict(offset=q, symbol=callee, target=dest))
            fields.update(range(q, q+4))
        if not (placed == raw and t.b.count(raw) == 1):
            raise AssertionError()
        for j in range(1276):
            bad = bytearray(raw)
            bad[j] ^= 1
            if not (compare(code, bad, mask)["relocation_qualified"] == (j in fields)):
                raise AssertionError()
            if j in fields:
                q, = [op[0] for op in ops if op[0] <= j < op[0]+4]
                dest, = [r["target"] for r in bound if r["offset"] == q]
                if not (a+q+4+int.from_bytes(bad[q:q+4], "little", signed=True) != dest):
                    raise AssertionError()
        records.append(dict(start=a, end=t.fde[a], stride=48+8*words, parent=parent,
                            caller_end=t.fde[parent], site=call.address, call=call.bytes.hex(),
                            source_offset=0 if words == 6 else 1276, source_body_sha256=sha(code),
                            symbol=sym, target_body_sha256=sha(raw), target_hex=raw.hex(),
                            relocations=mask, bindings=bound, comparison=stats,
                            unwind=frame(obj, sym, image.frame(a))))
    if not ([b["offset"] for b, c in zip(records[1]["bindings"], records[2]["bindings"], strict=True)
            if b["target"] != c["target"]] == [523, 633, 798, 850, 1258]):
        raise AssertionError()
    return blob, dict(target_sha256=reader.SHA, records=records)


def register(doc, files):
    if not (HERE.parent == ITEMS):
        raise AssertionError()
    source, ev = map(str, files)
    pins = {str(p): sha(b) for p, b in files.items()}
    existing = load()["windows"]
    windows = []
    for i, r in enumerate(doc["records"]):
        a, end = r["start"], r["end"]
        key = f"node115-residual-tracker-splits-{a:x}"
        for w in existing:
            if w["target"] == "node115" and w["start"] < end and w["end"] > a:
                if not (w["id"] == key):
                    raise AssertionError()
        windows.append(dict(
            id=key, component="foundation", target="node115", start=a, end=end, evidence=ev,
            label=f"L1Map::split_off, {r['stride']}-byte rows ({a:#x})",
            boundary_basis="Complete FDE, decoded callers, STT_FUNC and checked unwind padding",
            source_kind="Rust 1.95.0 ThinLTO L1Map split, 16 probe units",
            source=dict(path=source, offset=r["source_offset"], length=end-a,
                        encoding="binary", body_sha256=r["source_body_sha256"]),
            target_body_sha256=r["target_body_sha256"],
            relocations=dict(path=ev, pointer=["records", i, "relocations"])))
    upsert_windows(windows, shard="research/byte-windows/fp-foundation.json", evidence=pins)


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
