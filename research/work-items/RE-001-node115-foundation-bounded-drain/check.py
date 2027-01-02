"""RE-001 #3906. Two bounded-channel dependency FDEs from the same build."""
import json
from pathlib import Path
import struct
import subprocess
import sys

HERE = Path(__file__).resolve().parent.relative_to(Path.cwd())
sys.path.insert(0, "research/work-items/RE-001-node115-foundation-header-index")
import verify as index

arc = index.arc
arc.OUT = Path("work/re001-bounded-drain")
RX, GUARD = 0x5aab270, 0x5a48320
CLOSE = ("Semaphore5close", 0x5ce56f0, None)
NOTIFY = ("NotifyGuard14notify_waiters", 0x64e01e8, 0x5ce57c0)
SLOW = ("9drop_slow", 0x64e4cb8, 0x5a8e7c0)
POP = ("12pop_for_drop", 0x58193b0, None)
ADD = ("18add_permits_locked", 0x5ce5310, None)
LOCK = ("RawMutex9lock_slow", 0x64e01f8, 0x5bb59d0)
UNLOCK = ("RawMutex11unlock_slow", 0x64e0f38, 0x5bb5650)
index.FIELDS[CLOSE[1]] = {134: LOCK, 154: UNLOCK, 175: arc.RESUME, 186: UNLOCK, 194: arc.PANIC}
ITEM = ("..Pending", 0x5a43180, None)
index.FIELDS[RX] = {
    49: CLOSE, 119: NOTIFY, 257: SLOW, 282: POP, 321: ADD, 354: LOCK, 372: POP,
    426: POP, 465: ADD, 498: LOCK, 514: LOCK, 534: ITEM, 542: arc.RESUME,
    555: ITEM, 570: ("..Guard$LT$$LP$", GUARD, None), 578: arc.RESUME, 584: arc.PANIC,
}
index.FIELDS[GUARD] = {
    35: POP, 77: SLOW, 106: POP, 145: ADD, 177: LOCK, 190: ITEM, 198: arc.RESUME,
}


def locate(img, tag):
    pc, = [p for p, (name, _) in img.functions.items() if "mpsc..chan..Rx" in name and tag in name]
    return pc


def helpers(src, target, seen):
    for tag, dest, ref in (CLOSE, NOTIFY, SLOW, POP, ADD, LOCK, ITEM, arc.PANIC):
        pc = src.slots[seen[dest]] if ref else seen[dest]
        va = ref or dest
        a, b = src.body(pc), target.body(va)
        print("helper", tag, hex(va), "source/target", len(a), len(b), arc.digest(a), arc.digest(b))
        if len(a) == len(b):
            fields = sorted(q-pc for q in src.fields if pc <= q < pc+len(a))
            mask = {i+j for i in fields for j in range(4)}
            diff = [i for i in range(len(a)) if a[i] != b[i] and i not in mask]
            print("fields", fields, "outside differences", len(diff), diff[:5])
            if va in (0x5a43180, 0x5a8e7c0):
                if not (not diff):
                    raise AssertionError()
                for i in fields:
                    kind, name, sym, add = src.fields[pc+i]
                    want, slot, addr = SLOW if va == 0x5a43180 else arc.FREE
                    if not (kind == 9 and add == -4 and want in name):
                        raise AssertionError()
                    if not (src.slots[arc.destination(a, pc, i)] == sym):
                        raise AssertionError()
                    if not (arc.destination(b, va, i) == slot and target.slots[slot] == addr):
                        raise AssertionError()


def plain_pop(plain, target):
    rx = locate(plain, "4drop17")
    body = plain.body(rx)
    if not (body[281] == 0xe8 and plain.fields[rx+282][0] == 4):
        raise AssertionError()
    pc = arc.destination(body, rx, 282)
    va = POP[1]
    a, b = plain.body(pc), target.body(va)
    if not ("3pop17" in plain.functions[pc][0] and len(a) == len(b) == 478):
        raise AssertionError()
    if not (index.metadata(plain, pc) == index.metadata(target, va)):
        raise AssertionError()
    fields = sorted(k-pc for k in plain.fields if pc <= k < pc+len(a))
    if not (fields == [126, 468, 474]):
        raise AssertionError()
    mask = {i+j for i in fields for j in range(4)}
    if not (all(a[i] == v for i, v in enumerate(b) if i not in mask)):
        raise AssertionError()
    print("plain pop control", hex(va), arc.digest(a), arc.digest(b),
          "raw", sum(x == y for x, y in zip(a, b)), "outside", len(a)-len(mask))
    for i in fields:
        kind, name, sym, add = plain.fields[pc+i]
        x, y = arc.destination(a, pc, i), arc.destination(b, va, i)
        if not (add == -4):
            raise AssertionError()
        print("control field", i, kind, add, name, hex(x), hex(y))
        if i == 468:
            if not (kind == 2 and x == sym and y == 0x64b0d50):
                raise AssertionError()
            for img, loc in ((plain, x), (target, y)):
                size, line, col = struct.unpack("<QII", img.read(loc+8, 16))
                if not ((line, col) == (416, 45)):
                    raise AssertionError()
                if not (img.read(img.slots[loc], size).endswith(b"/src/sync/mpsc/list.rs")):
                    raise AssertionError()
                print("list.rs", size, line, col)
        else:
            tag, slot, dest = arc.FREE if i == 126 else ("unwrap_failed", 0x64df830, 0x1680c10)
            if not (kind == 9 and tag in name and y == slot):
                raise AssertionError()
            if not (plain.slots[x] == sym and target.slots[y] == dest):
                raise AssertionError()


def main():
    if not __debug__ or sys.argv[1:] not in ([], ["--register"]):
        raise SystemExit("Use check.py [--register] with assertions enabled")
    target = arc.Image(arc.prior.target_data())
    if not (arc.digest(target.data) == arc.SHA):
        raise AssertionError()
    print("RE-001 #3906 node #115", arc.SHA, "pyelftools", arc.elftools.__version__)
    print(subprocess.check_output(["rustc", "+1.95.0", "-V"], text=True).strip())
    caller = 0x5a59630
    b = target.body(caller)
    for off in (0x43, 0xdf):
        if not (b[off] == 0xe8 and arc.destination(b, caller, off+1) == RX):
            raise AssertionError()
        print("direct", hex(caller+off), b[off-7:off+5].hex(), hex(RX))
    if not (target.body(RX)[0xf3:0xf6] == bytes.fromhex("ff5018")):
        raise AssertionError()
    subprocess.run(["bash", str(HERE / "build.sh")], check=True)
    for mode in ("plain", "first", "again"):
        diag = (arc.OUT / mode / "diagnostics.log").read_text().splitlines()
        print(mode, "import diagnostics", len(diag), sorted(set(diag))[:2])
    plain, src, again = map(arc.Build, ("plain", "first", "again"))
    if not (src.data == again.data):
        raise AssertionError()
    print("two identical linked images", arc.digest(src.data))
    sizes = [len(plain.body(locate(plain, tag))) for tag in ("4drop17", "..Guard$LT$$LP$")]
    print("unmodified drain lengths", sizes)
    if not (sizes == [638, 220]):
        raise AssertionError()
    seen = {RX: locate(src, "4drop17")}
    rows, records, bodies = [], [], bytearray()
    binary, ev = HERE / "bodies.bin", HERE / "windows.json"
    for va, end, dep, label in (
        (RX, 0x5aab4bc, "vendored-crates", "Tokio bounded Rx drop"),
        (GUARD, 0x5a483ea, "rust-core", "drop_in_place of bounded Rx drain guard"),
    ):
        if not (target.frames[va]["end"] == end):
            raise AssertionError()
        a, rec = index.scan(src, target, va, seen)
        if not (index.metadata(src, seen[va]) == index.metadata(target, va)):
            raise AssertionError()
        rows.append(dict(
            id=f"node115-foundation-bounded-drain-{va:x}",
            label=label + ", shared handle and Instant layout witness",
            component="foundation", dependency=dep, target="node115", start=va, end=end,
            target_body_sha256=rec["target_body_sha256"],
            source=dict(path=str(binary), encoding="binary", offset=len(bodies), body_sha256=arc.digest(a)),
            source_kind="rustc 1.95.0 ThinLTO with adapted Tokio 1.53.1 drain and message model",
            boundary_basis="Complete .text FDE with direct caller and equal CFI and LSDA",
            evidence=str(ev), relocations=dict(path=str(ev), pointer=["windows", len(rows), "relocations"])))
        records.append(rec)
        bodies.extend(a)
    if not (len(set(seen.values())) == len(seen)):
        raise AssertionError()
    print("existing semaphore close control")
    index.scan(src, target, CLOSE[1], seen)
    plain_pop(plain, target)
    helpers(src, target, seen)
    result = dict(target_sha256=arc.SHA, windows=records)
    files = {ev: (json.dumps(result, indent=2)+"\n").encode(), binary: bytes(bodies)}
    pins = {str(k): arc.digest(v) for k, v in files.items()}
    registry = arc.load()
    overlaps = [w for w in registry["windows"] if w["target"] == "node115"
                and any(w["start"] < r["end"] and w["end"] > r["start"] for r in rows)]
    if "--register" in sys.argv:
        if not (all(w in rows for w in overlaps)):
            raise AssertionError([w["id"] for w in overlaps])
        for path, data in files.items():
            path.write_bytes(data)
        arc.upsert_windows(rows, shard=arc.SHARD, evidence=pins)
    else:
        if not (len(overlaps) == 2 and all(r in overlaps for r in rows)):
            raise AssertionError()
        if not (all(path.read_bytes() == data for path, data in files.items())):
            raise AssertionError()
        if not (all(registry["evidence_sha256"][k] == v for k, v in pins.items())):
            raise AssertionError()
    print("two dependency FDEs", len(bodies), "raw", sum(r["raw_equal_bytes"] for r in records),
          "outside", sum(r["unmasked_equal_bytes"] for r in records))


if __name__ == "__main__":
    main()
