"""Place the borrowed MessagePack f64 writer from a separate integer writer."""
import argparse
import json
from pathlib import Path
import struct
import sys

HERE = Path(__file__).resolve().parent
PACKETS = Path("research/work-items")
sys.path.insert(0, str(PACKETS / "RE-007-risk-settled-rmp"))
from check import cfi, elf, require

VA, SIZE = 0x4199450, 486
WITNESS = 0x3d51d10


def compile_result(out):
    found = []
    for path in sorted((out / "release/deps").glob("risk_settled_rmp-*.risk_settled_rmp.*.rcgu.o")):
        for name, (body, fields) in elf.functions(path.read_bytes()).items():
            if "13serialize_f64" in name and len(body) == SIZE:
                found.append((name, body, fields, cfi(path, {(0, SIZE)})[SIZE]))
    result, = found
    return result


def role(name):
    match, = [part for part in ("finish_grow", "do_reserve_and_handle") if part in name]
    return match


def predict(t):
    report = json.loads((PACKETS / "RE-002-node115-rmp-encode-link/linked-comparison.json").read_text())
    require(report["target_sha256"] == elf.TARGET_SHA256, "witness digest")
    rec, = [r for r in report["records"] if r["id"] == "node115-w20-rmp-serde-a-3d51d10"]
    require("write_u16" in rec["symbol"] and t.fde_extent(WITNESS) == rec["length"] == 397, "witness")
    code = t.read(WITNESS, rec["length"])
    require(elf.sha(code) == rec["sha256"], "witness code")
    dests = {}
    for f in rec["fields"]:
        off = f["offset"]
        require(f["kind"] == 4 and f["addend"] == -4 and code[off-1] == 0xe8, "witness RELA")
        dest = WITNESS + off + 4 + struct.unpack_from("<i", code, off)[0]
        require(dests.setdefault(role(f["name"]), dest) == dest == f["destination"], "binding")
        print("u16", hex(WITNESS + off - 1), role(f["name"]), hex(dest), t.fde_extent(dest))
    require(len(set(dests.values())) == 2, "distinct helpers")
    return dests


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("builds", nargs=2, type=Path)
    ap.add_argument("--write", action="store_true")
    args = ap.parse_args()
    t = elf.Target()
    print("node #115", elf.TARGET_SHA256)
    a, b = map(compile_result, args.builds)
    require(a == b, "rebuild")
    name, body, fields, rows = a
    require(t.fde_extent(VA) == len(body) == SIZE and rows and
            cfi(elf.TARGET, {(VA, SIZE)})[SIZE] == rows, "extent and CFI")
    for caller, offset in [(0x3c03250, 249), (0x3c04e50, 520)]:
        require(t.fde_extent(caller) >= offset+4, "caller")
        site = caller+offset-1
        require(t.read(site, 5) == b'\xe8' + struct.pack("<i", VA-site-5), "caller edge")
        print("caller", hex(site), hex(VA))
    dests = predict(t)
    linked = bytearray(body)
    controls = []
    require(len(fields) == 4, "RELA count")
    for f in fields:
        pos = f["offset"]
        require((f["kind"], f["width"], f["addend"]) == (4, 4, -4) and body[pos-1] == 0xe8, "call")
        dest = dests[role(f["symbol"])]
        wrong, = set(dests.values()) - {dest}
        struct.pack_into("<i", linked, pos, dest - 4 - VA - pos)
        controls.append((pos, wrong))
        print(pos, role(f["symbol"]), hex(dest))
    captured = t.read(VA, SIZE)
    raw = elf.bp.compare(body, captured, elf.strip(fields))
    require(raw["relocation_qualified"] and raw["raw_equal_bytes"] == 474, "raw")
    require(linked == captured, "placement")
    for pos, other in controls:
        swapped = bytearray(linked)
        struct.pack_into("<i", swapped, pos, other - 4 - VA - pos)
        require(swapped != captured and elf.bp.compare(body, swapped, elf.strip(fields))["relocation_qualified"],
                "wrong call accepted")
    for i in range(SIZE):
        damaged = bytearray(captured)
        damaged[i] ^= 1
        require(damaged != linked, "byte control")
    for bad in (captured[1:], captured+b'\0', t.read(VA+1, SIZE)):
        require(bad != linked, "boundary")
    print("rejected", len(controls), "wrong bindings,", SIZE, "one-bit edits, three bad boundaries")
    print("raw", raw, "placed", elf.sha(linked))
    rec = dict(start=VA, end=VA+SIZE, body_length=SIZE, source_offset=0, symbol=name,
               source_body_sha256=elf.sha(body), target_body_sha256=elf.sha(captured),
               label="rmp-serde borrowed serialize_f64 for direct outcome records",
               id="node115-risk-borrowed-f64-4199450", raw=raw, cfi=rows,
               relocations=elf.resolve(fields, captured, VA), placed_sha256=elf.sha(linked))
    doc = dict(component="risk", target_sha256=elf.TARGET_SHA256, records=[rec])
    for filename, data in [("bodies.bin", body), ("records.json", (json.dumps(doc, indent=2, sort_keys=True)+"\n").encode())]:
        if args.write:
            (HERE/filename).write_bytes(data)
        require((HERE/filename).read_bytes() == data, filename)


if __name__ == "__main__":
    main()
