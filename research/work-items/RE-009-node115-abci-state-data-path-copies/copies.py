"""Static RE-009 comparison: the other two #115 copies of the state data-path builder (first copy 0x38dbd80)."""
import argparse
import bisect
import hashlib
import json
from pathlib import Path
import struct
import sys

HERE = Path(__file__).resolve().parent
ORIG = HERE.parent / "RE-009-node115-abci-state-data-path"
sys.path.insert(0, str(HERE.parent / "RE-009-node115-abci-maintenance-identity"))
sys.path.insert(0, str(HERE.parents[2] / "tools"))
import byte_progress
from dispatch import ROOT, Target, compare, mutations, operands, require, sha

FIRST = 0x38dbd80
COPIES = (0x2c7d5f0, 0x5942870)
SIZE = 353


def pinned(name):
    rows = dict(line.split("  ")[::-1] for line in (ORIG / "MANIFEST.sha256").read_text().splitlines())
    data = (ORIG / name).read_bytes()
    require(sha(data) == rows[name], name + " differs from the first packet MANIFEST")
    return data


def callers(target, dests):
    text = [s for s in target.sections if s["name"] == ".text"][0]
    data, off, base = target.data, text["offset"], text["address"]
    starts = sorted(target.fdes)
    found = {d: [] for d in dests}
    i = data.find(b"\xe8", off, off + text["size"])
    while i != -1:
        va = base + i - off
        dest = va + 5 + struct.unpack_from("<i", data, i + 1)[0]
        if dest in found:
            found[dest].append(dict(call=hex(va), function=hex(starts[bisect.bisect_right(starts, va) - 1])))
        i = data.find(b"\xe8", i + 1, off + text["size"])
    return found


def audit(write):
    target = Target()
    print("node #115", sha(target.data))
    body = pinned("bodies.bin")
    first = json.loads(pinned("compiled.json"))["records"][0]
    relocs = first["relocations"]
    require(first["start"] == FIRST and len(body) == SIZE, "first packet record")
    print("first packet body", sha(body), "relocation fields", len(relocs))
    qualified = []
    for start in sorted(target.fdes):
        if target.fdes[start]["end"] - start != SIZE:
            continue
        if compare(body, target.body(start), relocs)["relocation_qualified"]:
            qualified.append(start)
    print("353-byte FDEs qualifying against the compiled body:", [hex(s) for s in qualified])
    require(qualified == sorted((FIRST,) + COPIES), "copy census")
    windows = {w["id"]: w for w in byte_progress.load_registry(ROOT)["windows"]}
    by_start = {}
    for w in windows.values():
        by_start.setdefault(w["start"], []).append(w)
    calls = callers(target, (FIRST,) + COPIES)
    for d, rows in calls.items():
        print("callers of", hex(d), [(r["call"], r["function"]) for r in rows])
    records = []
    for start in COPIES:
        native = target.body(start)
        comparison = compare(body, native, relocs)
        print(hex(start), {k: v for k, v in comparison.items() if not isinstance(v, list)})
        require(len(native) == SIZE and comparison["relocation_qualified"], hex(start))
        mutations(target, start, body, native, relocs)
        decoded = operands(target.disassemble(start, native), start, start + SIZE)
        require(set(decoded) == {r["offset"] for r in relocs}, "relocation offsets")
        links = []
        for ref in first["links"]:
            inst, va = decoded[ref["offset"]]
            row = dict(offset=ref["offset"], kind=ref["kind"], instruction=hex(inst.address), effective_va=hex(va),
                       first_copy_va=ref["effective_va"], source_symbol=ref["source_symbol"])
            if ref["kind"] == 9:
                require(target.relative[va] == int(ref["destination"], 16), row)
                row["destination"] = ref["destination"]
                row["basis"] = "same GOT destination as first copy"
            elif "bytes" in ref:
                raw = bytes.fromhex(ref["bytes"])
                require(target.read(va, len(raw)) == raw, row)
                row["bytes"] = ref["bytes"]
                row["basis"] = "same literal bytes" + (" (same address)" if hex(va) == ref["effective_va"] else " (CGU-local copy)")
            elif "window" in ref:
                own = [w for w in by_start.get(va, []) if w["target_body_sha256"] == sha(target.body(va))]
                require(own and len(target.body(va)) == len(target.body(int(ref["effective_va"], 16))), row)
                row["window"] = own[0]["id"]
                row["basis"] = "CGU-local copy of the first copy callee, same length, registered window"
            elif "vtable" in ref:
                head = struct.unpack("<3Q", target.read(va, 24))
                closure = target.relative[va + 24]
                own = [w for w in by_start.get(closure, []) if w["target_body_sha256"] == sha(target.body(closure))]
                require(head == (0, 8, 8) and own and len(target.body(closure)) == len(target.body(int(ref["vtable"]["call_once"], 16))), row)
                row["vtable"] = dict(header=list(head), call_once=hex(closure), window=own[0]["id"])
                row["basis"] = "CGU-local Once closure vtable"
            elif "location" in ref:
                fva = int(ref["effective_va"], 16)
                require(target.read(va + 8, 16) == target.read(fva + 8, 16) and target.relative[va] == target.relative[fva], row)
                line, col = struct.unpack("<II", target.read(va + 16, 8))
                row["location"] = dict(file=hex(target.relative[va]), line=line, column=col)
                row["basis"] = "CGU-local Location, same file pointer, line and column"
            else:
                require(va == int(ref["effective_va"], 16), row)
                row["basis"] = "same destination as first copy"
            links.append(row)
        print(hex(start), "15 relocation destinations bound")
        records.append(dict(role="state_data_path_copy", start=start, end=start + SIZE, target_body_sha256=sha(native),
                            source_path="research/work-items/RE-009-node115-abci-state-data-path/bodies.bin",
                            source_offset=0, source_length=SIZE, source_body_sha256=sha(body), symbol=first["symbol"],
                            relocations=relocs, links=links, comparison=comparison, callers=calls[start]))
    result = dict(target_sha256=sha(target.data), first_copy=hex(FIRST), census=[hex(s) for s in qualified], records=records)
    data = (json.dumps(result, indent=2, sort_keys=True) + "\n").encode()
    path = HERE / "compiled.json"
    if write:
        path.write_bytes(data)
    require(path.read_bytes() == data, "compiled.json")
    print("compiled.json", sha(data))


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--write", action="store_true")
    audit(parser.parse_args().write)
