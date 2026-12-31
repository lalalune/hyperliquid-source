"""Static #115 reduction cleanup comparison. The probe is only compiled."""
import json
import os
from pathlib import Path
import struct
import subprocess
import sys
import tempfile

HERE = Path(__file__).resolve().parent
OLD = HERE.parent / "RE-009-node115-abci-hash-batch-identity"
PLACEMENT = HERE.parent / "RE-009-i3923-abci-relocations"
sys.path.insert(0, str(OLD))
from check import ROOT, Target, compare, functions, require, sha

ROWS = (0x2312020, 0x5b26420)
NODES = (0x2c9f3b0, 0x563a8e0)
TOKENS = ("drop_in_place$LT$node115_abci..abci_hash..ReductionRow$GT$",
          "drop_in_place$LT$node115_abci..abci_hash..ReductionNode$GT$")


def symbol(name):
    for token, role in zip(TOKENS, ("row", "node")):
        if token in name:
            return role
    return name


def compile_units(out):
    compiler = subprocess.check_output(["rustc", "+1.95.0", "-V"], text=True).strip()
    require(compiler == "rustc 1.95.0 (59807616e 2026-04-14)", compiler)
    print(compiler, flush=True)
    subprocess.run(["cargo", "+1.95.0", "build", "--release", "--offline", "--locked",
                    "--manifest-path", str(HERE/"probe/Cargo.toml"), "--target-dir", out, "-j4"],
                   env=dict(os.environ, RUSTFLAGS="-C save-temps"), check=True)
    result = {}
    for obj in (out/"release/deps").glob("node115_abci_reduction_probe-*.rcgu.o"):
        for name, body, fields in functions(obj.read_bytes(), TOKENS):
            unit = body, [(r, symbol(dest)) for r, dest, _ in fields]
            require(result.setdefault(symbol(name), unit) == unit, "ambiguous drop glue")
    require(set(result) == {"row", "node"}, "missing STT_FUNC")
    return result


def archive():
    units = {}
    blob = (OLD/"bodies.bin").read_bytes()
    for r in json.loads((OLD/"compiled.json").read_bytes())["records"]:
        if r["start"] in ROWS + NODES:
            offset = r["source_offset"]
            body = blob[offset:offset+r["source_length"]]
            require(sha(body) == r["source_body_sha256"], "compiler bytes")
            fields = [(f, symbol(link["source_symbol"])) for f, link in
                      zip(r["relocations"], r["links"], strict=True)]
            unit = body, fields
            require(units.setdefault(symbol(r["symbol"]), unit) == unit, "different copies")
    return units


def predict(start, fields, accepted):
    # The known row pair is ordered by VA. Each node binds the nearest
    # row. The same rule at a row's own VA binds the recursive call.
    row = min(ROWS, key=lambda x: abs(x-start))
    require(len(fields) == 6 and len(accepted) == 4, "incomplete relocation set")
    result = []
    for field, name in fields:
        if name == "row":
            require(field["kind"] == 4 and field["offset"] in (62, 158), "row call")
            addr, rule = row, "nearest_row"
        else:
            pred, = [a for a in accepted if a["offset"] == field["offset"]]
            require(pred["kind"] == field["kind"] and pred["addend"] == -4, "runtime field")
            addr, rule = pred["destination_va"], pred["rule"]
        result.append(dict(field, symbol=name, destination=addr, rule=rule))
    return result


def place(start, body, predictions):
    require(len(body) == 209 and [p["offset"] for p in predictions] ==
            [62, 109, 158, 191, 199, 205], "extent or RELA offsets")
    out = bytearray(body)
    for p in predictions:
        off = p["offset"]
        require(p["width"] == 4 and p["addend"] == -4 and out[off:off+4] == bytes(4),
                "not a compiler placeholder")
        struct.pack_into("<i", out, off, p["destination"] + p["addend"] - start - off)
    return bytes(out)


def replay(units):
    prior = {r["start"]: r["accepted"] for r in
             json.loads((PLACEMENT/"comparison.json").read_bytes())["records"]}
    rows = []
    stream = bytearray()
    for start in sorted(ROWS + NODES):
        role = "row" if start in ROWS else "node"
        body, fields = units[role]
        preds = predict(start, fields, prior[start])
        linked = place(start, body, preds)
        rows.append(dict(start=start, end=start+len(body), role=role, offset=len(stream),
                         source_sha256=sha(body), linked_sha256=sha(linked), fields=preds))
        stream.extend(linked)
    target = Target()
    for r in rows:
        native = target.body(r["start"])
        body, fields = units[r["role"]]
        require(compare(body, native, [f for f, _ in fields])["relocation_qualified"], "source")
        r["before"] = sum(x == y for x, y in zip(body, native, strict=True))
        require(stream[r["offset"]:r["offset"]+len(body)] == native, "raw body")
    return dict(target_sha256=sha(target.data), before=sum(r["before"] for r in rows),
                after=len(stream), rows=rows), bytes(stream)


if __name__ == "__main__":
    units = archive()
    if "--rebuild" in sys.argv:
        with tempfile.TemporaryDirectory(dir=ROOT/"work") as d:
            require(compile_units(Path(d)) == units, "live objects differ from archive")
    report, linked = replay(units)
    for name, data in [("records.json", (json.dumps(report, indent=2, sort_keys=True)+"\n").encode()),
                       ("linked.bin", linked)]:
        if "--write" in sys.argv:
            (HERE/name).write_bytes(data)
        require((HERE/name).read_bytes() == data, name)
    print(report["target_sha256"], report["before"], "->", report["after"], "raw bytes")
