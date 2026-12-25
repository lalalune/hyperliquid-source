"""Compiler projections, extracted independently of the placement hypotheses."""
import ast
import json
import struct
from sealed import WI, sha, require

RAYON = WI/"RE-002-rayon-list-complete"
FRAME = WI/"RE-001-node115-wave20-unattributed-a-census"
LAZY = WI/"RE-001-node115-foundation-record-writer"
LISTING = WI/"RE-009-node115-checkpoint-scan-calls/listing-lazy"
GUARD = WI/"RE-001-node115-list-guard"
SLICE = WI/"RE-001-node115-snapshot-slice-2315b70"
SELECT = WI/"RE-009-i3910-selector-folds"
RESTORE = WI/"RE-009-i3910-restore-drops"
COUNTER = WI/"RE-001-node115-first-party-wave6-consolidation"
SIMPLE = WI/"RE-011-evm-node-drops-23046c0"
EDGES = WI/"RE-009-i3910-storage-integration/edges.tsv"
INPUTS = [RAYON/"records.json", RAYON/"bodies.bin", FRAME/"windows.json", FRAME/"bodies.bin",
          LAZY/"records.json", LAZY/"rebuilt.hex", LISTING/"offline.log", GUARD/"bodies.bin",
          GUARD/"comparison.json", SLICE/"slice.bin", SLICE/"comparison.json", SELECT/"objects.json",
          SELECT/"bodies.bin", RESTORE/"support.json", COUNTER/"census.json", COUNTER/"bodies.bin",
          SIMPLE/"census.json", EDGES]


def load(p):
    return json.loads(p.read_bytes())


def unit(r, data, n):
    off = r.get("source_offset", 0)
    body = data[off:off+n]
    require(len(body) == n and sha(body) == r["source_body_sha256"], "object projection")
    fields = [[f["offset"], f.get("symbol"), f["kind"], f["addend"]] for f in r["relocations"]]
    return dict(symbol=r.get("symbol", r.get("source_symbol")), body=body.hex(), fields=fields)


def project():
    model = {}
    # First operand of each offline.log comparison is the compiler record.
    lines = (LISTING/"offline.log").read_text().splitlines()
    raw = {s.split()[0]: s.split()[2] for s in lines if s.startswith(("cie ", "fde ", "lsda "))}
    source, = [s for s in lines if s.startswith("source ")]
    message, rest = source[7:].split("' ", 1)
    loc, path = rest.split(" ", 1)
    diagnostic = dict(message=ast.literal_eval(message+"'").hex(), location=loc,
                      path=ast.literal_eval(path).hex())
    r = load(LAZY/"records.json")["records"][4]
    lazy = unit(r, bytes.fromhex((LAZY/"rebuilt.hex").read_text()), 316)
    slots = {f["offset"]: f.get("symbol") for f in r["bindings"]}
    for field in lazy["fields"]:
        field[1] = slots[field[0]] or {190:"message", 197:"location"}[field[0]]
    lazy.update(**raw, diagnostic=diagnostic)
    model["lazy"] = lazy
    plain = load(SIMPLE/"census.json")["records"][7]["unwind"]["object_cie"]
    rows = load(RAYON/"records.json")["records"]
    data = (RAYON/"bodies.bin").read_bytes()
    for idx, name in ((1, "entries"), (3, "chunks")):
        row = rows[idx]
        model[name] = unit(row, data, row["source_length"])
        for r in row["helpers"]:
            n = r["source_length"]
            key = {100:"vector", 160:"short", 227:"list"}[n]
            obj = unit(r, data, n)
            aug = b"\x04"+bytes(4) if r["lsda"] else b"\x00"
            tail = aug + bytes.fromhex(r["object_cfi"])
            frame = struct.pack("<IIII", len(tail)+12, 0, 0, n) + tail
            obj.update(cie=raw["cie"] if r["lsda"] else plain, fde=frame.hex(), lsda=r["lsda"])
            model[key] = obj
    frame = load(FRAME/"windows.json")["records"][428]
    model["frame"] = unit(frame, (FRAME/"bodies.bin").read_bytes(), frame["bytes"])
    guard = load(GUARD/"comparison.json")["records"][0]
    model["guard"] = unit(guard, (GUARD/"bodies.bin").read_bytes(), 193)
    model["guard"]["symbol"] = guard["models"]["guard"]
    model["slice"] = unit(load(SLICE/"comparison.json"), (SLICE/"slice.bin").read_bytes(), 379)
    counter = load(COUNTER/"census.json")["records"][78]
    model["counter"] = unit(counter, (COUNTER/"bodies.bin").read_bytes(), counter["bytes"])
    select = load(SELECT/"objects.json")
    for idx in (0, 2):
        model[f"snapshot{idx}"] = unit(select[idx], (SELECT/"bodies.bin").read_bytes(), 779)
    for k, raw in load(RESTORE/"support.json")["rayon"].items():
        obj = raw["extend"]
        model[k] = dict(symbol=obj["symbol"], body=obj["raw"],
                        fields=[[f["offset"], f["symbol"], f["kind"], f["addend"]] for f in obj["fields"]])
    return model
