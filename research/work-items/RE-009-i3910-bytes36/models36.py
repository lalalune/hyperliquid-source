"""Extract unplaced Rust model fields only. Historical mixed inputs are checked after placement."""
import json
import struct
from sealed import ARCH, ROW, ARC_OBJ, WI, JUMP, sha, require
from arc_unwind import arc_unwind

FUND = WI / "RE-009-i3923-abci-dec24-funding-mark-collect"
NODE = WI / "RE-011-evm-node-drops-23046c0"
DECODE = WI / "RE-009-i3910-dep-indirect-data"
RESERVE = WI / "RE-002-node115-collections-monomorph-census"
WRITER = WI / "RE-005-node115-serialization-vec-writer-twins"
INPUTS = (RESERVE/"census.json", RESERVE/"bodies.bin", WRITER/"records.json", WRITER/"bodies.bin",
          ARCH/"records.json", ARCH/"bodies.bin", ARC_OBJ/"body.bin", ARC_OBJ/"local.json",
          JUMP/"local.json", JUMP/"body.bin", NODE/"bodies.bin", NODE/"census.json",
          ROW/"objects.json", DECODE/"compiler.json", FUND/"records.json", FUND/"bodies.bin")


def load(path):
    return json.loads(path.read_bytes())


def simple(folder, record, file):
    code = (folder/file).read_bytes()
    off = record.get("body_offset", 0)
    part = code[off:off+record.get("size", len(code))]
    require(sha(part) == record.get("body_sha256", sha(code)), "compiler digest")
    fields = [[r["offset"], r["symbol"], r["kind"], r["addend"]] for r in record["relocations"]]
    return dict(body=part.hex(), fields=fields)


def project():
    x = load(ARCH/"records.json")
    z = x["objects"][x["selections"]["linked"]["concat"]]
    concat = simple(ARCH, z, "bodies.bin")
    cfa = bytes.fromhex(z["unwind"]["cfa"])
    table = bytes.fromhex(z["unwind"]["lsda"])
    table += bytes(-len(table) % 4)
    concat.update(symbol=z["symbols"][0], info=z["data"], cie=z["unwind"]["cie"],
                  fde=(struct.pack("<IIII", 12+len(cfa), 0, 0, z["unwind"]["range"])+cfa).hex(),
                  lsda=table.hex())
    local = load(ARC_OBJ/"local.json")["wave2"]
    z = local["objects"]["level2"]["arc"]
    owner = local["objects"]["level2"]["owner"]
    require("Bytecode" in owner["symbol"] and owner["relocations"][0]["symbol"] == z["symbol"],
            "compiler Bytecode edge")
    arc = simple(ARC_OBJ, z, "body.bin")
    arc.update(symbol=z["symbol"], compiler=z["object_sha256"],
               diagnostic=[local["observations"][k] for k in ("file", "line", "column")])
    arc.update(arc_unwind(arc, concat["cie"]))
    row = load(ROW/"objects.json")
    model = dict(concat=concat, arc=arc, **{k: row[k] for k in
                                        ("system", "systems", "receipt", "receipts", "row", "pair")})
    j = load(JUMP/"local.json")
    fmt = j["methods"]["fmt"]["compiler"]
    jump = simple(JUMP, fmt, "body.bin")
    meta = j["observations"]
    jump.update(symbol=fmt["symbol"], tags=[[q["offset"], q["data"]] for q in meta["data"]["fmt"][:2]],
                vtable=[meta["width"], meta["alignment"]],
                method_sizes=[r["size"] for r in meta["references"]],
                messages=[q["object"] for q in load(DECODE/"compiler.json")["decoder"]["strings"]])
    model["jump"] = jump
    r = load(NODE/"census.json")["records"][5]
    raw = (NODE/"bodies.bin").read_bytes()[r["source_offset"]:][:r["length"]]
    require(sha(raw) == r["source_body_sha256"], "signed variant digest")
    model["signed"] = dict(body=raw.hex(), symbol=r["symbol"],
                           fields=[[e["offset"], e["object_symbol"], e["kind"], e["addend"]]
                                   for e in r["relocations"]])
    for j, rec in enumerate(load(FUND/"records.json")["records"][:2]):
        b = (FUND/"bodies.bin").read_bytes()[rec["source_offset"]:][:rec["source_length"]]
        require(sha(b) == rec["source_body_sha256"], "funding collector")
        model[f"collect{j}"] = dict(body=b.hex(), fields=[
            [r["offset"], r.get("symbol", r.get("constant")), r["kind"], r["addend"]]
            for r in rec["object_relocations"]])
    reserve = load(RESERVE/"census.json")["windows"][2349]
    body = (RESERVE/"bodies.bin").read_bytes()[reserve["source_body_offset"]:][:reserve["source_body_len"]]
    require(sha(body) == reserve["source_body_sha256"], "reserve code")
    model["reserve"] = dict(body=body.hex(), symbol=reserve["source_symbol"], fields=[
        [r["offset"], None, r["type"], r["addend"]] for r in reserve["relocations"]])
    writer = load(WRITER/"records.json")["records"][1]
    b = (WRITER/"bodies.bin").read_bytes()[writer["source_offset"]:][:writer["source_length"]]
    require(sha(b) == writer["source_body_sha256"], "VecWriter")
    model["writer"] = dict(body=b.hex(), symbol=writer["compiled_symbol"], fields=[
        [r["offset"], r["symbol"], r["kind"], r["addend"]] for r in writer["relocations"]])
    return model
