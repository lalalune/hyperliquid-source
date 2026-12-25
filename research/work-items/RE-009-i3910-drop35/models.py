"""Compiler-only projection. Original mixed reports are checked after placement."""
from sealed import ARCH, DROP, NODE, HERE, WI, require, sha, json

ROW = WI / "RE-009-i3910-row-link"
INPUTS = (NODE/"bodies.bin", NODE/"census.json", DROP/"objects.json",
          ROW/"objects.json", ARCH/"records.json", ARCH/"rebuilt.hex")
ARM = ("1559", "2930", "4844", "7702")


def inputs():
    return {str(f.relative_to(WI.parent.parent)): sha(f.read_bytes()) for f in INPUTS}


def project():
    model = {}
    raw = (NODE/"bodies.bin").read_bytes()
    rows = json.loads((NODE/"census.json").read_bytes())["records"]
    for i, role in enumerate(("other80", "125", None, "header", "tx", *ARM)):
        if role is None:
            continue
        row = rows[i]
        off = row["source_offset"]
        body = raw[off:off+row["length"]]
        require(sha(body) == row["source_body_sha256"], "Rust object span")
        fields = [[r["offset"], r["object_symbol"], r["kind"], r["addend"]]
                  for r in row["relocations"]]
        model[role] = dict(symbol=row["symbol"], body=body.hex(), fields=fields)
        if role == "tx":
            u = row["unwind"]
            table, = row["tables"]
            model[role].update(cie=u["object_cie"], fde=u["object_fde"], lsda=u["lsda"],
                               pc32=table["pc32_addends"], table=table["object_hex"])
    value = json.loads((DROP/"objects.json").read_bytes())
    row = json.loads((ROW/"objects.json").read_bytes())
    model["receipt"] = row["receipt"]
    model["block"] = value["80"]
    model["446"] = value["446"]
    model["429"] = value["429"]
    model["451"] = row["long_block"]
    model["diagnostic"] = {k: v for k, v in value["1056"]["diagnostic"].items() if k != "labels"}
    require(model.pop("other80")["body"] == model["block"]["body"], "parallel wrapper")
    require(row["block"]["body"] == model["446"]["body"], "parallel block")
    bodies = bytes.fromhex((ARCH/"rebuilt.hex").read_text())
    records = json.loads((ARCH/"records.json").read_bytes())["records"]
    for i, key in ((13, "log"), (14, "receipt")):
        old = records[i]
        n = len(row["helper_models"]["log"]["raw"] if i == 13 else model[key]["body"])//2
        off = old["source_offset"]
        body = bodies[off:off+n]
        require(sha(body) == old["source_body_sha256"], "archive source span")
        if i == 13:
            log = row["helper_models"]["log"]
            require(log == {"raw": body.hex(), "fields": [27]}, "parallel log")
            model[key] = dict(body=body.hex(), symbol=old["symbol"],
                              fields=[[27, "_rjem_sdallocx", 9, -4]])
        require(body.hex() == model[key]["body"] and
                [[o, k, a] for o, _, k, a in model[key]["fields"]] ==
                [[r["offset"], r["kind"], r["addend"]] for r in old["relocations"]],
                "parallel archive fields")
    return model
