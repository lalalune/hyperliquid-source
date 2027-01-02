"""Project only compiler inputs. Run at checkout root after build.sh."""
import argparse
import hashlib
import json
from pathlib import Path
import struct
import sys

sys.path.insert(0, "tools")
import unwind_compare_115 as u

HERE = Path(__file__).resolve().parent
WORK = Path("research/work-items")
CONVERSION = WORK / "RE-011-node115-evm-block-node-176cc20"
ROOT = WORK / "RE-002-i3929-elf-bufmut-tables"


def digest(data):
    return hashlib.sha256(data).hexdigest()


def need(ok, msg):
    if not ok:
        raise ValueError(msg)


def encoded(value):
    return (json.dumps(value, indent=2, sort_keys=True)+"\n").encode()


def strip(fields):
    return [[r["offset"], r.get("symbol", r.get("object_symbol")), r["kind"], r["addend"]]
            for r in fields]


def library():
    # Only compiler columns. The archive also includes operand observations.
    r = json.loads((ROOT/"records.json").read_bytes())["records"][1]
    body = (ROOT/"bodies.bin").read_bytes()[254:]
    cfa, lsda = next(line.split()[2:4] for line in (ROOT/"offline.log").read_text().splitlines()
                     if line.startswith("ommers unwind "))
    need(len(body) == 585 and digest(body) == r["source_body_sha256"], "ommers compiler")
    return dict(body=body.hex(), symbol=r["symbol"], fields=strip(r["relocations"]),
                cfa=cfa, lsda=lsda)


def peers():
    out = {}
    for role, packet, filename, index in (
            ("transaction_root", "RE-002-alloy-block-roots", "records.json", 1),
            ("receipt_root", "RE-002-alloy-block-roots", "records.json", 2),
            ("payload", "RE-002-node115-vendor-overflow-census", "census.json", 0),
            ("encoder", "RE-002-node115-vendor-overflow-census", "census.json", 2),
            ("owned_hash", "RE-002-i3929-alloy-rlp-vendor-census", "census.json", 11)):
        root = WORK/packet
        r = json.loads((root/filename).read_bytes())["records"][index]
        begin = r["source_offset"]
        body = (root/"bodies.bin").read_bytes()[begin:begin+r["end"]-r["start"]]
        need(digest(body) == r["source_body_sha256"], "unlinked peer")
        out[role] = dict(symbol=r.get("symbol", r.get("source_symbol")), body=body.hex(),
                         fields=[[f["offset"], None, f["kind"], f["addend"]] for f in r["relocations"]])
    return out


def check(model):
    old = json.loads((CONVERSION/"object.json").read_bytes())["object"]["blocknode"]
    a = model["from_wire"]
    need(a["body"] == old["hex"] and a["fields"] == strip(old["relocations"]), "conversion archive")
    need(model["ommers"] == library(), "ommers archive")
    need(model["peers"] == peers(), "peer archives")
    for key, item in model.items():
        if key == "peers":
            continue
        body = bytes.fromhex(item["body"])
        for off, sym, k, _ in item["fields"]:
            need(sym and k in (2, 4, 9) and body[off:off+4] == bytes(4), "unexpected object field")


def project(base):
    wanted = {3: {427: "collect"}, 4: {80: "drop_block", 429: "drop_body", 208: "drop_headers",
                                      34: "drop_withdrawals", 605: "from_wire", 463: "to_wire"},
              6: {71: "initialize", 62: "shim", 65: "closure"}}
    model = {"ommers": library()}
    for k, sizes in wanted.items():
        obj, = base.glob(f"evm_block_node_176cc20-*.hlevm-*-cgu.{k}.rcgu.o.rcgu.o")
        x = u.Object(obj.read_bytes())
        for i, (_, typ, idx, start, n) in enumerate(x.syms):
            if typ != 2 or n not in sizes:
                continue
            key = sizes[n]
            need(key not in model and start == 0 and n == len(x.section(idx)), "complete STT_FUNC")
            f = x.frame(idx, start)
            sec, pos, end = x._sites[idx, start][:3]
            raw = x.section(sec)[pos:end]
            fields = [[off, x.symbol(j), kind, add]
                      for off, (kind, j, add) in sorted(x.relocations(idx).items())]
            entry = dict(symbol=x.symbol(i), body=x.section(idx).hex(), fields=fields,
                         cgu=k, fde=raw.hex(), cie=f["cie"].hex(), cfa=f["cfa"].hex(),
                         sites=f["sites"], lsda=(f["lsda"] or b"").hex())
            if f["lsda"]:
                need(x.section_name(idx+2).startswith(".gcc_except_table."), "LSDA order")
                table = x.section(idx+2)
                need(table.startswith(f["lsda"]) and table[len(f["lsda"]):] == bytes((-len(f["lsda"])) % 4),
                     "compiler LSDA padding")
                entry["lsda_section"] = table.hex()
            need(struct.unpack_from("<I", raw, 12)[0] == n and raw[16:] == f["cfa"], "FDE")
            model[key] = entry
    need(set(model) == {"ommers"} | {s for sizes in wanted.values() for s in sizes.values()}, "roles")
    model["peers"] = peers()
    check(model)
    return encoded(model)


if __name__ == "__main__":
    p = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    p.add_argument("deps", type=Path)
    p.add_argument("--output", type=Path)
    args = p.parse_args()
    data = project(args.deps)
    if args.output:
        args.output.write_bytes(data)
    else:
        need(data == (HERE/"compiler.json").read_bytes(), "fresh ET_REL differs")
    print("compiler.json", digest(data))
