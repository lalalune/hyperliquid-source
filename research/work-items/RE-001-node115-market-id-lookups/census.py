"""#3929, static node 115 spot outcome/question membership."""
import argparse
import csv
import importlib.util
import json
from pathlib import Path
import struct
import subprocess
import sys
import tempfile

import capstone

sys.dont_write_bytecode = True
HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
REL = "research/work-items/" + HERE.name
ITEMS = ROOT / "research/work-items"
WINDOW_PREFIX = "node115-market-id-"
spec = importlib.util.spec_from_file_location(
    "reader", ITEMS / "RE-002-node115-json-l1map-pair-seq/compare.py")
reader = importlib.util.module_from_spec(spec)
spec.loader.exec_module(reader)
sha, require = reader.digest, reader.require
from byte_progress import compare
import unwind_compare_115 as unwind

# Owner view, size, caller, instruction, dynamic slot.
CASES = {
    0x469b020: ("outcome", 141, 0x3c09c90, 0x3c09eb1, 0x64e9608),
    0x469b0b0: ("spot_outcome", 141, 0x283b5b0, 0x283b70a, 0x64e69d8),
    0x469b140: ("question", 138, 0x3c09c90, 0x3c0a024, 0x64e9610),
    0x469b4b0: ("spot_question", 138, 0x283b5b0, 0x283b99d, 0x64e69f0),
    0x469b730: ("settled", 168, 0x38e6d40, 0x38e74b0, 0x64e9580),
}
HELPERS = {"hash_id": 0x47172c0, "probe_outcome": 0x3ed2280, "probe_question": 0x3ed2b10}
FLAGS = ["rustc", "+1.95.0", "--edition=2021", "-Copt-level=3", "-Coverflow-checks=yes",
         "-Ccodegen-units=1", "-Crelocation-model=static", "--emit=obj"]


def helper_checks(t):
    results = {}
    for name, dest in HELPERS.items():
        wave = name == "hash_id"
        base = ITEMS / ("RE-002-node115-thinlto-wave3-census" if wave else
                        "RE-002-node115-wave20-vendored-deps-census")
        doc = json.loads((base / ("census.json" if wave else "windows.json")).read_bytes())
        rec, = [r for r in doc["records"] if r["start"] == dest]
        n = t.fde[dest] - dest
        require(rec["end"] == t.fde[dest] and rec["crate"] == "indexmap", "IndexMap FDE")
        raw = (base / "bodies.bin").read_bytes()
        off = rec.get("source_offset", rec.get("offset"))
        source = raw[off:off+n]
        require(sha(source) == rec["source_body_sha256"], "helper source")
        sym = rec.get("source_symbol", rec.get("symbol"))
        require(("4hash" if wave else "12get_index_of") in sym, "helper symbol")
        stats = compare(source, t.read(dest, n), rec["relocations"])
        require(stats["relocation_qualified"], "helper comparison")
        results[name] = dict(va=hex(dest), packet=base.name, offset=off, symbol=sym,
                             source_sha256=sha(source), comparison=stats, fields=rec["relocations"])
    # Tag 253 takes the second dispatch table at index 13.
    base, table, ret = 0x46ec470, 0x7d887c, 0x46ec62a
    entry = t.read(base, 15)
    dispatch = t.read(0x46ec4ab, 37)
    require(entry.hex() == "41574156530fb7073def0000007f2c", "cleanup dispatch")
    require(dispatch.hex() == "3d5f0100007f530510ffffff83f8190f876a010000"
            "488d0db5c30efc486304814801c8ffe0", "second dispatch")
    require(0x46ec4c7 + struct.unpack_from("<i", dispatch, 24)[0] == table, "table VA")
    slot = t.read(table + 4*(253-240), 4)
    require(table + struct.unpack("<i", slot)[0] == ret and t.read(ret, 6).hex() == "5b415e415fc3"
            and base in t.fde and ret+6 <= t.fde[base], "tag 253 cleanup")
    packet = ITEMS / "RE-001-i3925-vaults-error-drop"
    drop = json.loads((packet / "records.json").read_bytes())["records"][0]
    compiled = bytes.fromhex(drop["body"])
    require(drop["start"] == 0x42320d0 and len(compiled) == t.fde[base]-base == 842
            and sha(compiled) == drop["source_body_sha256"], "cleanup body")
    fields = [{k: r[k] for k in ("offset","width","kind","addend")} for r in drop["relocations"]]
    match = compare(compiled, t.read(base, len(compiled)), fields)
    require(match["relocation_qualified"], "cleanup comparison")
    results["discard"] = dict(va=hex(base), end=hex(t.fde[base]), entry=entry.hex(),
                              packet=packet.name, fields=fields, comparison=match,
                              source_sha256=sha(compiled),
                              dispatch=dispatch.hex(), table=hex(table), index=13,
                              slot=slot.hex(), epilogue=hex(ret), tail=t.read(ret, 6).hex())
    return results


def check():
    t = reader.Target()
    target = unwind.Image(t.b, unwind.TARGET_NAMES)
    decoder = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    with (ITEMS / "RE-001-node115-fde-residual-ledger-s3/residual.tsv").open() as file:
        rows = list(csv.reader(file, delimiter="\t"))
    with tempfile.TemporaryDirectory(dir=ROOT / "work") as tmp:
        src = HERE / "lookup.rs"
        data = []
        for label in ("first", "repeat", "borrowed", "inclusive"):
            path = Path(tmp) / label
            if label in ("borrowed", "inclusive"):
                src = path.with_suffix(".rs")
                text = (HERE / "lookup.rs").read_text()
                src.write_text(text.replace("&{ id }", "&id") if label == "borrowed"
                               else text.replace("id >= state.limit", "id > state.limit"))
            subprocess.run(FLAGS + ["--crate-name", "market_ids", str(src), "-o", str(path)], check=True)
            data.append(path.read_bytes())
        require(data[0] == data[1], "non-reproducible object")
        bad = {n: len(b) for n,b,_ in reader.Object(data[2]).functions()}
        alt, = [b for n,b,_ in reader.Object(data[3]).functions() if n == "settled"]
        subprocess.run(["rustc", "+1.95.0", "--edition=2021", "--test", str(HERE / "lookup.rs"),
                        "-o", tmp+"/tests"], check=True)
        subprocess.run([tmp+"/tests"], check=True)
    obj = unwind.Object(data[0])
    frames = {name: obj.frame(sc, off) for names,sc,off,_ in obj.functions() for name in names}
    funcs = {name: (body, fields) for name,body,fields in reader.Object(data[0]).functions()}
    records, blob = [], b""
    for start, (name, n, parent, site, slot) in CASES.items():
        row, = [r for r in rows if r[0] == hex(start)]
        require(row[1:4] == [hex(start+n), str(n), ""] and not row[-1], "ledger")
        source, operands = funcs[name]
        require(t.fde[start] == start+n and n == len(source) and bad[name] == (n if name == "settled" else n-4), "extents")
        node = t.read(start, n)
        edge = t.read(site, 6)
        caller = decoder.disasm_lite(t.read(parent, t.fde[parent]-parent), parent)
        require(any(p == site and size == 6 and op == "call" for p,size,op,_ in caller), "caller")
        require(edge[:2] == b"\xff\x15" and site+6+struct.unpack_from("<i",edge,2)[0] == slot
                and t.rela[slot] == (8,0,start), "caller slot")
        fields, bindings = [], []
        expected = ["hash_id", "probe_"+name.split("_")[-1]]
        if name == "settled":
            expected = ["hash_id", "probe_question", "discard"]
            require(t.read(site+6, 14).hex() == "66817c2410a20175174c8b7c2418", "caller checks Ok")
            require(len(alt) == n and [i for i in range(n) if source[i] != alt[i]] == [26]
                    and (source[26], alt[26]) == (0x73, 0x77), "exclusive bound")
        require([r[-1] for r in operands] == expected, "symbols")
        calls = dict(HELPERS, discard=0x46ec470)
        for q, kind, addend, sym in operands:
            require((kind,addend) == (4,-4) and node[q-1] == 232, "PLT32")
            fields.append(dict(offset=q, width=4, kind=kind, addend=addend))
            dest = start+q+4+struct.unpack_from("<i",node,q)[0]
            require(dest == calls[sym], "helper")
            bindings.append(dict(symbol=sym, target=hex(dest), operand=node[q:q+4].hex()))
        score = compare(source, node, fields)
        require(score["relocation_qualified"] and score["relocation_bytes"] == 4*len(expected), "full comparison")
        for q in [0] + [f["offset"] for f in fields]:
            corrupt = bytearray(node)
            corrupt[q] ^= 1
            require(compare(source, corrupt, fields)["relocation_qualified"] == (q != 0), "mask")
            if q:
                require(start+q+4+struct.unpack_from("<i",corrupt,q)[0] !=
                        calls[next(sym for off,_,_,sym in operands if off == q)], "corrupted operand")
        f, g = frames[name], target.frame(start)
        padding = b"\0"*4 if name == "spot_question" else b""
        require(f["cfa"] == g["cfa"] + padding and g["lsda"] is None
                and unwind.cause(f,g) == ("padding" if padding else "equal"), "frame")
        require(unwind.cause(dict(f,range=n-1),g) == "range", "range control")
        records.append(dict(start=start, end=start+n, caller=hex(parent), site=hex(site), slot=hex(slot),
                            edge=edge.hex(), body=name, source_offset=len(blob), source_body_sha256=sha(source),
                            target_body_sha256=sha(node), target_hex=node.hex(), comparison=score,
                            bindings=bindings, relocations=fields, cfa=f["cfa"].hex(), target_cfa=g["cfa"].hex(), cie=f["cie"].hex(),
                            borrowed_length=bad[name]))
        blob += source
        print(hex(start), name, n, score["raw_equal_bytes"], score["non_relocation_bytes"])
    return blob, dict(work_item="RE-001", target_sha256=reader.SHA, records=records,
                      inclusive_control=alt.hex(), helper_checks=helper_checks(t), object_sha256=sha(data[0]))


def build_delta(records, bodies_sha, census_sha):
    ev, src = REL + "/census.json", REL + "/bodies.bin"
    windows = []
    starts = [r["start"] for r in records]
    if len(set(starts)) != len(starts): raise ValueError('duplicate record start')
    for i,r in enumerate(records):
        windows.append(dict(id=WINDOW_PREFIX+format(r["start"], "x"), target="node115", component="risk",
                            start=r["start"], end=r["end"], label="Spot metadata ID admission: "+r["body"],
                            source_kind="rustc 1.95.0 object, external IndexMap and error cleanup boundaries",
                            boundary_basis="Complete .text FDE, caller RELATIVE slot and matching unwind",
                            target_body_sha256=r["target_body_sha256"], evidence=ev,
                            source=dict(path=src, encoding="binary", offset=r["source_offset"],
                                        length=r["end"]-r["start"], body_sha256=r["source_body_sha256"]),
                            relocations=dict(path=ev, pointer=["records", i, "relocations"])))
    return dict(windows=windows, evidence_sha256={ev:census_sha, src:bodies_sha})


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--write", action="store_true")
    args = parser.parse_args()
    blob, doc = check()
    for name, data in [("bodies.bin",blob), ("census.json",(json.dumps(doc, indent=2)+"\n").encode())]:
        path = HERE / name
        if args.write:
            path.write_bytes(data)
        require(path.read_bytes() == data, name)
        print(sha(data), name)
