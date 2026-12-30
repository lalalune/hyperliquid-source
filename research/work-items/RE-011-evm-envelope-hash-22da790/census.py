"""RE-011 #3918. Compare the Alloy hash accessor and follow its five initializer vtables. MIT."""
import argparse
from collections import Counter
from io import BytesIO
import json
from pathlib import Path
import runpy
import shutil
import struct
import subprocess as sp
import tempfile

ROOT = Path.cwd()
HERE = Path(__file__).resolve().parent
ITEMS = ROOT / "research/work-items"
base = runpy.run_path(str(ITEMS/"RE-011-evm-node-drops-23046c0/census.py"))
packet, prior, tx, q, v, check = (base[k] for k in ("packet", "prior", "tx", "q", "v", "check"))
WINDOW_PREFIX = "node115-evm-envelope-hash-"
AT = 0x22da790
NEW = {AT}
# Order of the object call relocations, independent of the dispatch order.
ARMS = {
    0x22f3933: ("7702", 0x642d4c0, 0x29890a0),
    0x22f377d: ("1559", 0x642d618, 0x2988bb0),
    0x22f397c: ("4844", 0x642d5f0, 0x2987e90),
    0x22f3858: ("2930", 0x642d5c8, 0x29886c0),
    0x22f380f: ("legacy", 0x642d528, 0x64df970),
}


def build(work):
    src = ITEMS/"RE-002-node115-deps-wave-alloy-serde"
    h, out = work/"model", work/"out"
    (h/"src").mkdir(parents=True)
    shutil.copyfile(src/"Cargo.lock", h/"Cargo.lock")
    (h/"Cargo.toml").write_text((src/"Cargo.toml").read_text(encoding="utf-8").replace("../../../src/", str(ROOT/"src")+"/"), encoding="utf-8")
    (h/"jem").mkdir()
    (h/"jem/Cargo.toml").write_text((src/"jem/Cargo.toml").read_text(encoding="utf-8").replace("../../RE-002-", str(ITEMS)+"/RE-002-"), encoding="utf-8")
    (h/"src/lib.rs").write_text("//! Probe binary only.\n", encoding="utf-8")
    shutil.copyfile(HERE/"roots.rs", h/"src/main.rs")
    sp.run(["cargo","+1.95.0","rustc","--release","--offline","--locked","--bin","alloy_codecs",
            "--manifest-path",h/"Cargo.toml","--target-dir",out,"-j5","--","-Csave-temps",
            "-Ccodegen-units=1"], check=True)
    obj, = (out/"release/deps").glob("alloy_codecs-*.alloy_codecs.*rcgu.o")
    return obj.read_bytes()


def bind(image, elf, data, dyn, at, name, destinations):
    obj = q.object_function(data, name)
    src = bytes.fromhex(obj["hex"])
    fde = image.extent(at)
    check(len(src) == fde["end"]-at, "child extent")
    fields = []
    for r, dest in zip(obj["relocations"], destinations, strict=True):
        i, key = r["offset"], r["object_symbol"]
        check(r["width"] == 4 and r["addend"] == -4 and src[i:i+4] == bytes(4), "child field")
        check(at+i+4+struct.unpack("<i",image.read(at+i,4))[0] == dest, "child destination")
        field = dict(offset=i, symbol=key, kind=r["kind"], dest=hex(dest))
        if r["kind"] == 2:
            raw = bytes.fromhex(r.pop("data"))
            check(image.read(dest,len(raw)) == raw, "descriptor fields")
            field.update(raw=raw.hex(), pointers=[])
            for off, kind, sec, add in tx["relocations"](elf,key):
                check(kind == 1, "descriptor ABS64")
                target = dyn[dest+off]
                if dest in (0x642d4e8,0x642d640):
                    n = int.from_bytes(raw[8:16],"little")
                    path = elf.get_section_by_name(sec.name).data()[add:add+n]
                    check(off == 0 and target == 0x44e31f and path == image.read(target,n), "Location")
                    field["path"] = path.decode()
                else:
                    check(off in (24,32) and add == 0 and sec.name.startswith(".text."), "vtable")
                field["pointers"].append(dict(offset=off, symbol=sec.name, target=target))
            check([x["offset"] for x in field["pointers"]] == ([0] if len(raw)==24 else [24,32]), "descriptor")
        elif r["kind"] == 9:
            check(dyn[dest] == {0x64df9f0:0x5c87d50,0x64df830:0x1680c10,0x64df970:0x14326a0}[dest], "slot")
            field["target"] = dyn[dest]
        else:
            check(r["kind"] == 4 and "7tx_hash" in key, "hash call")
            candidate = q.object_function(data,key.removeprefix(".text."))
            field["callee_lengths"] = [len(candidate["hex"])//2, image.extent(dest)["end"]-dest]
        fields.append(field)
    c = tx["compare"](image,at,obj)
    return dict(start=at,end=fde["end"],symbol=name,source_hex=src.hex(),target_hex=image.read(at,len(src)).hex(),
                fields=fields,raw_equal=c["raw_equal_bytes"])


def census(image, refs, data):
    elf = tx["ELFFile"](BytesIO(data))
    dyn = tx["ELFFile"](BytesIO(image.data)).get_section_by_name(".rela.dyn")
    dyn = {p:b for p,i,b in struct.iter_unpack("<QQq",dyn.data()) if i == 8}
    sym, = [s for s in elf.get_section_by_name(".symtab").iter_symbols()
            if s["st_info"]["type"] == "STT_FUNC" and "EthereumTxEnvelope" in s.name and "4hash17h" in s.name]
    name = sym.name
    obj = q.object_function(data,name)
    raw = bytes.fromhex(obj["hex"])
    fde = image.extent(AT)
    check(sym["st_size"] == len(raw) == fde["end"]-AT == 235, "accessor extent")
    first, *calls = obj["relocations"]
    table = packet["table"](image,elf,name,AT,0x5e9620,5)
    check(first.pop("data") == table["object_hex"] and first["object_symbol"] == ".rodata."+name, "table")
    check(first["kind"] == 2 and first["offset"] == 7, "PC32")
    result = tx["compare"](image,AT,obj)
    check(result["symbol_to_target"][first["object_symbol"]] == ["0x5e9620"], "dispatch base")
    links = []
    for r, (at, (variant,vt,callee)) in zip(calls,ARMS.items(),strict=True):
        key = r["object_symbol"]
        check(r["kind"] == 4 and "OnceLock" in key and result["symbol_to_target"][key] == [hex(at)], "arm")
        check(any(x["parent"] == hex(AT) and x["site"] == hex(AT+r["offset"]-1) for x in refs[at]), "xref")
        child = bind(image,elf,data,dyn,at,key.removeprefix(".text.unlikely."),[vt,0x642d4e8,0x64df9f0])
        methods = [bind(image,elf,data,dyn,p["target"],p["symbol"][6:],[callee,0x642d640,0x64df830])
                   for p in child["fields"][0]["pointers"]]
        links.append(dict(variant=variant,initializer=child,methods=methods))
    check(len({m["start"] for l in links for m in l["methods"]}) == 10, "distinct methods")
    row = dict(start=AT,end=fde["end"],symbol=name,length=len(raw),source_offset=0,
               source_body_sha256=tx["sha"](raw),target_hex=image.read(AT,len(raw)).hex(),
               xrefs=refs[AT],comparison=result,relocations=obj["relocations"],table=table,
               unwind=base["frames"](elf,name,image,fde))
    return dict(target_sha256=v.TARGET_SHA,records=[row],links=links),raw


def build_delta(records, bodies_sha, census_sha):
    path = HERE.relative_to(ROOT).as_posix()
    evidence = path + "/census.json"
    source = path + "/bodies.bin"
    windows = []
    for i,r in enumerate(records):
        at = r["start"]
        if at not in NEW:
            continue
        windows.append(dict(
            id=WINDOW_PREFIX + format(at, "x"), label="Alloy EthereumTxEnvelope<TxEip4844> hash accessor (0x22da790)",
            component="foundation", dependency="vendored-crates", target="node115",
            start=at, end=r["end"], target_body_sha256=r["comparison"]["target"]["sha256"],
            source=dict(path=source, encoding="binary", offset=r["source_offset"], length=r["length"],
                        body_sha256=r["source_body_sha256"]),
            source_kind="sysroot and published-crate rebuild",
            boundary_basis="Full #115 FDE, rustc 1.95.0 post-ThinLTO FUNC, caller and child bindings, CFI and LSDA",
            evidence=evidence, relocations=dict(path=evidence, pointer=["records", i, "relocations"])))
    return dict(windows=windows, evidence_sha256={evidence: census_sha, source: bodies_sha})


def register():
    import register_census_delta
    index = ROOT/"research/byte-windows.json"
    shard = ROOT/"research/byte-windows/dep-vendored-crates-06.json"
    pretty = shard.read_bytes().startswith(b"{\n")
    register_census_delta.register(HERE)
    doc = json.loads(index.read_bytes())
    rows = [w for w in doc["windows"] if w["id"].startswith(WINDOW_PREFIX)]
    check({r["start"] for r in rows} == NEW and len(rows) == len(NEW), "registered windows")
    data = json.loads(shard.read_bytes())
    for w in rows:
        doc["windows"].remove(w)
        data["windows"].append(w)
    style = dict(indent=2) if pretty else dict(separators=(",", ":"))
    shard.write_text(json.dumps(data, **style)+"\n", encoding="utf-8")
    index.write_text(json.dumps(doc, separators=(",", ":"))+"\n", encoding="utf-8")


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--write", action="store_true")
    parser.add_argument("--register", action="store_true")
    args = parser.parse_args()
    image = v.Image(v.TARGET.read_bytes())
    print("RE-011 #3918 node #115", v.TARGET_SHA)
    fdes = v.eh_frame_records(image.data, image.sections)[1]
    index = {f["start"]:f for f in fdes}
    counts = Counter(f["start"] for f in fdes)

    def extent(a):
        check(counts[a] == 1, "unique FDE")
        return index[a]

    image.extent = extent
    prior["PLAN"][:] = [(a,) for a in [AT,*ARMS]]
    refs = prior["edges"](image)
    check(len(refs[AT]) == 4, "accessor callers")
    for trial in range(2):
        with tempfile.TemporaryDirectory(dir=ROOT/"work") as d:
            data = build(Path(d))
            doc, raw = census(image, refs, data)
            encoded = (json.dumps(doc, indent=2)+"\n").encode()
            if trial == 0:
                saved, body = encoded, raw
            else:
                check(body == raw, "second build body")
                prior["replay"](saved, encoded)
    row, = doc["records"]
    c = row["comparison"]
    print("Two builds", hex(AT), hex(row["end"]), "via", len(row["xrefs"]), "edges",
          "raw equal", c["raw_equal_bytes"], "/", len(body), "masked", c["masked_bytes"],
          "unmasked differences", c["unmasked_unequal_offsets"])
    print("Five dispatch arms", row["table"]["labels"])
    for link in doc["links"]:
        print(link["variant"],hex(link["initializer"]["start"]),[hex(m["start"]) for m in link["methods"]],
              "hash object/target sizes", link["methods"][0]["fields"][0].get("callee_lengths","legacy via GOT"))
    try:
        packet["table"](image,tx["ELFFile"](BytesIO(data)),row["symbol"],AT,0x5e9624,5)
    except ValueError as e:
        check(str(e) == "arm address", "wrong table control")
        print("Rejected shifted table")
    else:
        raise ValueError("accepted shifted table")
    packet["controls"](image, row, body)
    for filename, content in [("census.json",saved), ("bodies.bin",body)]:
        path = HERE/filename
        if args.write:
            path.write_bytes(content)
        stored = path.read_bytes()
        if filename == "census.json":
            prior["replay"](stored, content)
        else:
            check(stored == content, "body drift")
        print(filename, tx["sha"](stored))
    if args.register:
        register()
