"""RE-011 #3918. Full RPC constructor and fee dispatch in node #115. MIT."""
import os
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
WINDOW_PREFIX = "node115-evm-rpc-transaction-"
AT = 0x16ef450
NEW = {AT}
TABLE = 0x47d430
VENDOR = "/home/ubuntu/hl/code_Mainnet/z_vendor/alloy-rpc-types-eth"
INPUTS = {
    "Cargo.toml": "6cb06f6a2d2cea282724589e2330ac63d21c6bc8ad59c42e291a5096525e9fa3",
    "Cargo.lock": "4d03377cf05b7e631d479c9f04a082d10ec23fa55d0a4f87a6f340deb7e2df8a",
}


def build(work):
    src = ITEMS/"RE-011-i3924-eth-rpc-json-writers/crate"
    (work/"src").mkdir()
    for name, sha in INPUTS.items():
        contents = (src/name).read_bytes()
        check(tx["sha"](contents) == sha, name)
        (work/name).write_bytes(contents)
    shutil.copyfile(HERE/"roots.rs", work/"src/main.rs")
    cargo = ["cargo", "+1.95.0"]
    meta = json.loads(sp.check_output([*cargo, "metadata", "--offline", "--locked", "--format-version=1",
                                       "--filter-platform", "x86_64-unknown-linux-gnu"], cwd=work))
    dep, = [Path(p["manifest_path"]).parent for p in meta["packages"]
            if p["name"] == "alloy-rpc-types-eth" and p["version"] == "2.1.1"]
    env = dict(os.environ, RUSTFLAGS=f"--remap-path-prefix={dep}={VENDOR}")
    sp.run([*cargo, "rustc", "--release", "--offline", "--locked", "--target-dir", "target",
            "-j5", "--", "-Csave-temps", "-Ccodegen-units=1"], cwd=work, env=env, check=True)
    obj, = (work/"target/release/deps").glob("ev-*.ev.*rcgu.o")
    return obj.read_bytes()


def tables(image, elf, name, addr):
    section = ".rodata." + name
    check(elf.get_section_by_name(section).data() == bytes(60), "table bytes")
    refs = list(tx["relocations"](elf, section))
    check([r[0] for r in refs] == list(range(0, 60, 4)), "table extent")
    rows = []
    for i in range(3):
        base_va = addr + 20*i
        data = image.read(base_va, 20)
        labels = []
        for j, (off, kind, sec, add) in enumerate(refs[5*i:5*i+5]):
            check(kind == 2 and sec.name == ".text."+name, "arm symbol")
            label = AT + add - 4*j
            check(AT <= label < AT+468, "arm bounds")
            check(label == base_va + struct.unpack_from("<i", data, 4*j)[0], "arm destination")
            labels.append(hex(label))
        rows.append(dict(address=hex(base_va), labels=labels, target_hex=data.hex(),
                         object_hex=bytes(20).hex(), addends=[r[3] for r in refs[5*i:5*i+5]]))
    return rows


def census(image, refs, data):
    elf = tx["ELFFile"](BytesIO(data))
    target = tx["ELFFile"](BytesIO(image.data))
    dyn = {p:b for p,i,b in struct.iter_unpack("<QQq", target.get_section_by_name(".rela.dyn").data())
           if i == 8}
    slots = {0x640b6e0:0x44f436, 0x64df520:0x1681da0, 0x64df4c0:0x1680cab, 0x64efa28:0x5cad7b0}
    check(all(dyn[k] == t for k,t in slots.items()), "RELATIVE")
    symbols = target.get_section_by_name(".dynsym")
    imports = {r["r_offset"]:symbols.get_symbol(r["r_info_sym"]).name
               for sec in (".rela.dyn",".rela.plt") for r in target.get_section_by_name(sec).iter_relocations()
               if r["r_info_type"] in (6,7)}
    stub = image.read(0x63f0a50, 6)
    check(stub[:2] == b"\xff\x25" and 0x63f0a56+struct.unpack_from("<i",stub,2)[0] == 0x64ee178,
          "unwind stub")
    check(imports[0x64df508] == "memcpy" and imports[0x64ee178] == "_Unwind_Resume", "imports")
    sym, = [s for s in elf.get_section_by_name(".symtab").iter_symbols()
            if s["st_info"]["type"] == "STT_FUNC" and "16from_transaction17h" in s.name]
    name = sym.name
    obj = q.object_function(data, name)
    raw = bytes.fromhex(obj["hex"])
    fde = image.extent(AT)
    check(sym["st_size"] == len(raw) == fde["end"]-AT == 468, "extent")
    result = q.compare(image, AT, obj)
    check(not result["unmasked_unequal_offsets"] and result["masked_bytes"] == 36, "text")
    check(result["each_symbol_one_destination"] and result["distinct_symbols_distinct_destinations"],
          "symbol mapping")
    plan = [(2, ".rodata."+name, TABLE, shift) for shift in (20,0,40)] + [
        (9, "memcpy", 0x64df508, 0), (2, ".data.rel.ro.", 0x640b6e0, 0),
        (9, "panic_const_add_overflow", 0x64df520, 0), (4, "Recovered", 0x16f2520, 0),
        (4, "_Unwind_Resume", 0x63f0a50, 0), (9, "panic_in_cleanup", 0x64df4c0, 0)]
    for r, (kind, token, dest, shift) in zip(obj["relocations"], plan, strict=True):
        i, key = r["offset"], r["object_symbol"]
        check(kind == r["kind"] and token in key and r["addend"] == shift-4, "relocation")
        check(raw[i:i+4] == bytes(4) and r["width"] == 4, "compiler field")
        check(result["symbol_to_target"][key] == [hex(dest)], "destination")
        if dest == TABLE:
            check(r["data"] == bytes(60-shift).hex(), "table suffix")
        elif dest == 0x640b6e0:
            loc = bytes.fromhex(r["data"])
            check(loc == image.read(dest,24) == struct.pack("<QQII",0,80,194,17), "panic location")
            (off, typ, sec, add), = tx["relocations"](elf,key)
            check((off,typ) == (0,1), "path pointer")
            path = sec.data()[add:add+80]
            check(path == image.read(dyn[dest],80) == (VENDOR+"/src/transaction/mod.rs").encode(), "path")
        elif dest == 0x16f2520:
            check("TxEip4844Variant" in key, "drop type")
            helper = q.object_function(data,key.removeprefix(".text."))
            drop = dict(address=hex(dest), compiler=len(helper["hex"])//2,
                        target=image.extent(dest)["end"]-dest)
            check((drop["compiler"], drop["target"]) == (985,989), "cleanup control")
    check(result["data_literals_unequal"] == 3 and result["data_literals_checked"] == 4, "data count")
    row = dict(start=AT, end=fde["end"], symbol=name, length=len(raw), source_offset=0,
               source_body_sha256=tx["sha"](raw), target_hex=image.read(AT,len(raw)).hex(),
               xrefs=refs[AT], comparison=result, relocations=obj["relocations"],
               tables=tables(image,elf,name,TABLE), unwind=base["frames"](elf,name,image,fde))
    return dict(target_sha256=v.TARGET_SHA, inputs=INPUTS, records=[row], drop=drop,
                location=path.decode(), slots={hex(k):hex(t) for k,t in slots.items()}), raw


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
            id=WINDOW_PREFIX + format(at, "x"), label="Alloy RPC Transaction<TxEnvelope>::from_transaction (0x16ef450)",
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
    prior["PLAN"][:] = [(a,) for a in [AT]]
    refs = prior["edges"](image)
    check([r["site"] for r in refs[AT]] == ["0x17201a5","0x1720bf7","0x232e5e3"], "callers")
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
    print("Dispatch", [t["labels"] for t in row["tables"]])
    print("Cleanup excluded", doc["drop"])
    try:
        tables(image,tx["ELFFile"](BytesIO(data)),row["symbol"],TABLE+4)
    except ValueError as e:
        check(str(e) == "arm destination", "control")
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
