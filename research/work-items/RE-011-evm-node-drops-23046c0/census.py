"""RE-011 #3918. Compare the #115 node block drop through all signed variants. MIT."""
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
block = runpy.run_path(str(ITEMS/"RE-011-evm-block-json-22eb590/census.py"))
packet, prior, tx, q, v, check = (block[k] for k in ("packet", "prior", "tx", "q", "v", "check"))
WINDOW_PREFIX = "node115-evm-node-drop-"
NEW = {0x23046C0, 0x23001A0}
# Demangled drop types and all local direct children (including tail jumps).
PLAN = {
    0x230BC40: ("hlevm::EvmBlock", [0x23046C0, 0x23046C0]),
    0x23046C0: ("hlevm::BlockBody", [0x2303080, 0x2311F50, 0x2311F50]),
    0x2303080: ("alloc::vec::Vec<rethp::TransactionSigned>", [0x23001A0, 0x23001A0]),
    0x2311F50: ("alloc::vec::Vec<rethp::Header>", []),
    0x23001A0: ("rethp::TransactionSigned", [0x22FB2F0, 0x230FE00, 0x22FB3F0, 0x230FEC0]),
    0x22FB2F0: ("rethp::Signed<rethp::TxEip1559Wire>", []),
    0x22FB3F0: ("rethp::Signed<rethp::TxEip2930Wire>", []),
    0x230FE00: ("rethp::TxEip4844Wire", []),
    0x230FEC0: ("rethp::TxEip7702<rethp::SignedAuthorization>", []),
}


def build(work):
    h = work/"model"
    shutil.copytree(ITEMS/"RE-011-node115-evm-block-node-176cc20/harness", h)
    shutil.copyfile(ITEMS/"RE-011-evm-tx-collect-1768fe0/transactions.rs", h/"rethp/src/lib.rs")
    shutil.copyfile(HERE/"roots.rs", h/"src/main.rs")
    out = work/"target"
    sp.run(["cargo", "+1.95.0", "rustc", "--offline", "--release", "--locked",
            "--manifest-path", h/"Cargo.toml", "-j5", "--target-dir", out, "--",
            "-Csave-temps", "-Ccodegen-units=1"], check=True)
    obj, = (out/"release/deps").glob("evm_block_node_176cc20-*.evm_block_node_176cc20.*rcgu.o")
    return obj.read_bytes()


def symbols(elf):
    funcs = [s for s in elf.get_section_by_name(".symtab").iter_symbols()
             if s["st_info"]["type"] == "STT_FUNC" and s["st_size"] and "drop_in_place" in s.name]
    names = sp.check_output(["c++filt", "-s", "rust", "-i", *[s.name for s in funcs]]).decode().splitlines()
    found = dict(zip(names, funcs, strict=True))
    check(len(found) == len(funcs), "ambiguous path")
    return {name: found["core::ptr::drop_in_place<" + name + ">"]
            for name in [x[0] for x in PLAN.values()] + ["hlevm::BlockBodyWire", "rethp::TransactionSignedWire"]}


def frames(elf, name, image, fde):
    unwind = tx["unwind"](elf, name, image, fde)
    personality = fde["lsda"] is not None
    cie = (packet["source_cie"] if personality else block["no_personality"])(elf, name)
    target = image.read(fde["cie"], len(cie))
    if personality:
        check(fde["cie"] + 19 + struct.unpack_from("<i", target, 19)[0] == 0x64efa28, "personality")
        check(cie == target[:19] + bytes(4) + target[23:], "personality CIE")
    else:
        check(cie == target, "plain CIE")
    return dict(**unwind, object_cie=cie.hex(), target_cie=target.hex())


def census(image, refs, data):
    elf = tx["ELFFile"](BytesIO(data))
    symbols_by_type = symbols(elf)
    names = {a:symbols_by_type[t].name for a,(t,_) in PLAN.items()}
    reverse = {".text."+s:a for a,s in names.items()}
    slots = tx["dynamic"](image)
    dyn = tx["ELFFile"](BytesIO(image.data)).get_section_by_name(".rela.dyn")
    extra = {a:b for a,i,b in struct.iter_unpack("<QQq", dyn.data()) if i == 8 and a in (0x642DE88, 0x64EFA28)}
    check(extra == {0x642DE88:0x442E47, 0x64EFA28:0x5CAD7B0}, "Location and personality")
    rows, bodies = [], bytearray()
    for at,(typ, children) in PLAN.items():
        fde = image.extent(at)
        name = names[at]
        obj = q.object_function(data, name)
        raw = bytes.fromhex(obj["hex"])
        check(symbols_by_type[typ]["st_size"] == len(raw) == fde["end"]-at, "extent")
        tables, links, locations = [], [], []
        for r in obj["relocations"]:
            k, off = r["object_symbol"], r["offset"]
            check(r["width"] == 4 and r["addend"] == -4 and raw[off:off+4] == bytes(4), "field")
            pc = at+off
            addr = pc+4+struct.unpack("<i", image.read(pc,4))[0]
            if k in reverse:
                check(r["kind"] == 4 and addr == reverse[k], "child symbol")
                check(any(x["parent"] == hex(at) and x["site"] == hex(pc-1) for x in refs[addr]), "edge")
                links.append(addr)
            elif k == ".rodata."+name:
                check(addr == 0x5e9d4c and r["kind"] == 2, "dispatch")
                tables.append(packet["table"](image, elf, name, at, addr, 4))
                check(r.pop("data") == tables[0]["object_hex"], "table bytes")
            elif "data" in r:
                check(r["kind"] == 2 and addr in (0x5eb26c,0x642de88), "panic reference")
                if addr == 0x642de88:
                    loc = packet["descriptor"](image, extra, {}, elf, k, addr, bytes.fromhex(r["data"]))
                    locations.append(loc)
            elif k == "_Unwind_Resume":
                check(r["kind"] == 4 and addr == 0x63f0a50, "PLT")
            else:
                check(r["kind"] == 9, "GOT")
                expected, = [slot for token,slot in [("_rjem_sdallocx",0x64df4a0),
                             ("panic_in_cleanup",0x64df4c0), ("panic_fmt",0x64df6b8)] if token in k]
                check(addr == expected and hex(addr) in slots, "GOT binding")
        check(links == children and len(tables) == int(at == 0x23001a0), "dispatch links")
        result = tx["compare"](image, at, obj)
        rows.append(dict(start=at, end=fde["end"], name=typ, symbol=name, length=len(raw),
                         source_offset=len(bodies), source_body_sha256=tx["sha"](raw),
                         target_hex=image.read(at,len(raw)).hex(), xrefs=refs[at], tables=tables,
                         locations=locations, comparison=result, relocations=obj["relocations"],
                         unwind=frames(elf, name, image, fde)))
        bodies.extend(raw)
    controls = {}
    for a,t in [(0x23046c0,"hlevm::BlockBodyWire"), (0x23001a0,"rethp::TransactionSignedWire")]:
        size = symbols_by_type[t]["st_size"]
        check(size != image.extent(a)["end"]-a, "wire control")
        controls[t] = size
    return dict(target_sha256=v.TARGET_SHA, slots=slots, extra_slots={hex(k):hex(vv) for k,vv in extra.items()},
                wire_lengths=controls, records=rows), bytes(bodies)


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
            id=WINDOW_PREFIX + format(at, "x"), label=f'HyperEVM node {r["name"]} drop ({at:#x})',
            component="foundation", dependency="rust-core", target="node115",
            start=at, end=r["end"], target_body_sha256=r["comparison"]["target"]["sha256"],
            source=dict(path=source, encoding="binary", offset=r["source_offset"], length=r["length"],
                        body_sha256=r["source_body_sha256"]),
            source_kind="independent model with sysroot and published-crate rebuild",
            boundary_basis="Full #115 FDE, rustc 1.95.0 post-ThinLTO FUNC, caller and child bindings, CFI and LSDA",
            evidence=evidence, relocations=dict(path=evidence, pointer=["records", i, "relocations"])))
    return dict(windows=windows, evidence_sha256={evidence: census_sha, source: bodies_sha})


def register():
    import register_census_delta
    index = ROOT/"research/byte-windows.json"
    shard = ROOT/"research/byte-windows/dep-rust-core-02.json"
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
    prior["PLAN"][:] = [(a,) for a in PLAN]
    refs = prior["edges"](image)
    check({x["parent"] for x in refs[0x23046c0]} == {"0x230bc40","0x230e6e0","0x232dff0"}, "block callers")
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
    print("Wire extent controls", doc["wire_lengths"])
    for row in doc["records"]:
        a, i, n = row["start"], row["source_offset"], row["length"]
        c = row["comparison"]
        print("Two builds", hex(a), hex(a+n), "via", len(row["xrefs"]), "edges",
              "raw equal", c["raw_equal_bytes"], "/", n, "masked", c["masked_bytes"],
              "unmasked differences", c["unmasked_unequal_offsets"])
        packet["controls"](image, row, body[i:i+n])
    elf = tx["ELFFile"](BytesIO(data))
    name = symbols(elf)["rethp::TransactionSigned"].name
    try:
        packet["table"](image, elf, name, 0x23001a0, 0x5e9d4d, 4)
    except ValueError as exc:
        check(str(exc) == "arm address", "wrong table rejection")
        print("Rejected shifted table")
    else:
        raise ValueError("accepted shifted table")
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
