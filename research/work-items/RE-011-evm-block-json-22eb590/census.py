"""RE-011 #3918. Node #115 Block defaults, JSON block reader, transfers and result cleanup. MIT."""
import argparse
from collections import Counter
from io import BytesIO
import json
import os
from pathlib import Path
import capstone
import runpy
import shutil
import struct
import subprocess as sp
import tempfile

HERE = Path(__file__).resolve().parent
ROOT = Path.cwd()
ITEMS = ROOT / "research/work-items"
packet = runpy.run_path(str(ITEMS / "RE-011-evm-json-tx-1eddfc0/census.py"))
prior, tx, check, v, q, BASE, replay, descriptor, compare = [
    packet[k] for k in ("prior", "tx", "check", "v", "q", "BASE", "replay", "descriptor", "compare")
]
WINDOW_PREFIX = "node115-evm-block-json-"
# The first four are first-party. Container readers belong to serde/json,
# the last six drop specializations to rust-core.
PLAN = [
    (0x22EB590, "EvmBlock", [0x1E967A2, 0x1E96C3D, 0x22ACF3F], "8EvmBlock StrRead 11deserialize"),
    (0x1F64DE0, "L1ToEvmNativeTokenTransfer", [0x26887DD], "deserialize_struct L1ToEvmNativeTokenTransfer StrRead"),
    (0x434B950, "BuildBlockContext::big", [], "BuildBlockContext3big"),
    (0x434B9A0, "BuildBlockContext::small", [], "BuildBlockContext5small"),
    (0x22ACE50, "Option<EvmBlock>", [0x1EE41F1, 0x1EE4769], "Option 8EvmBlock StrRead 11deserialize"),
    (0x4519ED0, "Option<EvmBlock>", [0x40C77D1, 0x40C7CDB], "Option 8EvmBlock StrRead 11deserialize"),
    (0x1E2A290, "Vec<ERC20> sequence", [0x1D713D7, 0x1E96945], "deserialize_seq VecVisitor L1ToEvmErc20Transfer StrRead"),
    (0x1E2E3F0, "VecDeque<ERC20> sequence", [0x1D6ECB2, 0x1E96483], "deserialize_seq SeqVisitor L1ToEvmErc20Transfer StrRead"),
    (0x26786E0, "Vec<ERC20> visitor", [0x1E2A352], "visit_seq VecVisitor L1ToEvmErc20Transfer StrRead"),
    (0x38AF760, "Vec<ERC20> visitor", [0x3FCF182], "visit_seq VecVisitor L1ToEvmErc20Transfer StrRead"),
    (0x1D9F8B0, "Vec<ERC20> result drop", [0x1E2A4EE, 0x1E2A4FD], "3vec3Vec L1ToEvmErc20Transfer"),
    (0x1DA33B0, "VecDeque<ERC20> result drop", [0x1E2E79F, 0x1E2E7F6], "VecDeque L1ToEvmErc20Transfer"),
    (0x1DB8D20, "TxEip1559Wire result drop", [0x1E49A23, 0x1E49A35, 0x1E49A54, 0x1E49A66], "TxEip1559Wire"),
    (0x1DB8E10, "TxEip2930Wire result drop", [0x1EDD207, 0x1EDD219, 0x1EDD238, 0x1EDD24A], "TxEip2930Wire"),
    (0x1D92C50, "SealedBlockWire result drop", [0x1E8C1EB, 0x1E8C200, 0x1E8C215, 0x1E8C22A], "SealedBlockWire"),
    (0x1D9DAE0, "EvmState result drop", [0x1F8BB05, 0x1F8BB17, 0x1F8BB29, 0x1F8BB3B], "8EvmState"),
]
DEFAULTS = {
    0x434B950: (0x64E2990, [0x1E97885, 0x1E97D59, 0x4046A3A, 0x4046EFA]),
    0x434B9A0: (0x64E2988, [0x1E97333, 0x1E97C93, 0x404653A, 0x4046E50]),
}
LOCATION = "/home/ubuntu/hl/code_Mainnet/z_vendor/serde_json"


def build(work, test):
    vendor = ROOT/"src/global-constants/vendor/serde_json-1.0.152"
    h = work/"h"
    shutil.copytree(BASE, h)
    for path in list(h.rglob("Cargo.toml")) + [h/"Cargo.lock"]:
        text = path.read_text(encoding="utf-8").replace("../../../../../src/", str(ROOT)+"/src/")
        text = text.replace("../../../../", str(ROOT)+"/")
        text = text.replace("src/node-runtime/vendor/serde_json-1.0.154",
                            "src/global-constants/vendor/serde_json-1.0.152")
        path.write_text(text.replace("1.0.154", "1.0.152"), encoding="utf-8")
    node = h/"l/src/node.rs"
    node.write_text(node.read_text(encoding="utf-8") + (HERE/"retain.rs").read_text(encoding="utf-8"), encoding="utf-8")
    lib = h/"l/src/lib.rs"
    head = "    use_it::<HyperEvm>(b);"
    check(lib.read_text(encoding="utf-8").count(head) == 1, "entry")
    lib.write_text(lib.read_text(encoding="utf-8").replace(head, head+"\n    node::keep_errors::<u8>();"), encoding="utf-8")
    flags = f"-Csave-temps -Csymbol-mangling-version=v0 --remap-path-prefix={vendor}={LOCATION}"
    env = dict(os.environ, RUSTFLAGS=flags, CARGO_INCREMENTAL="0")
    args = ["--offline", "--release", "--locked", "-j5",
            "--target-dir", work/"out", "--manifest-path", h/"Cargo.toml"]
    sp.run(["cargo", "+1.95.0", "build", *args], env=env, check=True)
    if test:
        (h/"l/tests").mkdir(exist_ok=True)
        shutil.copyfile(HERE/"checks.rs", h/"l/tests/records.rs")
        log = sp.check_output(["cargo", "+1.95.0", "test", *args, "-p", "alt_evm_decode",
                               "--test", "records", "--", "--test-threads=1"], env=env).decode()
        print(*[line for line in log.splitlines() if line.endswith(" ... ok")])
    return work/"out/release/deps"


def objects(out):
    defs, funcs = {}, {}
    for p in sorted(out.glob("*bin-*.rcgu.o.rcgu.o")):
        data = p.read_bytes()
        elf = tx["ELFFile"](BytesIO(data))
        for k, x in q.data_symbols(data).items():
            if k.startswith("anon."):
                check(k not in defs or defs[k][0] == x, "definition collision")
                defs[k] = (x, elf)
        if ".alt_evm_decode-" not in p.name:
            continue
        for sym in elf.get_section_by_name(".symtab").iter_symbols():
            if not sym["st_size"] or sym["st_info"]["type"] != "STT_FUNC":
                continue
            name = sym.name
            for _, token, _, subs in PLAN:
                if token.endswith("result drop"):
                    subs += " drop_in_place 6Result serde_json5error5Error"
                if not all(part in name for part in subs.split()):
                    continue
                funcs.setdefault((token, sym["st_size"]), {})[name] = (data, elf)
    return defs, funcs


def no_personality(elf, symbol):
    pos, = [off for off, kind, sec, add in tx["relocations"](elf, ".eh_frame")
            if kind == 2 and sec.name == ".text." + symbol and add == 0]
    eh = elf.get_section_by_name(".eh_frame").data()
    cie = pos - 4 - struct.unpack_from("<I", eh, pos-4)[0]
    check(0 <= cie < pos-8 and eh[cie+4:cie+8] == bytes(4), "CIE link")
    length, = struct.unpack_from("<I", eh, cie)
    check(length >= 8 and cie+length+4 <= pos-8 and eh[cie+9:cie+12] == b"zR\0", "CIE bounds")
    return eh[cie:cie+length+4]


def indirect(image, slots, start):
    slot, sites = DEFAULTS[start]
    check(slots[slot] == start, "default GOT")
    refs = []
    md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    for parent in (0x1E95B10, 0x4044CE0):
        f = image.extent(parent)
        cursor = parent
        for ins in md.disasm(image.read(parent, f["end"]-parent), parent):
            cursor += ins.size
            if ins.bytes[:2] == b"\xff\x15" and ins.size == 6:
                if cursor + struct.unpack("<i", ins.bytes[2:])[0] == slot:
                    refs.append(dict(site=hex(ins.address), parent=hex(parent), slot=hex(slot),
                                     opcode="indirect call", raw=ins.bytes.hex(), extent=f))
        check(cursor == f["end"], "parent decode")
    check([int(r["site"], 16) for r in refs] == sites, "default xrefs")
    return refs


def controls(image, row, body):
    rels = row["relocations"]
    for name, b, rr in [("short", body[:-1], rels), ("long", body + bytes(1), rels),
                        ("changed opcode", bytes([body[0]^1])+body[1:], rels),
                        ("missing relocation", body, rels[1:]),
                        ("duplicate relocation", body, rels+rels[:1])]:
        if not rels and name.endswith("relocation"):
            continue
        try:
            compare(image, row["start"], dict(hex=b.hex(), relocations=rr))
        except ValueError as exc:
            print(f"reject {name}: {exc}")
        else:
            raise ValueError("accepted " + name)


def measure(image, slots, refs, units, plan, offset):
    start, token, sites, _ = plan
    check([(int(r["site"], 16), r["opcode"]) for r in refs[start]] ==
          [(pc, "call") for pc in sites], "caller")
    f = image.extent(start)
    defs, funcs = units
    (symbol, (data, elf)), = funcs[token, f["end"]-start].items()
    obj = q.object_function(data, symbol)
    body = bytes.fromhex(obj["hex"])
    if f["lsda"] is None:
        cie = no_personality(elf, symbol)
        target = image.read(f["cie"], len(cie))
        check(target == cie, "CIE")
    else:
        cie = packet["source_cie"](elf, symbol)
        target = image.read(f["cie"], len(cie))
        check(cie[19:23] == bytes(4) and cie == target[:19]+bytes(4)+target[23:], "CIE")
        ref = f["cie"]+19+struct.unpack_from("<i", target, 19)[0]
        check(ref == 0x64EFA28 and slots[ref] == 0x5CAD7B0, "personality ref")
    bindings, descriptors, tables = {}, {}, []
    for r in obj["relocations"]:
        k, i = r["object_symbol"], r["offset"]
        check(r["addend"] == -4 and body[i:i+4] == bytes(4) and r["width"] == 4, "operand")
        dest = start+i+4+struct.unpack("<i", image.read(start+i,4))[0]
        if k in defs:
            check(r.setdefault("data", defs[k][0].hex()) == defs[k][0].hex(), "constant")
        if "data" in r:
            check(r["kind"] == 2, "PC32 data")
            if k.startswith(".data.rel.ro") or (k in defs and defs[k][0].startswith(bytes(8))):
                descriptors[hex(dest)] = descriptor(image, slots, defs, elf, k, dest, bytes.fromhex(r["data"]))
            continue
        if k == "memcpy":
            check(r["kind"] == 9 and dest == 0x64DF508, "memcpy slot")
            bindings[hex(dest)] = "memcpy"
        elif k == "_Unwind_Resume":
            check(r["kind"] == 4 and dest == 0x63F0A50, "unwind PLT")
            bindings[hex(dest)] = "_Unwind_Resume"
        else:
            check(r["kind"] in (4,9) or (r["kind"] == 2 and "Display3fmt" in k), "code link")
            bindings[hex(dest)] = image.extent(slots[dest] if r["kind"] == 9 else dest)
    xrefs = indirect(image, slots, start) if start in DEFAULTS else refs[start]
    c = compare(image, start, obj)
    c["symbol_to_target"] = dict(sorted(c["symbol_to_target"].items(), key=lambda p:p[1]))
    return dict(start=start, end=f["end"], name=token, length=len(body), source_offset=offset,
                source_body_sha256=tx["sha"](body), target_hex=image.read(start,len(body)).hex(),
                symbol=symbol, comparison=c, relocations=obj["relocations"], xrefs=xrefs,
                helpers=bindings, descriptors=descriptors, tables=tables, cie_hex=cie.hex(), target_cie=target.hex(),
                unwind=tx["unwind"](elf,symbol,image,f)), body


def census(image, refs, test=False):
    elf = tx["ELFFile"](BytesIO(image.data))
    slots = {addr:val for addr,info,val in struct.iter_unpack("<QQq", elf.get_section_by_name(".rela.dyn").data())
             if info == 8}
    for section, slot, typ, name in [(".rela.dyn", 0x64DF508, 6, "memcpy"),
                                     (".rela.plt", 0x64EE178, 7, "_Unwind_Resume")]:
        entry, = [r for r in elf.get_section_by_name(section).iter_relocations() if r["r_offset"] == slot]
        check(entry["r_info_type"] == typ and
              elf.get_section_by_name(".dynsym").get_symbol(entry["r_info_sym"]).name == name, "external")
    check(image.read(0x63F0A50,6) == b"\xff\x25"+struct.pack("<i",0x64EE178-0x63F0A56), "PLT")
    rows, bodies = [], bytearray()
    with tempfile.TemporaryDirectory(dir=ROOT/"work") as d:
        units = objects(build(Path(d), test))
        for plan in PLAN:
            row, raw = measure(image, slots, refs, units, plan, len(bodies))
            rows.append(row)
            bodies.extend(raw)
    for source, dest in [(4, 0), (6, 8), (6, 10), (7, 11)]:
        links = rows[source]["comparison"]["symbol_to_target"]
        symbol = rows[dest]["symbol"]
        key, = [k for k in links if k.removeprefix(".text.") == symbol]
        check(links[key] == [hex(rows[dest]["start"])], "reader link")
    check(rows[4]["symbol"] == rows[5]["symbol"] and rows[8]["symbol"] == rows[9]["symbol"], "copies")
    check(slots[0x64E25A8] == 0x41D5D90 and "0x64e25a8" in rows[0]["helpers"], "block conversion")
    for i, dest in [(5, 0x4212D60), (8, 0x1E6CB10), (9, 0x40CD750)]:
        key, = [k for k in rows[i]["comparison"]["symbol_to_target"]
                if "deserialize_struct" in k or "8EvmBlock" in k]
        check(rows[i]["comparison"]["symbol_to_target"][key] == [hex(dest)], "second copy link")
    if test:
        try:
            indirect(image, {**slots, 0x64E2988: 0x434B950}, 0x434B9A0)
        except ValueError as exc:
            check(str(exc) == "default GOT", "wrong rejection")
            print("Rejected swapped default")
        else:
            raise ValueError("accepted swapped default")
        altered = bytearray(bodies[:rows[0]["length"]])
        check(altered[991] == 0x8D, "expected lea")
        altered[991] = 0x8B
        try:
            compare(image, rows[0]["start"], dict(hex=altered.hex(), relocations=rows[0]["relocations"]))
        except ValueError as exc:
            check(str(exc) == "text differs", "wrong rejection")
            print("Rejected mov at +991")
        else:
            raise ValueError("accepted wrong argument")
    return dict(target_sha256=v.TARGET_SHA, records=rows), bytes(bodies)


def build_delta(records, bodies_sha, census_sha):
    path = HERE.relative_to(ROOT).as_posix()
    evidence = path + "/census.json"
    source = path + "/bodies.bin"
    windows = []
    for i, r in enumerate(records):
        window = dict(id=WINDOW_PREFIX + format(r["start"], "x"), component="evm", target="node115",
                  label=f"StrRead JSON {r['name']} ({hex(r['start'])})",
                  start=r["start"], end=r["end"], target_body_sha256=r["comparison"]["target"]["sha256"],
                  source=dict(path=source, encoding="binary", offset=r["source_offset"], length=r["length"],
                              body_sha256=r["source_body_sha256"]),
                  source_kind="first-party clean-room rebuild",
                  boundary_basis="Full #115 FDE, field call xrefs, rustc 1.95.0 STT_FUNC, CFI and literals",
                  evidence=evidence, relocations=dict(path=evidence, pointer=["records", i, "relocations"]))
        if not r["relocations"]:
            del window["relocations"]
            window["label"] = r["name"] + " (" + hex(r["start"]) + ")"
        if i >= 4:
            window.update(component="foundation", dependency="rust-core" if i >= 10 else "vendored-crates",
                          source_kind="sysroot and published-crate rebuild")
        windows.append(window)
    return dict(windows=windows, evidence_sha256={evidence: census_sha, source: bodies_sha})


def register():
    import register_census_delta
    pretty = {name for name in ("fp-evm.json", "dep-vendored-crates-06.json", "dep-rust-core-02.json")
              if (ROOT/"research/byte-windows"/name).read_bytes().startswith(b"{\n")}
    register_census_delta.register(HERE)
    index = ROOT / "research/byte-windows.json"
    doc = json.loads(index.read_bytes())
    rows = [w for w in doc["windows"] if w["id"].startswith(WINDOW_PREFIX)]
    check(len(rows) == len(PLAN), "registered entries")
    outputs = {index: doc}
    for row in rows:
        doc["windows"].remove(row)
        filename = {"rust-core": "dep-rust-core-02.json",
                    "vendored-crates": "dep-vendored-crates-06.json"}.get(row.get("dependency"), "fp-evm.json")
        shard = ROOT / "research/byte-windows" / filename
        if shard not in outputs:
            outputs[shard] = json.loads(shard.read_bytes())
        outputs[shard]["windows"].append(row)
    for p, data in outputs.items():
        style = dict(indent=2) if p.name in pretty else dict(separators=(",", ":"))
        p.write_text(json.dumps(data, **style) + "\n", encoding="utf-8")


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--write", action="store_true")
    parser.add_argument("--register", action="store_true")
    args = parser.parse_args()
    image = v.Image(v.TARGET.read_bytes())
    print("RE-011 #3918 node #115", v.TARGET_SHA)
    fdes = v.eh_frame_records(image.data, image.sections)[1]
    index = {f["start"]: f for f in fdes}
    counts = Counter(f["start"] for f in fdes)
    def extent(a):
        check(counts[a] == 1, "unique FDE " + hex(a))
        return index[a]
    image.extent = extent
    prior["PLAN"][:] = PLAN
    refs = prior["edges"](image)
    result, body = census(image, refs, True)
    second, other = census(image, refs)
    check(other == body, "second build body")
    replay(json.dumps(result).encode(), json.dumps(second).encode())
    for row in result["records"]:
        c = row["comparison"]
        print("Two builds", hex(row["start"]), hex(row["end"]), "via", len(row["xrefs"]), "edges",
              "raw equal", c["raw_equal_bytes"], "/", row["length"], "masked", c["masked_bytes"],
              "unmasked differences", c["unmasked_unequal_offsets"], "literals", c["data_literals_checked"])
        i = row["source_offset"]
        raw = body[i:i+row["length"]]
        controls(image, row, raw)
        rels = [dict(r) for r in row["relocations"]]
        if not any("data" in r for r in rels):
            continue
        first = next(r for r in rels if "data" in r)
        first["data"] = f'{int(first["data"][:2],16)^1:02x}' + first["data"][2:]
        try:
            compare(image, row["start"], dict(hex=raw.hex(), relocations=rels))
        except ValueError as exc:
            check(str(exc) == "unexpected data mismatch", "wrong rejection")
            print("Rejected changed literal")
        else:
            raise ValueError("accepted altered literal")
    for name, data in [("bodies.bin", body), ("census.json", (json.dumps(result, indent=2) + "\n").encode())]:
        if args.write:
            (HERE / name).write_bytes(data)
        stored = (HERE / name).read_bytes()
        if name == "census.json":
            replay(stored, data)
        else:
            check(stored == data, name + " drift")
        print(name, tx["sha"](stored))
    if args.register:
        register()
