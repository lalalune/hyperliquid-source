"""RE-011 #3918. Pretty JSON native, ERC20 and send writers, node #115. MIT."""
import argparse
import bisect
from collections import Counter
from io import BytesIO
import json
from pathlib import Path
import runpy
import struct
import subprocess as sp
import tempfile

HERE = Path(__file__).resolve().parent
ROOT = Path.cwd()
ITEMS = ROOT / "research/work-items"
prior = runpy.run_path(str(ITEMS / "RE-011-evm-hashes-2232a20/census.py"))
tx, check, v, q = [prior[k] for k in ("tx", "check", "v", "q")]
BASE = ITEMS / "RE-011-node115-evm-json-pretty-22eab20/harness"
WINDOW_PREFIX = "node115-evm-pretty-transfer-"
PLAN = [
    (0x5AF7500, [0x5089A6F], "L1ToEvmNative", "buffer"),
    (0x5AF6BB0, [0x5069134, 0x50692D3, 0x509F40F], "L1ToEvmErc20", "buffer"),
    (0x22F2810, [0x259818A], "SendToEvmData", "plain"),
    (0x5B04FE0, [0x5087AAA], "SendToEvmData", "buffer"),
    (0x2591F70, [0x22DB6B7, 0x22F294E, 0x2334F57, 0x2335231], "data entry", "plain"),
    (0x506AAC0, [0x5AE06E4, 0x5B0511B, 0x5B634E1], "data entry", "buffer"),
    (0x298C400, [0x22DB454, 0x22DB4BD, 0x22DB58F, 0x22F28B4, 0x233613B, 0x2520BCD,
                 0x25A5B05, 0x25A649D, 0x25BACFF], "recipient", "plain"),
    (0x4E2F650, [0x502EF5D, 0x5078905, 0x509B3AD, 0x50A0E2F, 0x5482BB1, 0x5AE0481,
                 0x5AE04EA, 0x5AE05BC, 0x5B05081, 0x5B63DF8], "recipient", "plain"),
    (0x298B150, [0x22A27C9, 0x22CF7A8, 0x22DB526, 0x22EA902, 0x22EA96B, 0x22EAC22,
                 0x2336E69, 0x252716C, 0x258FB91, 0x259FE05, 0x25AA25D, 0x2928AF2, 0x2928B5B],
     "address", "plain"),
    (0x4E2DCF0, [0x50521AC, 0x5081191, 0x50821F5, 0x508EA8D, 0x5A2AFF2, 0x5A2B05B,
                 0x5ABAF56, 0x5ADF285, 0x5AE0553, 0x5AF6C7F, 0x5AF6CE8, 0x5AF75FF, 0x5B648E6],
     "address", "plain"),
]
LOCATION = "/home/ubuntu/hl/code_Mainnet/z_vendor/serde_json"


def model(profile):
    source = (BASE/"src/main.rs").read_text(encoding="utf-8")
    a = source.index("    #[derive(Serialize)]\n    pub struct SendToEvmData")
    b = source.index("    #[derive(Serialize)]\n    pub struct L1ToEvmErc20")
    source = source[:a] + (HERE/"send.rs").read_text(encoding="utf-8") + source[b:]
    source = source.replace("pub send_to_evm_data: SendToEvmData", "pub send_to_evm_data: Option<SendToEvmData>")
    source = source.replace("pub ev: Vec<Ev>,", "pub ev: Vec<Ev>, pub more0:evm::Data,"
                            "pub more1:evm::Nonce,pub more2:evm::Chain,pub sends:Vec<evm::SendToEvmData>,")
    if profile != "plain":
        source += (HERE/"writer.rs").read_text(encoding="utf-8")
        source = source.replace("serde_json::to_vec_pretty(m).unwrap()",
                                "let mut v=Vec::new(); serde_json::to_writer_pretty(Buf(&mut v),m).unwrap();v")
    source = source.replace("use prims::H160;", (HERE/"address.rs").read_text(encoding="utf-8"), 1)
    return source.replace("use prims::H160;", "use super::H160;")


def build(work, test):
    vendor = ROOT/"src/node-runtime/vendor"
    remap = "--remap-path-prefix=" + str(vendor/"serde_json-1.0.154") + "=" + LOCATION
    sp.run(["cargo", "+1.95.0", "--config", 'source.crates-io.replace-with="vendored"',
            "--config", 'source.vendored.directory="' + str(vendor) + '"',
            "--config", 'build.rustflags=["' + remap + '"]', "build", "--release",
            "--offline", "--locked", "-j5", "--manifest-path", BASE/"Cargo.toml",
            "--target-dir", work/"deps"], check=True)
    sp.run(["cargo", "+1.95.0", "build", "-j5", "--release", "--offline", "--locked",
            "--manifest-path", prior["fixed"]["BASE"]/"Cargo.toml", "-p", "evm_ser",
            "--target-dir", work/"hex"], check=True)
    args = ["rustc", "+1.95.0", "--edition=2021", "--crate-name", "evm_json_pretty_22eab20",
            "-Copt-level=3", "-Coverflow-checks=y",
            *prior["extern"](work/"deps/release/deps", "serde", "serde_json", "prims"),
            *prior["extern"](work/"hex/release/deps", "const_hex")]
    for profile in ("plain", "buffer"):
        out = work/profile
        out.mkdir()
        src = out/"main.rs"
        src.write_text(model(profile), encoding="utf-8")
        if test and profile == "buffer":
            sp.run(args + [src, "--test", "-o", work/"tests"], check=True)
            log = sp.check_output([work/"tests", "--test-threads=1"]).decode()
            print(*[s for s in log.splitlines() if s.endswith(" ... ok")])
        sp.run(args + [src, "--emit=obj,link", "-Csave-temps", "-Clto=thin",
                       "-Ccodegen-units=2", "-Cllvm-args=-import-instr-limit=100",
                       "--out-dir", out], check=True)


def edges(image):
    import capstone
    md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    fdes = v.eh_frame_records(image.data, image.sections)[1]
    starts = sorted(f["start"] for f in fdes)
    hits = {site[0]: [] for site in PLAN}
    base, code = image.text()
    for opcode in (b"\xe8", b"\xe9"):
        i = -1
        while (i := code.find(opcode, i+1)) >= 0 and i+5 <= len(code):
            pc = base + i
            dest = pc + 5 + struct.unpack_from("<i", code, i+1)[0]
            if dest not in hits:
                continue
            parent = starts[bisect.bisect_right(starts, pc)-1]
            f = image.extent(parent)
            check(pc+5 <= f["end"], "caller bounds")
            ins = list(md.disasm_lite(image.read(parent, pc+5-parent), parent))
            check(ins[-1][:3] == (pc, 5, "call" if opcode == b"\xe8" else "jmp"), "edge")
            hits[dest].append(dict(site=hex(pc), parent=hex(parent), end=hex(f["end"]),
                                   raw=code[i-8:i+5].hex(), opcode=ins[-1][2]))
    return hits


def extract(out, size, token=None, exact=None):
    definitions, files, found = {}, {}, []
    for p in sorted(out.glob("evm_json_pretty_22eab20.*.o")):
        data = p.read_bytes()
        elf = tx["ELFFile"](BytesIO(data))
        for name, raw in q.data_symbols(data).items():
            definitions[name] = raw
            files[name] = elf
        for sym in elf.get_section_by_name(".symtab").iter_symbols():
            match = sym.name == exact if exact else "..evm.." + token + "$GT$9serialize17" in sym.name
            if match and sym["st_size"] == size:
                check(sym["st_info"]["type"] == "STT_FUNC", "symbol type")
                found.append((elf, sym.name, q.object_function(data, sym.name)))
    (elf, symbol, obj), = found
    pos, = [off for off, kind, sec, add in tx["relocations"](elf, ".eh_frame")
            if kind == 2 and sec.name == ".text." + symbol and add == 0]
    eh = elf.get_section_by_name(".eh_frame").data()
    cie = pos - 4 - struct.unpack_from("<I", eh, pos-4)[0]
    check(0 <= cie < pos-8 and eh[cie+4:cie+8] == bytes(4), "CIE link")
    length, = struct.unpack_from("<I", eh, cie)
    check(length >= 8 and cie+length+4 <= pos-8, "CIE bounds")
    for r in obj["relocations"]:
        name = r["object_symbol"]
        if name in definitions:
            raw = definitions[name].hex()
            check(r.setdefault("data", raw) == raw, "conflicting definitions")
    return elf, symbol, obj, definitions, files, eh[cie:cie+length+4]


def location(image, slots, unit, dest, name, data):
    _, _, _, definitions, files, _ = unit
    elf = files[name]
    sym, = elf.get_section_by_name(".symtab").get_symbol_by_name(name)
    sec = elf.get_section(sym["st_shndx"])
    rels = elf.get_section_by_name(".rela" + sec.name)
    rel, = [r for r in rels.iter_relocations() if r["r_offset"] == sym["st_value"]]
    path_sym = elf.get_section(rels["sh_link"]).get_symbol(rel["r_info_sym"])
    add = rel["r_addend"]
    check(rel["r_info_type"] == 1 and data[:8] == bytes(8), "location pointer")
    n, line, col = struct.unpack_from("<QII", data, 8)
    addr = slots[dest]
    path = definitions.get(path_sym.name)
    if path is None:
        path = elf.get_section(path_sym["st_shndx"]).data()[path_sym["st_value"]:]
    check(path[add:add+n] == image.read(addr, n) == (LOCATION + "/src/ser.rs").encode(), "path")
    return dict(slot=hex(dest), path=hex(addr), file=LOCATION + "/src/ser.rs", line=line, column=col)


def measure(image, refs, slots, plan, unit, offset):
    start, callers, token, profile = plan
    elf, symbol, obj, _, _, cie = unit
    check([(int(r["site"],16), r["opcode"]) for r in refs[start]] ==
          [(pc, "call") for pc in callers], "caller")
    c = tx["compare"](image, start, obj)
    c["symbol_to_target"] = dict(sorted(c["symbol_to_target"].items(), key=lambda p:p[1]))
    body = bytes.fromhex(obj["hex"])
    helpers, locations, keys = {}, [], []
    for r in obj["relocations"]:
        name, i = r["object_symbol"], r["offset"]
        addr, = c["symbol_to_target"][name]
        dest = int(addr, 16)
        check(r["addend"] == -4 and body[i:i+4] == bytes(4) and r["width"] == 4, "operand")
        if "data" in r:
            check(r["kind"] == 2, "PC32")
            data = bytes.fromhex(r["data"])
            if len(data) == 24:
                locations.append(location(image, slots, unit, dest, name, data))
            else:
                keys.append(data.decode())
            continue
        if r["kind"] == 9 and name.endswith("5CACHE"):
            check(body[i-3:i] == b"\x48\x8b\x05" and dest == 0x64DFA60, "feature cache")
            check(slots[dest] == 0x6500098, "cache storage")
            helpers[addr] = dict(storage=hex(slots[dest]))
            continue
        if r["kind"] == 9:
            check(body[i-2:i] == b"\xff\x15", "GOT call")
            dest = slots[dest]
        else:
            check(r["kind"] == 4 and body[i-1] == 0xe8, "direct call")
        helpers[addr] = dict(target=hex(dest), extent=image.extent(dest))
    coordinates = [(664,42)] if token == "data entry" else [(664,42),(2022,9)]
    if token in ("recipient", "address"):
        coordinates = []
        check(helpers["0x64dfa68"]["target"] == "0x5cadd50", "feature detection")
        check(keys == ["0123456789abcdef"], "hex digits")
    check([(p["line"],p["column"]) for p in locations] == coordinates, "locations")
    if token == "data entry":
        writer, = [t for s, t in c["symbol_to_target"].items() if "8prefixed17" in s]
        check(writer == ["0x25ce7e0" if profile == "plain" else "0x50b45f0"], "byte writer")
    expected = {"data entry": [], "L1ToEvmNative": ["wei", "user"],
                "L1ToEvmErc20": ["token", "system_address", "contract", "wei", "user"],
                "SendToEvmData": ["destination_recipient", "destination_chain_id", "gas_limit", "nonce", "data"]}
    if token not in ("recipient", "address"):
        check(keys == expected[token] + ["internal error: entered unreachable code"], "literal order")
    f = image.extent(start)
    check(cie == image.read(f["cie"], len(cie)), "CIE bytes")
    return dict(cie_hex=cie.hex(), start=start, end=f["end"], length=len(body), source_offset=offset,
                profile=profile, source_body_sha256=tx["sha"](body), name=token,
                symbol=symbol, comparison=c, xrefs=refs[start], relocations=obj["relocations"],
                target_hex=image.read(start,len(body)).hex(), helpers=helpers, locations=locations,
                unwind=tx["unwind"](elf,symbol,image,f))


def chain(image, out, profile, rows):
    # Follow the exact symbols chosen by the previous object relocation.
    # All intermediate windows here are already registered separately.
    if profile == "plain":
        start, field, entry, send = 0x22EA830, 0x2339440, 0x2598140, 0x22F2810
    else:
        start, field, entry, send = 0x5AF6BB0, 0x5B67A50, 0x5087A60, 0x5B04FE0
    result = []
    symbol = None
    for pc, dest in [(start, field), (field, entry), (entry, send)]:
        fde = image.extent(pc)
        elf, sym, obj, _, _, cie = extract(out, fde["end"]-pc, "L1ToEvmErc20", symbol)
        check(cie == image.read(fde["cie"], len(cie)), "adapter CIE")
        c = tx["compare"](image, pc, obj)
        c["symbol_to_target"] = dict(sorted(c["symbol_to_target"].items(), key=lambda p:p[1]))
        symbol, = [s for s, v in c["symbol_to_target"].items() if v == [hex(dest)]]
        if pc == field:
            check(c["data_literals"] == [["0x453740", b"send_to_evm_data".hex()]], "send key")
        if pc == start and profile == "buffer":
            check(sym == rows[1]["symbol"], "ERC20 symbol")
            continue
        result.append(dict(start=pc, symbol=sym, object=obj, comparison=c,
                           unwind=tx["unwind"](elf, sym, image, fde)))
    check(symbol == next(r["symbol"] for r in rows if r["start"] == send), "send symbol")
    return result


def census(image, refs, test=False):
    elf = tx["ELFFile"](BytesIO(image.data))
    slots = {addr:val for addr,info,val in struct.iter_unpack("<QQq", elf.get_section_by_name(".rela.dyn").data())
             if info == 8}
    rows, bodies = [], bytearray()
    with tempfile.TemporaryDirectory(dir=ROOT/"work") as d:
        work = Path(d)
        build(work, test)
        for plan in PLAN:
            start, sites, name, profile = plan
            exact = None
            if name == "data entry":
                parent, = [r for r in rows if r["profile"] == profile and r["name"] == "SendToEvmData"]
                exact, = [s for s, v in parent["comparison"]["symbol_to_target"].items() if v == [hex(start)]]
                check("15serialize_entry17" in exact, "entry symbol")
            if name == "recipient":
                parent, = [r for r in rows if r["start"] == 0x22F2810]
                exact, = [s for s, v in parent["comparison"]["symbol_to_target"].items() if v == ["0x298c400"]]
                check("Recipient" in exact, "recipient symbol")
            if name == "address":
                native = extract(work/profile, 453, "L1ToEvmNative")
                source = tx["compare"](image, 0x22EAB20, native[2])
                exact, = [s for s, v in source["symbol_to_target"].items() if v == ["0x298b150"]]
                check("H160" in exact, "address symbol")
            unit = extract(work/profile, image.extent(start)["end"] - start, name, exact)
            rows.append(measure(image, refs, slots, plan, unit, len(bodies)))
            bodies.extend(bytes.fromhex(unit[2]["hex"]))
            if test:
                try:
                    measure(image, refs, slots, (start, [sites[0]+1, *sites[1:]], name, profile), unit, 0)
                except ValueError as exc:
                    check(str(exc) == "caller", "wrong rejection")
                else:
                    raise ValueError("accepted shifted caller")
        if test:
            print("Rejected shifted callers")
        adapters = {p: chain(image, work/p, p, rows) for p in ("plain", "buffer")}
    return dict(target_sha256=v.TARGET_SHA, records=rows, cross_checks=adapters), bytes(bodies)


def build_delta(records, bodies_sha, census_sha):
    path = HERE.relative_to(ROOT).as_posix()
    evidence = path + "/census.json"
    source = path + "/bodies.bin"
    windows = []
    for i, r in enumerate(records):
        window = dict(id=WINDOW_PREFIX + format(r["start"], "x"), component="evm", target="node115",
                  label=f"Pretty JSON {r['name']} ({hex(r['start'])})",
                  start=r["start"], end=r["end"], target_body_sha256=r["comparison"]["target"]["sha256"],
                  source=dict(path=source, encoding="binary", offset=r["source_offset"], length=r["length"],
                              body_sha256=r["source_body_sha256"]),
                  source_kind="first-party clean-room rebuild",
                  boundary_basis="Full #115 FDE, field call xrefs, rustc 1.95.0 STT_FUNC, CFI and literals",
                  evidence=evidence, relocations=dict(path=evidence, pointer=["records", i, "relocations"]))
        if r["name"] in ("data entry", "recipient", "address"):
            window.update(component="foundation", dependency="vendored-crates",
                          source_kind="sysroot and published-crate rebuild")
        windows.append(window)
    return dict(windows=windows, evidence_sha256={evidence: census_sha, source: bodies_sha})


def register():
    import register_census_delta
    pretty = {name for name in ("fp-evm.json", "dep-vendored-crates-06.json")
              if (ROOT/"research/byte-windows"/name).read_bytes().startswith(b"{\n")}
    register_census_delta.register(HERE)
    index = ROOT / "research/byte-windows.json"
    doc = json.loads(index.read_bytes())
    rows = [w for w in doc["windows"] if w["id"].startswith(WINDOW_PREFIX)]
    check(len(rows) == len(PLAN), "registered entries")
    outputs = {index: doc}
    for row in rows:
        doc["windows"].remove(row)
        filename = "dep-vendored-crates-06.json" if "dependency" in row else "fp-evm.json"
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
    refs = edges(image)
    result, body = census(image, refs, True)
    second, other = census(image, refs)
    check(other == body, "second build body")
    prior["replay"](json.dumps(result).encode(), json.dumps(second).encode())
    for row in result["records"]:
        c = row["comparison"]
        print("Two builds", hex(row["start"]), hex(row["end"]), "via", len(row["xrefs"]), "direct edges",
              "raw equal", c["raw_equal_bytes"], "/", row["length"], "masked", c["masked_bytes"],
              "unmasked differences", c["unmasked_unequal_offsets"], "literals", c["data_literals_checked"])
        i = row["source_offset"]
        raw = body[i:i+row["length"]]
        tx["controls"](image, row, raw)
        rels = [dict(r) for r in row["relocations"]]
        first = next(r for r in rels if "data" in r)
        first["data"] = "00" + first["data"][2:]
        try:
            tx["compare"](image, row["start"], dict(hex=raw.hex(), relocations=rels))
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
            prior["replay"](stored, data)
        else:
            check(stored == data, name + " drift")
        print(name, tx["sha"](stored))
    if args.register:
        register()
