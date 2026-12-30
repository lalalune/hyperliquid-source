"""RE-011 #3918. Node #115 JSON transaction records and vector visitors. MIT."""
import argparse
from collections import Counter
from io import BytesIO
import json
import os
from pathlib import Path
import re
import runpy
import shutil
import struct
import subprocess as sp
import tempfile

HERE = Path(__file__).resolve().parent
ROOT = Path.cwd()
ITEMS = ROOT / "research/work-items"
prior = runpy.run_path(str(ITEMS / "RE-011-evm-hashes-2232a20/census.py"))
tx, check, v, q = [prior[k] for k in ("tx", "check", "v", "q")]
BASE = ITEMS / "RE-011-node115-evm-json-readers/harness"
WINDOW_PREFIX = "node115-evm-json-tx-"
PLAN = [
    (0x268D460, "VecVisitor", [0x1E30D72], 0),
    (0x38A1870, "VecVisitor", [0x3FC23E2], 0),
    (0x1F5D640, "TransactionSignedWire", [0x1DC6CF1, 0x268D516], 0),
    (0x1F576F0, "TxLegacyWire", [0x2335CB4], 8),
    (0x1EDB120, "TxEip2930Wire", [0x2335E1C], 9),
    (0x1E475F0, "TxEip1559Wire", [0x2335D77], 10),
    (0x1EDDFC0, "TxEip4844Wire", [0x2335DCD], 12),
    (0x1EFCA80, "SignedAuthorizationWire", [0x26800E5], 0),
    (0x2335B90, "TransactionWire", [0x1F5D965, 0x1F5DCA6], 11),
    (0x3FF4FB0, "TxLegacyWire", [0x44F1104], 8),
    (0x3FDCC90, "TxEip2930Wire", [0x44F126C], 9),
    (0x40D0530, "TxEip1559Wire", [0x44F11C7], 10),
    (0x41219E0, "TxEip4844Wire", [0x44F121D], 12),
    (0x4077E60, "TxEip7702Wire", [0x44F1171], 11),
    (0x401F5F0, "SignedAuthorizationWire", [0x38A40E5], 0),
    (0x40E4060, "BlockBodyWire", [0x4070FDA, 0x4071243], 0),
    (0x44F0FE0, "TransactionWire", [0x4066115, 0x4066456], 11),
    (0x40CBD40, "L1ToEvmNativeTokenTransfer", [0x389CFED], 0),
    (0x40CD750, "L1ToEvmErc20Transfer", [0x38AF82E, 0x3FC4F3F], 14),
]
LOCATION = "/home/ubuntu/hl/code_Mainnet/z_vendor/serde_json"


def build(work, test, opt, other, full):
    vendor = ROOT/"src/global-constants/vendor/serde_json-1.0.152"
    h = work/"h"
    shutil.copytree(BASE, h)
    for path in list(h.rglob("Cargo.toml")) + [h/"Cargo.lock"]:
        text = path.read_text(encoding="utf-8").replace("../../../../../src/", str(ROOT)+"/src/")
        text = text.replace("../../../../", str(ROOT)+"/")
        text = text.replace("src/node-runtime/vendor/serde_json-1.0.154",
                            "src/global-constants/vendor/serde_json-1.0.152")
        path.write_text(text.replace("1.0.154", "1.0.152"), encoding="utf-8")
    if other:
        lib = h/"l/src/lib.rs"
        head = "fn wire_records(b: &[u8]) {"
        check(lib.read_text(encoding="utf-8").count(head) == 1, "entry")
        lib.write_text(lib.read_text(encoding="utf-8").replace(head, head+" keep_errors();") +
                       (HERE/"other.rs").read_text(encoding="utf-8"), encoding="utf-8")
    flags = f"-Csave-temps -Csymbol-mangling-version=v0 --remap-path-prefix={vendor}={LOCATION}"
    env = dict(os.environ, RUSTFLAGS=flags, CARGO_INCREMENTAL="0")
    args = ["--config", f"profile.release.opt-level={opt}", "--offline", "--release", "--locked", *([] if full else ["--features", "wire-only"]), "-j5",
            "--target-dir", work/"out", "--manifest-path", h/"Cargo.toml"]
    sp.run(["cargo", "+1.95.0", "build", *args], env=env, check=True)
    if test:
        (h/"l/tests").mkdir(exist_ok=True)
        shutil.copyfile(HERE/("transfer.rs" if full else "records.rs"), h/"l/tests/records.rs")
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
            for _, token, _, _ in PLAN:
                if token not in name or "StrRead" not in name:
                    continue
                if token == "VecVisitor":
                    if "visit_seq" not in name or "TransactionSignedWire" not in name:
                        continue
                elif token == "TransactionWire":
                    if "15TransactionWire" not in name or "11deserialize" not in name or "___" in name:
                        continue
                elif "deserialize_struct" not in name or "___Visitor" not in name:
                    continue
                funcs.setdefault((token, sym["st_size"]), {})[name] = (data, elf)
    return defs, funcs


def source_cie(elf, symbol):
    pos, = [off for off, kind, sec, add in tx["relocations"](elf, ".eh_frame")
            if kind == 2 and sec.name == ".text." + symbol and add == 0]
    eh = elf.get_section_by_name(".eh_frame").data()
    cie = pos - 4 - struct.unpack_from("<I", eh, pos-4)[0]
    check(0 <= cie < pos-8 and eh[cie+4:cie+8] == bytes(4), "CIE link")
    length, = struct.unpack_from("<I", eh, cie)
    check(length >= 8 and cie+length+4 <= pos-8, "CIE bounds")
    personality, = [r for r in elf.get_section_by_name(".rela.eh_frame").iter_relocations()
                    if r["r_offset"] == cie+19]
    name = elf.get_section_by_name(".symtab").get_symbol(personality["r_info_sym"]).name
    check(name == "DW.ref.rust_eh_personality" and personality["r_info_type"] == 2
          and personality["r_addend"] == 0, "personality")
    return eh[cie:cie+length+4]


def table(image, elf, symbol, start, addr, count):
    section = ".rodata." + symbol
    raw = elf.get_section_by_name(section).data()
    rels = list(tx["relocations"](elf, section))
    check(raw == bytes(4*count) and [r[0] for r in rels] == list(range(0, len(raw), 4)), "table size")
    labels = []
    for off, kind, sec, addend in rels:
        check(kind == 2 and sec.name == ".text." + symbol, "table symbol")
        # The enum section contains adjacent five- and six-entry tables.
        base = 20 if start in (0x2335B90, 0x44F0FE0) and off >= 20 else 0
        label = start + addend - (off - base)
        check(start <= label < image.extent(start)["end"], "arm extent")
        check(addr + base + struct.unpack("<i", image.read(addr+off, 4))[0] == label, "arm address")
        labels.append(hex(label))
    return dict(address=hex(addr), object_hex=raw.hex(), target_hex=image.read(addr,len(raw)).hex(),
                pc32_addends=[r[3] for r in rels], labels=labels)


def descriptor(image, slots, defs, elf, name, addr, data):
    if name in defs:
        elf = defs[name][1]
        sym, = elf.get_section_by_name(".symtab").get_symbol_by_name(name)
        sec = elf.get_section(sym["st_shndx"])
        base = sym["st_value"]
    else:
        sec, base = elf.get_section_by_name(name), 0
    rels = elf.get_section_by_name(".rela" + sec.name)
    links = []
    for r in rels.iter_relocations():
        i = r["r_offset"] - base
        if not 0 <= i < len(data):
            continue
        check(r["r_info_type"] == 1 and r["r_addend"] == 0 and data[i:i+8] == bytes(8), "ABS64")
        sym = elf.get_section(rels["sh_link"]).get_symbol(r["r_info_sym"])
        dest = slots[addr+i]
        if i == 24 and len(data) == 32:
            check("Expected3fmt" in sym.name, "expected fmt")
            links.append(dict(offset=i, method=sym.name, target=hex(dest), extent=image.extent(dest)))
            continue
        n, = struct.unpack_from("<Q", data, i+8)
        if sym.name in defs:
            source = defs[sym.name][0]
        else:
            source = elf.get_section(sym["st_shndx"]).data()[sym["st_value"]:]
        check(len(source) >= n and source[:n] == image.read(dest, n), "descriptor content")
        links.append(dict(offset=i, address=hex(dest), text=source[:n].decode()))
    check(links, "empty descriptor")
    return links


def compare(image, start, obj):
    if start != 0x40CD750:
        return tx["compare"](image, start, obj)
    result = q.compare(image, start, obj)
    check(not result["unmasked_unequal_offsets"], "text differs")
    check(result["masked_bytes"] == len(obj["relocations"]) * 4, "overlapping masks")
    check(result["data_literals_unequal"] == 0, "unexpected data mismatch")
    check(result["each_symbol_one_destination"], "ambiguous link")
    counts = Counter(v[0] for v in result["symbol_to_target"].values())
    check({k:n for k,n in counts.items() if n>1} == {"0x453740":2}, "literal sharing")
    shared = [r for r in obj["relocations"] if result["symbol_to_target"][r["object_symbol"]] == ["0x453740"]]
    check([r["offset"] for r in shared] == [701,5329] and
          all(r["kind"] == 2 and bytes.fromhex(r["data"]) == b"send_to_evm_data" for r in shared),
          "shared literal")
    return result


def controls(image, row, body):
    rels = row["relocations"]
    for name, b, rr in [("short", body[:-1], rels), ("long", body + bytes(1), rels),
                        ("changed opcode", bytes([body[0]^1])+body[1:], rels),
                        ("missing relocation", body, rels[1:]),
                        ("duplicate relocation", body, rels+rels[:1])]:
        try:
            compare(image, row["start"], dict(hex=b.hex(), relocations=rr))
        except ValueError as exc:
            print(f"reject {name}: {exc}")
        else:
            raise ValueError("accepted " + name)


def measure(image, slots, refs, units, plan, offset):
    start, token, sites, arms = plan
    check([(int(r["site"], 16), r["opcode"]) for r in refs[start]] ==
          [(pc, "call") for pc in sites], "caller")
    f = image.extent(start)
    defs, funcs = units
    (symbol, (data, elf)), = funcs[token, f["end"]-start].items()
    obj = q.object_function(data, symbol)
    body = bytes.fromhex(obj["hex"])
    cie = source_cie(elf, symbol)
    target = image.read(f["cie"], len(cie))
    check(cie[19:23] == bytes(4) and cie == target[:19]+bytes(4)+target[23:], "CIE")
    ref = f["cie"]+19+struct.unpack_from("<i", target, 19)[0]
    check(ref == 0x64EFA28 and slots[ref] == 0x5CAD7B0, "personality ref")
    bindings, descriptors, tables = {}, {}, []
    for r in obj["relocations"]:
        k, i = r["object_symbol"], r["offset"]
        shift = 20 if start in (0x2335B90, 0x44F0FE0) and i == 249 else 0
        check(r["addend"] == shift-4 and body[i:i+4] == bytes(4) and r["width"] == 4, "operand")
        dest = start+i+4+struct.unpack("<i", image.read(start+i,4))[0]
        if r["kind"] == 2 and k == ".rodata." + symbol:
            if not tables:
                tables.append(table(image, elf, symbol, start, dest-shift, arms))
            check(hex(dest-shift) == tables[-1]["address"], "table section base")
            check(r.pop("data") == tables[-1]["object_hex"][2*shift:], "raw table")
            continue
        if k in defs:
            check(r.setdefault("data", defs[k][0].hex()) == defs[k][0].hex(), "constant")
        if k.startswith(".LCPI"):
            sym, = elf.get_section_by_name(".symtab").get_symbol_by_name(k)
            sec = elf.get_section(sym["st_shndx"])
            n = {".rodata.cst16":16, ".rodata.cst4":4}[sec.name]
            x = sec.data()[sym["st_value"]:sym["st_value"]+n]
            check(len(x) == n, "constant extent")
            r["data"] = x.hex()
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
    check(len(tables) == bool(arms), "dispatch count")
    c = compare(image, start, obj)
    c["symbol_to_target"] = dict(sorted(c["symbol_to_target"].items(), key=lambda p:p[1]))
    return dict(start=start, end=f["end"], name=token, length=len(body), source_offset=offset,
                source_body_sha256=tx["sha"](body), target_hex=image.read(start,len(body)).hex(),
                symbol=symbol, comparison=c, relocations=obj["relocations"], xrefs=refs[start],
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
    for opt, other, full, group in [(3, False, False, PLAN[:8]), (2, False, False, [PLAN[8]]),
                                    (3, True, False, PLAN[9:17]), (3, True, True, PLAN[17:])]:
        with tempfile.TemporaryDirectory(dir=ROOT/"work") as d:
            units = objects(build(Path(d), test and opt == 3 and (not other or full), opt, other, full))
            for plan in group:
                row, raw = measure(image, slots, refs, units, plan, len(bodies))
                rows.append(row)
                bodies.extend(raw)
                if test and row["tables"]:
                    addr = int(row["tables"][0]["address"],16)
                    symbol, = units[1][plan[1], len(raw)]
                    elf = units[1][plan[1], len(raw)][symbol][1]
                    try:
                        table(image, elf, symbol, plan[0], addr+1, plan[3])
                    except ValueError as exc:
                        check(str(exc) == "arm address", "wrong table rejection")
                        print("Rejected shifted table", hex(addr))
                    else:
                        raise ValueError("accepted shifted table")
    for r in rows[:2]:
        k, = [k for k in r["comparison"]["symbol_to_target"] if "deserialize_struct" in k]
        check(k == rows[2]["symbol"], "signed link symbol")
        expected = "0x1f5d640" if r is rows[0] else "0x4065df0"
        check(r["comparison"]["symbol_to_target"][k] == [expected], "signed link target")
    dispatch = rows[8]
    calls = dispatch["comparison"]["symbol_to_target"]
    for token, target in [(r["name"], r["start"]) for r in rows[3:7]] + [("TxEip7702Wire", 0x1E856B0)]:
        symbol, = [k for k in calls if token in k and "deserialize_struct" in k]
        check(calls[symbol] == [hex(target)], "variant link")
    second = rows[16]["comparison"]["symbol_to_target"]
    for r in rows[9:14]:
        symbol, = [k for k in second if r["name"] in k and "deserialize_struct" in k]
        check(symbol == r["symbol"] and second[symbol] == [hex(r["start"])], "second variant link")
    return dict(target_sha256=v.TARGET_SHA, records=rows), bytes(bodies)


def replay(stored, fresh):
    # A crate hash changing width also moves v0 B..._ back-references.
    # Check the full type path before accepting any spelling change.
    def pairs_for(pattern):
        pairs = set(zip(re.findall(pattern, stored), re.findall(pattern, fresh), strict=True))
        mapping = dict(pairs)
        check(len(mapping) == len(set(mapping.values())) == len(pairs), "symbol collision")
        return mapping

    pairs_for(rb"Cs[a-zA-Z0-9]+_")
    rust = rb"_R[a-zA-Z0-9_]+"
    names = pairs_for(rust)
    changed = [(x, y) for x, y in names.items() if x != y]
    if changed:
        values = [name for pair in changed for name in pair]
        paths = sp.check_output(["c++filt", "-s", "rust", "-i"], input=b"\n".join(values)+b"\n").splitlines()
        check(len(paths) == len(values) and paths[::2] == paths[1::2]
              and all(not path.startswith(b"_R") for path in paths), "Rust symbol drift")
    stored = re.sub(rust, lambda m: names[m[0]], stored)
    pool = rb"\.LCPI[0-9]+_[0-9]+"
    names = pairs_for(pool)
    stored = re.sub(pool, lambda m: names[m[0]], stored)
    prior["replay"](stored, fresh)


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
        if r["name"] == "VecVisitor":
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
    prior["PLAN"][:] = PLAN
    refs = prior["edges"](image)
    result, body = census(image, refs, True)
    second, other = census(image, refs)
    check(other == body, "second build body")
    replay(json.dumps(result).encode(), json.dumps(second).encode())
    for row in result["records"]:
        c = row["comparison"]
        print("Two builds", hex(row["start"]), hex(row["end"]), "via", len(row["xrefs"]), "direct edges",
              "raw equal", c["raw_equal_bytes"], "/", row["length"], "masked", c["masked_bytes"],
              "unmasked differences", c["unmasked_unequal_offsets"], "literals", c["data_literals_checked"])
        i = row["source_offset"]
        raw = body[i:i+row["length"]]
        controls(image, row, raw)
        rels = [dict(r) for r in row["relocations"]]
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
