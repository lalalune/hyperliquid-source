"""RE-011 #3918. Node #115 EVM database marker, header and withdrawal JSON reads and result drops. MIT."""
import argparse
from collections import Counter
from io import BytesIO
import json
import os
from pathlib import Path
import runpy
import shutil
import struct
import subprocess as sp
import tempfile

HERE = Path(__file__).resolve().parent
ROOT = Path.cwd()
ITEMS = ROOT / "research/work-items"
packet = runpy.run_path(str(ITEMS / "RE-011-evm-json-tx-1eddfc0/census.py"))
prior, tx, check, v, q, replay, compare = [
    packet[k] for k in ("prior", "tx", "check", "v", "q", "replay", "compare")
]
WINDOW_PREFIX = "node115-evm-json-header-"
PLAN = [
    (0x2699F40, "EvmDb", [0x1f8b1ca, 0x1f8b2e2], "5EvmDb StrRead 11deserialize"),
    (0x4056950, "Header", [0x38a2e6f, 0x401be51, 0x401c16f], "deserialize_struct 6Header StrRead"),
    (0x40D2900, "Withdrawal", [0x38a8741], "deserialize_struct 10Withdrawal StrRead"),
    (0x3F83A50, "EvmDbSerde", [0x40ea47c, 0x40ea60f], "deserialize_enum EvmDbSerde StrRead"),
    (0x3FA4850, "NoEvmDb", [0x3f83b17], "struct_variant EvmDbSerde StrRead"),
    (0x3FC4DD0, "ERC20-deque", [0x3eee882, 0x4045653], "deserialize_seq SeqVisitor L1ToEvmErc20Transfer StrRead"),
    (0x3FC63D0, "Authorization-list", [0x3eee3d7, 0x4078874], "deserialize_seq VecVisitor SignedAuthorizationWire StrRead"),
    (0x3FC86D0, "Header-list", [0x40e4486, 0x40e4ba2], "deserialize_seq VecVisitor 6Header StrRead"),
    (0x3FC98F0, "Native-list", [0x4045a78, 0x4047056], "deserialize_seq VecVisitor L1ToEvmNativeTokenTransfer StrRead"),
    (0x3FCF0C0, "ERC20-list", [0x3eee457, 0x4045b49], "deserialize_seq VecVisitor L1ToEvmErc20Transfer StrRead"),
    (0x3F5C690, "Block-hash-pair", [0x37a8a46], "next_element_seed FixedBytes Uint StrRead"),
    (0x3F52B80, "Mempool-row", [0x3772655], "next_element_seed Address TransactionSigned StrRead"),
    (0x3F64890, "Timed-transaction", [0x38afce4], "next_element_seed Time TransactionSigned StrRead"),
    (0x3F1B230, "SealedBlockWire-drop", [0x4071b29, 0x4071b3e, 0x4071b53, 0x4071b68], "SealedBlockWire"),
    (0x3F1B5C0, "SealedHeaderWire-drop", [0x401c6eb, 0x401c6fd, 0x401c70f, 0x401c721], "SealedHeaderWire"),
    (0x3F1F680, "Header-drop", [0x405b054, 0x405b066, 0x405b078, 0x405b08a], "6Header"),
    (0x3F255A0, "Authorization-list-drop", [0x3fc65e2, 0x3fc65f2], "3Vec SignedAuthorizationWire"),
    (0x3F26C90, "Header-list-drop", [0x3fc893d, 0x3fc894c], "3Vec 6Header"),
    (0x3F27C90, "Timed-transaction-drop", [0x3f64d0c, 0x3f64d1e], "Time TransactionSigned"),
    (0x3F295A0, "ERC20-list-drop", [0x3fcf35b, 0x3fcf36a], "3Vec L1ToEvmErc20Transfer"),
    (0x3F2AD60, "Native-list-drop", [0x3fc9aff, 0x3fc9b0f], "3Vec L1ToEvmNativeTokenTransfer"),
    (0x3F2D9D0, "ERC20-deque-drop", [0x3fc51a8, 0x3fc51ff], "VecDeque L1ToEvmErc20Transfer"),
    (0x3F46250, "TxLegacyWire-drop", [0x3ff66bc, 0x3ff66ce, 0x3ff66e0, 0x3ff66f2], "TxLegacyWire"),
    (0x3F465A0, "TxEip1559Wire-drop", [0x40d281f, 0x40d2831, 0x40d284f, 0x40d2861], "TxEip1559Wire"),
    (0x3F466D0, "TxEip2930Wire-drop", [0x3fdecf9, 0x3fded0b, 0x3fded29, 0x3fded3b], "TxEip2930Wire"),
]
ARMS = {"Header": 24, "Withdrawal": 10}


def build(work, test):
    out = packet["build"](work, False, 3, True, True)
    if test:
        h = work/"h"
        (h/"l/tests").mkdir(exist_ok=True)
        shutil.copyfile(HERE/"checks.rs", h/"l/tests/records.rs")
        vendor = ROOT/"src/global-constants/vendor/serde_json-1.0.152"
        flags = f'-Csave-temps -Csymbol-mangling-version=v0 --remap-path-prefix={vendor}={packet["LOCATION"]}'
        log = sp.check_output([
            "cargo", "+1.95.0", "test", "--offline", "--release", "--locked", "-j5",
            "--target-dir", work/"out", "--manifest-path", h/"Cargo.toml",
            "-p", "alt_evm_decode", "--test", "records", "--", "--test-threads=1",
        ], env=dict(os.environ, RUSTFLAGS=flags, CARGO_INCREMENTAL="0")).decode()
        print(*[line for line in log.splitlines() if line.endswith(" ... ok")])
    return out


def enum_build(work):
    # Change one inlining decision only in the disposable build tree.
    vendor = work/"serde_json"
    original = ROOT/"src/global-constants/vendor/serde_json-1.0.152"
    shutil.copytree(original, vendor)
    de = vendor/"src/de.rs"
    pattern = "#[inline]\n    fn deserialize_enum<V>"
    text = de.read_text(encoding="utf-8")
    check(text.count(pattern) == 2, "enum declarations")
    de.write_text(text.replace(pattern, pattern.replace("inline", "inline(never)"), 1), encoding="utf-8")
    manifest = work/"h/Cargo.toml"
    check(manifest.read_text(encoding="utf-8").count(str(original)) == 1, "vendor patch")
    manifest.write_text(manifest.read_text(encoding="utf-8").replace(str(original), str(vendor)), encoding="utf-8")
    flags = f'-Csave-temps -Csymbol-mangling-version=v0 --remap-path-prefix={vendor}={packet["LOCATION"]}'
    sp.run(["cargo", "+1.95.0", "build", "--offline", "--release", "--locked", "-j5",
            "--target-dir", work/"enum", "--manifest-path", manifest],
           env=dict(os.environ, RUSTFLAGS=flags, CARGO_INCREMENTAL="0"), check=True)
    return work/"enum/release/deps"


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
                if token.endswith("-drop"):
                    subs += " drop_in_place 6Result serde_json5error5Error"
                if not all(part in name for part in subs.split()):
                    continue
                funcs.setdefault((token, sym["st_size"]), {})[name] = (data, elf)
    return defs, funcs


controls = packet["controls"]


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
        full = objects(build(Path(d), test))
        outlined = objects(enum_build(Path(d)))
        for start, token, sites, _ in PLAN:
            units = outlined if token in ("EvmDbSerde", "NoEvmDb") else full
            plan = start, token, sites, ARMS.get(token, 0)
            row, raw = packet["measure"](image, slots, refs, units, plan, len(bodies))
            rows.append(row)
            bodies.extend(raw)
            if test and row["tables"]:
                address = int(row["tables"][0]["address"], 16)
                symbol = row["symbol"]
                source = units[1][token, len(raw)][symbol][1]
                try:
                    packet["table"](image, source, symbol, start, address+1, plan[3])
                except ValueError as exc:
                    check(str(exc) == "arm address", "wrong table rejection")
                    print("Rejected shifted table", hex(address))
                else:
                    raise ValueError("accepted shifted table")
    by_name = {r["name"]: r for r in rows}
    enum = by_name["EvmDbSerde"]
    visitor = by_name["NoEvmDb"]
    calls = enum["comparison"]["symbol_to_target"]
    check(calls[visitor["symbol"]] == [hex(visitor["start"])], "struct visitor")
    if test:
        print("Enum calls the matching struct visitor", hex(visitor["start"]))
    for name in ("Header", "ERC20-deque", "Authorization-list", "Header-list",
                 "Native-list", "ERC20-list", "Timed-transaction"):
        links = by_name[name]["comparison"]["symbol_to_target"]
        drop = by_name[name+"-drop"]
        key, = [k for k in links if k.removeprefix(".text.") == drop["symbol"]]
        check(links[key] == [hex(drop["start"])], "drop binding")
    if test:
        head = by_name["Header-drop"]
        twin = by_name["SealedHeaderWire-drop"]
        check(head["symbol"] != twin["symbol"] and
              head["source_body_sha256"] == twin["source_body_sha256"], "identical cleanup code")
        check(set(x["parent"] for x in head["xrefs"]) == {"0x4056950"} and
              set(x["parent"] for x in twin["xrefs"]) == {"0x401bb80"}, "distinct cleanup parents")
        print("Distinct parents of equal unlinked header drops")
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
        if i >= 1:
            window.update(component="foundation", dependency="rust-core" if i >= 13 else "vendored-crates",
                          source_kind="independent model with sysroot and published-crate rebuild")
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
