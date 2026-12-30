"""RE-011 #3918. Measure the pretty JSON EvmState writer. MIT."""
import argparse
from io import BytesIO
import json
import os
from pathlib import Path
import runpy
import shutil
import struct
import subprocess
import sys
import tempfile

HERE = Path(__file__).resolve().parent
ROOT = Path.cwd()
ITEMS = ROOT / "research/work-items"
BASE = ITEMS / "RE-011-node115-evm-json-pretty-22eab20/harness"
sys.path.insert(0, str(ROOT / "tools"))
tx = runpy.run_path(str(ITEMS / "RE-011-evm-tx-collect-1768fe0/census.py"))
check = tx["check"]
v, q = tx["v"], tx["q"]
WINDOW_PREFIX = "node115-evm-state-json-"
VENDOR = ROOT / "src/node-runtime/vendor"
PATH = "/home/ubuntu/hl/code_Mainnet/z_vendor/serde_json"
START = 0x4344CF0
HELPERS = {"serialize_key": 0x4713BA0, "EvmDbSerde": 0x38C3AA0, "serialize_entry": 0x4659060,
           "do_reserve_and_handle": 0x43BD910}
GOT = {"memcpy": 0x64DF508, "panicking5panic": 0x64DF730,
       "panic_const_add_overflow": 0x64DF520, "panic_const_sub_overflow": 0x64DF848}
LOC = {0x6493AD0: (664, 42), 0x6487B70: (2022, 9), 0x6487B58: (2032, 9)}


def build(test=False):
    with tempfile.TemporaryDirectory(dir=ROOT / "work") as d:
        work = Path(d)
        src = work / "harness"
        shutil.copytree(BASE, src)
        main = src / "src/main.rs"
        code = main.read_text(encoding="utf-8").replace("pub struct All {", "pub struct All { pub states: Vec<EvmState>,")
        code = code.replace("fn main() {", "fn main() { keep_field();")
        main.write_text(code + (HERE / "state.rs").read_text(encoding="utf-8"), encoding="utf-8")
        env = dict(os.environ, RUSTFLAGS=f"--remap-path-prefix={VENDOR}/serde_json-1.0.154={PATH}")
        cmd = ["cargo", "+1.95.0", "--config", 'source.crates-io.replace-with="vendored"',
               "--config", f'source.vendored.directory="{VENDOR}"']
        flags = ["--offline", "--locked", "-j5", "--manifest-path", src / "Cargo.toml",
                 "--target-dir", work / "target"]
        if test:
            log = subprocess.check_output(cmd + ["test"] + flags + ["--", "--test-threads=1"], env=env)
            print(*[s for s in log.decode().splitlines() if s.endswith(" ... ok")], sep="\n")
        subprocess.run(cmd + ["rustc", "--release"] + flags + ["--", "-Csave-temps", "-Ccodegen-units=16"],
                       env=env, check=True)
        found, definitions = [], {}
        for file in (work / "target/release/deps").glob("evm_json*.evm_json*.rcgu.o"):
            data = file.read_bytes()
            elf = tx["ELFFile"](BytesIO(data))
            for symbol in elf.get_section_by_name(".symtab").iter_symbols():
                if symbol["st_size"] and "EvmState$GT$9serialize" in symbol.name:
                    check(symbol["st_info"]["type"] == "STT_FUNC", "state type")
                    found.append((elf, symbol.name, q.object_function(data, symbol.name)))
            for name, literal in q.data_symbols(data).items():
                if name.startswith("anon."):
                    definitions.setdefault(name, []).append((elf, literal))
        (elf, name, obj), = found
        paths = {}
        for row in obj["relocations"]:
            if row["kind"] != 2:
                continue
            symbol = row["object_symbol"]
            (owner, data), = definitions[symbol]
            check(row.setdefault("data", data.hex()) == data.hex(), "CGU data")
            if len(data) != 24:
                continue
            sym, = owner.get_section_by_name(".symtab").get_symbol_by_name(symbol)
            sec = owner.get_section(sym["st_shndx"])
            (offset, kind, source, add), = tx["relocations"](owner, sec.name)
            check(offset == sym["st_value"] and kind == 1, "Location relocation")
            rel = owner.get_section_by_name(".rela" + sec.name)
            ref, = rel.iter_relocations()
            target = owner.get_section(rel["sh_link"]).get_symbol(ref["r_info_sym"])
            at = target["st_value"] + add
            paths[symbol] = source.data()[at:at+59]
        return elf, name, obj, paths


def caller(image):
    base = 0x434B440
    f = image.extent(base)
    code = image.read(base, f["end"]-base)
    check(v.callers(image, START) == ["0x434b4e7"], "state caller")
    for a, op, dest in [(0x434B491, b"\x48\x8d\x35", 0x7CA9AF),
                        (0x434B4A0, b"\xe8", HELPERS["serialize_key"]),
                        (0x434B4E7, b"\xe8", START),
                        (0x434B4FA, b"\x48\x8d\x35", 0x7CA9B5)]:
        at = a-base
        check(code[at:at+len(op)] == op and
              a+len(op)+4+struct.unpack_from("<i", code, at+len(op))[0] == dest, "caller edge")
    check(image.read(0x7CA9AF, 19) == b"state2latest_block2", "caller keys")
    return dict(fde=f, call="0x434b4e7", context=code[0x51:0xc1].hex())


def measure(image, unit, slots, helpers):
    elf, name, obj, paths = unit
    c = tx["compare"](image, START, obj)
    code = bytes.fromhex(obj["hex"])
    f = image.extent(START)
    check(len(code) == 669 and c["data_literals_checked"] == 6, "extent or data")
    rels = obj["relocations"]
    check([r["kind"] for r in rels] == [2,4,4,2,4,9,4,4,4,2,2,9,4,4,2,9,2,9], "operand classes")
    calls, keys, locations = {}, {}, {}
    for r in rels:
        symbol, pos = r["object_symbol"], r["offset"]
        dest = int(c["symbol_to_target"][symbol][0], 16)
        check(r["addend"] == -4 and r["width"] == 4 and code[pos:pos+4] == bytes(4), "operand")
        if r["kind"] == 4:
            role, = [k for k in helpers if k in symbol]
            check(helpers[role] == dest and code[pos-1] == 0xe8, "helper binding")
            calls[hex(START+pos-1)] = role
        elif r["kind"] == 9:
            role, = [k for k in GOT if k in symbol]
            check(GOT[role] == dest, "GOT binding")
        elif symbol in paths:
            filename = (PATH + "/src/ser.rs").encode()
            check(dest in LOC and slots[dest] == 0x449AD3 and
                  paths[symbol] == image.read(slots[dest],len(filename)) == filename and
                  image.read(dest+8,16) == struct.pack("<QII", 59, *LOC[dest]), "Location")
            locations[hex(dest)] = filename.decode()
        else:
            keys[hex(dest)] = bytes.fromhex(r["data"]).decode()
    check(keys == {"0x7caadd":"evm_db", "0x7caae3":"block_hashes",
                   "0x7db8e6":"internal error: entered unreachable code"} and len(locations)==3, "keys")
    return dict(start=START, end=f["end"], symbol=name, length=len(code), source_offset=0,
                source_body_sha256=tx["sha"](code), comparison=c, relocations=rels, locations=locations,
                caller=caller(image), calls=calls, helpers={k:image.extent(a) for k,a in helpers.items()},
                unwind=tx["unwind"](elf, name, image, f), target_hex=image.read(START, len(code)).hex()), code


def build_delta(records, bodies_sha, census_sha):
    path = HERE.relative_to(ROOT).as_posix()
    evidence = path + "/census.json"
    source = path + "/bodies.bin"
    windows = []
    for i, r in enumerate(records):
        window = dict(id=WINDOW_PREFIX + format(r["start"], "x"), component="evm", target="node115",
                  label=f"Pretty JSON EvmState writer ({hex(r['start'])})",
                  start=r["start"], end=r["end"], target_body_sha256=r["comparison"]["target"]["sha256"],
                  source=dict(path=source, encoding="binary", offset=r["source_offset"], length=r["length"],
                              body_sha256=r["source_body_sha256"]),
                  source_kind="first-party clean-room rebuild",
                  boundary_basis="Full #115 FDE, direct caller xrefs, rustc 1.95.0 STT_FUNC, CFI and literals",
                  evidence=evidence, relocations=dict(path=evidence, pointer=["records", i, "relocations"]))
        windows.append(window)
    return dict(windows=windows, evidence_sha256={evidence: census_sha, source: bodies_sha})


def register():
    import register_census_delta
    register_census_delta.register(HERE)
    index = ROOT / "research/byte-windows.json"
    shard = ROOT / "research/byte-windows/fp-evm.json"
    doc, owner = [json.loads(p.read_bytes()) for p in (index, shard)]
    rows = [w for w in doc["windows"] if w["id"].startswith(WINDOW_PREFIX)]
    check(len(rows) == 1, "registered entries")
    for row in rows:
        doc["windows"].remove(row)
        owner["windows"].append(row)
    for p, data in [(index, doc), (shard, owner)]:
        style = dict(indent=2) if p.read_bytes().startswith(b"{\n") else dict(separators=(",", ":"))
        p.write_text(json.dumps(data, **style) + "\n", encoding="utf-8")


def census(image, test=False):
    unit = build(test)
    elf = tx["ELFFile"](BytesIO(image.data))
    dyn = elf.get_section_by_name(".rela.dyn")
    symbols = elf.get_section(dyn["sh_link"])
    slots = {}
    for a, info, add in struct.iter_unpack("<QQq", dyn.data()):
        if a == GOT["memcpy"]:
            check(info & 0xffffffff == 6 and add == 0, "GLOB_DAT")
            slots[a] = symbols.get_symbol(info >> 32).name
        elif a in LOC or a in GOT.values():
            check(info == 8, "RELATIVE")
            slots[a] = add
    check(slots == {**dict.fromkeys(LOC, 0x449AD3), 0x64DF730:0x1680E60, 0x64DF520:0x1681DA0,
                    0x64DF848:0x1681E40, 0x64DF508:"memcpy"}, "slot values")
    row, body = measure(image, unit, slots, HELPERS)
    if test:
        for altered, edges, reason in [(slots, HELPERS | {"serialize_key":0x4659060}, "helper binding"),
                                      (slots | {0x6493AD0:0}, HELPERS, "Location")]:
            try:
                measure(image, unit, altered, edges)
            except ValueError as exc:
                check(str(exc) == reason, str(exc))
                print("reject", reason)
            else:
                raise ValueError("accepted " + reason)
    return dict(target_sha256=v.TARGET_SHA, records=[row],
                slots={hex(k):hex(d) if isinstance(d,int) else d for k,d in slots.items()}), body


def check_replay(stored, fresh):
    # ThinLTO promotion suffixes can vary with the vendor checkout path.
    # Preserve the original dump and demand a bijection of actual module IDs.
    import re
    ids = rb"\.llvm\.([0-9]+)"
    pairs = set(zip(re.findall(ids, stored), re.findall(ids, fresh), strict=True))
    mapping = dict(pairs)
    check(len(mapping) == len(set(mapping.values())) == len(pairs), "module collision")
    replay = re.sub(ids, lambda m: b".llvm." + mapping[m[1]], stored)
    check(replay == fresh, "census drift")


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--write", action="store_true")
    parser.add_argument("--register", action="store_true")
    args = parser.parse_args()
    image = v.Image(v.TARGET.read_bytes())
    print("RE-011 #3918 node #115", v.TARGET_SHA)
    result, body = census(image, True)
    check(census(image) == (result, body), "second build")
    for row in result["records"]:
        c = row["comparison"]
        print("Two builds", hex(row["start"]), hex(row["end"]), "via", row["caller"]["call"],
              "raw equal", c["raw_equal_bytes"], "/", row["length"], "masked", c["masked_bytes"],
              "unmasked differences", c["unmasked_unequal_offsets"], "literals", c["data_literals"])
        tx["controls"](image, row, body)
    for name, data in [("bodies.bin", body), ("census.json", (json.dumps(result, indent=2) + "\n").encode())]:
        if args.write:
            (HERE / name).write_bytes(data)
        stored = (HERE / name).read_bytes()
        if name == "census.json":
            check_replay(stored, data)
        else:
            check(stored == data, name + " drift")
        print(name, tx["sha"](stored))
    if args.register:
        register()
