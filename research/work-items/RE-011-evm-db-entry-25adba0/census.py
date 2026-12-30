"""RE-011 #3918. Measure the two pretty JSON NoEvmDb map-entry copies. MIT."""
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
WINDOW_PREFIX = "node115-evm-db-entry-"
VENDOR = ROOT / "src/node-runtime/vendor"
PATH = "/home/ubuntu/hl/code_Mainnet/z_vendor/serde_json"
# Caller, key string, next entry, then the four direct call destinations in order.
SITES = {
    0x25ADBA0: (0x275D970, 0x5F6FBB, 0x25AA300, 0x26077C0, 0x2506770, 0x262D130, 0x231E050),
    0x50978D0: (0x518D4F0, 0x91F38A, 0x506DB20, 0x510D230, 0x4FCDE40, 0x51318D0, 0x5963A10),
}


def build(test=False):
    with tempfile.TemporaryDirectory(dir=ROOT / "work") as d:
        work = Path(d)
        src = work / "harness"
        shutil.copytree(BASE, src)
        main = src / "src/main.rs"
        code = main.read_text(encoding="utf-8").replace("pub struct All {", "pub struct All { pub states: Vec<EvmState>,")
        code = code.replace("fn main() {", "fn main() { keep_field();")
        main.write_text(code + (HERE / "db.rs").read_text(encoding="utf-8"), encoding="utf-8")
        env = dict(os.environ, RUSTFLAGS=f"--remap-path-prefix={VENDOR}/serde_json-1.0.154={PATH}")
        cmd = ["cargo", "+1.95.0", "--config", 'source.crates-io.replace-with="vendored"',
               "--config", f'source.vendored.directory="{VENDOR}"']
        flags = ["--offline", "--locked", "-j5", "--manifest-path", src / "Cargo.toml",
                 "--target-dir", work / "target"]
        if test:
            log = subprocess.check_output(cmd + ["test"] + flags + ["--", "--test-threads=1"], env=env)
            print(*[s for s in log.decode().splitlines() if s.endswith(" ... ok")], sep="\n")
        subprocess.run(cmd + ["rustc", "--release"] + flags + ["--", "-Csave-temps", "-Ccodegen-units=1"],
                       env=env, check=True)
        found = []
        for file in (work / "target/release/deps").glob("evm_json*.evm_json*.rcgu.o"):
            data = file.read_bytes()
            elf = tx["ELFFile"](BytesIO(data))
            for s in elf.get_section_by_name(".symtab").iter_symbols():
                if "SerializeMap15serialize_entry" in s.name and s["st_size"] and s["st_info"]["type"] == "STT_FUNC":
                    obj = q.object_function(data, s.name)
                    if any(r.get("data") == b"NoEvmDb".hex() for r in obj["relocations"]):
                        found.append((elf, s.name, obj))
        unit, = found
        return unit


def caller(image, start, base, key, sibling):
    f = image.extent(base)
    code = image.read(base, f["end"] - base)
    check(len(code) == 589 and v.callers(image, start) == [hex(base + 102)], "incoming call")
    for offset, op, expected in [(84, b"\x48\x8d\x35", key), (102, b"\xe8", start),
                                 (133, b"\x48\x8d\x35", key + 6), (151, b"\xe8", sibling)]:
        end = offset + len(op) + 4
        check(code[offset:offset+len(op)] == op and base + end + struct.unpack_from("<i", code, end-4)[0]
              == expected, "caller edge")
    check(image.read(key, 18) == b"evm_dbblock_hashes" and code[126:133] == bytes.fromhex("4881c3201b0000")
          and code[94:99] == bytes.fromhex("ba06000000") and code[143:148] == bytes.fromhex("ba0c000000"),
          "state fields")
    return dict(fde=f, call=hex(base+102), key=hex(key), sibling=hex(sibling), context=code[84:156].hex())


def measure(image, unit, start, slots, sites):
    elf, name, obj = unit
    c = tx["compare"](image, start, obj)
    code = bytes.fromhex(obj["hex"])
    f = image.extent(start)
    check(len(code) == 231 and c["data_literals_checked"] == 3, "body or literal count")
    rels = obj["relocations"]
    check([r["kind"] for r in rels] == [4, 2, 4, 4, 2, 2, 9, 4], "operand classes")
    roles = iter(zip(("serialize_key", "serialize_struct_variant", "finish", "do_reserve_and_handle"),
                     sites[3:], strict=True))
    calls = {}
    for r in rels:
        symbol, pos = r["object_symbol"], r["offset"]
        dest = int(c["symbol_to_target"][symbol][0], 16)
        check(r["addend"] == -4 and r["width"] == 4 and code[pos:pos+4] == bytes(4), "operand")
        if r["kind"] == 4:
            role, addr = next(roles)
            check(role in symbol and addr == dest and code[pos-1] == 0xe8, "helper binding")
            calls[role] = image.extent(dest)
        elif r["kind"] == 9:
            check("panicking5panic" in symbol and dest == 0x64DF730 and slots[dest] == 0x1680E60,
                  "panic target")
    loc = rels[5]["object_symbol"]
    off, kind, section, add = next(tx["relocations"](elf, loc))
    addr = int(c["symbol_to_target"][loc][0], 16)
    filename = (PATH + "/src/ser.rs").encode()
    check((off, kind, slots[addr]) == (0, 1, 0x449AD3) and image.read(addr+8, 16) ==
          struct.pack("<QII", len(filename), 664, 42) and
          section.data()[add:add+len(filename)] == image.read(slots[addr], len(filename)) == filename,
          "Location")
    return dict(start=start, end=f["end"], symbol=name, length=len(code), source_offset=0,
                source_body_sha256=tx["sha"](code), comparison=c, relocations=rels,
                caller=caller(image, start, *sites[:3]), calls=calls,
                unwind=tx["unwind"](elf, name, image, f), target_hex=image.read(start, len(code)).hex())
def build_delta(records, bodies_sha, census_sha):
    path = HERE.relative_to(ROOT).as_posix()
    evidence = path + "/census.json"
    source = path + "/bodies.bin"
    windows = []
    for i, r in enumerate(records):
        window = dict(id=WINDOW_PREFIX + format(r["start"], "x"), component="evm", target="node115",
                  label=f"Pretty JSON EvmState evm_db entry NoEvmDb ({hex(r['start'])})",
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
    check(len(rows) == 2, "registered entries")
    for row in rows:
        doc["windows"].remove(row)
        owner["windows"].append(row)
    for p, data in [(index, doc), (shard, owner)]:
        style = dict(indent=2) if p.read_bytes().startswith(b"{\n") else dict(separators=(",", ":"))
        p.write_text(json.dumps(data, **style) + "\n", encoding="utf-8")


def census(image, test=False):
    unit = build(test)
    dyn = tx["ELFFile"](BytesIO(image.data)).get_section_by_name(".rela.dyn")
    slots = {a: d for a, i, d in struct.iter_unpack("<QQq", dyn.data())
             if i == 8 and a in (0x64DF730, 0x6433BB0, 0x64A1EB8)}
    records = [measure(image, unit, a, slots, s) for a, s in SITES.items()]
    if test:
        for start, sites in SITES.items():
            swapped = sites[:3] + (sites[4], sites[3]) + sites[5:]
            for altered, edges, reason in [(slots, swapped, "helper binding"),
                                           (dict.fromkeys(slots, 0) | {0x64DF730: 0x1680E60}, sites, "Location")]:
                try:
                    measure(image, unit, start, altered, edges)
                except ValueError as exc:
                    check(str(exc) == reason, str(exc))
                    print("reject", hex(start), reason)
                else:
                    raise ValueError("accepted " + reason)
    return dict(target_sha256=v.TARGET_SHA, records=records, relative={hex(k): hex(d) for k, d in slots.items()}), bytes.fromhex(unit[2]["hex"])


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
        check((HERE / name).read_bytes() == data, name + " drift")
        print(name, tx["sha"](data))
    if args.register:
        register()
