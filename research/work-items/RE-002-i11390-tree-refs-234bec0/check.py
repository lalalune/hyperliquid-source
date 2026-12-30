"""RE-002 #11390. Compile only, then compare node #115 as data."""
import argparse
from hashlib import sha256
import json
from pathlib import Path
import re
import subprocess
import sys
from tempfile import TemporaryDirectory

sys.path.insert(0, "tools")
from unwind_compare_115 import Object, SHA256, load_target, require, same_code

HERE = Path(__file__).resolve().parent
PACKET = "research/work-items/RE-002-i11390-tree-refs-234bec0"
SHARD = "research/byte-windows/tree-refs-234bec0.json"
SHIM = Path("research/work-items/RE-002-i11390-sysroot-dec25-w1/harness/jem_shim.rs")
START, SIZE = 0x234BEC0, 786
CALLS = (0x2425939, 0x2425DE9)
GOT = {"free": (0x64DF4A0, 0x635DE30), "malloc": (0x64DF480, 0x6355830),
       "error": (0x64DF498, 0x141E264), "unwrap": (0x64DF830, 0x1680C10)}
LOCATIONS = {"line534": 0x642FBC0, "line161": 0x642E318}
BINDINGS = {key: value[0] for key, value in GOT.items()}
BINDINGS.update(resume=0x63F0A50, **LOCATIONS)
POSITIONS = {"error": [56, 751], "malloc": [76], "line534": [714], "unwrap": [720, 735],
             "line161": [729], "free": [772], "resume": [780]}
FIELDS = {i: key for key, offsets in POSITIONS.items() for i in offsets}


def digest(data):
    return sha256(data).hexdigest()


def plain(value):
    return json.loads(json.dumps(value, default=bytes.hex))


def frame(value):
    return plain({k: v for k, v in value.items() if k not in ("start", "fde", "cie_va", "lsda_va")})


def stable(sym):
    sym = re.sub(r"\.llvm\.\d+$", "", sym)
    return re.sub(r"\.Lanon\.[a-f0-9]{32}\.", ".Lanon.", sym)


def identify(sym):
    if "9collector6gather" in sym:
        return "collect"
    return None


def shim_source(control):
    source = SHIM.read_text(encoding="utf-8")
    if control != "pointer":
        source = source.replace("fn _rjem_malloc(size: usize) -> *mut c_void;",
                                "fn _rjem_malloc(size: usize) -> usize;")
        source = source.replace("_rjem_malloc(l.size())", "_rjem_malloc(l.size()) as *mut c_void")
    return source


def location_objects(obj):
    for name, _, sec, off, size in obj.syms:
        symbol = obj.text(name)
        if size != 24 or not symbol.startswith("anon."):
            continue
        raw = obj.section(sec)[off:off+size]
        kind, ref, add = obj.relocations(sec)[off]
        require(kind == 1 and add == 0, "location reference")
        _, _, target, at, _ = obj.syms[ref]
        size = int.from_bytes(raw[8:16], "little")
        path = obj.section(target)[at:at+size]
        yield stable(symbol), dict(raw=raw.hex(), path=path.decode(), kind=kind, addend=add)


def compile_probe(control=None):
    flags = ["rustc", "+1.95.0", "--edition=2021", "--target=x86_64-unknown-linux-gnu",
             "-Copt-level=3", "-Coverflow-checks=yes", "-Csymbol-mangling-version=v0",
             "-Ccodegen-units=5"]
    source = (HERE / "probe.rs").read_text(encoding="utf-8")
    if control == "smaller":
        source = source.replace("[u64; 11]", "[u64; 7]")
    records, locations = {}, {}
    with TemporaryDirectory() as tmp:
        out = Path(tmp)
        (out / "app.rs").write_text(source, encoding="utf-8")
        (out / "jem_shim.rs").write_text(shim_source(control), encoding="utf-8")
        subprocess.run([*flags, "--crate-type=rlib", "--crate-name=jem_shim", "jem_shim.rs"],
                       cwd=tmp, check=True)
        (out / "collector.rs").write_bytes((HERE / "collector.rs").read_bytes())
        subprocess.run([*flags, "--crate-type=rlib", "--crate-name=collector", "collector.rs"],
                       cwd=tmp, check=True)
        subprocess.run([*flags, "--crate-type=cdylib", "--crate-name=app", "-Clto=thin",
                        "--emit=obj", "--extern", f"jem_shim={out}/libjem_shim.rlib",
                        "--extern", f"collector={out}/libcollector.rlib",
                        "app.rs"],
                       cwd=tmp, check=True)
        for path in sorted(out.glob("app*.o")):
            obj = Object(path.read_bytes())
            locations.update(location_objects(obj))
            for names, sec, off, size in obj.functions():
                key = identify(names[0])
                if not key:
                    continue
                require(key not in records, "ambiguous symbol")
                raw, _ = obj.body(sec, off, size)
                relocs = [[i-off, kind, stable(obj.symbol(ref)), add]
                          for i, (kind, ref, add) in sorted(obj.relocations(sec).items())
                          if off <= i < off + size]
                records[key] = dict(symbol=stable(names[0]), raw=raw.hex(), size=size,
                                    sha256=digest(raw), relocations=relocs,
                                    frame=frame(obj.frame(sec, off)))
    rec = records["collect"]
    rec["locations"] = {sym: locations[sym] for _, kind, sym, _ in rec["relocations"] if kind == 2}
    return records


def validate(record, image, key, address, size):
    raw = bytes.fromhex(record["raw"])
    require(len(raw) == record["size"] == size == image.fdes[address]["end"]-address, "extent")
    require(identify(record["symbol"]) == key and digest(raw) == record["sha256"], "identity")
    require(record["frame"] == frame(image.frame(address)), "frame")
    fields = [(i, 4) for i, _, _, _ in record["relocations"]]
    require(all(0 <= i <= size-4 and raw[i:i+4] == bytes(4) for i, _ in fields), "field")
    target = image.body(address, size)
    require(same_code(raw, fields, target), "nonfields")
    return sum(a == b for a, b in zip(raw, target))


def role(sym, records):
    if sym.endswith("7raw_vec12handle_error"):
        return "error"
    if sym.endswith("6option13unwrap_failed"):
        return "unwrap"
    loc = records["collect"]["locations"].get(sym)
    if loc:
        raw = bytes.fromhex(loc["raw"])
        return "line" + str(int.from_bytes(raw[16:20], "little"))
    return {"_Unwind_Resume": "resume", "_rjem_sdallocx": "free", "_rjem_malloc": "malloc"}.get(sym)


def place(records, bindings):
    rec = records["collect"]
    out = bytearray.fromhex(rec["raw"])
    fields = {}
    for i, kind, sym, add in rec["relocations"]:
        name = role(sym, records)
        require(name is not None and name == FIELDS.get(i) and i not in fields, "field identity")
        expected = 9 if name in GOT else 2 if name in LOCATIONS else 4
        require(kind == expected and add == -4, "RELA")
        require(out[i:i+4] == bytes(4), "placeholder")
        fields[i] = name
        out[i:i+4] = (bindings[name] + add - (START+i)).to_bytes(4, "little", signed=True)
    require(fields == FIELDS, "complete fields")
    return bytes(out)


def replay(records, image):
    counts = {}
    locations = records["collect"]["locations"]
    require(len(locations) == 2, "location count")
    for symbol, loc in locations.items():
        addr = LOCATIONS[role(symbol, records)]
        require(image.slots[addr] == "0x43a956", "path relocation")
        at = image._offset(".data.rel.ro", addr)
        raw = image.data[at:at+24]
        require(loc["kind"] == 1 and loc["addend"] == 0 and loc["raw"] == raw.hex(), "location")
        at = image._offset(".rodata", 0x43A956)
        n = int.from_bytes(raw[8:16], "little")
        require(loc["path"].encode() == image.data[at:at+n], "path")
    for slot, target in GOT.values():
        require(image.slots.get(slot) == hex(target), "GOT")
    for site in CALLS:
        call = image.body(site, 5)
        require(call[0] == 0xe8 and site+5+int.from_bytes(call[1:], "little", signed=True) == START,
                "caller")
    counts["collect"] = validate(records["collect"], image, "collect", START, SIZE)
    require(counts["collect"] == 750, "raw")
    placed = place(records, BINDINGS)
    require(placed == image.body(START, SIZE), "unmasked placement")
    return placed, counts


def register(placed):
    source = dict(path=f"{PACKET}/placed.bin", encoding="binary", offset=0, length=SIZE,
                  body_sha256=digest(placed))
    row = dict(id="node115-i11390-tree-refs-234bec0", component="foundation", dependency="rust-alloc",
               target="node115", start=START, end=START+SIZE,
               label="Vec of borrowed BTreeMap entries with 20-byte keys and 88-byte values (0x234bec0)",
               source=source, target_body_sha256=digest(placed),
               source_kind="Rust 1.95.0 ThinLTO object placed using observed source location, GOT and unwind addresses",
               boundary_basis="Complete Rust function and node FDE, equal CIE, CFA and four LSDA entries.",
               evidence=f"{PACKET}/records.json", relocations=None)
    return dict(schema_version=1, windows=[row])


def validate_controls(controls, image):
    pointer = controls["pointer"]
    require(pointer["size"] == len(bytes.fromhex(pointer["raw"])) == 784, "pointer control")
    rec = controls["smaller"]
    target = image.body(START, SIZE)
    raw = bytes.fromhex(rec["raw"])
    require(len(raw) == rec["size"] == SIZE and digest(raw) == rec["sha256"], "control extent")
    require(rec["frame"] == frame(image.frame(START)), "control frame")
    require([entry[0] for entry in rec["relocations"]] == sorted(FIELDS), "control fields")
    covered = {i+j for i in FIELDS for j in range(4)}
    delta = [i for i in range(SIZE) if i not in covered and raw[i] != target[i]]
    require(len(delta) == 51 and raw[0xbc] == 56 and target[0xbc] == 88, "smaller control")
    offsets = [i for i in delta if i-1 not in delta and i != 0xbc]
    require(len(offsets) == 25, "layout count")
    for i in offsets:
        before = int.from_bytes(target[i:i+4], "little")
        after = int.from_bytes(raw[i:i+4], "little")
        require(before - after == 11 * (88 - 56), "node layout")


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--capture", action="store_true")
    args = parser.parse_args()
    image = load_target()
    records = compile_probe()
    require(records == compile_probe(), "repeat build")
    placed, counts = replay(records, image)
    controls = {mode: compile_probe(mode)["collect"] for mode in ("pointer", "smaller")}
    validate_controls(controls, image)
    result = dict(node_sha256=SHA256, source_sha256=digest((HERE / "probe.rs").read_bytes()),
                  collector_sha256=digest((HERE / "collector.rs").read_bytes()),
                  shim_sha256=digest(SHIM.read_bytes()),
                  word_shim_sha256=digest(shim_source(None).encode()), source=records, controls=controls,
                  bindings=BINDINGS, raw_counts=counts, target_frame=plain(image.frame(START)),
                  placed_sha256=digest(placed))
    for filename, data in (("records.json", (json.dumps(result, indent=2)+"\n").encode()),
                           ("placed.bin", placed)):
        if args.capture:
            (HERE / filename).write_bytes(data)
        require((HERE / filename).read_bytes() == data, filename)
    registry = register(placed)
    if args.capture:
        (HERE / "window.json").write_text(json.dumps(registry, indent=2)+"\n", encoding="utf-8")
    else:
        require(json.loads(Path(SHARD).read_bytes()) == registry, "registry")
    print(SHA256)
    print("two builds equal, controls pointer and smaller rejected")
    print("collector", hex(START), "750/786 raw, 750/750 nonfields, 786/786 placed")
    print("raw", records["collect"]["sha256"], "placed", digest(placed))
    for i, name in sorted(FIELDS.items()):
        print(hex(START+i), name, hex(BINDINGS[name]), placed[i:i+4].hex())
    print("LSDA", records["collect"]["frame"]["lsda"])


if __name__ == "__main__":
    main()
