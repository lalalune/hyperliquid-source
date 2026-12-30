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
PACKET = "research/work-items/RE-002-i11390-ring-values-3d73430"
SHARD = "research/byte-windows/ring-values-3d73430.json"
SHIM = Path("research/work-items/RE-002-i11390-sysroot-dec25-w1/harness/jem_shim.rs")
START, SIZE, CALLER = 0x3D73430, 2241, 0x44771F8
HELPERS = {"next": (0x3907410, 938), "reserve": (0x43BD910, 142),
           "iterator": (0x3D913D0, 425), "vector": (0x3D8C2E0, 132)}
GOT = {"free": (0x64DF4A0, 0x635DE30), "malloc": (0x64DF480, 0x6355830),
       "error": (0x64DF498, 0x141E264), "panic": (0x64DF4C0, 0x1680CAB)}
BINDINGS = {key: value[0] for key, value in {**GOT, **HELPERS}.items()}
BINDINGS["resume"] = 0x63F0A50
POSITIONS = {"next": [297, 734, 775, 1358, 1860, 1953], "reserve": [1618],
             "iterator": [2161, 2223], "vector": [2174], "resume": [2182, 2231],
             "free": [642, 716, 756, 864, 1759, 1843, 1887, 2038, 2146, 2215],
             "error": [282], "malloc": [410], "panic": [2188, 2237]}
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
    if "spec_from_iter_nested" in sym and "12collect_rows" in sym:
        return "collect"
    if "10dying_next" in sym:
        return "next"
    if "21do_reserve_and_handle" in sym:
        return "reserve"
    if "13drop_in_place" in sym:
        if "3map3Map" in sym and "12collect_rows" in sym:
            return "iterator"
        if "3vec3VecNt" in sym and "3app3RowE" in sym:
            return "vector"
    return None


def compile_probe(units=5, words=9):
    flags = ["rustc", "+1.95.0", "--edition=2021", "--target=x86_64-unknown-linux-gnu",
             "-Copt-level=3", "-Coverflow-checks=yes", "-Csymbol-mangling-version=v0",
             f"-Ccodegen-units={units}"]
    source = (HERE / "probe.rs").read_text(encoding="utf-8").replace("[u64; 9]", f"[u64; {words}]")
    records = {}
    with TemporaryDirectory() as tmp:
        out = Path(tmp)
        (out / "app.rs").write_text(source, encoding="utf-8")
        subprocess.run([*flags, "--crate-type=rlib", "--crate-name=jem_shim", str(SHIM.resolve())],
                       cwd=tmp, check=True)
        subprocess.run([*flags, "--crate-type=cdylib", "--crate-name=app", "-Clto=thin",
                        "--emit=obj", "--extern", f"jem_shim={out}/libjem_shim.rlib", "app.rs"],
                       cwd=tmp, check=True)
        for path in sorted(out.glob("app*.o")):
            obj = Object(path.read_bytes())
            for names, sec, off, size in obj.functions():
                key = identify(names[0])
                if not key or ((units, words) != (5, 9) and key != "collect"):
                    continue
                require(key not in records, "ambiguous symbol")
                raw, _ = obj.body(sec, off, size)
                relocs = [[i-off, kind, stable(obj.symbol(ref)), add]
                          for i, (kind, ref, add) in sorted(obj.relocations(sec).items())
                          if off <= i < off + size]
                records[key] = dict(symbol=stable(names[0]), raw=raw.hex(), size=size,
                                    sha256=digest(raw), relocations=relocs,
                                    frame=frame(obj.frame(sec, off)))
    return dict(sorted(records.items()))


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
    for key in HELPERS:
        if sym == records[key]["symbol"]:
            return key
    if sym.endswith("7raw_vec12handle_error"):
        return "error"
    if sym.endswith("16panic_in_cleanup"):
        return "panic"
    return {"_Unwind_Resume": "resume", "_rjem_sdallocx": "free", "_rjem_malloc": "malloc"}.get(sym)


def place(records, bindings):
    rec = records["collect"]
    out = bytearray.fromhex(rec["raw"])
    fields = {}
    for i, kind, sym, add in rec["relocations"]:
        name = role(sym, records)
        require(name is not None and name == FIELDS.get(i) and i not in fields, "field identity")
        require(kind == (9 if name in GOT else 4) and add == -4, "RELA")
        require(out[i:i+4] == bytes(4), "placeholder")
        fields[i] = name
        out[i:i+4] = (bindings[name] + add - (START+i)).to_bytes(4, "little", signed=True)
    require(fields == FIELDS, "complete fields")
    return bytes(out)


def replay(records, image):
    counts = {}
    for key, (va, size) in HELPERS.items():
        counts[key] = validate(records[key], image, key, va, size)
    require(counts == dict(next=906, reserve=130, vector=124, iterator=401), "reference counts")
    for slot, target in GOT.values():
        require(image.slots.get(slot) == hex(target), "GOT")
    call = image.body(CALLER, 5)
    require(call[0] == 0xe8 and CALLER+5+int.from_bytes(call[1:], "little", signed=True) == START,
            "caller")
    counts["collect"] = validate(records["collect"], image, "collect", START, SIZE)
    require(counts["collect"] == 2142, "raw")
    placed = place(records, BINDINGS)
    require(placed == image.body(START, SIZE), "unmasked placement")
    return placed, counts


def register(placed):
    source = dict(path=f"{PACKET}/placed.bin", encoding="binary", offset=0, length=SIZE,
                  body_sha256=digest(placed))
    row = dict(id="node115-i11390-ring-values-3d73430", component="exchange", dependency="rust-alloc",
               target="node115", start=START, end=START+SIZE,
               label="alloc::vec::Vec::from_iter over the owning L1Map values, called at 0x44771f8 (0x3d73430)",
               source=source, target_body_sha256=digest(placed),
               source_kind="Rust 1.95.0 ThinLTO object placed using registered helpers and observed GOT and unwind bindings",
               boundary_basis="Complete Rust function and node FDE, equal CIE, CFA and fourteen LSDA entries.",
               evidence=f"{PACKET}/records.json", relocations=None)
    return dict(schema_version=1, windows=[row])


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--capture", action="store_true")
    args = parser.parse_args()
    image = load_target()
    records = compile_probe()
    require(records == compile_probe(), "repeat build")
    placed, counts = replay(records, image)
    controls = {"units16": compile_probe(16)["collect"], "words8": compile_probe(words=8)["collect"]}
    require([c["size"] for c in controls.values()] == [2192, 2215], "controls")
    result = dict(node_sha256=SHA256, source_sha256=digest((HERE / "probe.rs").read_bytes()),
                  shim_sha256=digest(SHIM.read_bytes()), source=records, controls=controls,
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
    print("two builds equal, controls 16 units 2192 and 64-byte payload 2215")
    for key, (addr, size) in HELPERS.items():
        print("reference", key, hex(addr), counts[key], "/", size, "raw, nonfields and frame equal")
    print("collector", hex(START), "2142/2241 raw, 2137/2137 nonfields, 2241/2241 placed")
    print("raw", records["collect"]["sha256"], "placed", digest(placed))
    for i, name in sorted(FIELDS.items()):
        print(hex(START+i), name, hex(BINDINGS[name]), placed[i:i+4].hex())
    print("LSDA", records["collect"]["frame"]["lsda"])


if __name__ == "__main__":
    main()
