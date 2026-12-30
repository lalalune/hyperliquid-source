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
PACKET = "research/work-items/RE-002-i11390-borrowed-rows-2383660"
SHARD = "research/byte-windows/borrowed-rows-2383660.json"
SHIM = Path("research/work-items/RE-002-i11390-sysroot-dec25-w1/harness/jem_shim.rs")
START, SIZE = 0x2383660, 403
CALLS = (0x2E1E61A,)
HELPERS = {"reserve": (0x231E050, 142)}
GOT = {"free": (0x64DF4A0, 0x635DE30), "malloc": (0x64DF480, 0x6355830),
       "error": (0x64DF498, 0x141E264)}
BINDINGS = {key: value[0] for key, value in {**GOT, **HELPERS}.items()}
BINDINGS.update(resume=0x63F0A50, lookup=0x2E1F740)
POSITIONS = {"lookup": [88, 210], "reserve": [252], "resume": [399],
             "free": [391], "error": [360], "malloc": [107]}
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
    if "spec_from_iter_nested" in sym and "5Table6select" in sym:
        return "collect"
    if "21do_reserve_and_handle" in sym:
        return "reserve"
    return None


def compile_probe(control=None):
    flags = ["rustc", "+1.95.0", "--edition=2021", "--target=x86_64-unknown-linux-gnu",
             "-Copt-level=3", "-Coverflow-checks=yes", "-Csymbol-mangling-version=v0",
             "-Ccodegen-units=5"]
    source = (HERE / "probe.rs").read_text(encoding="utf-8")
    extra = [f"--cfg={control}"] if control else []
    records = {}
    with TemporaryDirectory() as tmp:
        out = Path(tmp)
        (out / "app.rs").write_text(source, encoding="utf-8")
        subprocess.run([*flags, "--crate-type=rlib", "--crate-name=jem_shim", str(SHIM.resolve())],
                       cwd=tmp, check=True)
        subprocess.run([*flags, "--crate-type=cdylib", "--crate-name=app", "-Clto=thin",
                        "--emit=obj", "--extern", f"jem_shim={out}/libjem_shim.rlib",
                        *extra, "app.rs"], cwd=tmp, check=True)
        for path in sorted(out.glob("app*.o")):
            obj = Object(path.read_bytes())
            for names, sec, off, size in obj.functions():
                key = identify(names[0])
                if not key or (control and key != "collect"):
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
    if sym.endswith("5Table6lookup"):
        return "lookup"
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
    require(counts == dict(reserve=130), "reference counts")
    for slot, target in GOT.values():
        require(image.slots.get(slot) == hex(target), "GOT")
    for site in CALLS:
        call = image.body(site, 5)
        require(call[0] == 0xe8 and site+5+int.from_bytes(call[1:], "little", signed=True) == START,
                "caller")
    lookup = BINDINGS["lookup"]
    require(image.fdes[lookup]["end"] == lookup + 613, "lookup extent")
    require("6FromFn" in records["collect"]["symbol"], "adapter")
    counts["collect"] = validate(records["collect"], image, "collect", START, SIZE)
    require(counts["collect"] == 377, "raw")
    placed = place(records, BINDINGS)
    require(placed == image.body(START, SIZE), "unmasked placement")
    return placed, counts


def register(placed):
    source = dict(path=f"{PACKET}/placed.bin", encoding="binary", offset=0, length=SIZE,
                  body_sha256=digest(placed))
    row = dict(id="node115-i11390-borrowed-rows-2383660", component="foundation", dependency="rust-alloc",
               target="node115", start=START, end=START+SIZE,
               label="Vec of borrowed 32-byte rows from a lookup-filtered iterator, called at 0x2e1e61a (0x2383660)",
               source=source, target_body_sha256=digest(placed),
               source_kind="Rust 1.95.0 ThinLTO object placed using observed lookup, reserve, GOT and unwind addresses",
               boundary_basis="Complete Rust function and node FDE, equal CIE, CFA and four LSDA entries.",
               evidence=f"{PACKET}/records.json", relocations=None)
    return dict(schema_version=1, windows=[row])


def validate_controls(controls, image):
    require(controls["direct_filter"]["size"] == 394, "filter extent")
    rec = controls["use_find"]
    raw = bytes.fromhex(rec["raw"])
    expected = image.body(START, SIZE)
    require(rec["frame"] == frame(image.frame(START)), "find frame")
    covered = {i + j for i in FIELDS for j in range(4)}
    delta = [i for i, (a, b) in enumerate(zip(raw, expected)) if i not in covered and a != b]
    require(len(raw) == rec["size"] == SIZE and
            delta == [0x14, 0x16, 0x17, 0x18, 0x19, 0x1A, 0x1D, 0x1E], "capture order")


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--capture", action="store_true")
    args = parser.parse_args()
    image = load_target()
    records = compile_probe()
    require(records == compile_probe(), "repeat build")
    placed, counts = replay(records, image)
    controls = {key: compile_probe(key)["collect"] for key in ("direct_filter", "use_find")}
    validate_controls(controls, image)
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
    print("two builds equal, direct_filter (394 bytes) and use_find (403 bytes) controls rejected")
    for key, (addr, size) in HELPERS.items():
        print("reference", key, hex(addr), counts[key], "/", size, "raw, nonfields and frame equal")
    print("collector", hex(START), "377/403 raw, 375/375 nonfields, 403/403 placed")
    print("raw", records["collect"]["sha256"], "placed", digest(placed))
    for i, name in sorted(FIELDS.items()):
        print(hex(START+i), name, hex(BINDINGS[name]), placed[i:i+4].hex())
    print("LSDA", records["collect"]["frame"]["lsda"])


if __name__ == "__main__":
    main()
