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
PACKET = "research/work-items/RE-002-i11390-shunt-rows-5b70fb0"
SHARD = "research/byte-windows/shunt-rows-5b70fb0.json"
SHIM = Path("research/work-items/RE-002-i11390-sysroot-dec25-w1/harness/jem_shim.rs")
START, SIZE = 0x5B70FB0, 820
CALLS = (0x50F91E6,)
HELPERS = {"reserve": (0x5963A10, 142), "element": (0x5B281E0, 138), "vec": (0x5B0D020, 172)}
GOT = {"panic": (0x64DF4C0, 0x1680CAB), "malloc": (0x64DF480, 0x6355830),
       "error": (0x64DF498, 0x141E264)}
BINDINGS = {key: value[0] for key, value in {**GOT, **HELPERS}.items()}
BINDINGS.update(resume=0x63F0A50, fold=0x4FDD470)
POSITIONS = {"fold": [84, 509], "reserve": [677], "resume": [810], "element": [766, 781],
             "vec": [802], "panic": [789, 816], "error": [751], "malloc": [249]}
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
    if "vec..spec_from_iter.." in sym:
        return "collect"
    if "21do_reserve_and_handle" in sym:
        return "reserve"
    if "app..L1Map" in sym and "drop_in_place" in sym:
        if "drop_in_place$LT$$LP$alloc..string..String" in sym:
            return "element"
        if "drop_in_place$LT$alloc..vec..Vec$LT$$LP$alloc..string..String" in sym:
            return "vec"
    return None


def source_text(mode):
    text = (HERE / "probe.rs").read_text(encoding="utf-8")
    if mode == "plain":
        text = text.replace(".rev().rev()", "")
    if mode == "number":
        text = text.replace("Vec<(String, L1Map<String, String>)>", "Vec<(String, L1Map<String, u64>)>")
        text = text.replace("L1Map::Ring(q)", "L1Map::Ring(q.into_iter().map(|(a, _)| (a,0)).collect())")
    if mode == "longer":
        text = text.replace("Vec<(String, L1Map<String, String>)>", "Vec<(String, L1Map<String, String>, u64)>")
        text = text.replace("L1Map::Ring(q)", "L1Map::Ring(q),0")
    return text + "\n#[global_allocator] static ALLOC:jem_shim::JemShim=jem_shim::JemShim;\n"


def compile_probe(mode=None):
    flags = ["rustc", "+1.95.0", "--edition=2021", "--target=x86_64-unknown-linux-gnu",
             "-Copt-level=3", "-Coverflow-checks=yes", "-Ccodegen-units=16"]
    records, sizes = {}, {}
    with TemporaryDirectory() as tmp:
        out = Path(tmp)
        (out / "app.rs").write_text(source_text(mode), encoding="utf-8")
        subprocess.run([*flags, "--crate-type=rlib", "--crate-name=jem_shim", str(SHIM.resolve())],
                       cwd=tmp, check=True)
        subprocess.run([*flags, "--crate-type=cdylib", "--crate-name=app", "-Clto=thin",
                        "--emit=obj", "--extern", "jem_shim=libjem_shim.rlib", "app.rs"],
                       cwd=tmp, check=True)
        for path in sorted(out.glob("app.app*.o")):
            obj = Object(path.read_bytes())
            for names, sec, off, size in obj.functions():
                sizes[stable(names[0])] = size
                key = identify(names[0])
                if not key or (key == "collect" and size < 650):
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
    rec["app_sha256"] = digest(source_text(mode).encode())
    fold_symbols = {sym for _, _, sym, _ in rec["relocations"] if "8try_fold" in sym}
    require(len(fold_symbols) == 1, "fold symbol")
    rec["fold_size"] = sizes[fold_symbols.pop()]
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
    if "adapters..rev..Rev" in sym and "8try_fold" in sym:
        return "fold"
    if sym.endswith("9panicking16panic_in_cleanup"):
        return "panic"
    return {"_Unwind_Resume": "resume", "_rjem_malloc": "malloc"}.get(sym)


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
    require(counts == dict(reserve=132, element=119, vec=154), "reference counts")
    for slot, target in GOT.values():
        require(image.slots.get(slot) == hex(target), "GOT")
    for site in CALLS:
        call = image.body(site, 5)
        require(call[0] == 0xe8 and site+5+int.from_bytes(call[1:], "little", signed=True) == START,
                "caller")
    addr = BINDINGS["fold"]
    require(image.fdes[addr]["end"] == addr + 904, "bound destination")
    counts["collect"] = validate(records["collect"], image, "collect", START, SIZE)
    require(counts["collect"] == 781, "raw")
    placed = place(records, BINDINGS)
    require(placed == image.body(START, SIZE), "unmasked placement")
    return placed, counts


def register(placed):
    source = dict(path=f"{PACKET}/placed.bin", encoding="binary", offset=0, length=SIZE,
                  body_sha256=digest(placed))
    row = dict(id="node115-i11390-shunt-rows-5b70fb0", component="foundation", dependency="rust-alloc",
               target="node115", start=START, end=START+SIZE,
               label="Result collection via GenericShunt with 56-byte string map rows (0x5b70fb0)",
               source=source, target_body_sha256=digest(placed),
               source_kind="Rust 1.95.0 ThinLTO object placed using observed fold, drop, reserve, GOT and unwind addresses",
               boundary_basis="Complete Rust function and node FDE, equal CIE, CFA and eight LSDA entries.",
               evidence=f"{PACKET}/records.json", relocations=None)
    prior = json.loads((HERE / "prior.json").read_bytes())
    for field in ("target", "component", "dependency", "start", "end", "target_body_sha256"):
        require(prior[field] == row[field], "previous comparison " + field)
    row["prior_candidate"] = prior
    return dict(schema_version=1, windows=[row])


def validate_controls(controls, image):
    require(controls["plain"]["collect"]["size"] == 732, "plain control")
    require(controls["longer"]["collect"]["size"] == 891, "longer control")
    numeric = controls["number"]
    require(validate(numeric["collect"], image, "collect", START, SIZE) == 781, "same collector")
    require(place(numeric, BINDINGS) == image.body(START, SIZE), "same placement")
    require(numeric["element"]["size"] == 500, "different element")


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--capture", action="store_true")
    args = parser.parse_args()
    image = load_target()
    records = compile_probe()
    require(records == compile_probe(), "repeat build")
    placed, counts = replay(records, image)
    controls = {mode: compile_probe(mode) for mode in ("plain", "longer", "number")}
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
    print("two builds equal, controls plain, longer and number rejected")
    for key, (addr, size) in HELPERS.items():
        print("reference", key, hex(addr), counts[key], "/", size, "raw, nonfields and frame equal")
    print("collector", hex(START), "781/820 raw, 776/776 nonfields, 820/820 placed")
    print("raw", records["collect"]["sha256"], "placed", digest(placed))
    for i, name in sorted(FIELDS.items()):
        print(hex(START+i), name, hex(BINDINGS[name]), placed[i:i+4].hex())
    print("LSDA", records["collect"]["frame"]["lsda"])


if __name__ == "__main__":
    main()
