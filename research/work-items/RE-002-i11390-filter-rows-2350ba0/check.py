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
PACKET = "research/work-items/RE-002-i11390-filter-rows-2350ba0"
SHARD = "research/byte-windows/filter-rows-2350ba0.json"
SHIM = Path("research/work-items/RE-002-i11390-sysroot-dec25-w1/harness/jem_shim.rs")
START, SIZE = 0x2350BA0, 836
CALLS = (0x2A4A0A4, 0x2A4A2F9)
HELPERS = {"reserve": (0x231E050, 142)}
GOT = {"free": (0x64DF4A0, 0x635DE30), "malloc": (0x64DF480, 0x6355830),
       "error": (0x64DF498, 0x141E264)}
BINDINGS = {key: value[0] for key, value in {**GOT, **HELPERS}.items()}
BINDINGS.update(resume=0x63F0A50, next=0x2390BF0, callback=0x29DEBE0)
POSITIONS = {"next": [148, 532], "callback": [170, 558], "reserve": [667],
             "resume": [832], "free": [824], "error": [788], "malloc": [273]}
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
    if "21do_reserve_and_handle" in sym:
        return "reserve"
    return None


def compile_probe(threshold=190, words=23):
    flags = ["rustc", "+1.95.0", "--edition=2021", "--target=x86_64-unknown-linux-gnu",
             "-Copt-level=3", "-Coverflow-checks=yes", "-Csymbol-mangling-version=v0",
             "-Ccodegen-units=4"]
    source = (HERE / "probe.rs").read_text(encoding="utf-8").replace("[u64; 23]", f"[u64; {words}]")
    source = source.replace("== 208", f"== {24+8*words}")
    records = {}
    with TemporaryDirectory() as tmp:
        out = Path(tmp)
        (out / "app.rs").write_text(source, encoding="utf-8")
        subprocess.run([*flags, "--crate-type=rlib", "--crate-name=jem_shim", str(SHIM.resolve())],
                       cwd=tmp, check=True)
        (out / "collector.rs").write_bytes((HERE / "collector.rs").read_bytes())
        subprocess.run([*flags, "--crate-type=rlib", "--crate-name=collector", "collector.rs"],
                       cwd=tmp, check=True)
        subprocess.run([*flags, "--crate-type=cdylib", "--crate-name=app", "-Clto=thin",
                        "--emit=obj", "--extern", f"jem_shim={out}/libjem_shim.rlib",
                        "--extern", f"collector={out}/libcollector.rlib",
                        "-Cllvm-args=-import-instr-limit=60",
                        f"-Cllvm-args=-inline-threshold={threshold}", "app.rs"],
                       cwd=tmp, check=True)
        for path in sorted(out.glob("app*.o")):
            obj = Object(path.read_bytes())
            for names, sec, off, size in obj.functions():
                key = identify(names[0])
                if not key or ((threshold, words) != (190, 23) and key != "collect"):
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
    if "5btree3map" in sym and "4IterAhj14_Ayj17_" in sym and "8Iterator4next" in sym:
        return "next"
    if "4rows0" in sym and "5FnMut" in sym and "8call_mut" in sym:
        return "callback"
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
    for key, size in (("next", 543), ("callback", 509)):
        addr = BINDINGS[key]
        require(image.fdes[addr]["end"] == addr + size, "bound destination")
    counts["collect"] = validate(records["collect"], image, "collect", START, SIZE)
    require(counts["collect"] == 804, "raw")
    placed = place(records, BINDINGS)
    require(placed == image.body(START, SIZE), "unmasked placement")
    return placed, counts


def register(placed):
    source = dict(path=f"{PACKET}/placed.bin", encoding="binary", offset=0, length=SIZE,
                  body_sha256=digest(placed))
    row = dict(id="node115-i11390-filter-rows-2350ba0", component="foundation", dependency="rust-alloc",
               target="node115", start=START, end=START+SIZE,
               label="Vec collector over filtered 208-byte ring or tree rows, called at 0x2a4a0a4 and 0x2a4a2f9 (0x2350ba0)",
               source=source, target_body_sha256=digest(placed),
               source_kind="Rust 1.95.0 ThinLTO object placed using observed callback, iterator, reserve, GOT and unwind addresses",
               boundary_basis="Complete Rust function and node FDE, equal CIE, CFA and four LSDA entries.",
               evidence=f"{PACKET}/records.json", relocations=None)
    return dict(schema_version=1, windows=[row])


def validate_controls(controls, image):
    require(controls["inline225"]["size"] == 1356, "threshold control")
    rec = controls["words22"]
    raw = bytes.fromhex(rec["raw"])
    expected = image.body(START, SIZE)
    covered = {i + j for i in FIELDS for j in range(4)}
    delta = [(i, a, b) for i, (a, b) in enumerate(zip(raw, expected)) if i not in covered and a != b]
    require(len(raw) == rec["size"] == SIZE and delta == [(0x70, 200, 208), (0x1F8, 200, 208)],
            "row stride control")


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--capture", action="store_true")
    args = parser.parse_args()
    image = load_target()
    records = compile_probe()
    require(records == compile_probe(), "repeat build")
    placed, counts = replay(records, image)
    controls = {"inline225": compile_probe(225)["collect"],
                "words22": compile_probe(words=22)["collect"]}
    validate_controls(controls, image)
    result = dict(node_sha256=SHA256, source_sha256=digest((HERE / "probe.rs").read_bytes()),
                  collector_sha256=digest((HERE / "collector.rs").read_bytes()),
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
    print("two builds equal, controls inline 225 and 176-byte payload rejected")
    for key, (addr, size) in HELPERS.items():
        print("reference", key, hex(addr), counts[key], "/", size, "raw, nonfields and frame equal")
    print("collector", hex(START), "804/836 raw, 800/800 nonfields, 836/836 placed")
    print("raw", records["collect"]["sha256"], "placed", digest(placed))
    for i, name in sorted(FIELDS.items()):
        print(hex(START+i), name, hex(BINDINGS[name]), placed[i:i+4].hex())
    print("LSDA", records["collect"]["frame"]["lsda"])


if __name__ == "__main__":
    main()
