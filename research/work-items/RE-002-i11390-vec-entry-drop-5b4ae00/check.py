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
PACKET = "research/work-items/RE-002-i11390-vec-entry-drop-5b4ae00"
SHARD = "research/byte-windows/vec-entry-drop-5b4ae00.json"
SHIM = Path("research/work-items/RE-002-i11390-sysroot-dec25-w1/harness/jem_shim.rs")
START, SIZE = 0x5B4AE00, 471
CALLS = ((0x4F2D407, 0x4F2D418, 0xF0, 0x4F2D428),
         (0x4F3FD0C, 0x4F3FD11, 0xF3, 0x4F3FD2B))
HELPERS = {"entry": (0x5B25FF0, 270), "set": (0x5242510, 139)}
GOT = {"free": (0x64DF4A0, 0x635DE30), "panic": (0x64DF4C0, 0x1680CAB)}
BINDINGS = {key: value[0] for key, value in {**GOT, **HELPERS}.items()}
BINDINGS.update(resume=0x63F0A50, payload=0x5B24A50, next=0x51DC470)
FIELDS = {207: "free", 227: "payload", 359: "next", 409: "set", 417: "panic",
          448: "entry", 461: "resume", 467: "panic"}
REFERENCES = {"dispose": FIELDS, "set": {119: "next"},
              "entry": {82: "free", 93: "payload", 215: "next", 252: "set",
                        260: "resume", 266: "panic"}}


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
    if sym == "dispose":
        return "dispose"
    if "13drop_in_place" in sym and "3app5Entry" in sym:
        return "entry"
    if "8BTreeMapAhj14_" in sym and "9SetValZST" in sym and "4Drop4drop" in sym:
        return "set"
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
                        "-Cllvm-args=-inline-threshold=350", "-Cllvm-args=-import-instr-limit=45",
                        *extra, "app.rs"], cwd=tmp, check=True)
        for path in sorted(out.glob("app*.o")):
            obj = Object(path.read_bytes())
            for names, sec, off, size in obj.functions():
                key = identify(names[0])
                if not key or (control and key != "dispose"):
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
    if sym.endswith("16panic_in_cleanup"):
        return "panic"
    if "7Payload" in sym and sym.endswith("4Drop4drop"):
        return "payload"
    if "8IntoIterAhj14_" in sym and "10dying_next" in sym:
        return "next"
    return {"_Unwind_Resume": "resume", "_rjem_sdallocx": "free"}.get(sym)


def place(records, bindings, key="dispose"):
    rec = records[key]
    address = START if key == "dispose" else HELPERS[key][0]
    expected = REFERENCES[key]
    out = bytearray.fromhex(rec["raw"])
    fields = {}
    for i, kind, sym, add in rec["relocations"]:
        name = role(sym, records)
        require(name is not None and name == expected.get(i) and i not in fields, "field identity")
        require(kind == (9 if name in GOT else 4) and add == -4, "RELA")
        require(out[i:i+4] == bytes(4), "placeholder")
        fields[i] = name
        out[i:i+4] = (bindings[name] + add - (address+i)).to_bytes(4, "little", signed=True)
    require(fields == expected, "complete fields")
    return bytes(out)


def replay(records, image):
    counts = {}
    for key, (va, size) in HELPERS.items():
        counts[key] = validate(records[key], image, key, va, size)
        require(place(records, BINDINGS, key) == image.body(va, size), "helper placement")
    require(counts == dict(entry=249, set=135), "reference counts")
    for slot, target in GOT.values():
        require(image.slots.get(slot) == hex(target), "GOT")
    for site, stride, modrm, tail in CALLS:
        call = image.body(site, 5)
        require(call[0] == 0xe8 and site+5+int.from_bytes(call[1:], "little", signed=True) == START,
                "caller")
        mul = image.body(stride, 7)
        require(mul[:3] == bytes([0x48, 0x69, modrm]) and int.from_bytes(mul[3:], "little") == 224,
                "caller stride")
        jump = image.body(tail, 6)
        require(jump[:2] == bytes([0xff, 0x25]) and
                tail+6+int.from_bytes(jump[2:], "little", signed=True) == BINDINGS["free"],
                "backing allocation cleanup")
    for role_name, size in (("payload", 1061), ("next", 938)):
        addr = BINDINGS[role_name]
        require(image.fdes[addr]["end"] == addr + size, "bound helper extent")
    counts["dispose"] = validate(records["dispose"], image, "dispose", START, SIZE)
    require(counts["dispose"] == 443, "raw")
    placed = place(records, BINDINGS)
    require(placed == image.body(START, SIZE), "unmasked placement")
    return placed, counts


def register(placed):
    source = dict(path=f"{PACKET}/placed.bin", encoding="binary", offset=0, length=SIZE,
                  body_sha256=digest(placed))
    row = dict(id="node115-i11390-vec-entry-drop-5b4ae00", component="foundation", dependency="rust-alloc",
               target="node115", start=START, end=START+SIZE,
               label="Vec element drop for 224-byte entries with nested payload and optional set (0x5b4ae00)",
               source=source, target_body_sha256=digest(placed),
               source_kind="Rust 1.95.0 ThinLTO object placed using observed destructor, iterator, GOT and unwind addresses",
               boundary_basis="Complete Rust function and node FDE, equal CIE, CFA and five LSDA entries.",
               evidence=f"{PACKET}/records.json", relocations=None)
    return dict(schema_version=1, windows=[row])


def validate_controls(controls, image):
    target = image.body(START, SIZE)
    covered = {i + j for i in FIELDS for j in range(4)}
    expected = {"short_row": [(i, 216, 224) for i in (0x35, 0x66, 0x7A, 0x1B8)],
                "one_less": [(0x25, 244, 243), (0x3E, 23, 25), (0x8A, 244, 243)]}
    for key, offsets in expected.items():
        rec = controls[key]
        raw = bytes.fromhex(rec["raw"])
        require(len(raw) == rec["size"] == SIZE, "control size")
        require(rec["frame"] == frame(image.frame(START)), "control frame")
        delta = [(i, a, b) for i, (a, b) in enumerate(zip(raw, target))
                 if i not in covered and a != b]
        require(delta == offsets, "layout control")


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--capture", action="store_true")
    args = parser.parse_args()
    image = load_target()
    records = compile_probe()
    require(records == compile_probe(), "repeat build")
    placed, counts = replay(records, image)
    controls = {key: compile_probe(key)["dispose"] for key in ("short_row", "one_less")}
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
    print("two builds equal, short_row and one_less (both 471 bytes) rejected")
    for key, (addr, size) in HELPERS.items():
        print("reference", key, hex(addr), counts[key], "/", size, "raw, nonfields, frame and placement equal")
    print("Vec drop", hex(START), "443/471 raw, 439/439 nonfields, 471/471 placed")
    print("raw", records["dispose"]["sha256"], "placed", digest(placed))
    for i, name in sorted(FIELDS.items()):
        print(hex(START+i), name, hex(BINDINGS[name]), placed[i:i+4].hex())
    print("LSDA", records["dispose"]["frame"]["lsda"])


if __name__ == "__main__":
    main()
