"""Compile two inline ring cleanup cases from the existing owned-row harness."""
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
PACKET = "research/work-items/RE-002-i11390-ring-owned-80-inline"
SHARD = "research/byte-windows/ring-owned-80-inline.json"
HARNESS = Path("research/work-items/RE-002-node115-ring-owned-row-collectors/harness/src")
SHIM = Path("research/work-items/RE-002-i11390-sysroot-dec25-w1/harness/jem_shim.rs")
SIZE = 1298
CASES = {
    0x23490C0: (0x23B5D9C, 0x24B0C20, 0x2307130, 0x2326940, 1224),
    0x235B860: (0x23A01BC, 0x24B2000, 0x2307B00, 0x23274D0, 1225),
}
GOT = {"malloc": (0x64DF480, 0x6355830), "free": (0x64DF4A0, 0x635DE30),
       "error": (0x64DF498, 0x141E264), "panic": (0x64DF4C0, 0x1680CAB)}
POSITIONS = {"error": [50], "malloc": [72], "slice": [937, 948, 1040, 1180, 1191, 1248],
             "free": [979, 1071, 1227, 1282], "vec": [1081],
             "panic": [1089, 1095, 1263, 1288, 1294], "resume": [1208, 1235]}
FIELDS = {i: key for key, offsets in POSITIONS.items() for i in offsets}
CONTROLS = {"single": 1307, "pointer": 1295, "shorter": 1284}


def digest(data):
    return sha256(data).hexdigest()


def plain(value):
    return json.loads(json.dumps(value, default=bytes.hex))


def frame(value):
    return plain({k: v for k, v in value.items() if k not in ("start", "fde", "cie_va", "lsda_va")})


def sources(mode):
    source = (HARNESS / "map.rs").read_text(encoding="utf-8").replace("tikv_jemallocator", "jem_abi")
    source = source.replace("fn main() {", "#[unsafe(no_mangle)] pub fn run() {")
    source = source.replace("    extras();", '    extras();\n    include!("keep.rs");')
    if mode == "shorter":
        source = source.replace(">, 5>;", ">, 4>;")
    shim = SHIM.read_text(encoding="utf-8").replace("JemShim", "Jemalloc")
    if mode != "pointer":
        shim = shim.replace("fn _rjem_malloc(size: usize) -> *mut c_void;",
                            "fn _rjem_malloc(size: usize) -> usize;")
        shim = shim.replace("_rjem_malloc(l.size())", "_rjem_malloc(l.size()) as *mut c_void")
    return {"map.rs": source.encode(), "jem_abi.rs": shim.encode(),
            "keep.rs": (HERE / "keep.rs").read_bytes(), "l1_map.rs": (HARNESS / "l1_map.rs").read_bytes()}


def stable(sym):
    return re.sub(r"\.llvm\.\d+$", "", sym)


def compile_probe(mode="main"):
    flags = ["rustc", "+1.95.0", "--edition=2024", "--target=x86_64-unknown-linux-gnu",
             "-O", "-Coverflow-checks=yes", "-Crelocation-model=pie", "-Ccodegen-units=4"]
    configs = ['row="u64_l96v"', "rows", "other", "caps", "back"]
    if mode == "single":
        configs.append("no_slice_user")
    flags_cfg = [arg for key in configs for arg in ("--cfg", key)]
    files = sources(mode)
    records, sizes = [], {}
    with TemporaryDirectory() as tmp:
        out = Path(tmp)
        for path, data in files.items():
            (out / path).write_bytes(data)
        subprocess.run([*flags, "--crate-type=rlib", "jem_abi.rs"], cwd=tmp, check=True)
        subprocess.run([*flags, "--crate-type=cdylib", "--emit=obj", "-Clto=thin",
                        "-Cllvm-args=-inline-threshold=225", "-Cllvm-args=-inline-cold-callsite-threshold=230",
                        "--extern", "jem_abi=libjem_abi.rlib", *flags_cfg, "map.rs"], cwd=tmp, check=True)
        for path in sorted(out.glob("map*.o")):
            obj = Object(path.read_bytes())
            for names, sec, off, size in obj.functions():
                for name in names:
                    sizes[stable(name)] = size
                if "spec_from_iter_nested" not in names[0] or size < 960:
                    continue
                raw, _ = obj.body(sec, off, size)
                relocs = [[i-off, kind, stable(obj.symbol(ref)), add]
                          for i, (kind, ref, add) in sorted(obj.relocations(sec).items())
                          if off <= i < off + size]
                records.append(dict(symbol=stable(names[0]), raw=raw.hex(), size=size, sha256=digest(raw),
                                    relocations=relocs, frame=frame(obj.frame(sec, off))))
    require(len(records) == 1, "ambiguous collector")
    rec = records[0]
    rec["source_sha256"] = {key: digest(value) for key, value in files.items()}
    rec["local_drop_sizes"] = {sym: sizes[sym] for _, _, sym, _ in rec["relocations"]
                               if "drop_in_place" in sym}
    return rec


def role(sym):
    if sym.endswith("7raw_vec12handle_error"):
        return "error"
    if sym.endswith("9panicking16panic_in_cleanup"):
        return "panic"
    if "map..l1_map..L1Map" in sym:
        if "drop_in_place$LT$$u5b$$LP$u64" in sym:
            return "slice"
        if "drop_in_place$LT$alloc..vec..Vec$LT$$LP$u64" in sym:
            return "vec"
    return {"_Unwind_Resume": "resume", "_rjem_sdallocx": "free", "_rjem_malloc": "malloc"}.get(sym)


def bindings(start):
    _, rows, vector, _, _ = CASES[start]
    slots = {name: slot for name, (slot, _) in GOT.items()}
    return dict(slots, resume=0x63F0A50, slice=rows, vec=vector)


def place(rec, start, bound):
    out = bytearray.fromhex(rec["raw"])
    fields = {}
    for i, kind, sym, add in rec["relocations"]:
        name = role(sym)
        require(name is not None and name == FIELDS.get(i) and i not in fields, "field identity")
        require(kind == (9 if name in GOT else 4) and add == -4, "RELA")
        require(out[i:i+4] == bytes(4), "placeholder")
        if name in ("slice", "vec"):
            require(sym in rec["local_drop_sizes"], "drop symbol")
        fields[i] = name
        out[i:i+4] = (bound[name] + add - (start+i)).to_bytes(4, "little", signed=True)
    require(fields == FIELDS, "complete fields")
    return bytes(out)


def check_call(image, site, destination):
    call = image.body(site, 5)
    require(call[0] == 0xe8 and site+5+int.from_bytes(call[1:], "little", signed=True) == destination,
            "direct call")


def replay(rec, image, start):
    site, rows, vector, drop, count = CASES[start]
    raw = bytes.fromhex(rec["raw"])
    require(len(raw) == rec["size"] == SIZE == image.fdes[start]["end"]-start, "extent")
    require("spec_from_iter_nested" in rec["symbol"] and digest(raw) == rec["sha256"], "identity")
    require(rec["frame"] == frame(image.frame(start)), "frame")
    for slot, target in GOT.values():
        require(image.slots.get(slot) == hex(target), "GOT")
    check_call(image, site, start)
    check_call(image, vector+7, drop)
    for addr, size in ((rows, 292), (vector, 94), (drop, 308)):
        require(image.fdes[addr]["end"] == addr+size, "drop extent")
    require(image.body(rows+0x1c, 4) == bytes.fromhex("4983c650"), "slice stride")
    require(image.body(vector+0x18, 8) == bytes.fromhex("48c1e004488d3480"), "vec stride")
    expected = image.body(start, SIZE)
    require(same_code(raw, [(i, 4) for i in sorted(FIELDS)], expected), "nonfields")
    require(sum(x == y for x, y in zip(raw, expected)) == count, "raw")
    bound = bindings(start)
    placed = place(rec, start, bound)
    require(placed == expected, "unmasked placement")
    return placed, dict(start=start, raw_count=count, placed_sha256=digest(placed), bindings=bound,
                        target_frame=plain(image.frame(start)))


def register(placed):
    windows = []
    for start, body in placed.items():
        source = dict(path=f"{PACKET}/{start:x}.bin", encoding="binary", offset=0, length=SIZE,
                      body_sha256=digest(body))
        windows.append(dict(id=f"node115-i11390-ring-owned-80-inline-{start:x}",
                            component="foundation", dependency="rust-alloc", target="node115",
                            start=start, end=start+SIZE,
                            label=f"VecDeque owning iterator collecting 80-byte rows with inline cleanup ({start:#x})",
                            source=source, target_body_sha256=digest(body),
                            source_kind="Rust 1.95.0 ThinLTO object placed using observed drop, GOT and unwind addresses",
                            boundary_basis="Complete Rust function and node FDE, equal CIE, CFA and nine LSDA entries.",
                            evidence=f"{PACKET}/records.json", relocations=None))
    return dict(schema_version=1, windows=windows)


def validate_controls(controls):
    for mode, size in CONTROLS.items():
        rec = controls[mode]
        raw = bytes.fromhex(rec["raw"])
        require(len(raw) == rec["size"] == rec["frame"]["range"] == size != SIZE, "control extent")
        require(digest(raw) == rec["sha256"], "control hash")


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--capture", action="store_true")
    args = parser.parse_args()
    image = load_target()
    rec = compile_probe()
    require(rec == compile_probe(), "repeat build")
    controls = {key: compile_probe(key) for key in CONTROLS}
    validate_controls(controls)
    placed, results = {}, []
    print(SHA256)
    print("two builds equal", rec["sha256"])
    print("controls rejected", CONTROLS)
    for start in CASES:
        placed[start], case = replay(rec, image, start)
        results.append(case)
        print(hex(start), case["raw_count"], "raw, 1218/1218 nonfields, 1298/1298 placed", case["placed_sha256"])
        for i, name in sorted(FIELDS.items()):
            print(hex(start+i), name, hex(case["bindings"][name]), placed[start][i:i+4].hex())
    print("LSDA", rec["frame"]["lsda"])
    data = dict(node_sha256=SHA256, source=rec, controls=controls, results=results)
    files = {f"{start:x}.bin": value for start, value in placed.items()}
    files["records.json"] = (json.dumps(data, indent=2)+"\n").encode()
    for name, value in files.items():
        if args.capture:
            (HERE / name).write_bytes(value)
        require((HERE / name).read_bytes() == value, name)
    registry = register(placed)
    if args.capture:
        (HERE / "window.json").write_text(json.dumps(registry, indent=2)+"\n", encoding="utf-8")
    else:
        require(json.loads(Path(SHARD).read_bytes()) == registry, "registry")


if __name__ == "__main__":
    main()
