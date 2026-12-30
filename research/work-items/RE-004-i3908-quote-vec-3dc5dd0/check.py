"""Static replay of the node #115 quote-index vector collector."""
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
PACKET = "research/work-items/RE-004-i3908-quote-vec-3dc5dd0"
SHARD = "research/byte-windows/quote-vec-3dc5dd0.json"
SHIM = Path("research/work-items/RE-002-i11390-sysroot-dec25-w1/harness/jem_shim.rs")
START, SIZE = 0x3DC5DD0, 332
# Existing windows in the bridge, asset and rust-alloc inventories.
REFERENCES = {
    "caller": (0x451EAE0, 329, "5379120b93fb9b6a068a54b13e0be47d07e1d14fa3fea984f500bdd9e5ea1d86"),
    "pull": (0x37C18F0, 257, "9e62a92b2a8847db69b2cbc829ada7a28c85f0de0420d634193cb7197f03ba43"),
    "reserve": (0x43BD910, 142, "4340441d13ff0af9c5b2e030543065f4df5b4dedb16f44eb462d264ec3658503"),
}
GOT = {"free": (0x64DF4A0, 0x635DE30), "malloc": (0x64DF480, 0x6355830),
       "error": (0x64DF498, 0x141E264)}
BINDINGS = {key: value[0] for key, value in GOT.items()}
BINDINGS.update(resume=0x63F0A50, pull=REFERENCES["pull"][0], reserve=REFERENCES["reserve"][0])
FIELDS = {25: "pull", 52: "malloc", 163: "pull", 203: "reserve",
          291: "error", 320: "free", 328: "resume"}


def digest(data):
    return sha256(data).hexdigest()


def plain(value):
    return json.loads(json.dumps(value, default=bytes.hex))


def frame(value):
    return plain({k: v for k, v in value.items() if k not in ("start", "fde", "cie_va", "lsda_va")})


def shim(mode):
    text = SHIM.read_text(encoding="utf-8")
    if mode != "pointer":
        text = text.replace("fn _rjem_malloc(size: usize) -> *mut c_void;",
                            "fn _rjem_malloc(size: usize) -> usize;")
        text = text.replace("_rjem_malloc(l.size())", "_rjem_malloc(l.size()) as *mut c_void")
    return text


def stable(sym):
    return re.sub(r"\.llvm\.\d+$", "", sym)


def role(sym):
    if "21do_reserve_and_handle" in sym:
        return "reserve"
    if sym.endswith("7raw_vec12handle_error"):
        return "error"
    return {"pull": "pull", "_Unwind_Resume": "resume", "_rjem_sdallocx": "free",
            "_rjem_malloc": "malloc"}.get(sym)


def compile_probe(mode="main"):
    flags = ["rustc", "+1.95.0", "--edition=2021", "--target=x86_64-unknown-linux-gnu",
             "-O", "-Coverflow-checks=yes", "-Crelocation-model=pie", "-Ccodegen-units=2"]
    extra = []
    if mode != "rotate":
        extra.append("-Cllvm-args=-rotation-max-header-size=0")
    if mode != "sink":
        extra.append("-Cllvm-args=-disable-machine-sink")
    candidates, sizes = [], {}
    with TemporaryDirectory() as tmp:
        out = Path(tmp)
        (out / "q.rs").write_bytes((HERE / "probe.rs").read_bytes())
        (out / "jem_shim.rs").write_text(shim(mode), encoding="utf-8")
        subprocess.run([*flags, "--crate-type=rlib", "jem_shim.rs"], cwd=tmp, check=True)
        subprocess.run([*flags, "--crate-type=cdylib", "--emit=obj", "-Clto=thin",
                        "--extern", "jem_shim=libjem_shim.rlib", *extra, "q.rs"], cwd=tmp, check=True)
        for path in sorted(out.glob("q*.o")):
            obj = Object(path.read_bytes())
            for names, sec, off, size in obj.functions():
                for name in names:
                    sizes[stable(name)] = size
                if "collect_tokens" not in names:
                    continue
                raw, _ = obj.body(sec, off, size)
                relocs = [[i-off, kind, stable(obj.symbol(ref)), add]
                          for i, (kind, ref, add) in sorted(obj.relocations(sec).items())
                          if off <= i < off + size]
                candidates.append(dict(symbol="collect_tokens", raw=raw.hex(), size=size,
                                       sha256=digest(raw), relocations=relocs,
                                       frame=frame(obj.frame(sec, off)), extra=extra,
                                       shim_sha256=digest(shim(mode).encode())))
    require(len(candidates) == 1, "collector identity")
    rec = candidates[0]
    rec["helpers"] = {role(sym): dict(symbol=sym, size=sizes[sym])
                      for _, _, sym, _ in rec["relocations"] if role(sym) in ("pull", "reserve")}
    return rec


def place(rec, bindings):
    out = bytearray.fromhex(rec["raw"])
    fields = {}
    for i, kind, sym, add in rec["relocations"]:
        name = role(sym)
        require(name is not None and name == FIELDS.get(i) and i not in fields, "field identity")
        if name in ("pull", "reserve"):
            require(sym == rec["helpers"][name]["symbol"], "helper symbol")
        require(kind == (9 if name in GOT else 4) and add == -4, "RELA")
        require(out[i:i+4] == bytes(4), "placeholder")
        fields[i] = name
        out[i:i+4] = (bindings[name] + add - (START+i)).to_bytes(4, "little", signed=True)
    require(fields == FIELDS, "complete fields")
    return bytes(out)


def replay(rec, image):
    raw = bytes.fromhex(rec["raw"])
    require(len(raw) == rec["size"] == SIZE == image.fdes[START]["end"]-START, "extent")
    require(rec["symbol"] == "collect_tokens" and digest(raw) == rec["sha256"], "identity")
    require(rec["frame"] == frame(image.frame(START)), "frame")
    for addr, size, body_hash in REFERENCES.values():
        require(image.fdes[addr]["end"] == addr+size and digest(image.body(addr, size)) == body_hash,
                "existing reference")
    for slot, target in GOT.values():
        require(image.slots.get(slot) == hex(target), "GOT")
    site = 0x451EB07
    call = image.body(site, 5)
    require(call[0] == 0xe8 and site+5+int.from_bytes(call[1:], "little", signed=True) == START,
            "caller")
    target = image.body(START, SIZE)
    require(same_code(raw, [(i, 4) for i in FIELDS], target), "nonfields")
    require(sum(x == y for x, y in zip(raw, target)) == 305, "raw")
    placed = place(rec, BINDINGS)
    require(placed == target, "unmasked placement")
    return placed


def register(placed):
    source = dict(path=f"{PACKET}/placed.bin", encoding="binary", offset=0, length=SIZE,
                  body_sha256=digest(placed))
    row = dict(id="node115-i3908-quote-vec-3dc5dd0", component="assets", dependency="rust-alloc",
               target="node115", start=START, end=START+SIZE,
               label="Intermediate quote token Vec for the range set at 0x451eae0 (0x3dc5dd0)",
               source=source, target_body_sha256=digest(placed),
               source_kind="Rust 1.95.0 ThinLTO object placed using observed search, reserve, GOT and unwind addresses",
               boundary_basis="Complete Rust function and node FDE, equal CIE, CFA and three LSDA entries.",
               evidence=f"{PACKET}/records.json", relocations=None)
    return dict(schema_version=1, windows=[row])


def validate_controls(controls, image):
    require(controls["rotate"]["size"] == 339, "rotation control")
    expected = image.body(START, SIZE)
    covered = {i+j for i in FIELDS for j in range(4)}
    for mode, count in (("pointer", 8), ("sink", 16)):
        rec = controls[mode]
        raw = bytes.fromhex(rec["raw"])
        require(len(raw) == rec["size"] == SIZE and digest(raw) == rec["sha256"], "control extent")
        require(rec["frame"] == frame(image.frame(START)), "control frame")
        placed = place(rec, BINDINGS)
        delta = {i for i in range(SIZE) if placed[i] != expected[i]}
        require(len(delta) == count and delta.isdisjoint(covered), mode + " control")


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--capture", action="store_true")
    args = parser.parse_args()
    image = load_target()
    rec = compile_probe()
    require(rec == compile_probe(), "repeat build")
    placed = replay(rec, image)
    controls = {mode: compile_probe(mode) for mode in ("pointer", "rotate", "sink")}
    validate_controls(controls, image)
    result = dict(node_sha256=SHA256, source_sha256=digest((HERE / "probe.rs").read_bytes()),
                  original_shim_sha256=digest(SHIM.read_bytes()), source=rec, controls=controls,
                  bindings=BINDINGS, references=REFERENCES, target_frame=plain(image.frame(START)),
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
    print("two builds equal, controls pointer, rotate and sink rejected")
    print(hex(START), "305/332 raw, 304/304 nonfields, 332/332 placed")
    print("raw", rec["sha256"], "placed", digest(placed))
    for key, info in rec["helpers"].items():
        print(key, "probe size", info["size"], "node size", REFERENCES[key][1])
    for i, name in FIELDS.items():
        print(hex(START+i), name, hex(BINDINGS[name]), placed[i:i+4].hex())
    print("LSDA", rec["frame"]["lsda"])


if __name__ == "__main__":
    main()
