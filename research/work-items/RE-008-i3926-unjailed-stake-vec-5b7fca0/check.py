"""Static replay of the node #115 validator stake vector collector."""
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
PACKET = "research/work-items/RE-008-i3926-unjailed-stake-vec-5b7fca0"
SHARD = "research/byte-windows/unjailed-stake-vec-5b7fca0.json"
SHIM = Path("research/work-items/RE-002-i11390-sysroot-dec25-w1/harness/jem_shim.rs")
START, SIZE = 0x5B7FCA0, 478
# The validator set caller and already registered find_map and reserve.
REFERENCES = {
    "caller": (0x595CB30, 6792, "72269f5da4f7512f491c648182c6f537e11aba34bf230b911f7b55a4348bfea5"),
    "pull": (0x543EC80, 455, "718e7f20f5c7fefdccbd293aaf0ca077d020bad88b1328c16daa05e1bba7083d"),
    "reserve": (0x5963A10, 142, "37f864d40da7794e460e18291f2e0762d6b0a6b0656e4d9dd13edb27ea145db0"),
}
GOT = {"free": (0x64DF4A0, 0x635DE30), "malloc": (0x64DF480, 0x6355830),
       "error": (0x64DF498, 0x141E264)}
BINDINGS = {key: value[0] for key, value in GOT.items()}
BINDINGS.update(resume=0x63F0A50, pull=REFERENCES["pull"][0], reserve=REFERENCES["reserve"][0])
FIELDS = {33: "pull", 83: "malloc", 275: "pull", 343: "reserve",
          437: "error", 466: "free", 474: "resume"}


def digest(data):
    return sha256(data).hexdigest()


def plain(value):
    return json.loads(json.dumps(value, default=bytes.hex))


def frame(value):
    return plain({k: v for k, v in value.items() if k not in ("start", "fde", "cie_va", "lsda_va")})


def source_text(mode):
    text = (HERE / "probe.rs").read_text(encoding="utf-8")
    if mode == "direct":
        text = text.replace("Some(pull(&mut self.it, &mut self.set)?)", "pull(&mut self.it, &mut self.set)")
    if mode == "narrow":
        text = text.replace("[u8; 20]", "[u8; 16]").replace("== 32);", "== 24);")
    if mode == "padded":
        text = text.replace("[u8; 20]", "[u8; 24]")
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
             "-O", "-Coverflow-checks=yes", "-Crelocation-model=pie", "-Ccodegen-units=3"]
    extra = []
    if mode != "rotate":
        extra.append("-Cllvm-args=-rotation-max-header-size=0")
    candidates, sizes, reserves = [], {}, {}
    with TemporaryDirectory() as tmp:
        out = Path(tmp)
        (out / "q.rs").write_text(source_text(mode), encoding="utf-8")
        (out / "jem_abi.rs").write_bytes(SHIM.read_bytes())
        subprocess.run([*flags, "--crate-type=rlib", "jem_abi.rs"], cwd=tmp, check=True)
        subprocess.run([*flags, "--crate-type=cdylib", "--emit=obj", "-Clto=thin",
                        "--extern", "jem_abi=libjem_abi.rlib", *extra, "q.rs"], cwd=tmp, check=True)
        for path in sorted(out.glob("q*.o")):
            obj = Object(path.read_bytes())
            for names, sec, off, size in obj.functions():
                for name in names:
                    sizes[stable(name)] = size
                if "collect_stakes" not in names and role(names[0]) != "reserve":
                    continue
                raw, _ = obj.body(sec, off, size)
                relocs = [[i-off, kind, stable(obj.symbol(ref)), add]
                          for i, (kind, ref, add) in sorted(obj.relocations(sec).items())
                          if off <= i < off + size]
                rec = dict(symbol=stable(names[0]), raw=raw.hex(), size=size,
                           sha256=digest(raw), relocations=relocs, frame=frame(obj.frame(sec, off)))
                if role(names[0]) == "reserve":
                    reserves[rec["symbol"]] = rec
                else:
                    candidates.append(rec)
    require(len(candidates) == 1, "collector identity")
    rec = candidates[0]
    rec["helpers"] = {role(sym): dict(symbol=sym, size=sizes[sym])
                      for _, _, sym, _ in rec["relocations"] if role(sym) in ("pull", "reserve")}
    rec["reserve"] = reserves[rec["helpers"]["reserve"]["symbol"]]
    rec["app_sha256"] = digest(source_text(mode).encode())
    rec["extra"] = extra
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
    require(rec["symbol"] == "collect_stakes" and digest(raw) == rec["sha256"], "identity")
    require(rec["frame"] == frame(image.frame(START)), "frame")
    for addr, size, body_hash in REFERENCES.values():
        require(image.fdes[addr]["end"] == addr+size and digest(image.body(addr, size)) == body_hash,
                "existing reference")
    for slot, target in GOT.values():
        require(image.slots.get(slot) == hex(target), "GOT")
    reserve = rec["reserve"]
    addr, size, _ = REFERENCES["reserve"]
    data = bytes.fromhex(reserve["raw"])
    require(reserve["symbol"] == rec["helpers"]["reserve"]["symbol"], "reserve symbol")
    require(reserve["size"] == len(data) == size and digest(data) == reserve["sha256"], "reserve size")
    require(reserve["frame"] == frame(image.frame(addr)), "reserve frame")
    fields = [(i, 4) for i, _, _, _ in reserve["relocations"]]
    require(len(fields) == 3 and all(data[i:i+4] == bytes(4) for i, _ in fields), "reserve fields")
    require(same_code(data, fields, image.body(addr, size)), "reserve nonfields")
    require(sum(a == b for a, b in zip(data, image.body(addr, size))) == 132, "reserve raw")
    site = 0x595CCFB
    call = image.body(site, 5)
    require(call[0] == 0xe8 and site+5+int.from_bytes(call[1:], "little", signed=True) == START,
            "caller")
    target = image.body(START, SIZE)
    require(same_code(raw, [(i, 4) for i in FIELDS], target), "nonfields")
    require(sum(x == y for x, y in zip(raw, target)) == 454, "raw")
    placed = place(rec, BINDINGS)
    require(placed == target, "unmasked placement")
    return placed


def register(placed):
    source = dict(path=f"{PACKET}/placed.bin", encoding="binary", offset=0, length=SIZE,
                  body_sha256=digest(placed))
    row = dict(id="node115-i3926-unjailed-stake-vec-5b7fca0", component="consensus",
               target="node115", start=START, end=START+SIZE,
               label="Collect validator stakes for addresses outside the jailed set (0x5b7fca0)",
               source=source, target_body_sha256=digest(placed),
               source_kind="Rust 1.95.0 ThinLTO object placed using observed search, reserve, GOT and unwind addresses",
               boundary_basis="Complete Rust function and node FDE, equal CIE, CFA and three LSDA entries.",
               evidence=f"{PACKET}/records.json", relocations=None)
    return dict(schema_version=1, windows=[row])


def validate_controls(controls, image):
    for mode, size in (("direct", 408), ("rotate", 530), ("narrow", 468)):
        rec = controls[mode]
        require(rec["size"] == len(bytes.fromhex(rec["raw"])) == rec["frame"]["range"] == size,
                mode + " extent")
    # The collector fixes the stride. Its caller and the search identify the address width.
    padded = controls["padded"]
    require(padded["helpers"]["pull"]["size"] == 439, "alternate search")
    replay(padded, image)


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--capture", action="store_true")
    args = parser.parse_args()
    image = load_target()
    rec = compile_probe()
    require(rec == compile_probe(), "repeat build")
    placed = replay(rec, image)
    controls = {mode: compile_probe(mode) for mode in ("direct", "rotate", "narrow", "padded")}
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
    print("two builds equal, direct, rotate and narrow rejected, padded collector also matches")
    print(hex(START), "454/478 raw, 450/450 nonfields, 478/478 placed")
    print("raw", rec["sha256"], "placed", digest(placed))
    for key, info in rec["helpers"].items():
        print(key, "probe size", info["size"], "node size", REFERENCES[key][1])
    for i, name in FIELDS.items():
        print(hex(START+i), name, hex(BINDINGS[name]), placed[i:i+4].hex())
    print("reserve 132/142 raw, 130/130 nonfields and frame equal")
    print("LSDA", rec["frame"]["lsda"])


if __name__ == "__main__":
    main()
