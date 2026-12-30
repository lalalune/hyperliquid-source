"""RE-002 #11390. Compare a one-event array iterator's PartialDrop."""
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
PACKET = "research/work-items/RE-002-i11390-array-partial-4e2aa80"
SHIM = Path("research/work-items/RE-002-i11390-sysroot-dec25-w1/harness/jem_shim.rs")
SHARD = "research/byte-windows/array-partial-4e2aa80.json"
PART, EVENT, EXTEND = 0x4E2AA80, 0x4E517C0, 0x5B6DDF0
FIELDS = {59: "free", 255: "tree", 264: "tree", 286: "tree", 320: "event",
          333: "resume", 339: "panic", 345: "panic"}
EXPECTED = {"free": 0x64DF4A0, "tree": 0x5242F10, "resume": 0x63F0A50, "panic": 0x64DF4C0}


def digest(data):
    return sha256(data).hexdigest()


def plain(record):
    return json.loads(json.dumps(record, default=bytes.hex))


def frame(record):
    return plain({k: v for k, v in record.items() if k not in ("start", "cie_va", "fde", "lsda_va")})


def stable(name):
    # LLVM's local suffix can depend on the build root.
    return re.sub(r"\.llvm\.\d+$", "", name)


def compile_probe(threshold, units=2):
    with TemporaryDirectory() as tmp:
        out = Path(tmp)
        text = (HERE / "probe.rs").read_text(encoding="utf-8") + "\nmod jem_shim {\n" + SHIM.read_text(encoding="utf-8") + "\n}\n"
        (out / "app.rs").write_text(text, encoding="utf-8")
        subprocess.run(["rustc", "+1.95.0", "--edition=2021", "--target=x86_64-unknown-linux-gnu",
                        "-Copt-level=3", "-Coverflow-checks=yes", "-Csymbol-mangling-version=v0",
                        "--crate-type=cdylib", "--crate-name=app", "--emit=obj", f"-Ccodegen-units={units}",
                        f"-Cllvm-args=-inline-threshold={threshold}", "app.rs"], cwd=tmp, check=True)
        records = {}
        for path in out.glob("app*.o"):
            obj = Object(path.read_bytes())
            for names, sec, off, size in obj.functions():
                sym = names[0]
                if "partial_drop" in sym and "PartialDrop" in sym:
                    key = "partial"
                elif "drop_in_placeNt" in sym and "3app5EventE" in sym:
                    key = "event"
                elif "6RecordE14extend_trusted" in sym:
                    key = "extend"
                else:
                    continue
                if units == 8 and key != "extend":
                    continue
                require(key not in records, f"symbol ambiguity {key} {sym}")
                body, _ = obj.body(sec, off, size)
                fields = [[i - off, kind, stable(obj.symbol(ref)), add]
                          for i, (kind, ref, add) in sorted(obj.relocations(sec).items())
                          if off <= i < off + size]
                records[key] = dict(name=stable(sym), body=body.hex(), size=size, sha256=digest(body),
                                    relocations=fields, frame=frame(obj.frame(sec, off)))
        expect = {"extend"} if units == 8 else {"partial", "event", "extend"}
        require(set(records) == expect, "compiler symbols")
        return dict(sorted(records.items()))


def role(name, event):
    if name == "_rjem_sdallocx":
        return "free"
    if name.endswith("16panic_in_cleanup"):
        return "panic"
    if name == "_Unwind_Resume":
        return "resume"
    if "8BTreeMap" in name and "4Drop4drop" in name:
        return "tree"
    if name == event:
        return "event"
    raise ValueError("callee")


def validate(obj, image, start, size):
    src = bytes.fromhex(obj["body"])
    require(len(src) == obj["size"] == size == image.fdes[start]["end"] - start, "extent")
    require(digest(src) == obj["sha256"], "source hash")
    require(frame(image.frame(start)) == obj["frame"], "frame")
    return src


def bind(record, event):
    raw = bytes.fromhex(record["body"])
    fields = {}
    for offset, kind, name, add in record["relocations"]:
        key = role(name, event)
        require(kind == (9 if key in ("free", "panic") else 4) and add == -4, "RELA")
        require(offset not in fields and raw[offset:offset + 4] == bytes(4), "placeholder")
        fields[offset] = key
    return fields


def displacement(code, base, pos):
    return base + pos + 4 + int.from_bytes(code[pos:pos+4], "little", signed=True)


def reference(records, image):
    # Learn the four bindings from the previously measured event, before examining
    # any of the candidate's own fields.
    event = records["event"]
    src = validate(event, image, EVENT, 239)
    dst = image.body(EVENT, 239)
    fields = bind(event, event["name"])
    require(len(fields) == 11 and same_code(src, [(i, 4) for i in fields], dst), "event body")
    loc = {}
    for i, key in fields.items():
        dest = displacement(dst, EVENT, i)
        require(dest == loc.setdefault(key, dest), "inconsistent event binding")
    require(loc == EXPECTED, "event targets")
    for key, target in (("free", 0x635DE30), ("panic", 0x1680CAB)):
        require(image.slots.get(loc[key]) == hex(target), "GOT target")
    return {**loc, "event": EVENT}


def place(obj, event_name, loc):
    require(bind(obj, event_name) == FIELDS, "field identity")
    out = bytearray.fromhex(obj["body"])
    for pos, key in FIELDS.items():
        out[pos:pos+4] = (loc[key] - (PART + pos + 4)).to_bytes(4, "little", signed=True)
    return bytes(out)


def replay(records, image):
    bindings = reference(records, image)
    rec = records["partial"]
    raw = validate(rec, image, PART, 349)
    code = place(rec, records["event"]["name"], bindings)
    target = image.body(PART, 349)
    require(code == target, "placement")
    require(sum(a == b for a, b in zip(raw, target)) == 321, "raw count")
    require(image.fdes[EXTEND]["end"] - EXTEND == 251, "caller extent")
    for pc in (0x5B6DE93, 0x5B6DED8):
        call = image.body(pc, 5)
        require(call[0] == 0xe8 and displacement(call, pc, 1) == PART, "caller")
    return code


OUT_FIELDS = {73: "copy", 130: "copy", 164: "partial", 203: "reserve",
              233: "partial", 241: "resume", 247: "panic"}
OUT_BIND = dict(copy=0x64DF508, reserve=0x5963A10, partial=PART,
                resume=EXPECTED["resume"], panic=EXPECTED["panic"])


def outer_place(obj, partial, loc):
    out = bytearray.fromhex(obj["body"])
    fields = {}
    for pos, kind, sym, add in obj["relocations"]:
        if sym == "memcpy":
            key = "copy"
        elif sym == partial:
            key = "partial"
        elif "RawVecInner" in sym and "7reserve21do_reserve_and_handle" in sym:
            key = "reserve"
        else:
            key = role(sym, "")
        require(kind == (9 if key in ("copy", "panic") else 4) and add == -4, "RELA")
        require(pos not in fields and out[pos:pos+4] == bytes(4), "placeholder")
        fields[pos] = key
    require(fields == OUT_FIELDS, "caller field identity")
    for pos, key in fields.items():
        out[pos:pos+4] = (loc[key] - (EXTEND + pos + 4)).to_bytes(4, "little", signed=True)
    return bytes(out)


def outer_replay(obj, partial, image):
    raw = validate(obj, image, EXTEND, 251)
    code = outer_place(obj, partial, OUT_BIND)
    target = image.body(EXTEND, 251)
    require(code == target, "caller placement")
    require(sum(a == b for a, b in zip(raw, target)) == 227, "caller raw count")
    require(OUT_BIND["reserve"] in image.fdes, "reserve FDE")
    return code


def register(code, outer):
    source = dict(path=f"{PACKET}/placed.bin", encoding="binary", offset=0, length=len(code),
                  body_sha256=digest(code))
    window = dict(id="node115-i11390-array-partial-4e2aa80", component="foundation",
                  dependency="rust-core", target="node115", start=PART, end=PART+len(code),
                  label="core::array::iter PartialDrop for one 152-byte event (0x4e2aa80)",
                  target_body_sha256=digest(code), source=source,
                  source_kind="Rust 1.95.0 ET_REL code placed using the existing event destructor",
                  boundary_basis="Complete Rust function and node FDE with matching CFA and six LSDA ranges.",
                  evidence=f"{PACKET}/records.json", relocations=None)
    caller = dict(id="node115-i11390-array-extend-5b6ddf0", component="foundation",
                  dependency="rust-alloc", target="node115", start=EXTEND, end=EXTEND+len(outer),
                  label="alloc::vec::Vec::extend_trusted mapping one event to a 712-byte row (0x5b6ddf0)",
                  target_body_sha256=digest(outer),
                  source=dict(path=f"{PACKET}/outer.bin", encoding="binary", offset=0,
                              length=len(outer), body_sha256=digest(outer)),
                  source_kind="Rust 1.95.0 ET_REL placement using observed memcpy and reserve destinations",
                  boundary_basis="Complete Rust function and node FDE with matching CFA and four LSDA ranges.",
                  evidence=f"{PACKET}/records.json", relocations=None)
    return dict(schema_version=1, windows=[window, caller])


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--capture", action="store_true")
    args = parser.parse_args()
    image = load_target()
    records = compile_probe(800)
    require(compile_probe(800) == records, "second build")
    code = replay(records, image)
    control = compile_probe(225)
    require(control["partial"]["size"] == 119, "control extent")
    require(records["event"]["body"] == control["event"]["body"], "control event")
    extend = compile_probe(85, 8)["extend"]
    require(compile_probe(85, 8)["extend"] == extend, "caller second build")
    outer = outer_replay(extend, records["partial"]["name"], image)
    require(control["extend"]["size"] == 178, "caller control")
    result = dict(extend=extend, extend_frame=plain(image.frame(EXTEND)), outer_bindings=OUT_BIND,
                  outer_sha256=digest(outer), node_sha256=SHA256, addresses="ELF VA", bindings=reference(records, image),
                  target_frame=plain(image.frame(PART)), source=records, control=control, placed_sha256=digest(code),
                  source_sha256=digest((HERE/"probe.rs").read_bytes()), shim_sha256=digest(SHIM.read_bytes()))
    for filename, data in (("records.json", (json.dumps(result, indent=2)+"\n").encode()),
                           ("placed.bin", code), ("outer.bin", outer)):
        if args.capture:
            (HERE/filename).write_bytes(data)
        require((HERE/filename).read_bytes() == data, filename)
    if args.capture:
        (HERE/"window.json").write_text(json.dumps(register(code, outer), indent=2)+"\n", encoding="utf-8")
    else:
        require(json.loads(Path(SHARD).read_bytes()) == register(code, outer), "registry")
    print(SHA256)
    print("threshold 225 / 800 lengths", control["partial"]["size"], records["partial"]["size"])
    print("event helper", hex(EVENT), "239 bytes, 11 relocations")
    print("partial", hex(PART), "321/349 raw, 317/317 nonfields, 349/349 placed", digest(code))
    for i, name in FIELDS.items():
        print(hex(PART+i), name, hex(result["bindings"][name]), code[i:i+4].hex())
    print("caller", hex(EXTEND), "227/251 raw, 223/223 nonfields, 251/251 placed", digest(outer))
    for i, name in OUT_FIELDS.items():
        print(hex(EXTEND+i), name, hex(OUT_BIND[name]), outer[i:i+4].hex())
    print("caller LSDA", extend["frame"]["lsda"])
    print("LSDA", records["partial"]["frame"]["lsda"])


if __name__ == "__main__":
    main()
