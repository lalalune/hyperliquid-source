"""RE-009 #3923. The catch-up loop's compact JSON digest and height record."""
import argparse
import importlib.util
import json
from pathlib import Path
import struct
import subprocess
import tempfile

HERE = Path(__file__).resolve().parent
ITEMS = HERE.parent
spec = importlib.util.spec_from_file_location("writer", ITEMS / "RE-009-node115-abci-writer-replacement/verify.py")
writer = importlib.util.module_from_spec(spec)
spec.loader.exec_module(writer)
d, require = writer.d, writer.require
VA, PUT, HEIGHT, DIGEST = 0x28b5950, 0x25f4be0, 0x25a0120, 0x2599420
HARNESS = ITEMS / "RE-006-i3921-l4-snapshot-serialize/harness"
FLAGS = ["--edition=2024", "-O", "-Clto=thin", "-Coverflow-checks=yes", "-Csave-temps", "-Ccodegen-units=16"]
FIELDS = [(62, 2, 0x5ff124, "height"), (77, 4, HEIGHT, "SerializeMap15serialize_entry"),
          (96, 2, 0x5fec4d, "d"), (114, 4, DIGEST, "SerializeMap15serialize_entry"),
          (195, 9, 0x64e0b08, "5Error6syntax"), (235, 4, 0x231e050, "21do_reserve_and_handle"),
          (271, 4, 0x231e050, "21do_reserve_and_handle")]


def native(node, va, size):
    require(node.exact_fde(va) == (va, va + size), "native FDE")
    pos = node.offset(va)
    return node.blob[pos:pos+size]


def deps():
    out = Path("work/serde16").resolve()
    subprocess.run(["cargo", "+1.95.0", "build", "--release", "-j4", "--manifest-path", HARNESS / "Cargo.toml",
                    "--offline", "--locked", "--target-dir", out], check=True)
    path = out / "release/deps"
    args = ["-Ldependency=" + str(path)]
    for name in ("serde", "serde_json", "primitive_types", "tikv_jemallocator"):
        lib, = path.glob(f"lib{name}-*.rlib")
        args += ["--extern", f"{name}={lib}"]
    return args


def build(args, wrong=False):
    with tempfile.TemporaryDirectory(dir="work") as tmp:
        path = Path(tmp)
        src = (HERE / "quorum.rs").read_text()
        if wrong:
            src = src.replace("    d: H256,", '    #[serde(rename = "x")]\n    d: H256,')
        (path / "quorum.rs").write_text(src)
        subprocess.run(["rustc", "+1.95.0", *FLAGS, *args, "quorum.rs"], cwd=tmp, check=True)
        units = [d.Object(o.read_bytes()) for o in path.glob("quorum.quorum.*.rcgu.o")]
        functions = {name: (obj, i, off, length) for obj in units for name, i, off, length in obj.functions}
        name, = [n for n in functions if "Quorum$GT$9serialize" in n]
        obj, idx, off, size = functions[name]
        sec = obj.sections[idx]["name"]
        code = obj.data[sec]
        require(sec == ".text." + name and size == len(code) == 281 and off == 0, "whole FUNC")
        refs = [dict(offset=p, width=4, kind=k, symbol=s, addend=a) for p, k, s, a in obj.relocations(sec)]
        keys = [obj.data[r["symbol"]].decode() for r in refs if r["kind"] == 2]
        calls = [functions[r["symbol"]][-1] for r in (refs[1], refs[3])]
        pc, = [p for p, k, s, a in obj.relocations(".eh_frame") if (k, s, a) == (2, sec, 0)]
        frame = obj.data[".eh_frame"]
        length, = struct.unpack_from("<I", frame, pc-8)
        return dict(body=code.hex(), symbol=name, relocations=refs, keys=keys, field_sizes=calls,
                    source_body_sha256=d.digest(code), frame=frame[pc-8:pc-4+length].hex())


def compare(node, rec, target):
    code = bytes.fromhex(rec["body"])
    placed = bytearray(code)
    for ref, (p, kind, dest, label) in zip(rec["relocations"], FIELDS, strict=True):
        require((ref["offset"], ref["kind"], ref["addend"]) == (p, kind, -4)
                and code[p:p+4] == bytes(4), "RELA")
        if kind == 2:
            pos = node.offset(dest)
            key = rec["keys"][0 if p == 62 else 1]
            require(key == label and node.blob[pos:pos+len(key)] == key.encode(), "key")
        else:
            require(label in ref["symbol"], "symbol")
        struct.pack_into("<i", placed, p, dest - VA - p - 4)
    require(placed == target, "placed")
    metric = d.compare(code, target, rec["relocations"])
    require(metric["relocation_qualified"], "body")
    return metric


def witnesses(node):
    # The two nested field writers differ in this probe. Recheck separate
    # published compiler witnesses against both complete target functions.
    out = {}
    for va, size, item, filename in [
        (HEIGHT, 492, "RE-002-i3929-wave20-serde-peer-relocations", "placed.bin"),
        (DIGEST, 430, "RE-010-alt-action-serializers", "bodies.bin"),
    ]:
        path = ITEMS / item
        doc = json.loads((path / "comparison.json").read_text())
        rec, = [r for r in doc["records"] if r["start"] == va]
        pos = rec["source_offset"]
        src = (path / filename).read_bytes()[pos:pos+size]
        actual = native(node, va, size)
        require(doc["target_sha256"] == d.SHA and rec["start"] == va and rec["end"] == va + size
                and d.digest(src) == rec["source_body_sha256"], "witness")
        if va == HEIGHT:
            require(src == actual, "placed height")
        else:
            require(d.compare(src, actual, rec["relocations"])["relocation_qualified"], "digest")
        ins = d.decode(actual, va)
        sites = {0x25a01aa: "mov rdi, qword ptr [rbx]", 0x25a01d2: "call 0x25fba40"} if va == HEIGHT else {
            0x25994e9: "mov esi, 0x42", 0x25994ee: "mov ecx, 0x20",
            0x25994f3: "mov rdx, rbx", 0x25994f9: "call 0x26310e0"}
        for pc, text in sites.items():
            require(ins[pc].mnemonic + " " + ins[pc].op_str == text, "field binding")
        out[hex(va)] = dict(packet=item, source=d.digest(src), target=d.digest(actual), sites=sites)
    return out


def verify(args):
    node = d.read_target(args.target.read_bytes())
    target = native(node, VA, 281)
    print("RE-009 #3923 node #115", d.SHA)
    print("rustc +1.95.0", *FLAGS, "quorum.rs")
    libraries = deps()
    rec = build(libraries)
    require(rec == build(libraries), "repeat")
    metric = compare(node, rec, target)
    print("0x28b5950", metric["raw_equal_bytes"], "of 281 raw,", metric["equal_non_relocation_bytes"],
          "outside seven RELA. Two builds agree. Field lengths", rec["field_sizes"], "vs [492, 430]")
    require(node.relative()[0x64e0b08] == 0x5c54800, "syntax")
    frame_at = 0xd66fe8
    pos = node.offset(frame_at)
    frame = node.blob[pos:pos+52]
    obj = bytes.fromhex(rec["frame"])
    require(struct.unpack_from("<iI", frame, 8) == (VA - frame_at - 8, 281) and
            len(obj) == 52 and obj[8:12] == bytes(4) and obj[12:] == frame[12:] and frame[16] == 0, "CFI")
    old = ITEMS / "RE-002-i3929-harness-same-extent-wave2"
    prev, = [r for r in json.loads((old / "census.json").read_text())["records"] if r["start"] == VA]
    pos = prev["source_offset"]
    alloy = (old / "bodies.bin").read_bytes()[pos:pos+281]
    require(prev["start"] == VA and d.digest(alloy) == prev["source_body_sha256"], "prior")
    negative = d.compare(alloy, target, prev["relocations"])
    require(not negative["relocation_qualified"], "alloy")
    wrong = build(libraries, True)
    require(wrong["body"] == rec["body"] and wrong["keys"] == ["height", "x"], "key control")
    for p in [None, 0] + [r["offset"] for r in rec["relocations"]]:
        bad = bytearray(target)
        if p is not None:
            bad[p] ^= 1
        try:
            compare(node, wrong if p is None else rec, bytes(bad))
        except ValueError as exc:
            require(str(exc) == ("key" if p is None else "placed"), "control")
        else:
            raise ValueError("mutation accepted")
    print("Rejected prior candidate", negative["raw_equal_bytes"], "raw, opcode, 7 displacements and equal-code x key")
    wrapper = native(node, PUT, 388)
    require(wrapper[78] == 0xe8 and PUT+83+struct.unpack_from("<i", wrapper, 79)[0] == VA, "caller")
    row = dict(start=VA, end=VA+281, file_offset=node.offset(VA), target_body_sha256=d.digest(target),
               native_frame=frame.hex(), comparison=metric, **rec)
    census = writer.census(node, row)
    data = dict(target_sha256=d.SHA, records=[row], census=census, fields=FIELDS, witnesses=witnesses(node),
                source=d.digest((HERE / "quorum.rs").read_bytes()), lock=d.digest((HARNESS / "Cargo.lock").read_bytes()),
                caller_sha256=d.digest(wrapper), prior=negative, wrong_key=wrong["keys"])
    body = json.dumps(data, indent=2, sort_keys=True) + "\n"
    if args.write:
        (HERE / "compiled.json").write_text(body)
    require((HERE / "compiled.json").read_text() == body, "record drift")


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--target", type=Path, default=d.NODE)
    parser.add_argument("--write", action="store_true")
    verify(parser.parse_args())
