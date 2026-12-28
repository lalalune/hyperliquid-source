"""Compare the complete restore-height verifier, with an equal-length negative."""
import argparse
import json
from pathlib import Path
import struct
import subprocess

from dispatch import HERE, ROOT, SRC, Target, bindings, compare, extract, location, mutations, require, sha

START = 0x3c12800


def build(out):
    deps = out / "release/deps"
    if not deps.is_dir():
        subprocess.run(["cargo", "+1.95.0", "build", "--lib", "--locked", "--release", "--offline",
                        "--manifest-path", SRC.parent / "Cargo.toml", "--target-dir", out, "-j4"],
                       cwd=ROOT, check=True)
    cmd = ["rustc", "+1.95.0", "--edition=2024", "-Copt-level=3", "-Coverflow-checks=yes",
           "-Ccodegen-units=1", "-Clto=off", "-L", f"dependency={deps}"]
    for lib in ("tikv_jemallocator", "anyhow"):
        path, = deps.glob(f"lib{lib}-*.rlib")
        cmd.extend(["--extern", f"{lib}={path}"])
    bridge = out / "libstate_boundary.rlib"
    subprocess.run([*cmd, "--crate-type=rlib", "--crate-name", "bridge", "-Cembed-bitcode=yes",
                    HERE / "state_boundary.rs", "-o", bridge], cwd=ROOT, check=True)
    for mode in ("restore", "directory_first"):
        src = HERE / "restore.rs"
        dest = out / mode
        dest.mkdir(exist_ok=True)
        if mode == "directory_first":
            code = src.read_text(encoding="utf-8")
            src = dest / "control.rs"
            src.write_text(code.replace("let height = req.height;\n    let dir = req.dir;",
                                        "let Candidate { dir, height } = req;"), encoding="utf-8")
            require(code != src.read_text(encoding="utf-8"), "negative control")
        for obj in dest.glob("boundary.boundary.*.rcgu.o"):
            obj.unlink()
        subprocess.run([*cmd, "--extern", f"bridge={bridge}", "--crate-name", "boundary", src,
                        "-Csave-temps", "--out-dir", dest, "-Clto=thin"], cwd=ROOT, check=True)


CALLS = {
    0x4468c20: "5exact", 0x38dbd80: "4path", 0x3c13520: "6bridge4load",
    0x420b9c0: "6update", 0x420b900: "6update", 0x3c374e0: "6bridge6finish",
    0x3bec320: "6bridge4last", 0x1680c10: "option13unwrap_failed",
    0x1680c30: "result13unwrap_failed", 0x167bbeb: "assert_failed",
    0x3d13b10: "Box$LT$bridge..State", 0x3d13a40: "bridge..Config",
}
LOCATIONS = {0x6476750: "state.rs:76:77", 0x6476778: "state.rs:79:100", 0x6476790: "state.rs:82:21"}


def link(t, obj, dest, ref, row):
    if dest in CALLS:
        require(CALLS[dest] in ref, row)
        row["native_fde_sha256"] = sha(t.body(dest))
    elif dest in LOCATIONS:
        require(location(t, dest) == LOCATIONS[dest] and ".data.rel.ro." in ref, row)
        row["target_location"] = LOCATIONS[dest]
    elif dest == 0x7bc44d:
        message = b"called `Result::unwrap()` on an `Err` value"
        require(t.read(dest, len(message)) == message, row)
        obj.constant(ref, message)
        row["literal"] = message.hex()
    elif dest == 0x6476768:
        label = b"abci_state"
        section = obj.section(ref)
        require(obj.read(section) == struct.pack("<QQ", 0, len(label)), row)
        rel, = [obj.read(i) for i, s in enumerate(obj.secs)
                if s["type"] == 4 and obj.links(i) == (obj.symtab, section)]
        offset, info, add = struct.unpack("<QQq", rel)
        _, _, _, idx, pos, _ = obj.symbols[info >> 32]
        require(offset == 0 and info & 0xffffffff == 1 and
                obj.read(idx)[pos+add:pos+add+len(label)] == label, row)
        require(t.relative[dest] == 0x7bb4f8 and t.read(dest+8, 8) == struct.pack("<Q", len(label))
                and t.read(t.relative[dest], len(label)) == label, row)
        row["path_component"] = label.decode()
    else:
        require(dest == 0x6478118 and ".data.rel.ro." in ref, row)
        require(t.relative[dest] == 0x3d08de0 and struct.unpack("<QQ", t.read(dest+8,16)) == (8, 8), row)
        row["native_error_vtable"] = [hex(t.relative[dest+i]) for i in (0, 24)]


def audit(out, write):
    t = Target()
    native = t.body(START)
    print("node #115", sha(t.data), hex(START), len(native), sha(native))
    _, _, other, nf = extract(out / "directory_first", "7restore17h")
    require(len(other) == len(native) == 757 and len(nf) == 33, "control extent")
    bad = compare(other, native, [r for r, _ in nf])
    require(not bad["relocation_qualified"], "unexpected directory-first match")
    print("rejected directory first", sha(other), bad["non_relocation_difference_offsets"])
    obj, name, body, fields = extract(out / "restore", "7restore17h")
    relocs = [r for r, _ in fields]
    comp = compare(body, native, relocs)
    print(name, len(body), sha(body), comp)
    require(len(body) == 757 and comp["relocation_qualified"], "restore")
    mutations(t, START, body, native, relocs)
    links = bindings(t, obj, fields, native, START, (182, 33), link)
    print("182 instructions, 33 operands bound. Rejected opcode and detected destination mutation.")
    record = dict(role="state_restore_height_verify", start=START, end=START+len(native), symbol=name,
                  source_offset=0, source_length=len(body), target_body_sha256=sha(native),
                  source_body_sha256=sha(body), relocations=relocs, links=links, comparison=comp)
    result = dict(target_sha256=sha(t.data), records=[record])
    for filename, data in (("restore.bin", body), ("restore.json", (json.dumps(result, indent=2)+"\n").encode())):
        path = HERE / filename
        if write:
            path.write_bytes(data)
        require(path.read_bytes() == data, filename)
        print(filename, sha(data))


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--out", type=Path, required=True)
    parser.add_argument("--write", action="store_true")
    parser.add_argument("--reuse", action="store_true")
    args = parser.parse_args()
    if not args.reuse:
        build(args.out.resolve())
    audit(args.out.resolve(), args.write)
