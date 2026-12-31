"""RE-004. Compile only the reconstruction, and parse the authenticated node offline."""
import json
from pathlib import Path
import struct
import subprocess
import sys
import tempfile

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.path.insert(0, str(ROOT / "tools"))
from byte_progress import compare, digest, require
from elf_index import sections
from fde_extents import fde_extents

SHA = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
SOURCE = "src/node115-fees/src/owned_scaling.rs"
START, END = 0x46A6860, 0x46A69CF
BINDINGS = [
    (0x10F, 2, 0x6493610), (0x115, 9, 0x64DF830),
    (0x11E, 2, 0x6493610), (0x124, 9, 0x64DF830),
    (0x12D, 2, 0x6493610), (0x133, 9, 0x64DF830),
    (0x160, 9, 0x64DF4A0), (0x16B, 4, 0x63F0A50),
]


def build():
    version = subprocess.check_output(["rustc", "+1.95.0", "-Vv"], text=True)
    require("release: 1.95.0\n" in version and "LLVM version: 22.1.2\n" in version,
            "compiler changed")
    target = ROOT / "work/fees/owned-scaling"
    log = subprocess.check_output([
        "cargo", "+1.95.0", "build", "--release", "--offline", "--locked",
        "--target-dir", target, "--message-format=json",
    ], cwd=HERE, text=True)
    lib, = [Path(f) for row in map(json.loads, log.splitlines())
            if row.get("target", {}).get("name") == "tikv_jemallocator"
            for f in row["filenames"] if f.endswith(".rlib")]

    def compile_object():
        with tempfile.TemporaryDirectory(dir=target) as out:
            subprocess.run([
                "rustc", "+1.95.0", "--crate-type=bin", "--crate-name=scaling_check",
                "--edition=2021", "--emit=obj", "--out-dir", out, "-Copt-level=3",
                "-Coverflow-checks=on", "-Ccodegen-units=16", "-Clto=thin",
                "-L", f"dependency={lib.parent}", "--extern", f"tikv_jemallocator={lib}",
                (HERE / "main.rs").relative_to(ROOT),
            ], cwd=ROOT, check=True)
            obj, = [b for f in Path(out).glob("*.o") if b".text._ZN13scaling_check5owned10scale_x100" in (b := f.read_bytes())]
            return obj

    obj = compile_object()
    require(obj == compile_object(), "inconsistent ET_REL objects")
    return obj


def extract(obj, read, frame):
    require(struct.unpack_from("<HH", obj, 16) == (1, 62), "expected x86-64 ET_REL")
    secs = sections(obj)
    data = {s["name"]: obj[s["offset"]:s["offset"] + s["size"]] for s in secs}
    names = data[".strtab"]
    syms = []
    for n, info, _, idx, value, size in struct.iter_unpack("<IBBHQQ", data[".symtab"]):
        sym = names[n:names.index(0, n)].decode() or secs[idx]["name"]
        syms.append((sym, info & 15, idx, value, size))
    (name, _, idx, value, size), = [s for s in syms if s[1] == 2 and "10scale_x10017h" in s[0]]
    section = ".text." + name
    body = data[section]
    require(secs[idx]["name"] == section and value == 0 and size == len(body) == END - START,
            "source extent")

    def fields(section):
        for off, info, addend in struct.iter_unpack("<QQq", data[".rela" + section]):
            yield off, info & 0xffffffff, addend, syms[info >> 32][0]

    eh = data[".eh_frame"]
    exception = ".gcc_except_table." + name
    require(list(fields(".eh_frame")) == [(19, 2, 0, "DW.ref.rust_eh_personality"),
                                         (40, 2, 0, section), (49, 2, 0, exception)], "FDE RELA")
    require(len(eh) == 88 and struct.unpack_from("<IIII", eh, 32) == (52, 36, 0, size)
            and eh[53:] == read(frame["fde"] + 21, 35), "source frame or CFI")
    lsda = data[exception]
    require(len(lsda) == 28 and lsda == read(frame["lsda"], len(lsda)), "exception table")
    rels = []
    for (off, kind, addend, sym), expected in zip(fields(section), BINDINGS, strict=True):
        va = expected[2]
        require((off, kind, va) == expected and addend == -4 and body[off:off+4] == bytes(4),
                "unexpected relocation")
        if kind == 2:
            require(sym.startswith(".data.rel.ro.") and body[off-3:off] == b"\x48\x8d\x3d",
                    "Location reference")
            require(list(fields(sym)) == [(0, 1, 0, ".rodata.str1.1")], "Location source")
            _, length, line, col = struct.unpack("<QQII", data[sym])
            require(data[".rodata.str1.1"][:length].endswith(b"/src/owned_scaling.rs")
                    and (ROOT / SOURCE).read_text().splitlines()[line-1][col-1:].startswith("unwrap()"),
                    "source Location")
        elif kind == 9:
            require(body[off-2:off] == b"\xff\x15" and
                    (sym.endswith("4core6option13unwrap_failed") if va == 0x64DF830
                     else sym == "_rjem_sdallocx"), "wrong indirect call")
        else:
            require(sym == "_Unwind_Resume" and body[off-1] == 0xe8, "wrong PLT call")
        rels.append(dict(offset=off, width=4, kind=kind, addend=addend, symbol=sym, target_va=hex(va)))
    return body, name, rels, lsda


def validate(body, target, rels):
    result = compare(body, target, rels)
    require(result["relocation_qualified"], "non-relocation difference")
    for off, _, va in BINDINGS:
        require(START + off + 4 + struct.unpack_from("<i", target, off)[0] == va,
                "linked destination changed")
    return result


def main():
    image = (ROOT / "artifacts/node/115/hl-node").read_bytes()
    require(digest(image) == SHA, "expected node #115")
    secs = sections(image)

    def read(va, length):
        s, = [s for s in secs if s["flags"] & 2 and s["type"] != 8
              and s["address"] <= va and va + length <= s["address"] + s["size"]]
        start = s["offset"] + va - s["address"]
        return image[start:start+length]

    def section(name):
        s, = [s for s in secs if s["name"] == name]
        return read(s["address"], s["size"])

    def destination(site, opcode):
        raw = read(site, len(opcode) + 4)
        require(raw.startswith(opcode), "unexpected instruction")
        return site + len(raw) + struct.unpack("<i", raw[-4:])[0]

    _, frames, _ = fde_extents(image)
    frame, = [f for f in frames if f["start"] == START]
    require(frame["end"] == END and frame["section"] == ".text" and frame["lsda"] == 0x347030,
            "target extent")
    require(destination(0x4489D52, b"\xe8") == START, "fill caller")
    bindings = {0x6493610: 0x444209, 0x64DF830: 0x1680C10, 0x64DF4A0: 0x635DE30}
    entries = struct.iter_unpack("<QQq", section(".rela.dyn"))
    require(sorted(r for r in entries if r[0] in bindings) ==
            sorted((a, 8, v) for a, v in bindings.items()), "relative slots")
    require(read(0x444209, 22) == b"l1/src/fees/compute.rs"
            and struct.unpack("<QII", read(0x6493618, 16)) == (22, 45, 42), "Location")
    msg = destination(0x1680C17, b"\x48\x8d\x3d")
    require(read(msg, 43) == b"called `Option::unwrap()` on a `None` value", "diagnostic")
    slot = destination(0x63F0A50, b"\xff\x25")
    info, = [i for a, i, v in struct.iter_unpack("<QQq", section(".rela.plt")) if a == slot]
    n, = struct.unpack_from("<I", section(".dynsym"), 24 * (info >> 32))
    require(info & 0xffffffff == 7 and section(".dynstr")[n:].startswith(b"_Unwind_Resume\0"),
            "unwind import")
    body, name, rels, lsda = extract(build(), read, frame)
    target = read(START, END - START)
    result = validate(body, target, rels)
    for i in range(len(target)):
        changed = bytearray(target)
        changed[i] ^= 1
        try:
            validate(body, changed, rels)
        except ValueError:
            continue
        raise ValueError(f"surviving mutation at {i}")
    record = dict(target_sha256=SHA, start=START, end=END, target_hex=target.hex(),
                  target_body_sha256=digest(target), source=SOURCE,
                  source_sha256=digest((ROOT / SOURCE).read_bytes()), symbol=name,
                  source_body_sha256=digest(body), relocations=rels, comparison=result,
                  frame=frame, exception_table_hex=lsda.hex(), caller="0x4489d52",
                  relative_slots={hex(k): hex(v) for k, v in bindings.items()},
                  rejected_bit_flips=len(target))
    files = {"rebuilt.hex": body.hex() + "\n", "records.json": json.dumps(record, indent=2, sort_keys=True) + "\n"}
    for filename, contents in files.items():
        path = HERE / filename
        if sys.argv[1:] == ["--write"]:
            path.write_text(contents)
        require(path.read_text() == contents, filename + " drift")
    print("RE-004 #115", SHA, "0x46a6860..0x46a69cf")
    print(result)
    print("Two identical objects, 28 exception bytes equal, 367 single-byte mutations rejected")


if __name__ == "__main__":
    main()
