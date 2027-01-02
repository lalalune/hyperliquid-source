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
SOURCE = "src/node115-fees/src/reward_claim.rs"
START, END = 0x3C17FC0, 0x3C18252
BINDINGS = [
    (0x21, 4, 0x4717930, "6lookup17"),
    (0x134, 4, 0x4506370, "10next_token17"),
    (0x15a, 9, 0x64e7168, "11denominator17"),
    (0x171, 4, 0x4217e60, "5scale17"),
    (0x1b5, 9, 0x64e64d8, "8grow_one17"),
    (0x1e0, 2, 0x6487460, ".data.rel.ro."),
    (0x1e6, 9, 0x64e4ea8, "15report_overflow17"),
    (0x254, 9, 0x64df4a0, "_rjem_sdallocx"),
    (0x286, 9, 0x64df4a0, "_rjem_sdallocx"),
    (0x28e, 4, 0x63f0a50, "_Unwind_Resume"),
]


def build():
    version = subprocess.check_output(["rustc", "+1.95.0", "-Vv"], text=True)
    require("release: 1.95.0\n" in version and "LLVM version: 22.1.2\n" in version,
            "compiler changed")
    target = ROOT / "work/fees/owned-scaling"
    log = subprocess.check_output([
        "cargo", "+1.95.0", "build", "--release", "--offline", "--locked",
        "--target-dir", target, "--message-format=json",
    ], cwd=HERE.parent / "RE-004-node115-owned-fee-scaling", text=True)
    lib, = [Path(f) for row in map(json.loads, log.splitlines())
            if row.get("target", {}).get("name") == "tikv_jemallocator"
            for f in row["filenames"] if f.endswith(".rlib")]

    def compile_object():
        with tempfile.TemporaryDirectory(dir=target) as out:
            subprocess.run([
                "rustc", "+1.95.0", "--crate-type=lib", "--crate-name=fees_probe",
                "--edition=2021", "--emit=obj", "--out-dir", out, "-Copt-level=3",
                "-Coverflow-checks=on", "-Ccodegen-units=16",
                "-L", f"dependency={lib.parent}", "--extern", f"tikv_jemallocator={lib}",
                (HERE / "probe.rs").relative_to(ROOT),
            ], cwd=ROOT, check=True)
            obj, = [b for f in Path(out).glob("*.o") if b".text._ZN10fees_probe12reward_claim7Tracker13claim_rewards" in (b := f.read_bytes())]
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
    (name, _, idx, value, size), = [s for s in syms if s[1] == 2 and "13claim_rewards17h" in s[0]]
    section = ".text." + name
    body = data[section]
    require(secs[idx]["name"] == section and value == 0 and size == len(body) == END - START,
            "source extent")

    def fields(section):
        for off, info, addend in struct.iter_unpack("<QQq", data[".rela" + section]):
            yield off, info & 0xffffffff, addend, syms[info >> 32][0]

    eh = data[".eh_frame"]
    exception = ".gcc_except_table." + name
    at, = [off for off, kind, add, sym in fields(".eh_frame")
           if sym == section and kind == 2 and add == 0]
    require((at+9, 2, 0, exception) in fields(".eh_frame")
            and struct.unpack_from("<I", eh, at+4)[0] == size, "writer frame")
    lsda = data[exception]
    require(len(lsda) == 28 and lsda == read(frame["lsda"], len(lsda)), "exception table")
    rels = []
    for (off, kind, addend, sym), expected in zip(fields(section), BINDINGS, strict=True):
        pos, ty, va, label = expected
        opcode = {2: b"\x48\x8d\x35", 4: b"\xe8", 9: b"\xff\x15"}[ty]
        require((off, kind, addend) == (pos, ty, -4) and label in sym
                and body[off-len(opcode):off] == opcode and body[off:off+4] == bytes(4),
                "unexpected relocation")
        rels.append(dict(offset=off, width=4, kind=kind, addend=addend, symbol=sym, target_va=hex(va)))
    return body, name, rels, lsda


def validate(body, target, rels):
    require(len(rels) == len(BINDINGS), 'relocation count')
    result = compare(body, target, rels)
    require(result["relocation_qualified"], "non-relocation difference")
    for off, _, va, _ in BINDINGS:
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
    require(frame["end"] == END and frame["section"] == ".text" and frame["lsda"] == 0x2F7B4C,
            "target extent")
    require(destination(0x54e3076, b"\xff\x15") == 0x64e7a18, "claim handler")
    bindings = {0x64e7a18: START, 0x6487460: 0x435910, 0x64e7168: 0x3c49360,
                0x64e64d8: 0x43bbbf0, 0x64e4ea8: 0x4524e40, 0x64df4a0: 0x635de30}
    entries = struct.iter_unpack("<QQq", section(".rela.dyn"))
    require(sorted(r for r in entries if r[0] in bindings) ==
            sorted((a, 8, v) for a, v in bindings.items()), "relative slots")
    require(read(0x435910, 18) == b"l1/src/qtys/mod.rs"
            and struct.unpack("<QII", read(0x6487468, 16)) == (18, 835, 1), "Location")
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
                  frame=frame, exception_table_hex=lsda.hex(), caller="0x54e3076",
                  relative_slots={hex(k): hex(v) for k, v in bindings.items()},
                  rejected_bit_flips=len(target))
    files = {"rebuilt.hex": body.hex() + "\n", "records.json": json.dumps(record, indent=2) + "\n"}
    for filename, contents in files.items():
        path = HERE / filename
        if sys.argv[1:] == ["--write"]:
            path.write_text(contents)
        require(path.read_text() == contents, filename + " drift")
    print("RE-004 #115", SHA, "0x3c17fc0..0x3c18252")
    print(result)
    print("Two identical objects, 28 exception bytes equal, 658 single-byte mutations rejected")


if __name__ == "__main__":
    main()
