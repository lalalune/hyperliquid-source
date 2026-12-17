"""Static ELF reads and independently compiled Expected implementation."""
import json
import os
import re
import struct
import sys
from hashlib import sha256
from pathlib import Path
from subprocess import check_output
from tempfile import TemporaryDirectory

packet = Path(__file__).resolve().parent
sys.dont_write_bytecode = True
sys.path.insert(0, str(packet.parent / "epoch-fallback"))
from replay import body, image, references, rela, run, sha

src = Path("src/node115-date-time-display/src/expected_stamp.rs")
label = "foundation_expected_stamp"
va = 0x1560950
caller = body(0x15961f0, 0x159632c)
table = dict(references(caller))[0x15962ee]
assert table == 0x63ff4a0
assert next(i for i in caller if i.address == 0x15962fd).operands[0].imm == 0x15763b0
row, = re.findall(rf"^{table+24:016x} .*?R_X86_64_RELATIVE +{va:x}$", rela, re.M)
print(row)
formatter = body(va, va+25)
target = b"".join(i.bytes for i in formatter)
assert sha256(target).hexdigest() == "bc21d6a95469f61f621e71d8d020f7395e05e30795781c18671fff68fb5ac5ea"
literal = dict(references(formatter))[va+11]
assert literal == 0x457c60
expected = image[literal:literal+32]
print(hex(literal), expected)
with TemporaryDirectory(dir="work") as tmp:
    root = Path(tmp)
    check_output(["cargo", "build", "--manifest-path", "src/node-runtime/Cargo.toml",
                  "--offline", "--locked", "--release", "-p", "serde_core",
                  "--target-dir", root.resolve()], env=dict(os.environ, CARGO_PROFILE_RELEASE_LTO="thin"))
    flags = ["rustc", "--edition=2024", "-O", "-Cpanic=abort", "-Cembed-bitcode=yes",
             "-L", root/"release/deps", "--out-dir", root]
    lib = [*flags, "--crate-type=rlib", "--extern", f"serde_core={root}/release/libserde_core.rlib", src]
    check_output(lib + ["--emit=link,obj"])
    exe = [*flags, "-Clto=fat", "--extern", f"expected_stamp={root}/libexpected_stamp.rlib",
           packet.relative_to(Path.cwd())/"check.rs", "--emit=link,obj"]
    obj = root/"check.o"
    section = ".text."+label

    def extract(name, file=obj):
        dest = root/"bytes"
        run("objcopy", "--dump-section", f"{name}={dest}", file, root/"copy.o")
        return dest.read_bytes()

    plain = extract(section, root/"expected_stamp.o")
    assert len(plain) == 21
    print("non-LTO", plain.hex(), run("objdump", "-r", "-j", section, root/"expected_stamp.o").splitlines()[4:])
    check_output(exe)
    original = obj.read_bytes()
    check_output(exe)
    assert original == obj.read_bytes()
    raw = extract(section)
    assert len(raw) == 25
    symbol, = [r for r in run("nm", "-S", obj).splitlines() if r.endswith(" "+label)]
    assert symbol.split()[:2] == ["0000000000000000", "0000000000000019"]
    print(symbol)
    reloc, = [r for r in run("objdump", "-r", "-j", section, obj).splitlines() if "R_X86" in r]
    print(reloc)
    offset, kind, expr = reloc.split()
    name, addend = expr.split("-")
    assert (int(offset,16), kind, int(addend,16)) == (14, "R_X86_64_PC32", 4)
    sym, = [r.split() for r in run("objdump", "-t", obj).splitlines() if r.endswith(" "+name)]
    start = int(sym[0], 16)
    assert int(sym[-2],16) == 32 and extract(sym[-3])[start:start+32] == expected
    assert image.count(expected) == 1
    tables = [s for s in run("objdump", "-r", obj).split("\n\n")
              if re.search(r"0018 R_X86_64_64 +foundation_expected_stamp$", s, re.M)]
    vt, = tables
    print(vt)
    vtname = re.search(r"\[(.*?)\]", vt)[1]
    header = extract(vtname)
    assert len(header) == 32 and header == image[table-8192:table-8192+32]
    print("vtable", header.hex())
    def place(addr):
        return raw[:14] + struct.pack("<i", addr-4-(va+14)) + raw[18:]
    assert place(literal) == target and place(literal+1) != target
    damaged = bytearray(raw)
    damaged[18] ^= 1
    assert damaged[18:] != target[18:]
    print("shifted literal and opcode corruption rejected")
    (root/"expected").write_bytes(expected)
    print(run(root/"check", root/"expected").strip())
    record = dict(label=label, dependency="independent serde_core Expected impl, Chrono expectation",
                  source=str(src), source_sha256=sha256(src.read_bytes()).hexdigest(),
                  target_sha256=sha, va=hex(va), size=len(target), target_body_sha256=sha256(target).hexdigest(),
                  section=section, offset=0, compiled_size=len(raw), compiler_hex=raw.hex(),
                  compiled_sha256=sha256(raw).hexdigest(), relocation=reloc, literal_va=hex(literal),
                  vtable_va=hex(table), raw_equal=raw==target,
                  raw_difference_offsets=[i for i,b in enumerate(raw) if b!=target[i]],
                  placed_equal=place(literal)==target, result="25/25 placed", non_lto_size=len(plain))
    print(json.dumps(record, indent=2))
