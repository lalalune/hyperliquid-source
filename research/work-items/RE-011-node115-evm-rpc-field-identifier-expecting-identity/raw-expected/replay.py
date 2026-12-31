"""Offline RE-011 comparison. Only the reconstructed object goes to ld."""
import hashlib
import json
from pathlib import Path
from subprocess import check_output
from tempfile import TemporaryDirectory

packet = Path(__file__).resolve().parent
target = Path("artifacts/node/115/hl-node")
source = Path("src/node115-evm-rpc-field-identifier-expecting/raw_expected.rs")
sha = lambda b: hashlib.sha256(b).hexdigest()
data = target.read_bytes()
assert sha(data) == "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
print("RE-011 #115", sha(data), "source", sha(source.read_bytes()))
for tool in ("rustc", "ld", "objcopy", "readelf"):
    print(check_output([tool, "--version"]).decode().splitlines()[0])
for line in check_output(["readelf", "-SW", target]).decode().splitlines():
    if " .text " in line or " .rodata " in line:
        print(line)
        fields = line.split()
        delta = int(fields[3], 16) - int(fields[4], 16)
        assert delta == (4096 if " .text " in line else 0)
frames = check_output(["readelf", "-wf", target]).decode().splitlines()
addresses = (0x1740000,)
for va in addresses:
    row, = [s for s in frames if f"pc={va:016x}..{va+25:016x}" in s]
    print(row)
assert __debug__
import capstone
print("capstone", capstone.__version__)
decoder = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
decoder.detail = True
ins = {}
for start, end in [(0x17077c0,0x1707920),(0x17006b0,0x17009b7),
                   (0x5c54bd0,0x5c54c2e),(0x5c57950,0x5c57960),(0x1740000,0x1740019)]:
    fde, = [s for s in frames if f"pc={start:016x}..{end:016x}" in s]
    print(fde)
    block = list(decoder.disasm(data[start-4096:end-4096], start))
    assert sum(i.size for i in block) == end-start
    for i in block:
        ins[i.address] = i
        if start >= 0x1740000 or i.address in (0x17078e1,0x17078f0,0x17008ca):
            print(hex(i.address),i.bytes.hex(),(i.mnemonic+" "+i.op_str).rstrip())
def rip(a):
    return a+ins[a].size+ins[a].disp
assert ins[0x17078f0].operands[0].imm == 0x17006b0
assert rip(0x5c54c0c) == 0x5c57950
assert rip(0x174000b) == 0x946226
fmt = rip(0x5c54c18)
print(hex(fmt),data[fmt:fmt+30].hex())
assert data[fmt:fmt+30] == b'\x0einvalid type: \xc0\x0b, expected \xc0\0'
rels = check_output(["readelf","-rW",target],text=True).splitlines()
for slot, dest in [(rip(0x17078e1)+24,0x1740000),(rip(0x17008ca),0x5c54bd0)]:
    row, = (r for r in rels if r.startswith(f'{slot:016x} '))
    print(row)
    assert row.split()[2]=='R_X86_64_RELATIVE' and int(row.split()[-1],16)==dest


def build(folder):
    def run(*args):
        return check_output(args, cwd=folder)

    def section(image, name):
        run("objcopy", "-O", "binary", "-j", name, image, "section")
        return (Path(folder) / "section").read_bytes()

    run("rustc", source.resolve(), "--edition=2021", "--crate-type=lib",
        "-Copt-level=3", "-Coverflow-checks=yes", "-Crelocation-model=pie",
        "-Ccodegen-units=1", "--emit=obj", "-o", "field.o")
    print(run("objdump", "-r", "field.o").decode().strip())
    raw = section("field.o", ".text.*")
    linked = bytearray()
    for va in addresses:
        expected = data[va-4096:va-4096+25]
        assert [i for i, (a, b) in enumerate(zip(raw, expected)) if a != b] == list(range(14, 18))
        print(hex(va), "before", raw.hex(), "target", expected.hex())
        for location in (0x946227, 0x946226):
            script = f"SECTIONS {{ .rodata {location:#x} : {{ *(.rodata*) }} .text {va:#x} : {{ *(.text*) }} }}"
            (Path(folder) / "layout.ld").write_text(script)
            run("ld", "-T", "layout.ld", "field.o", "-o", "field")
            code = section("field", ".text")
            literal = section("field", ".rodata")
            assert literal == b"raw value"
            dest = va + 18 + int.from_bytes(code[14:18], "little", signed=True)
            assert dest == location
            print("linked", code.hex(), "destination", hex(dest), literal.hex())
            if location != 0x946226:
                assert code != expected and data[dest:dest+9] != literal
                continue
            assert code == expected and data[dest:dest+9] == literal
            assert bytes([code[0] ^ 1]) + code[1:] != expected
            assert literal[:-1] + b"X" != data[dest:dest+9]
            print("offset", len(linked), "length", len(code), "body", sha(code))
            linked.extend(code)
    return linked


with TemporaryDirectory(dir="work") as first, TemporaryDirectory(dir="work") as second:
    bodies = build(first)
    assert bodies == build(second)
assert len(bodies) == 25
print(json.dumps(dict(raw_before=21, raw_after=25, total=25, masks=[],
                      fdes=1, builds=2, sha256=sha(bodies)), sort_keys=True))
candidate = dict(target=sha(data), label="RawVisitor::expecting", dependency="shared serialization (inferred)",
                 address=hex(addresses[0]), size=len(bodies), offset=0, source_sha256=sha(source.read_bytes()),
                 compiler_hex=bodies.hex(), body_sha256=sha(bodies), raw_equal=True, masks=[])
print(json.dumps(candidate, sort_keys=True))
