"""Offline RE-011 comparison. Only the reconstructed object goes to ld."""
import hashlib
import json
from pathlib import Path
from subprocess import check_output
from tempfile import TemporaryDirectory

packet = Path(__file__).resolve().parent
target = Path("artifacts/node/115/hl-node")
source = Path("src/node115-evm-rpc-field-identifier-expecting/lib.rs")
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
addresses = (0x174c730, 0x17577e0)
for va in addresses:
    row, = [s for s in frames if f"pc={va:016x}..{va+25:016x}" in s]
    print(row)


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
    assert raw * 2 == (packet.parent / "bodies.bin").read_bytes()
    linked = bytearray()
    for va in addresses:
        expected = data[va-4096:va-4096+25]
        assert [i for i, (a, b) in enumerate(zip(raw, expected)) if a != b] == list(range(14, 18))
        print(hex(va), "before", raw.hex(), "target", expected.hex())
        for location in (0x454c21, 0x454c20):
            script = f"SECTIONS {{ .rodata {location:#x} : {{ *(.rodata*) }} .text {va:#x} : {{ *(.text*) }} }}"
            (Path(folder) / "layout.ld").write_text(script, encoding="utf-8")
            run("ld", "-T", "layout.ld", "field.o", "-o", "field")
            code = section("field", ".text")
            literal = section("field", ".rodata")
            assert literal == b"field identifier"
            dest = va + 18 + int.from_bytes(code[14:18], "little", signed=True)
            assert dest == location
            print("linked", code.hex(), "destination", hex(dest), literal.hex())
            if location != 0x454c20:
                assert code != expected and data[dest:dest+16] != literal
                continue
            assert code == expected and data[dest:dest+16] == literal
            assert bytes([code[0] ^ 1]) + code[1:] != expected
            assert literal[:-1] + b"X" != data[dest:dest+16]
            print("offset", len(linked), "length", len(code), "body", sha(code))
            linked.extend(code)
    return linked


with TemporaryDirectory() as first, TemporaryDirectory() as second:
    bodies = build(first)
    assert bodies == build(second)
assert len(bodies) == 50
print(json.dumps(dict(raw_before=42, raw_after=50, total=50, masks=[],
                      fdes=2, builds=2, sha256=sha(bodies))))
output = packet / "linked.bin"
if output.exists():
    assert bodies == output.read_bytes()
else:
    output.write_bytes(bodies)
